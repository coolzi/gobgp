package config

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/packet/bmp"
	"github.com/osrg/gobgp/v4/pkg/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type ErrorCaptureHandler struct {
	mu           *sync.Mutex
	configErrors *[]string
	baseHandler  slog.Handler
}

func newErrorCaptureHandler() *ErrorCaptureHandler {
	configErrors := []string{}
	return &ErrorCaptureHandler{
		mu:           &sync.Mutex{},
		configErrors: &configErrors,
		baseHandler:  slog.NewJSONHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}),
	}
}

func (h *ErrorCaptureHandler) Enabled(_ context.Context, level slog.Level) bool {
	return h.baseHandler.Enabled(context.Background(), level)
}

func (h *ErrorCaptureHandler) Handle(ctx context.Context, record slog.Record) error {
	if record.Level >= slog.LevelError {
		h.mu.Lock()
		*h.configErrors = append(*h.configErrors, record.Message)
		h.mu.Unlock()
	}
	return h.baseHandler.Handle(ctx, record)
}

func (h *ErrorCaptureHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &ErrorCaptureHandler{
		mu:           h.mu,
		configErrors: h.configErrors,
		baseHandler:  h.baseHandler.WithAttrs(attrs),
	}
}

func (h *ErrorCaptureHandler) WithGroup(name string) slog.Handler {
	return &ErrorCaptureHandler{
		mu:           h.mu,
		configErrors: h.configErrors,
		baseHandler:  h.baseHandler.WithGroup(name),
	}
}

func (h *ErrorCaptureHandler) Errors() []string {
	h.mu.Lock()
	defer h.mu.Unlock()

	return append([]string(nil), *h.configErrors...)
}

func newTestBgpServer(t *testing.T) (*server.BgpServer, *ErrorCaptureHandler) {
	t.Helper()

	handler := newErrorCaptureHandler()
	logger := slog.New(handler)
	bgpServer := server.NewBgpServer(server.LoggerOption(logger, &slog.LevelVar{}))
	go bgpServer.Serve()
	t.Cleanup(bgpServer.Stop)
	return bgpServer, handler
}

func testGlobalConfig() oc.Global {
	return oc.Global{
		Config: oc.GlobalConfig{
			As:       1,
			RouterId: netip.MustParseAddr("1.1.1.1"),
			Port:     -1,
		},
	}
}

func validConfig() *oc.BgpConfigSet {
	return &oc.BgpConfigSet{
		Global: testGlobalConfig(),
	}
}

func TestInitialConfigEnablesBMPRouteMirroring(t *testing.T) {
	ctx := context.Background()
	collector, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = collector.Close() })
	require.NoError(t, collector.SetDeadline(time.Now().Add(5*time.Second)))
	collectorPort := collector.Addr().(*net.TCPAddr).Port
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	bgpPort := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())

	path := filepath.Join(t.TempDir(), "gobgpd.toml")
	config := fmt.Sprintf(`[global.config]
as = 64512
router-id = "192.0.2.1"
port = %d
local-address-list = ["127.0.0.1"]
[[bmp-servers]]
[bmp-servers.config]
address = "127.0.0.1"
port = %d
route-mirroring-enabled = true
`, bgpPort, collectorPort)
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	cfg, err := ReadConfigFile(path, "toml")
	require.NoError(t, err)
	receiver, _ := newTestBgpServer(t)
	_, err = InitialConfig(ctx, receiver, cfg, false)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, receiver.DeleteBmp(ctx, &api.DeleteBmpRequest{Address: "127.0.0.1", Port: uint32(collectorPort)}))
	})
	conn, err := collector.AcceptTCP()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	scanner := bufio.NewScanner(conn)
	scanner.Split(bmp.SplitBMP)
	require.True(t, scanner.Scan(), "BMP Initiation: %v", scanner.Err())
	init, err := bmp.ParseBMPMessage(scanner.Bytes())
	require.NoError(t, err)
	require.EqualValues(t, bmp.BMP_MSG_INITIATION, init.Header.Type)

	sender, _ := newTestBgpServer(t)
	require.NoError(t, sender.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{
		Asn: 64513, RouterId: "192.0.2.2", ListenPort: -1,
	}}))
	require.NoError(t, receiver.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
		Conf:            &api.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 64513},
		Transport:       &api.Transport{PassiveMode: true},
		GracefulRestart: &api.GracefulRestart{Enabled: true},
	}}))
	require.NoError(t, sender.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
		Conf:            &api.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 64512},
		Transport:       &api.Transport{RemotePort: uint32(bgpPort)},
		GracefulRestart: &api.GracefulRestart{Enabled: true},
	}}))

	want, err := bgp.NewEndOfRib(bgp.RF_IPv4_UC).Serialize()
	require.NoError(t, err)
	for scanner.Scan() {
		msg, err := bmp.ParseBMPMessage(scanner.Bytes())
		require.NoError(t, err)
		if mirroring, ok := msg.Body.(*bmp.BMPRouteMirroring); ok {
			require.Len(t, mirroring.Info, 1)
			tlv, ok := mirroring.Info[0].(*bmp.BMPRouteMirrTLVBGPMsg)
			require.True(t, ok)
			require.Len(t, want, int(tlv.Length))
			require.Equal(t, want, scanner.Bytes()[len(scanner.Bytes())-int(tlv.Length):])
			return
		}
	}
	t.Fatalf("no Route Mirroring for a received BGP UPDATE: %v", scanner.Err())
}

func configWithValidPeerGroup() *oc.BgpConfigSet {
	cfg := validConfig()
	cfg.Neighbors = []oc.Neighbor{
		{
			Config: oc.NeighborConfig{
				PeerGroup:       "router",
				NeighborAddress: netip.MustParseAddr("1.1.1.2"),
			},
		},
	}
	cfg.PeerGroups = []oc.PeerGroup{
		{
			Config: oc.PeerGroupConfig{
				PeerGroupName: "router",
				PeerAs:        2,
			},
		},
	}
	return cfg
}

func configWithMissingPeerGroup() *oc.BgpConfigSet {
	cfg := validConfig()
	cfg.Neighbors = []oc.Neighbor{
		{
			Config: oc.NeighborConfig{
				PeerGroup:       "not-exists",
				NeighborAddress: netip.MustParseAddr("1.1.1.2"),
			},
		},
	}
	return cfg
}

func configWithMissingPolicySet() *oc.BgpConfigSet {
	cfg := validConfig()
	cfg.PolicyDefinitions = []oc.PolicyDefinition{
		{
			Name: "policy-without-a-set",
			Statements: []oc.Statement{
				{
					Conditions: oc.Conditions{
						MatchNeighborSet: oc.MatchNeighborSet{
							NeighborSet: "not-existing-neighbor-set",
						},
					},
				},
			},
		},
	}
	return cfg
}

func TestInitialConfigAppliesValidConfig(t *testing.T) {
	ctx := context.Background()
	bgpServer, handler := newTestBgpServer(t)

	_, err := InitialConfig(ctx, bgpServer, configWithValidPeerGroup(), false)
	require.NoError(t, err)
	assert.Empty(t, handler.Errors())
}

func TestInitialConfigReturnsConfigErrors(t *testing.T) {
	for _, tt := range []struct {
		name        string
		expectedErr string
		expectedLog string
		cfg         *oc.BgpConfigSet
	}{
		{
			name:        "peer without peer-group",
			expectedErr: "failed to add peer",
			expectedLog: "failed to add peer",
			cfg:         configWithMissingPeerGroup(),
		},
		{
			name:        "policy without a set",
			expectedErr: "failed to set policies",
			expectedLog: "failed to set policies",
			cfg:         configWithMissingPolicySet(),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			bgpServer, handler := newTestBgpServer(t)

			_, err := InitialConfig(ctx, bgpServer, tt.cfg, false)
			require.ErrorContains(t, err, tt.expectedErr)
			assert.Contains(t, handler.Errors(), tt.expectedLog)
		})
	}
}

func TestUpdateConfigKeepsConfigErrorsNonFatal(t *testing.T) {
	ctx := context.Background()
	bgpServer, handler := newTestBgpServer(t)

	currentConfig, err := InitialConfig(ctx, bgpServer, validConfig(), false)
	require.NoError(t, err)

	_, err = UpdateConfig(ctx, bgpServer, currentConfig, configWithMissingPolicySet())
	require.NoError(t, err)

	assert.Contains(t, handler.Errors(), "failed to set policies")
}
