package server

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/packet/bmp"
	"github.com/stretchr/testify/require"
)

func TestBMPWriteDeadlineWhenCollectorStopsReading(t *testing.T) {
	conn, collector := net.Pipe()
	t.Cleanup(func() { conn.Close() })
	t.Cleanup(func() { collector.Close() })
	msg := bmp.NewBMPInitiation(nil)
	client := &bmpClient{s: NewBgpServer()}
	err := client.writeMessage(t.Context(), conn, time.Now().Add(50*time.Millisecond), msg)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
}

func TestBMPWriteSkipsUnserializableMessage(t *testing.T) {
	conn, collector := net.Pipe()
	t.Cleanup(func() { conn.Close() })
	t.Cleanup(func() { collector.Close() })
	header := bmp.NewBMPPeerHeader(bmp.BMP_PEER_TYPE_GLOBAL, 0, 0,
		netip.MustParseAddr("192.0.2.1"), 64512, netip.MustParseAddr("192.0.2.1"), 0)
	notification := bgp.NewBGPNotificationMessage(bgp.BGP_ERROR_CEASE, 0, make([]byte, bgp.BGP_MAX_MESSAGE_LENGTH))
	msg := bmp.NewBMPPeerDownNotification(*header, bmp.BMP_PEER_DOWN_REASON_LOCAL_BGP_NOTIFICATION, notification, nil)
	_, err := msg.Serialize()
	require.Error(t, err)
	client := &bmpClient{s: NewBgpServer()}
	// The collector is not reading. Even a zero-length write would block on
	// the pipe, so this must return without calling Write.
	require.NoError(t, client.writeMessage(t.Context(), conn, time.Now(), msg))
}

func TestBMPStoppedClientDoesNotConnect(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	client := &bmpClient{
		s: NewBgpServer(), ctx: ctx, cancel: cancel,
		host: listener.Addr().(*net.TCPAddr).AddrPort(),
	}
	client.Stop()
	conn := client.tryConnect()
	if conn != nil {
		conn.Close()
	}
	require.Nil(t, conn)
}

func TestBMPShutdownClosesCollector(t *testing.T) {
	ctx := context.Background()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	require.NoError(t, listener.SetDeadline(time.Now().Add(5*time.Second)))
	port := uint32(listener.Addr().(*net.TCPAddr).Port)
	s := runNewServer(t, 64512, "192.0.2.1", -1)
	t.Cleanup(func() {
		if s.runningCtx.Err() == nil {
			s.Stop()
		}
	})
	require.NoError(t, s.AddBmp(ctx, &api.AddBmpRequest{Address: "127.0.0.1", Port: port}))
	var client *bmpClient
	require.NoError(t, s.mgmtOperation(func() error {
		client = s.bmpManager.clientMap[netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))]
		return nil
	}, true))
	require.NotNil(t, client)
	t.Cleanup(client.Stop)
	conn, err := listener.AcceptTCP()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
	scanner := bufio.NewScanner(conn)
	scanner.Split(bmp.SplitBMP)
	require.True(t, scanner.Scan(), "BMP Initiation: %v", scanner.Err())
	require.EqualValues(t, bmp.BMP_MSG_INITIATION, scanner.Bytes()[5])
	require.NoError(t, s.StopBgp(ctx, &api.StopBgpRequest{}))
	require.True(t, scanner.Scan(), "BMP Termination: %v", scanner.Err())
	require.EqualValues(t, bmp.BMP_MSG_TERMINATION, scanner.Bytes()[5])
	require.False(t, scanner.Scan())
	require.NoError(t, scanner.Err())
}

func TestBMPReconnectsAndDumpsCurrentLocRIB(t *testing.T) {
	ctx := t.Context()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	require.NoError(t, listener.SetDeadline(time.Now().Add(5*time.Second)))
	port := uint32(listener.Addr().(*net.TCPAddr).Port)
	s := runNewServer(t, 64512, "192.0.2.1", -1)
	t.Cleanup(s.Stop)
	require.NoError(t, s.AddBmp(ctx, &api.AddBmpRequest{
		Address: "127.0.0.1", Port: port, Policy: api.AddBmpRequest_MONITORING_POLICY_LOCAL,
	}))
	accept := func() (*net.TCPConn, *bufio.Scanner) {
		conn, err := listener.AcceptTCP()
		require.NoError(t, err)
		t.Cleanup(func() { conn.Close() })
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		scanner := bufio.NewScanner(conn)
		scanner.Split(bmp.SplitBMP)
		for _, kind := range []uint8{bmp.BMP_MSG_INITIATION, bmp.BMP_MSG_PEER_UP_NOTIFICATION} {
			require.True(t, scanner.Scan(), "BMP type %d: %v", kind, scanner.Err())
			require.Equal(t, kind, scanner.Bytes()[5])
		}
		return conn, scanner
	}
	readPrefix := func(scanner *bufio.Scanner) string {
		require.True(t, scanner.Scan(), "BMP Route Monitoring: %v", scanner.Err())
		msg, err := bmp.ParseBMPMessageWithOptions(scanner.Bytes(), func(bmp.BMPPeerHeader) []*bgp.MarshallingOption {
			return bmpAddPathMarshallingOption(bgp.RF_IPv4_UC)
		})
		require.NoError(t, err)
		require.EqualValues(t, bmp.BMP_MSG_ROUTE_MONITORING, msg.Header.Type)
		update := msg.Body.(*bmp.BMPRouteMonitoring).BGPUpdate.Body.(*bgp.BGPUpdate)
		require.Len(t, update.NLRI, 1)
		return update.NLRI[0].NLRI.String()
	}
	addPath := func(prefix string) {
		nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
		require.NoError(t, err)
		nexthop, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.1"))
		require.NoError(t, err)
		attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), nexthop}
		path, err := apiutil.NewPath(bgp.RF_IPv4_UC, nlri, false, attrs, time.Now())
		require.NoError(t, err)
		_, err = s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}})
		require.NoError(t, err)
	}

	conn, first := accept()
	addPath("198.51.100.0/24")
	require.Equal(t, "198.51.100.0/24", readPrefix(first))
	// Close with RST so the next live write observes a broken connection.
	require.NoError(t, conn.SetLinger(0))
	require.NoError(t, conn.Close())
	addPath("203.0.113.0/24")
	_, next := accept()
	require.ElementsMatch(t, []string{"198.51.100.0/24", "203.0.113.0/24"}, []string{readPrefix(next), readPrefix(next)})
}
