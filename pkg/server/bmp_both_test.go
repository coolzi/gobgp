// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bufio"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	"github.com/osrg/gobgp/v4/pkg/config/oc"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/osrg/gobgp/v4/pkg/packet/bmp"
	"github.com/stretchr/testify/require"
)

func TestBMPBothReportsTwoAdjRIBInViews(t *testing.T) {
	ctx := t.Context()
	collector, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer collector.Close()
	require.NoError(t, collector.SetDeadline(time.Now().Add(5*time.Second)))
	bmpPort := uint32(collector.Addr().(*net.TCPAddr).Port)
	bgpListener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	bgpPort := bgpListener.Addr().(*net.TCPAddr).Port
	require.NoError(t, bgpListener.Close())

	receiver := runNewServer(t, 64512, "192.0.2.1", int32(bgpPort))
	t.Cleanup(receiver.Stop)
	sender := runNewServer(t, 64513, "192.0.2.2", -1)
	t.Cleanup(sender.Stop)
	require.NoError(t, receiver.AddBmp(ctx, &api.AddBmpRequest{
		Address: "127.0.0.1", Port: bmpPort, Policy: api.AddBmpRequest_MONITORING_POLICY_BOTH,
	}))
	t.Cleanup(func() {
		_ = receiver.DeleteBmp(ctx, &api.DeleteBmpRequest{Address: "127.0.0.1", Port: bmpPort})
	})
	conn, err := collector.AcceptTCP()
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	scanner := bufio.NewScanner(conn)
	scanner.Split(bmp.SplitBMP)
	read := func(kind uint8) *bmp.BMPMessage {
		t.Helper()
		require.True(t, scanner.Scan(), "BMP type %d: %v", kind, scanner.Err())
		msg, err := bmp.ParseBMPMessage(scanner.Bytes())
		require.NoError(t, err)
		require.Equal(t, kind, msg.Header.Type)
		return msg
	}
	read(bmp.BMP_MSG_INITIATION)
	require.NoError(t, peerServers(t, ctx, []*BgpServer{receiver, sender}, []oc.AfiSafiType{oc.AFI_SAFI_TYPE_IPV4_UNICAST}))
	up := read(bmp.BMP_MSG_PEER_UP_NOTIFICATION)
	require.EqualValues(t, bmp.BMP_PEER_TYPE_GLOBAL, up.PeerHeader.PeerType)

	prefix := "198.51.100.0/24"
	nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
	require.NoError(t, err)
	nextHop, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.2"))
	require.NoError(t, err)
	path, err := apiutil.NewPath(bgp.RF_IPv4_UC, nlri, false, []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), nextHop}, time.Now())
	require.NoError(t, err)
	_, err = sender.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{mustApi2apiutilPath(path)}})
	require.NoError(t, err)

	var views []uint8
	for range 2 {
		msg := read(bmp.BMP_MSG_ROUTE_MONITORING)
		require.Equal(t, up.PeerHeader.PeerAddress, msg.PeerHeader.PeerAddress)
		require.Equal(t, up.PeerHeader.PeerType, msg.PeerHeader.PeerType)
		update := msg.Body.(*bmp.BMPRouteMonitoring).BGPUpdate.Body.(*bgp.BGPUpdate)
		require.Len(t, update.NLRI, 1)
		require.Equal(t, prefix, update.NLRI[0].NLRI.String())
		views = append(views, msg.PeerHeader.Flags&bmp.BMP_PEER_FLAG_POST_POLICY)
	}
	require.ElementsMatch(t, []uint8{0, bmp.BMP_PEER_FLAG_POST_POLICY}, views)
}
