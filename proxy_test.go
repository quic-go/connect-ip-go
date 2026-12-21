package connectip

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/stretchr/testify/require"
)

type wrappedResponseWriter struct{ http.ResponseWriter }

func (w *wrappedResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func setupConns(t *testing.T) (client, server *Conn) {
	t.Helper()
	return setupConnsWithTracers(t, nil, nil)
}

func setupConnsWithTracers(t *testing.T, clientTracer, serverTracer func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace) (client, server *Conn) {
	t.Helper()

	p := &Proxy{}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	template := uritemplate.MustNew(fmt.Sprintf("https://%s/connect-ip", conn.LocalAddr()))
	connChan := make(chan *Conn, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/connect-ip", func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "Bearer token", r.Header.Get("Authorization"))
		mreq, err := ParseProxyRequest(r, template)
		require.NoError(t, err)

		// wrap the ResponseWriter, like middleware does
		conn, err := p.Proxy(&wrappedResponseWriter{w}, mreq)
		require.NoError(t, err)
		connChan <- conn
	})
	s := http3.Server{
		Handler:         mux,
		Addr:            ":0",
		EnableDatagrams: true,
		TLSConfig:       tlsConf,
		QUICConfig:      &quic.Config{Tracer: serverTracer},
	}
	go func() { s.Serve(conn) }()
	t.Cleanup(func() { s.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := NewRequest(ctx, template)
	require.NoError(t, err)
	req.Header().Set("Authorization", "Bearer token")
	var qconn *quic.Conn
	client, rsp, err := (&Transport{
		TLSClientConfig: &tls.Config{ServerName: "localhost", RootCAs: certPool, NextProtos: []string{http3.NextProtoH3}},
		QUICConfig:      &quic.Config{EnableDatagrams: true, InitialPacketSize: defaultInitialPacketSize, Tracer: clientTracer},
		DialAddr: func(ctx context.Context, addr string, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error) {
			var err error
			qconn, err = quic.DialAddr(ctx, addr, tlsConf, conf)
			return qconn, err
		},
	}).Dial(req)
	require.NoError(t, err)
	t.Cleanup(func() {
		client.Close()
		// the QUIC connection is closed in the background
		select {
		case <-qconn.Context().Done():
		case <-time.After(2 * closeTimeout):
			t.Error("QUIC connection not closed")
		}
	})
	require.Equal(t, rsp.StatusCode, http.StatusOK)

	select {
	case <-time.After(time.Second):
		t.Fatal("timed out")
	case conn := <-connChan:
		return client, conn
	}
	return client, server
}

func TestProxyRequiresHTTP3(t *testing.T) {
	rec := httptest.NewRecorder()
	_, err := (&Proxy{}).Proxy(rec, &ProxyRequest{})
	require.EqualError(t, err, "connect-ip: not an HTTP/3 ResponseWriter")
	require.Empty(t, rec.Header())
	require.False(t, rec.Flushed)
}

func TestAddressAssignment(t *testing.T) {
	client, server := setupConns(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err := server.ReceiveAddressAssignment(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	pref1 := netip.MustParsePrefix("1.1.1.0/24")
	pref2 := netip.MustParsePrefix("2001:db8::/64")
	for _, p := range []netip.Prefix{
		{},
		netip.PrefixFrom(netip.MustParseAddr("192.0.2.1"), 33),
		netip.PrefixFrom(netip.MustParseAddr("2001:db8::1"), 129),
		netip.MustParsePrefix("192.0.2.1/24"),
		netip.MustParsePrefix("2001:db8::1/64"),
	} {
		require.ErrorContains(t, client.AssignAddresses([]netip.Prefix{pref1, p}), "invalid assigned prefix 1")
	}
	require.NoError(t, client.AssignAddresses([]netip.Prefix{pref1, pref2}))
	assigned, err := server.ReceiveAddressAssignment(ctx)
	require.NoError(t, err)
	require.Equal(t, []AssignedAddress{{IPPrefix: pref1}, {IPPrefix: pref2}}, assigned)

	// addresses are replaced once a new capsule is received
	require.NoError(t, client.AssignAddresses([]netip.Prefix{}))
	assigned, err = server.ReceiveAddressAssignment(ctx)
	require.NoError(t, err)
	require.Empty(t, assigned)

	// an assignment queued right before closing is delivered
	require.NoError(t, client.AssignAddresses([]netip.Prefix{pref1}))
	require.NoError(t, client.Close())
	assigned, err = server.ReceiveAddressAssignment(ctx)
	require.NoError(t, err)
	require.Equal(t, []AssignedAddress{{IPPrefix: pref1}}, assigned)
	_, err = server.ReceiveAddressAssignment(ctx)
	var closeErr *CloseError
	require.ErrorAs(t, err, &closeErr)
	require.True(t, closeErr.Remote)
	require.NoError(t, closeErr.Unwrap())
}

func TestRouteAdvertisement(t *testing.T) {
	client, server := setupConns(t)

	// no routes available
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, err := server.Routes(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	// refuse to advertise invalid routes
	require.ErrorContains(t,
		client.AdvertiseRoute([]IPRoute{
			{StartIP: netip.MustParseAddr("1.1.1.2"), EndIP: netip.MustParseAddr("1.1.1.1"), IPProtocol: 42},
		}),
		"invalid route: start IP 1.1.1.2 is greater than end IP 1.1.1.1",
	)
	ip4 := netip.MustParseAddr("192.0.2.1")
	ip6 := netip.MustParseAddr("2001:db8::1")
	for _, route := range []IPRoute{
		{},
		{EndIP: ip4},
		{StartIP: ip4},
		{StartIP: ip4, EndIP: ip6},
		{StartIP: ip6, EndIP: ip4},
		{StartIP: ip6.WithZone("eth0"), EndIP: ip6.Next()},
		{StartIP: ip6, EndIP: ip6.WithZone("eth0")},
	} {
		require.Error(t, validateRouteAdvertisement([]IPRoute{route}), "route: %+v", route)
		require.Error(t, client.AdvertiseRoute([]IPRoute{route}), "route: %+v", route)
	}

	// advertise some routes and make sure they're received
	require.NoError(t, client.AdvertiseRoute([]IPRoute{
		{StartIP: netip.MustParseAddr("1.1.1.1"), EndIP: netip.MustParseAddr("2.2.2.2"), IPProtocol: 42},
		{StartIP: netip.MustParseAddr("2001:db8::1"), EndIP: netip.MustParseAddr("2001:db8::100"), IPProtocol: 24},
	}))
	routes, err := server.Routes(ctx)
	require.NoError(t, err)
	require.Equal(t, []IPRoute{
		{StartIP: netip.MustParseAddr("1.1.1.1"), EndIP: netip.MustParseAddr("2.2.2.2"), IPProtocol: 42},
		{StartIP: netip.MustParseAddr("2001:db8::1"), EndIP: netip.MustParseAddr("2001:db8::100"), IPProtocol: 24},
	}, routes)

	// routes are replaced once a new capsule is received
	require.NoError(t, client.AdvertiseRoute([]IPRoute{}))
	routes, err = server.Routes(ctx)
	require.NoError(t, err)
	require.Empty(t, routes)
}

func TestTTLs(t *testing.T) {
	t.Run("IPv4", func(t *testing.T) {
		client, server := setupConns(t)
		require.NoError(t, server.AssignAddresses([]netip.Prefix{netip.MustParsePrefix("192.168.1.1/32")}))
		require.NoError(t, server.AdvertiseRoute([]IPRoute{
			{StartIP: netip.MustParseAddr("0.0.0.0"), EndIP: netip.MustParseAddr("255.255.255.255")},
		}))
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err := client.ReceiveAddressAssignment(ctx)
		require.NoError(t, err)
		_, err = client.Routes(ctx)
		require.NoError(t, err)

		// First send a packet with TTL 1.
		// We expect the packet to be dropped silently.
		hdrTTL1 := &ipv4.Header{
			Len: 20,
			TTL: 1,
			Src: net.IPv4(192, 168, 1, 1),
			Dst: net.IPv4(8, 8, 8, 8),
		}
		icmp, err := client.WritePacket(marshalIPv4Header(t, hdrTTL1))
		require.NoError(t, err)
		require.Empty(t, icmp)

		// now send a packet with TTL 42
		hdr := &ipv4.Header{
			Len: 20,
			TTL: 42,
			Src: net.IPv4(192, 168, 1, 1),
			Dst: net.IPv4(8, 8, 8, 8),
		}
		icmp, err = client.WritePacket(marshalIPv4Header(t, hdr))
		require.NoError(t, err)
		require.Empty(t, icmp)

		receivedPacket := make([]byte, 1500)
		n, err := server.ReadPacket(receivedPacket)
		require.NoError(t, err)
		receivedPacket = receivedPacket[:n]

		receivedHdr, err := ipv4.ParseHeader(receivedPacket)
		require.NoError(t, err)
		require.Equal(t, uint16(receivedHdr.Checksum), calculateIPv4Checksum(receivedPacket[:ipv4.HeaderLen]))
		// check that the TTL has been decremented
		require.Equal(t, 41, receivedHdr.TTL)
	})

	t.Run("IPv6", func(t *testing.T) {
		client, server := setupConns(t)
		require.NoError(t, server.AssignAddresses([]netip.Prefix{netip.MustParsePrefix("2001:db8::1/128")}))
		require.NoError(t, server.AdvertiseRoute([]IPRoute{
			{StartIP: netip.MustParseAddr("::"), EndIP: netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")},
		}))
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err := client.ReceiveAddressAssignment(ctx)
		require.NoError(t, err)
		_, err = client.Routes(ctx)
		require.NoError(t, err)

		// First send a packet with Hop Limit 1.
		// We expect the packet to be dropped silently.
		packetHopLimit1 := []byte{
			0x60, 0x00, 0x00, 0x00, // Version, Traffic Class, Flow Label
			0x00, 0x00, // Payload Length
			0x3b, 0x01, // Next Header (No Next Header), Hop Limit (1)
			0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // Source IP
			0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x88, 0x88, // Destination IP
		}
		icmp, err := client.WritePacket(packetHopLimit1)
		require.NoError(t, err)
		require.Empty(t, icmp)

		// now send a packet with Hop Limit 42
		packet := []byte{
			0x60, 0x00, 0x00, 0x00, // Version, Traffic Class, Flow Label
			0x00, 0x00, // Payload Length
			0x3b, 0x2A, // Next Header (No Next Header), Hop Limit (42)
			0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // Source IP
			0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x88, 0x88, // Destination IP
		}
		icmp, err = client.WritePacket(packet)
		require.NoError(t, err)
		require.Empty(t, icmp)

		receivedPacket := make([]byte, 1500)
		n, err := server.ReadPacket(receivedPacket)
		require.NoError(t, err)
		receivedPacket = receivedPacket[:n]

		receivedHdr, err := ipv6.ParseHeader(receivedPacket)
		require.NoError(t, err)
		// check that the Hop Limit has been decremented
		require.Equal(t, 41, receivedHdr.HopLimit)
	})
}

func TestClosing(t *testing.T) {
	ipv6Packet := []byte{
		0x60, 0x00, 0x00, 0x00, // Version, Traffic Class, Flow Label
		0x00, 0x00, // Payload Length
		0x00, 0x2A, // Next Header, Hop Limit (42)
		0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // Source IP
		0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x88, 0x88, // Destination IP
	}

	client, server := setupConns(t)
	routeErrChan := make(chan error, 1)
	prefixErrChan := make(chan error, 1)
	go func() {
		_, err := server.Routes(context.Background())
		routeErrChan <- err
	}()
	go func() {
		_, err := server.ReceiveAddressAssignment(context.Background())
		prefixErrChan <- err
	}()

	require.NoError(t, client.Close())
	var closeErr *CloseError
	_, err := server.ReadPacket([]byte{0})
	require.ErrorAs(t, err, &closeErr)
	_, err = client.ReceiveAddressAssignment(context.Background())
	require.ErrorIs(t, err, net.ErrClosed)
	require.ErrorAs(t, err, &closeErr)
	require.False(t, closeErr.Remote)
	require.NoError(t, closeErr.Unwrap())
	_, err = client.Routes(context.Background())
	require.ErrorIs(t, err, net.ErrClosed)
	require.ErrorIs(t,
		client.AssignAddresses([]netip.Prefix{netip.MustParsePrefix("1.1.1.0/24")}),
		net.ErrClosed,
	)
	require.ErrorIs(t,
		client.AdvertiseRoute([]IPRoute{
			{StartIP: netip.MustParseAddr("1.1.1.0"), EndIP: netip.MustParseAddr("1.1.1.1"), IPProtocol: 42},
		}),
		net.ErrClosed,
	)
	_, err = client.ReadPacket([]byte{0})
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = client.WritePacket(ipv6Packet)
	require.ErrorIs(t, err, net.ErrClosed)

	select {
	case err := <-routeErrChan:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	select {
	case err := <-prefixErrChan:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	_, err = server.WritePacket(ipv6Packet)
	require.ErrorIs(t, err, net.ErrClosed)
	require.NoError(t, server.Close())
}

func TestClosingConnection(t *testing.T) {
	client, server := setupConns(t)
	// close the QUIC connection without closing the stream
	require.NoError(t, client.closeConn())

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := server.Routes(ctx)
	require.ErrorIs(t, err, net.ErrClosed)
	var closeErr *CloseError
	require.ErrorAs(t, err, &closeErr)
	require.True(t, closeErr.Remote)
	require.NoError(t, closeErr.Unwrap())
	require.NoError(t, server.Close())

	_, err = client.Routes(ctx)
	require.ErrorIs(t, err, net.ErrClosed)
	require.ErrorAs(t, err, &closeErr)
	require.NoError(t, closeErr.Unwrap())
}

func TestClosingStreamWithError(t *testing.T) {
	client, server := setupConns(t)
	client.str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeInternalError))

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := server.Routes(ctx)
	require.ErrorIs(t, err, net.ErrClosed)
	var closeErr *CloseError
	require.ErrorAs(t, err, &closeErr)
	require.True(t, closeErr.Remote)
	var h3Err *http3.Error
	require.ErrorAs(t, err, &h3Err)
	require.True(t, h3Err.Remote)
	require.Equal(t, http3.ErrCodeInternalError, h3Err.ErrorCode)
}
