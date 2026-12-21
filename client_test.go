package connectip

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
	"github.com/yosida95/uritemplate/v3"
)

func TestClientInvalidTemplate(t *testing.T) {
	_, err := NewRequest(
		t.Context(),
		uritemplate.MustNew("https://example.org/.well-known/masque/ip/{target}/{ipproto}/"),
	)
	require.ErrorContains(t, err, "connect-ip: IP flow forwarding not supported")
}

func TestClientWaitForSettings(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	ln, err := quic.Listen(conn, tlsConf, &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	defer ln.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	cconn, err := quic.DialAddr(
		ctx,
		conn.LocalAddr().String(),
		&tls.Config{ServerName: "localhost", RootCAs: certPool, NextProtos: []string{http3.NextProtoH3}},
		&quic.Config{EnableDatagrams: true},
	)
	require.NoError(t, err)
	defer cconn.CloseWithError(0, "")
	clientConn, err := new(Transport).NewClientConn(cconn)
	require.NoError(t, err)
	req, err := NewRequest(ctx, uritemplate.MustNew("https://example.org/.well-known/masque/ip/"))
	require.NoError(t, err)
	// We're connecting to a QUIC, not an HTTP/3 server.
	// We'll never receive any HTTP/3 settings.
	_, _, err = clientConn.Dial(req)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestClientDatagramCheck(t *testing.T) {
	s := http3.Server{
		TLSConfig:       tlsConf,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
		EnableDatagrams: false,
	}
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	require.NoError(t, err)
	go func() { s.Serve(ln) }()
	defer s.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cconn, err := quic.DialAddr(
		ctx,
		ln.LocalAddr().String(),
		&tls.Config{ServerName: "localhost", RootCAs: certPool, NextProtos: []string{http3.NextProtoH3}},
		&quic.Config{EnableDatagrams: true},
	)
	require.NoError(t, err)
	defer cconn.CloseWithError(0, "")

	clientConn, err := new(Transport).NewClientConn(cconn)
	require.NoError(t, err)
	req, err := NewRequest(ctx, uritemplate.MustNew("https://example.org/.well-known/masque/ip/"))
	require.NoError(t, err)
	_, _, err = clientConn.Dial(req)
	require.ErrorContains(t, err, "connect-ip: server didn't enable datagrams")
}

func TestNewClientConnSharesHTTP3Connection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer ln.Close()
	url := "https://" + ln.LocalAddr().String()
	template := uritemplate.MustNew(url + "/connect-ip")

	proxyErrChan := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/connect-ip", func(w http.ResponseWriter, r *http.Request) {
		req, err := ParseProxyRequest(r, template)
		require.NoError(t, err)
		_, err = (&Proxy{}).Proxy(w, req)
		if err != nil {
			proxyErrChan <- err
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("GET /hello", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/blocked", func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	s := http3.Server{Handler: mux, TLSConfig: tlsConf, EnableDatagrams: true}
	go func() { s.Serve(ln) }()
	defer s.Close()

	qconn, err := quic.DialAddr(
		ctx,
		ln.LocalAddr().String(),
		&tls.Config{ServerName: "localhost", RootCAs: certPool, NextProtos: []string{http3.NextProtoH3}},
		&quic.Config{EnableDatagrams: true},
	)
	require.NoError(t, err)
	defer qconn.CloseWithError(0, "")

	h3conn := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qconn)
	httpClient := &http.Client{Transport: h3conn, Timeout: time.Second}
	checkHTTP := func() {
		t.Helper()
		rsp, err := httpClient.Get(url + "/hello")
		require.NoError(t, err)
		rsp.Body.Close()
		require.Equal(t, http.StatusOK, rsp.StatusCode)
	}

	checkHTTP()
	// the server never responds
	blockedCtx, blockedCancel := context.WithCancel(ctx)
	time.AfterFunc(100*time.Millisecond, blockedCancel)
	blockedReq, err := NewRequest(blockedCtx, uritemplate.MustNew(url+"/blocked"))
	require.NoError(t, err)
	_, _, err = NewClientConn(h3conn).Dial(blockedReq)
	require.ErrorIs(t, err, context.Canceled)
	req, err := NewRequest(ctx, template)
	require.NoError(t, err)
	tunnel, rsp, err := NewClientConn(h3conn).Dial(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, rsp.StatusCode)
	checkHTTP()
	require.NoError(t, tunnel.Close())
	checkHTTP()

	// the proxy rejects clients that didn't enable HTTP Datagrams
	qconn2, err := quic.DialAddr(
		ctx,
		ln.LocalAddr().String(),
		&tls.Config{ServerName: "localhost", RootCAs: certPool, NextProtos: []string{http3.NextProtoH3}},
		&quic.Config{EnableDatagrams: true},
	)
	require.NoError(t, err)
	defer qconn2.CloseWithError(0, "")
	req, err = NewRequest(ctx, template)
	require.NoError(t, err)
	_, rsp, err = NewClientConn((&http3.Transport{}).NewClientConn(qconn2)).Dial(req)
	require.ErrorContains(t, err, "server responded with 500")
	require.Equal(t, http.StatusInternalServerError, rsp.StatusCode)
	require.EqualError(t, <-proxyErrChan, "connect-ip: client didn't enable datagrams")
}
