package connectip

import (
	"errors"
	"net/http"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

var contextIDZero = quicvarint.Append([]byte{}, 0)

type Proxy struct{}

func (s *Proxy) Proxy(w http.ResponseWriter, _ *ProxyRequest) (*Conn, error) {
	h3w, ok := unwrapHTTP3(w)
	if !ok {
		return nil, errors.New("connect-ip: not an HTTP/3 ResponseWriter")
	}
	w.Header().Set(http3.CapsuleProtocolHeader, capsuleProtocolHeaderValue)
	w.WriteHeader(http.StatusOK)

	if err := http.NewResponseController(w).Flush(); err != nil {
		return nil, err
	}
	return newProxiedConn(h3w.HTTPStream(), nil), nil
}

// unwrapHTTP3 follows w's Unwrap chain to the HTTP/3 ResponseWriter.
func unwrapHTTP3(w http.ResponseWriter) (http3.HTTPStreamer, bool) {
	for {
		if h3w, ok := w.(http3.HTTPStreamer); ok {
			return h3w, true
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil, false
		}
		w = u.Unwrap()
	}
}
