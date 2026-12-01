package connectip

import (
	"fmt"
	"net/http"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

var contextIDZero = quicvarint.Append([]byte{}, 0)

type Proxy struct{}

func (s *Proxy) Proxy(w http.ResponseWriter, _ *Request) (*Conn, error) {
	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		return nil, fmt.Errorf("connect-ip: response writer does not support HTTP/3 stream takeover")
	}
	w.Header().Set(http3.CapsuleProtocolHeader, capsuleProtocolHeaderValue)
	w.WriteHeader(http.StatusOK)

	// HTTPStream no longer sends the response headers in quic-go v0.66.
	// Flush before takeover so the peer can complete CONNECT and so a
	// failed response write cannot leave behind a hijacked stream.
	if err := http.NewResponseController(w).Flush(); err != nil {
		return nil, fmt.Errorf("connect-ip: flush CONNECT response: %w", err)
	}
	return newProxiedConn(streamer.HTTPStream()), nil
}
