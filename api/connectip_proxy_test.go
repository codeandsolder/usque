package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

type failingConnectResponse struct {
	*httptest.ResponseRecorder
	err      error
	flushed  bool
	hijacked bool
}

func (w *failingConnectResponse) FlushError() error {
	w.flushed = true
	return w.err
}

func (w *failingConnectResponse) HTTPStream() *http3.Stream {
	w.hijacked = true
	panic("stream takeover after failed response flush")
}

func TestConnectIPProxyPropagatesFlushFailure(t *testing.T) {
	sentinel := errors.New("response write failed")
	w := &failingConnectResponse{ResponseRecorder: httptest.NewRecorder(), err: sentinel}
	conn, err := (&connectip.Proxy{}).Proxy(w, nil)
	if conn != nil || !errors.Is(err, sentinel) {
		t.Fatalf("Proxy = (%v, %v), want nil connection and original flush error", conn, err)
	}
	if !w.flushed || w.hijacked {
		t.Fatalf("flush=%t, takeover=%t; want flush without takeover", w.flushed, w.hijacked)
	}
	if w.Code != http.StatusOK || w.Header().Get(http3.CapsuleProtocolHeader) != "?1" {
		t.Fatalf("unexpected CONNECT response: %d %v", w.Code, w.Header())
	}
}

func TestConnectIPProxyRejectsNonHTTP3Writer(t *testing.T) {
	w := httptest.NewRecorder()
	conn, err := (&connectip.Proxy{}).Proxy(w, nil)
	if conn != nil || err == nil {
		t.Fatalf("Proxy = (%v, %v), want unsupported writer error", conn, err)
	}
	if w.Header().Get(http3.CapsuleProtocolHeader) != "" {
		t.Fatal("unsupported writer was modified")
	}
}

func TestConnectIPProxyFlushesHeadersBeforeCapsules(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Reuse the standard library's test certificate, but trust it explicitly.
	certServer := httptest.NewTLSServer(http.NotFoundHandler())
	certs := certServer.TLS.Certificates
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()

	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = socket.Close() }()
	prefix := netip.MustParsePrefix("192.0.2.1/32")
	serverResult := make(chan error, 1)
	done := make(chan struct{})
	server := &http3.Server{
		TLSConfig:       &tls.Config{Certificates: certs, MinVersion: tls.VersionTLS13},
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			conn, err := (&connectip.Proxy{}).Proxy(w, nil)
			if err != nil {
				serverResult <- err
				return
			}
			defer func() { _ = conn.Close() }()
			serverResult <- conn.AssignAddresses(ctx, []netip.Prefix{prefix})
			select {
			case <-done:
			case <-ctx.Done():
			}
		}),
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- server.Serve(socket) }()
	defer func() {
		close(done)
		_ = server.Close()
		if err := <-serveResult; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("HTTP/3 server: %v", err)
		}
	}()

	qc, err := quic.DialAddr(ctx, socket.LocalAddr().String(), &tls.Config{
		RootCAs: roots, MinVersion: tls.VersionTLS13, NextProtos: []string{http3.NextProtoH3},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = qc.CloseWithError(0, "") }()
	stop := context.AfterFunc(ctx, func() { _ = qc.CloseWithError(0, "test deadline") })
	defer stop()

	transport := &http3.Transport{EnableDatagrams: true}
	client := transport.NewClientConn(qc)
	conn, response, err := connectip.Dial(ctx, client,
		uritemplate.MustNew("https://"+socket.LocalAddr().String()+"/connect-ip"),
		"connect-ip", nil, false)
	if err != nil {
		t.Fatalf("CONNECT: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if response.StatusCode != http.StatusOK || response.Header.Get(http3.CapsuleProtocolHeader) != "?1" {
		t.Fatalf("unexpected CONNECT response: %v", response)
	}
	prefixes, err := conn.LocalPrefixes(ctx)
	if err != nil || len(prefixes) != 1 || prefixes[0] != prefix {
		t.Fatalf("assigned prefixes = %v, %v; want %v", prefixes, err, prefix)
	}
	if err := <-serverResult; err != nil {
		t.Fatalf("assign address: %v", err)
	}
}
