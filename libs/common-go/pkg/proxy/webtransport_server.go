// Copyright 2025 Daytona Platforms Inc.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"

	"github.com/quic-go/quic-go/http3"  // HTTP/3 server for QUIC transport
	"github.com/quic-go/webtransport-go" // WebTransport protocol support
)

// WebTransportUpgradeHandler is called when a WebTransport session is
// successfully established. It receives the session and the original HTTP
// request used for the upgrade. The handler should block until the session
// is complete.
type WebTransportUpgradeHandler func(session *webtransport.Session, r *http.Request)

// WebTransportServer wraps a webtransport.Server and provides a simple
// interface for accepting and handling WebTransport sessions.
type WebTransportServer struct {
	server *webtransport.Server
	addr   string
}

// NewWebTransportServer creates a WebTransport server on the given address
// using the provided TLS config. The handler is called for each new session.
func NewWebTransportServer(addr string, tlsConfig *tls.Config, handler WebTransportUpgradeHandler) *WebTransportServer {
	wts := &webtransport.Server{
		H3: &http3.Server{
			Addr: addr,
			TLSConfig: tlsConfig,
		},
		CheckOrigin: func(r *http.Request) bool {
			return true
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		session, err := wts.Upgrade(w, r)
		if err != nil {
			return
		}
		handler(session, r)
	})

	wts.H3.Handler = mux

	return &WebTransportServer{
		server: wts,
		addr:   addr,
	}
}

// ListenAndServe starts the WebTransport server on a UDP listener.
func (s *WebTransportServer) ListenAndServe() error {
	udpAddr, err := net.ResolveUDPAddr("udp", s.addr)
	if err != nil {
		return fmt.Errorf("failed to resolve UDP address %s: %w", s.addr, err)
	}

	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on UDP %s: %w", s.addr, err)
	}

	return s.server.Serve(conn)
}

// Close gracefully shuts down the server.
func (s *WebTransportServer) Close() error {
	return s.server.Close()
}

// DialWebTransport establishes a WebTransport session to the given URL.
// It uses InsecureSkipVerify for internal communication.
func DialWebTransport(ctx context.Context, url string, headers http.Header) (*webtransport.Session, error) {
	dialer := &webtransport.Dialer{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
	}

	_, session, err := dialer.Dial(ctx, url, headers)
	if err != nil {
		return nil, fmt.Errorf("failed to dial WebTransport %s: %w", url, err)
	}

	return session, nil
}
