// Copyright 2025 Daytona Platforms Inc.
// SPDX-License-Identifier: AGPL-3.0

package toolbox

import (
	"fmt"
	"net/http"
	"strings"

	common_proxy "github.com/daytonaio/common-go/pkg/proxy"
	"github.com/daytonaio/daemon/pkg/toolbox/config"
	"github.com/quic-go/webtransport-go"
)

// startWebTransportProxy starts a WebTransport (HTTP/3 over QUIC) server
// alongside the regular HTTP server. It listens on the same port number
// as the HTTP server but on UDP (QUIC), so there is no port conflict.
//
// When a WebTransport session is established, it parses the target port
// from the URL path (/proxy/{port}/...) and creates a corresponding
// WebTransport session to localhost:{port}, proxying all streams and
// datagrams between the client and the local application.
func (s *server) startWebTransportProxy() error {
	tlsConfig, err := common_proxy.GenerateSelfSignedTLSConfig()
	if err != nil {
		return fmt.Errorf("failed to generate TLS config for WebTransport: %w", err)
	}

	addr := fmt.Sprintf(":%d", config.TOOLBOX_API_PORT)

	wts := common_proxy.NewWebTransportServer(addr, tlsConfig, func(session *webtransport.Session, r *http.Request) {
		defer session.CloseWithError(0, "")

		// Parse port from path: /proxy/{port}/{remaining_path}
		path := strings.TrimPrefix(r.URL.Path, "/proxy/")
		parts := strings.SplitN(path, "/", 2)
		if len(parts) == 0 || parts[0] == "" {
			s.logger.Error("WebTransport: missing target port in path", "path", r.URL.Path)
			session.CloseWithError(1, "missing target port")
			return
		}

		targetPort := parts[0]
		remainingPath := "/"
		if len(parts) > 1 {
			remainingPath = "/" + parts[1]
		}

		// Connect to the local application via WebTransport
		targetURL := fmt.Sprintf("https://localhost:%s%s", targetPort, remainingPath)
		upstream, err := common_proxy.DialWebTransport(r.Context(), targetURL, nil)
		if err != nil {
			s.logger.Error("WebTransport: failed to connect to local app",
				"port", targetPort, "error", err)
			session.CloseWithError(1, "failed to connect to upstream")
			return
		}
		defer upstream.CloseWithError(0, "")

		s.logger.Info("WebTransport: proxying session",
			"targetPort", targetPort, "path", remainingPath)

		common_proxy.ProxyWebTransportSession(r.Context(), session, upstream)
	})

	s.logger.Info("Starting WebTransport proxy on UDP port", "port", config.TOOLBOX_API_PORT)

	go func() {
		if err := wts.ListenAndServe(); err != nil {
			s.logger.Error("WebTransport server error", "error", err)
		}
	}()

	// Close the WebTransport server when the daemon shuts down
	go func() {
		<-s.ctx.Done()
		wts.Close()
	}()

	return nil
}
