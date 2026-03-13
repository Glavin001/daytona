// Copyright 2025 Daytona Platforms Inc.
// SPDX-License-Identifier: AGPL-3.0

package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	common_proxy "github.com/daytonaio/common-go/pkg/proxy"
	"github.com/daytonaio/common-go/pkg/utils"
	"github.com/daytonaio/runner/pkg/runner"
	"github.com/quic-go/webtransport-go"
)

// startWebTransportProxy starts a WebTransport (QUIC/HTTP/3) server on the
// same port number as the HTTP API (but UDP instead of TCP).
//
// It accepts WebTransport sessions from the edge proxy and forwards them
// to the daemon toolbox's WebTransport server running inside the sandbox
// container. The URL path format is:
//
//	/sandboxes/{sandboxId}/toolbox/proxy/{port}/{path}
func (a *ApiServer) startWebTransportProxy() error {
	tlsConfig, err := common_proxy.GenerateSelfSignedTLSConfig()
	if err != nil {
		return fmt.Errorf("failed to generate TLS config for WebTransport: %w", err)
	}

	addr := fmt.Sprintf(":%d", a.apiPort)

	wts := common_proxy.NewWebTransportServer(addr, tlsConfig, func(session *webtransport.Session, r *http.Request) {
		defer session.CloseWithError(0, "")

		// Validate auth token from header
		authHeader := r.Header.Get("X-Daytona-Authorization")
		if authHeader == "" {
			authHeader = r.Header.Get("Authorization")
		}
		expectedToken := fmt.Sprintf("Bearer %s", a.apiToken)
		if authHeader != expectedToken {
			a.logger.Error("WebTransport: unauthorized request")
			session.CloseWithError(1, "unauthorized")
			return
		}

		// Parse path: /sandboxes/{sandboxId}/toolbox/proxy/{port}/{remaining}
		path := strings.TrimPrefix(r.URL.Path, "/sandboxes/")
		parts := strings.SplitN(path, "/", 2)
		if len(parts) < 2 {
			a.logger.Error("WebTransport: invalid path", "path", r.URL.Path)
			session.CloseWithError(1, "invalid path")
			return
		}

		sandboxId := parts[0]
		remainingPath := "/" + parts[1] // e.g., /toolbox/proxy/{port}/{path}

		// Strip "/toolbox" prefix to get the daemon path
		remainingPath = strings.TrimPrefix(remainingPath, "/toolbox")

		// Resolve container IP with retries
		runnerInstance := runner.GetInstance(nil)
		var containerIP string
		err := utils.RetryWithExponentialBackoff(r.Context(), "resolve container IP", 3, 100*time.Millisecond, 500*time.Millisecond, func() error {
			container, err := runnerInstance.Docker.ContainerInspect(r.Context(), sandboxId)
			if err != nil {
				return &utils.NonRetryableError{Err: fmt.Errorf("sandbox container not found: %w", err)}
			}

			for _, network := range container.NetworkSettings.Networks {
				containerIP = network.IPAddress
				break
			}

			if containerIP == "" {
				return fmt.Errorf("no IP address found for sandbox %s", sandboxId)
			}

			return nil
		})
		if err != nil {
			a.logger.Error("WebTransport: failed to resolve container IP",
				"sandboxId", sandboxId, "error", err)
			session.CloseWithError(1, "failed to resolve container")
			return
		}

		// Connect to the daemon's WebTransport server
		// The daemon listens on TOOLBOX_API_PORT (2280) for both HTTP (TCP) and QUIC (UDP)
		targetURL := fmt.Sprintf("https://%s:2280%s", containerIP, remainingPath)
		upstream, err := common_proxy.DialWebTransport(r.Context(), targetURL, nil)
		if err != nil {
			a.logger.Error("WebTransport: failed to connect to daemon",
				"sandboxId", sandboxId, "targetURL", targetURL, "error", err)
			session.CloseWithError(1, "failed to connect to daemon")
			return
		}
		defer upstream.CloseWithError(0, "")

		a.logger.Info("WebTransport: proxying session to daemon",
			"sandboxId", sandboxId, "path", remainingPath)

		common_proxy.ProxyWebTransportSession(r.Context(), session, upstream)
	})

	a.logger.Info("Starting WebTransport proxy on UDP port", "port", a.apiPort)

	go func() {
		if err := wts.ListenAndServe(); err != nil {
			a.logger.Error("WebTransport server error", "error", err)
		}
	}()

	return nil
}
