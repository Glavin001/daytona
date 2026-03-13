// Copyright 2025 Daytona Platforms Inc.
// SPDX-License-Identifier: AGPL-3.0

package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	common_proxy "github.com/daytonaio/common-go/pkg/proxy"
	"github.com/quic-go/webtransport-go"

	log "github.com/sirupsen/logrus"
)

// StartWebTransportProxy starts a WebTransport (QUIC/HTTP/3) server alongside
// the existing HTTP/1.1 proxy. It listens on the same port number but on UDP
// (QUIC uses UDP while HTTP uses TCP, so there is no port conflict).
//
// The WebTransport server handles the same preview URL format:
//
//	{port}-{sandboxId}.proxy.domain
//
// It authenticates requests using Bearer tokens, auth keys, or signed tokens
// from the WebTransport handshake HTTP headers, then proxies the WebTransport
// session to the runner's WebTransport endpoint.
func (p *Proxy) StartWebTransportProxy() error {
	var tlsConfig *tls.Config

	if p.config.EnableTLS {
		cert, err := tls.LoadX509KeyPair(p.config.TLSCertFile, p.config.TLSKeyFile)
		if err != nil {
			return fmt.Errorf("failed to load TLS certificates for WebTransport: %w", err)
		}
		tlsConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h3"},
		}
	} else {
		var err error
		tlsConfig, err = common_proxy.GenerateSelfSignedTLSConfig()
		if err != nil {
			return fmt.Errorf("failed to generate TLS config for WebTransport: %w", err)
		}
	}

	addr := fmt.Sprintf(":%d", p.config.ProxyPort)

	wts := common_proxy.NewWebTransportServer(addr, tlsConfig, func(session *webtransport.Session, r *http.Request) {
		p.handleWebTransportSession(session, r)
	})

	log.Infof("WebTransport proxy server starting on UDP port %d", p.config.ProxyPort)

	go func() {
		if err := wts.ListenAndServe(); err != nil {
			log.Errorf("WebTransport server error: %v", err)
		}
	}()

	return nil
}

func (p *Proxy) handleWebTransportSession(session *webtransport.Session, r *http.Request) {
	defer session.CloseWithError(0, "")

	// Parse the host to extract port and sandbox ID
	targetPort, sandboxIdOrSignedToken, _, err := p.parseHost(r.Host)
	if err != nil {
		log.Errorf("WebTransport: invalid host %s: %v", r.Host, err)
		session.CloseWithError(1, "invalid host")
		return
	}

	if targetPort == "" || sandboxIdOrSignedToken == "" {
		log.Errorf("WebTransport: missing port or sandbox ID from host %s", r.Host)
		session.CloseWithError(1, "invalid host format")
		return
	}

	// Block toolbox-only mode for non-toolbox ports
	if targetPort != TOOLBOX_PORT && p.config.ToolboxOnlyMode {
		session.CloseWithError(1, "not found")
		return
	}

	ctx := r.Context()
	sandboxId := sandboxIdOrSignedToken

	// Authenticate the request
	isPublic, err := p.getSandboxPublic(ctx, sandboxIdOrSignedToken)
	if err != nil {
		log.Errorf("WebTransport: failed to get sandbox public status: %v", err)
		session.CloseWithError(1, "authentication error")
		return
	}

	if !*isPublic || targetPort == TERMINAL_PORT || targetPort == TOOLBOX_PORT || targetPort == RECORDING_DASHBOARD_PORT {
		sandboxId, err = p.authenticateWebTransport(ctx, r, sandboxIdOrSignedToken, targetPort)
		if err != nil {
			log.Errorf("WebTransport: authentication failed for sandbox %s: %v", sandboxIdOrSignedToken, err)
			session.CloseWithError(1, "unauthorized")
			return
		}
	}

	// Resolve runner info
	runnerInfo, err := p.getSandboxRunnerInfo(ctx, sandboxId)
	if err != nil {
		log.Errorf("WebTransport: failed to get runner info for sandbox %s: %v", sandboxId, err)
		session.CloseWithError(1, "failed to resolve runner")
		return
	}

	// Update last activity
	doneCh := make(chan struct{})
	go p.updateLastActivity(ctx, sandboxId, true, doneCh)
	defer close(doneCh)

	// Build the target URL for the runner's WebTransport endpoint
	// Convert HTTP runner URL to QUIC URL (https scheme for QUIC)
	runnerURL := runnerInfo.ApiUrl
	if strings.HasPrefix(runnerURL, "http://") {
		runnerURL = "https://" + strings.TrimPrefix(runnerURL, "http://")
	}

	targetPath := r.URL.Path
	if targetPath == "" {
		targetPath = "/"
	}

	targetURL := fmt.Sprintf("%s/sandboxes/%s/toolbox/proxy/%s%s",
		runnerURL, sandboxId, targetPort, targetPath)

	// Connect to the runner's WebTransport server
	headers := http.Header{
		"X-Daytona-Authorization": {fmt.Sprintf("Bearer %s", runnerInfo.ApiKey)},
		"X-Forwarded-Host":        {r.Host},
	}

	upstream, err := common_proxy.DialWebTransport(ctx, targetURL, headers)
	if err != nil {
		log.Errorf("WebTransport: failed to connect to runner: %v", err)
		session.CloseWithError(1, "failed to connect to runner")
		return
	}
	defer upstream.CloseWithError(0, "")

	log.Infof("WebTransport: proxying session for sandbox %s port %s", sandboxId, targetPort)

	common_proxy.ProxyWebTransportSession(ctx, session, upstream)
}

// authenticateWebTransport performs authentication for WebTransport sessions
// using the HTTP headers from the initial handshake request.
func (p *Proxy) authenticateWebTransport(ctx context.Context, r *http.Request, sandboxIdOrSignedToken string, targetPort string) (string, error) {
	// Try Bearer token
	authHeader := r.Header.Get("Authorization")
	if authHeader != "" && strings.HasPrefix(authHeader, "Bearer ") {
		bearerToken := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		isValid, err := p.getSandboxBearerTokenValid(ctx, sandboxIdOrSignedToken, bearerToken)
		if err == nil && isValid != nil && *isValid {
			return sandboxIdOrSignedToken, nil
		}
	}

	// Try auth key from header
	authKey := r.Header.Get(SANDBOX_AUTH_KEY_HEADER)
	if authKey != "" {
		isValid, err := p.getSandboxAuthKeyValid(ctx, sandboxIdOrSignedToken, authKey)
		if err == nil && isValid != nil && *isValid {
			return sandboxIdOrSignedToken, nil
		}
	}

	// Try auth key from query parameter
	queryAuthKey := r.URL.Query().Get(SANDBOX_AUTH_KEY_QUERY_PARAM)
	if queryAuthKey != "" {
		isValid, err := p.getSandboxAuthKeyValid(ctx, sandboxIdOrSignedToken, queryAuthKey)
		if err == nil && isValid != nil && *isValid {
			return sandboxIdOrSignedToken, nil
		}
	}

	// Try signed preview URL token
	portFloat, err := strconv.ParseFloat(targetPort, 64)
	if err == nil {
		var sandboxId string
		err := p.retryGetSandboxIdFromSignedToken(ctx, sandboxIdOrSignedToken, float32(portFloat), &sandboxId)
		if err == nil {
			return sandboxId, nil
		}
	}

	return sandboxIdOrSignedToken, fmt.Errorf("all authentication methods failed")
}

func (p *Proxy) retryGetSandboxIdFromSignedToken(ctx context.Context, token string, port float32, result *string) error {
	s, _, err := p.apiclient.PreviewAPI.GetSandboxIdFromSignedPreviewUrlToken(ctx, token, port).Execute()
	if err != nil {
		return err
	}
	*result = s
	return nil
}
