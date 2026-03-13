// Copyright 2025 Daytona Platforms Inc.
// SPDX-License-Identifier: AGPL-3.0

package proxy

import (
	"fmt"

	"github.com/gin-gonic/gin"
)

// altSvcMiddleware adds the Alt-Svc response header to advertise HTTP/3
// availability. This allows browsers and WebTransport clients to discover
// the QUIC endpoint and upgrade to HTTP/3 for WebTransport sessions.
func altSvcMiddleware(port int) gin.HandlerFunc {
	altSvcValue := fmt.Sprintf(`h3=":%d"; ma=86400`, port)
	return func(ctx *gin.Context) {
		ctx.Writer.Header().Set("Alt-Svc", altSvcValue)
		ctx.Next()
	}
}
