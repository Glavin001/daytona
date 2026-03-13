// Copyright 2025 Daytona Platforms Inc.
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"io"
	"sync"

	"github.com/quic-go/webtransport-go"
)

// ProxyWebTransportSession proxies all streams and datagrams between two
// WebTransport sessions. It blocks until both sessions are done or the
// context is cancelled.
func ProxyWebTransportSession(ctx context.Context, client *webtransport.Session, server *webtransport.Session) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup

	// Proxy bidirectional streams: client → server
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		proxyBidiStreams(ctx, client, server)
	}()

	// Proxy bidirectional streams: server → client
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		proxyBidiStreams(ctx, server, client)
	}()

	// Proxy unidirectional streams: client → server
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		proxyUniStreams(ctx, client, server)
	}()

	// Proxy unidirectional streams: server → client
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		proxyUniStreams(ctx, server, client)
	}()

	// Proxy datagrams: client → server
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		proxyDatagrams(ctx, client, server)
	}()

	// Proxy datagrams: server → client
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		proxyDatagrams(ctx, server, client)
	}()

	wg.Wait()
}

func proxyBidiStreams(ctx context.Context, from *webtransport.Session, to *webtransport.Session) {
	for {
		stream, err := from.AcceptStream(ctx)
		if err != nil {
			return
		}

		upstreamStream, err := to.OpenStreamSync(ctx)
		if err != nil {
			stream.CancelRead(0)
			stream.CancelWrite(0)
			return
		}

		go proxyBidiStream(stream, upstreamStream)
	}
}

func proxyBidiStream(a *webtransport.Stream, b *webtransport.Stream) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		io.Copy(b, a)
		b.Close()
	}()

	go func() {
		defer wg.Done()
		io.Copy(a, b)
		a.Close()
	}()

	wg.Wait()
}

func proxyUniStreams(ctx context.Context, from *webtransport.Session, to *webtransport.Session) {
	for {
		recvStream, err := from.AcceptUniStream(ctx)
		if err != nil {
			return
		}

		sendStream, err := to.OpenUniStreamSync(ctx)
		if err != nil {
			recvStream.CancelRead(0)
			return
		}

		go func() {
			io.Copy(sendStream, recvStream)
			sendStream.Close()
		}()
	}
}

func proxyDatagrams(ctx context.Context, from *webtransport.Session, to *webtransport.Session) {
	for {
		data, err := from.ReceiveDatagram(ctx)
		if err != nil {
			return
		}

		if err := to.SendDatagram(data); err != nil {
			return
		}
	}
}
