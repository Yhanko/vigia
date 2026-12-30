//go:build integration

package apptest

import (
	"io"
	"net"
	"sync"
	"testing"
)

// Link forwards TCP connections to a server. Cutting it ends the open
// connections and refuses new ones, as when the server dies.
type Link struct {
	Addr string

	target string
	mu     sync.Mutex
	ln     net.Listener // nil while the server is away
	open   map[net.Conn]struct{}
}

func newLink(t *testing.T, target string) *Link {
	t.Helper()
	l := &Link{Addr: "127.0.0.1:0", target: target, open: map[net.Conn]struct{}{}}
	l.Restore(t)
	t.Cleanup(l.Cut)
	return l
}

func (l *Link) forward(client net.Conn) {
	server, err := net.Dial("tcp", l.target)
	if err != nil {
		_ = client.Close()
		return
	}
	l.mu.Lock()
	refused := l.ln == nil
	if !refused {
		l.open[client], l.open[server] = struct{}{}, struct{}{}
	}
	l.mu.Unlock()
	end := func() {
		_ = client.Close()
		_ = server.Close()
		l.mu.Lock()
		delete(l.open, client)
		delete(l.open, server)
		l.mu.Unlock()
	}
	if refused {
		end()
		return
	}
	go func() { _, _ = io.Copy(server, client); end() }()
	_, _ = io.Copy(client, server)
	end()
}

// Cut takes the server away.
func (l *Link) Cut() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ln == nil {
		return
	}
	_ = l.ln.Close()
	l.ln = nil
	for c := range l.open {
		_ = c.Close()
	}
}

// Restore brings it back, at the same address.
func (l *Link) Restore(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", l.Addr)
	if err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	l.ln, l.Addr = ln, ln.Addr().String()
	l.mu.Unlock()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go l.forward(c)
		}
	}()
}
