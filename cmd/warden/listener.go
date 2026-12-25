package main

import (
	"net"
	"sync"
)

// maxConns reicht für viele Geräte mit dauerhaft offenem Ereignisstrom und begrenzt trotzdem, wie viel
// Speicher eine Flut von Verbindungen belegen kann.
const maxConns = 256

// limitListener nimmt erst wieder an, wenn ein Platz frei ist. Wartende bleiben in der Schlange des
// Betriebssystems. Bestehende Verbindungen dürfen beliebig lange leben.
type limitListener struct {
	net.Listener
	slots  chan struct{}
	closed chan struct{}
	once   sync.Once
}

func newLimitListener(ln net.Listener, n int) *limitListener {
	return &limitListener{Listener: ln, slots: make(chan struct{}, n), closed: make(chan struct{})}
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.closed:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitConn{Conn: c, free: sync.OnceFunc(func() { <-l.slots })}, nil
}

func (l *limitListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	free func()
}

func (c *limitConn) Close() error {
	defer c.free()
	return c.Conn.Close()
}
