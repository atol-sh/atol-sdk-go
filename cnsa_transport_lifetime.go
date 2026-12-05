package sdk

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http/httptrace"
	"sync"
	"time"
)

func (t cnsaTransport) enforcePeerDeadline(info httptrace.GotConnInfo) {
	// net/http calls GotConn after TLS and before writing the request.
	// Keep its normal handshake, ALPN and upgrade handling in place.
	peer, ok := info.Conn.(*tls.Conn)
	if !ok {
		_ = info.Conn.Close()
		return
	}
	wire, ok := peer.NetConn().(*cnsaLifetimeConn)
	if !ok || !wire.setPeerDeadline(peer.ConnectionState(), t.crls) {
		_ = info.Conn.Close()
	}
}

// cnsaLifetimeConn keeps the verification deadline even when HTTP clears
// its own deadlines. HTTP/2 streams can share the connection concurrently.
type cnsaLifetimeConn struct {
	net.Conn
	mu    sync.Mutex
	until time.Time
}

func (c *cnsaLifetimeConn) setPeerDeadline(state tls.ConnectionState, crls []*x509.RevocationList) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if !c.until.IsZero() {
		return now.Before(c.until)
	}
	until, err := cnsaConnectionDeadline(state, crls, now)
	if err != nil || c.Conn.SetDeadline(until) != nil {
		return false
	}
	c.until = until
	return true
}

func (c *cnsaLifetimeConn) SetDeadline(deadline time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Conn.SetDeadline(c.limit(deadline))
}

func (c *cnsaLifetimeConn) SetReadDeadline(deadline time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Conn.SetReadDeadline(c.limit(deadline))
}

func (c *cnsaLifetimeConn) SetWriteDeadline(deadline time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Conn.SetWriteDeadline(c.limit(deadline))
}

func (c *cnsaLifetimeConn) limit(deadline time.Time) time.Time {
	if !c.until.IsZero() && (deadline.IsZero() || deadline.After(c.until)) {
		return c.until
	}
	return deadline
}
