package caddywireguard

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

// dualStackPacketConn presents two single-family netstack UDP sockets as one
// net.PacketConn. WriteTo dispatches by the destination's address family;
// ReadFrom merges packets received on either socket. It is only used when the
// tunnel has both an IPv4 and an IPv6 source address — single-family tunnels use
// the bare socket directly.
type dualStackPacketConn struct {
	v4 net.PacketConn
	v6 net.PacketConn

	recv      chan received
	closeOnce sync.Once
	closed    chan struct{}
}

type received struct {
	data []byte
	addr net.Addr
	err  error
}

func newDualStackPacketConn(v4, v6 net.PacketConn) *dualStackPacketConn {
	c := &dualStackPacketConn{
		v4:     v4,
		v6:     v6,
		recv:   make(chan received),
		closed: make(chan struct{}),
	}
	go c.readLoop(v4)
	go c.readLoop(v6)
	return c
}

func (c *dualStackPacketConn) readLoop(conn net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			select {
			case c.recv <- received{err: err}:
			case <-c.closed:
			}
			return
		}
		data := make([]byte, n)
		copy(data, buf[:n])
		select {
		case c.recv <- received{data: data, addr: addr}:
		case <-c.closed:
			return
		}
	}
}

func (c *dualStackPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case r := <-c.recv:
		if r.err != nil {
			return 0, nil, r.err
		}
		return copy(p, r.data), r.addr, nil
	}
}

func (c *dualStackPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	conn := c.v4
	if addrIsIPv6(addr) {
		conn = c.v6
	}
	if conn == nil {
		return 0, fmt.Errorf("no tunnel source address for destination %s", addr)
	}
	return conn.WriteTo(p, addr)
}

func (c *dualStackPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	err4 := c.v4.Close()
	err6 := c.v6.Close()
	if err4 != nil {
		return err4
	}
	return err6
}

// LocalAddr reports the IPv4 socket's address; the pair shares one logical conn.
func (c *dualStackPacketConn) LocalAddr() net.Addr {
	return c.v4.LocalAddr()
}

func (c *dualStackPacketConn) SetDeadline(t time.Time) error {
	err4 := c.v4.SetDeadline(t)
	if err6 := c.v6.SetDeadline(t); err6 != nil {
		return err6
	}
	return err4
}

func (c *dualStackPacketConn) SetReadDeadline(t time.Time) error {
	err4 := c.v4.SetReadDeadline(t)
	if err6 := c.v6.SetReadDeadline(t); err6 != nil {
		return err6
	}
	return err4
}

func (c *dualStackPacketConn) SetWriteDeadline(t time.Time) error {
	err4 := c.v4.SetWriteDeadline(t)
	if err6 := c.v6.SetWriteDeadline(t); err6 != nil {
		return err6
	}
	return err4
}

func addrIsIPv6(addr net.Addr) bool {
	switch a := addr.(type) {
	case *net.UDPAddr:
		ip, ok := netip.AddrFromSlice(a.IP)
		return ok && ip.Unmap().Is6()
	case *net.IPAddr:
		ip, ok := netip.AddrFromSlice(a.IP)
		return ok && ip.Unmap().Is6()
	default:
		if ip, err := netip.ParseAddrPort(addr.String()); err == nil {
			return ip.Addr().Unmap().Is6()
		}
		return false
	}
}

var _ net.PacketConn = (*dualStackPacketConn)(nil)
