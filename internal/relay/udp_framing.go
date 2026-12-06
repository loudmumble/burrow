package relay

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
)

// UDPFramedConn wraps a stream-oriented net.Conn with 2-byte length-prefix framing
// to preserve UDP datagram boundaries over a byte-stream transport (yamux).
// Both sides of the connection must use UDPFramedConn for the protocol to work.
type UDPFramedConn struct {
	net.Conn
	rmu  sync.Mutex
	rbuf []byte
}

// NewUDPFramedConn wraps conn with datagram framing.
func NewUDPFramedConn(conn net.Conn) *UDPFramedConn {
	return &UDPFramedConn{Conn: conn}
}

// Write sends b as a single framed datagram: 2-byte big-endian length + payload.
func (c *UDPFramedConn) Write(b []byte) (int, error) {
	if len(b) > 0xFFFF {
		return 0, io.ErrShortBuffer
	}
	frame := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(frame, uint16(len(b)))
	copy(frame[2:], b)
	if _, err := c.Conn.Write(frame); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Read returns exactly one datagram. Blocks until a complete framed message arrives.
func (c *UDPFramedConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	if len(c.rbuf) > 0 {
		n := copy(p, c.rbuf)
		c.rbuf = c.rbuf[n:]
		return n, nil
	}

	var hdr [2]byte
	if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
		return 0, err
	}
	size := int(binary.BigEndian.Uint16(hdr[:]))
	pkt := make([]byte, size)
	if _, err := io.ReadFull(c.Conn, pkt); err != nil {
		return 0, err
	}
	n := copy(p, pkt)
	if n < len(pkt) {
		c.rbuf = append(c.rbuf[:0], pkt[n:]...)
	}
	return n, nil
}
