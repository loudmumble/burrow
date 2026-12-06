package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/loudmumble/burrow/internal/mux"
)

// Stream type bytes for the proxy protocol.
// The high byte of the old 2-byte addr length was always 0x00, so using it
// as a type discriminator is backwards-compatible with old agents.
const (
	proxyTypeTCP  byte = 0x00
	proxyTypeUDP  byte = 0x01
	// proxyTypeScan is used by the subnet scanner only. The agent dials the
	// target and sends 0x01 on success or closes the stream on failure,
	// letting the scanner distinguish open from closed ports accurately.
	proxyTypeScan byte = 0x04
)

// NewSessionDialer returns a Dialer that routes SOCKS5 connections through
// a yamux session. Each CONNECT opens a new yamux stream to the remote agent.
// Wire format: [type:1][addr_len:2 BE][addr] → agent replies [0x01] on success
// or closes the stream on dial failure, allowing the SOCKS5 server to send the
// correct REP_HOST_UNREACHABLE reply to the client instead of false success.
func NewSessionDialer(sess *mux.Session) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		stream, err := sess.Open()
		if err != nil {
			return nil, fmt.Errorf("open mux stream: %w", err)
		}

		addrBytes := []byte(addr)
		header := make([]byte, 1+2+len(addrBytes))
		header[0] = proxyTypeTCP
		binary.BigEndian.PutUint16(header[1:3], uint16(len(addrBytes)))
		copy(header[3:], addrBytes)
		if _, err := stream.Write(header); err != nil {
			stream.Close()
			return nil, fmt.Errorf("write connect header: %w", err)
		}

		// Read 1-byte dial ack from agent. Agent sends 0x01 on success or closes
		// the stream on failure. Use a 10s deadline to match the agent's dial timeout.
		if dl, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = dl.SetReadDeadline(time.Now().Add(10 * time.Second))
		}
		ack := make([]byte, 1)
		if _, err := io.ReadFull(stream, ack); err != nil {
			stream.Close()
			return nil, fmt.Errorf("connect: agent dial failed or timed out: %w", err)
		}
		if ack[0] != 0x01 {
			stream.Close()
			return nil, fmt.Errorf("connect: agent reported dial failure (code 0x%02x)", ack[0])
		}
		if dl, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = dl.SetReadDeadline(time.Time{})
		}
		return stream, nil
	}
}

// NewScanSessionDialer returns a Dialer for use by the subnet scanner only.
// Unlike NewSessionDialer, it waits for a 1-byte ACK from the agent after
// writing the connect header. The agent sends 0x01 on successful dial, or
// closes the stream (EOF) if the target is unreachable. This prevents scan
// false-positives where opening a yamux stream alone was treated as evidence
// that a port was open.
//
// Wire format: [type:1][addr_len:2 BE][addr] → agent replies [0x01] or EOF.
func NewScanSessionDialer(sess *mux.Session) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		stream, err := sess.Open()
		if err != nil {
			return nil, fmt.Errorf("open mux stream: %w", err)
		}

		addrBytes := []byte(addr)
		// proxyTypeScan (0x04) tells the agent to send an ACK byte before relaying.
		header := make([]byte, 1+2+len(addrBytes))
		header[0] = proxyTypeScan
		binary.BigEndian.PutUint16(header[1:3], uint16(len(addrBytes)))
		copy(header[3:], addrBytes)
		if _, err := stream.Write(header); err != nil {
			stream.Close()
			return nil, fmt.Errorf("write scan header: %w", err)
		}

		// Read the 1-byte ACK. Agent sends 0x01 on success, closes on failure.
		// Use a short deadline so a slow/unreachable host doesn't stall the scan.
		if dl, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
			dl.SetReadDeadline(time.Now().Add(3 * time.Second))
		}
		ack := make([]byte, 1)
		if _, err := io.ReadFull(stream, ack); err != nil {
			stream.Close()
			return nil, fmt.Errorf("scan probe: %w", err)
		}
		if ack[0] != 0x01 {
			stream.Close()
			return nil, fmt.Errorf("scan probe: unexpected ack 0x%02x", ack[0])
		}
		// Clear deadline for relay phase.
		if dl, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
			dl.SetReadDeadline(time.Time{})
		}
		return stream, nil
	}
}

// NewChainedSessionDialer returns a Dialer that distributes connections across
// multiple sessions in round-robin order. Each CONNECT uses the same wire
// protocol as NewSessionDialer, including the 1-byte dial-ack handshake.
func NewChainedSessionDialer(sessions []*mux.Session) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if len(sessions) == 1 {
		return NewSessionDialer(sessions[0])
	}
	var counter atomic.Uint64
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		i := int(counter.Add(1)-1) % len(sessions)
		sess := sessions[i]

		stream, err := sess.Open()
		if err != nil {
			return nil, fmt.Errorf("open mux stream (session %d): %w", i, err)
		}
		addrBytes := []byte(addr)
		header := make([]byte, 1+2+len(addrBytes))
		header[0] = proxyTypeTCP
		binary.BigEndian.PutUint16(header[1:3], uint16(len(addrBytes)))
		copy(header[3:], addrBytes)
		if _, err := stream.Write(header); err != nil {
			stream.Close()
			return nil, fmt.Errorf("write connect header (session %d): %w", i, err)
		}

		// Read 1-byte dial ack.
		if dl, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = dl.SetReadDeadline(time.Now().Add(10 * time.Second))
		}
		ack := make([]byte, 1)
		if _, err := io.ReadFull(stream, ack); err != nil {
			stream.Close()
			return nil, fmt.Errorf("connect ack (session %d): %w", i, err)
		}
		if ack[0] != 0x01 {
			stream.Close()
			return nil, fmt.Errorf("agent dial failed on session %d", i)
		}
		if dl, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = dl.SetReadDeadline(time.Time{})
		}
		return stream, nil
	}
}

// UDPRelayViaSession sends a UDP datagram through a yamux stream and returns
// the response. Opens a fresh stream for each round-trip (cheap over yamux).
func UDPRelayViaSession(sess *mux.Session, target string, payload []byte, timeout time.Duration) ([]byte, error) {
	stream, err := sess.Open()
	if err != nil {
		return nil, fmt.Errorf("open mux stream: %w", err)
	}
	defer stream.Close()

	addrBytes := []byte(target)
	// Header: [type=0x01][addr_len:2][addr][payload_len:2][payload]
	header := make([]byte, 1+2+len(addrBytes)+2+len(payload))
	header[0] = proxyTypeUDP
	binary.BigEndian.PutUint16(header[1:3], uint16(len(addrBytes)))
	copy(header[3:3+len(addrBytes)], addrBytes)
	off := 3 + len(addrBytes)
	binary.BigEndian.PutUint16(header[off:off+2], uint16(len(payload)))
	copy(header[off+2:], payload)

	if _, err := stream.Write(header); err != nil {
		return nil, fmt.Errorf("write udp header: %w", err)
	}

	// Read response: [resp_len:2][resp bytes]
	if tc, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		tc.SetReadDeadline(time.Now().Add(timeout))
	}
	respLenBuf := make([]byte, 2)
	if _, err := io.ReadFull(stream, respLenBuf); err != nil {
		return nil, fmt.Errorf("read udp response len: %w", err)
	}
	respLen := binary.BigEndian.Uint16(respLenBuf)
	if respLen == 0 {
		return nil, nil
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(stream, resp); err != nil {
		return nil, fmt.Errorf("read udp response: %w", err)
	}
	return resp, nil
}

// NewReverseSessionDialer returns a Dialer for use by the agent-side Reverse SOCKS5 server.
// When a SOCKS5 client on the agent connects and issues a CONNECT request, this dialer opens
// a yamux stream back to the operator server and sends the target address for the server to
// dial from its network.
//
// Wire format: [type=StreamReverseSOCKS5(0x05)][addr_len:2 BE][addr]
// Server replies: [0x01] on successful dial to target, or [0x00] on failure.
// This byte prefix is what the server's stream-type accept loop dispatches on.
func NewReverseSessionDialer(sess *mux.Session) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		stream, err := sess.Open()
		if err != nil {
			return nil, fmt.Errorf("rsocks: open mux stream: %w", err)
		}

		addrBytes := []byte(addr)
		if len(addrBytes) > 512 {
			stream.Close()
			return nil, fmt.Errorf("rsocks: target address too long: %d bytes", len(addrBytes))
		}

		// [type=0x05][addr_len:2 BE][addr]
		header := make([]byte, 1+2+len(addrBytes))
		header[0] = 0x05 // protocol.StreamReverseSOCKS5 — avoid import cycle
		binary.BigEndian.PutUint16(header[1:3], uint16(len(addrBytes)))
		copy(header[3:], addrBytes)

		if _, err := stream.Write(header); err != nil {
			stream.Close()
			return nil, fmt.Errorf("rsocks: write connect header: %w", err)
		}

		// Wait for the operator's 1-byte dial ack. The server dials the target from
		// its network, sends 0x01 on success, 0x00 on failure.
		if dl, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = dl.SetReadDeadline(time.Now().Add(10 * time.Second))
		}
		ack := make([]byte, 1)
		if _, err := io.ReadFull(stream, ack); err != nil {
			stream.Close()
			return nil, fmt.Errorf("rsocks: dial ack timeout or dropped: %w", err)
		}
		if ack[0] != 0x01 {
			stream.Close()
			return nil, fmt.Errorf("rsocks: operator reported target unreachable (code 0x%02x)", ack[0])
		}
		if dl, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = dl.SetReadDeadline(time.Time{})
		}
		return stream, nil
	}
}

// ReverseUDPRelayViaSession sends a UDP datagram from the agent's SOCKS5 server through
// a yamux stream back to the operator, where the operator dials the target from its own
// network and returns the response.
//
// Wire format (request):  [type=StreamReverseSOCKS5UDP(0x07)][addr_len:2 BE][addr][payload_len:2 BE][payload]
// Wire format (response): [resp_len:2 BE][resp bytes]
func ReverseUDPRelayViaSession(sess *mux.Session, target string, payload []byte, timeout time.Duration) ([]byte, error) {
	stream, err := sess.Open()
	if err != nil {
		return nil, fmt.Errorf("rsocks-udp: open mux stream: %w", err)
	}
	defer stream.Close()

	addrBytes := []byte(target)
	if len(addrBytes) > 512 {
		return nil, fmt.Errorf("rsocks-udp: target address too long: %d bytes", len(addrBytes))
	}
	if len(payload) > 65535 {
		return nil, fmt.Errorf("rsocks-udp: payload too large: %d bytes", len(payload))
	}

	// [type=0x07][addr_len:2][addr][payload_len:2][payload]
	header := make([]byte, 1+2+len(addrBytes)+2+len(payload))
	header[0] = 0x07 // protocol.StreamReverseSOCKS5UDP — avoid import cycle
	binary.BigEndian.PutUint16(header[1:3], uint16(len(addrBytes)))
	copy(header[3:3+len(addrBytes)], addrBytes)
	off := 3 + len(addrBytes)
	binary.BigEndian.PutUint16(header[off:off+2], uint16(len(payload)))
	copy(header[off+2:], payload)

	if _, err := stream.Write(header); err != nil {
		return nil, fmt.Errorf("rsocks-udp: write header: %w", err)
	}

	// Read response: [resp_len:2][resp bytes]
	if tc, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		tc.SetReadDeadline(time.Now().Add(timeout))
	}
	respLenBuf := make([]byte, 2)
	if _, err := io.ReadFull(stream, respLenBuf); err != nil {
		return nil, fmt.Errorf("rsocks-udp: read response length: %w", err)
	}
	respLen := binary.BigEndian.Uint16(respLenBuf)
	if respLen == 0 {
		return nil, nil
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(stream, resp); err != nil {
		return nil, fmt.Errorf("rsocks-udp: read response body: %w", err)
	}
	return resp, nil
}
