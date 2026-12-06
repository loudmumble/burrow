//go:build linux

package proxify

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/loudmumble/burrow/internal/relay"
)


const soOriginalDst = 80

type TransparentProxy struct {
	listenAddr string
	socks5Addr string
	nextHop    string
	listener   net.Listener
	connTrack  sync.WaitGroup
	mu         sync.Mutex
	closed     bool
}

func NewTransparentProxy(listenAddr, socks5Addr string) *TransparentProxy {
	return &TransparentProxy{
		listenAddr: listenAddr,
		socks5Addr: socks5Addr,
	}
}

func NewTransparentProxyWithNextHop(listenAddr, socks5Addr, nextHop string) *TransparentProxy {
	return &TransparentProxy{
		listenAddr: listenAddr,
		socks5Addr: socks5Addr,
		nextHop:    nextHop,
	}
}

func getOriginalDst(conn net.Conn) (string, error) {
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		return "", fmt.Errorf("not a TCP connection")
	}
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		return "", fmt.Errorf("syscall conn: %w", err)
	}

	var origAddr [128]byte
	var origErr error

	err = raw.Control(func(fd uintptr) {
		var addrLen uint32 = 128
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			syscall.IPPROTO_IP,
			soOriginalDst,
			uintptr(unsafe.Pointer(&origAddr[0])),
			uintptr(unsafe.Pointer(&addrLen)),
			0,
		)
		if errno != 0 {
			origErr = fmt.Errorf("SO_ORIGINAL_DST: errno %d", errno)
			return
		}

		if addrLen < 16 {
			origErr = fmt.Errorf("SO_ORIGINAL_DST: address too short (%d bytes)", addrLen)
			return
		}
	})
	if err != nil {
		return "", fmt.Errorf("control: %w", err)
	}
	if origErr != nil {
		return "", origErr
	}

	// sockaddr_in.sin_family is in host byte order (little-endian on x86_64/arm64, big-endian on big-endian arches).
	family := binary.LittleEndian.Uint16(origAddr[0:2])
	if family != 2 {
		// Fallback check in case of big-endian host.
		if be := binary.BigEndian.Uint16(origAddr[0:2]); be == 2 {
			family = be
		} else {
			return "", fmt.Errorf("unsupported address family %d", family)
		}
	}
	port := binary.BigEndian.Uint16(origAddr[2:4])
	ip := net.IP(origAddr[4:8])
	return fmt.Sprintf("%s:%d", ip.String(), port), nil
}

func readSOCKS5Reply(conn net.Conn) (byte, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return 0xFF, err
	}
	var addrLen int
	switch hdr[3] {
	case 0x01: // IPv4
		addrLen = 4
	case 0x04: // IPv6
		addrLen = 16
	case 0x03: // Domain
		lenByte := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenByte); err != nil {
			return 0xFF, err
		}
		addrLen = int(lenByte[0])
	default:
		return hdr[1], fmt.Errorf("unknown SOCKS5 ATYP %d", hdr[3])
	}
	rest := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return 0xFF, err
	}
	return hdr[1], nil
}

func socks5Connect(proxyAddr, targetAddr string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp4", proxyAddr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("connect to SOCKS5 %s: %w", proxyAddr, err)
	}
	relay.TuneConn(conn)

	handshake := []byte{0x05, 0x01, 0x00}
	if _, err := conn.Write(handshake); err != nil {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 handshake write: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 handshake read: %w", err)
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 auth rejected: version=%d method=%d", resp[0], resp[1])
	}

	connectReq, err := buildSOCKS5Connect(targetAddr)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("build SOCKS5 connect: %w", err)
	}
	if _, err := conn.Write(connectReq); err != nil {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect write: %w", err)
	}

	rep, err := readSOCKS5Reply(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect read: %w", err)
	}
	if rep != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect failed: reply %d", rep)
	}

	return conn, nil
}

func socks5Handshake(conn net.Conn, proxyAddr, targetAddr string) (net.Conn, error) {
	handshake := []byte{0x05, 0x01, 0x00}
	if _, err := conn.Write(handshake); err != nil {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 handshake write: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 handshake read: %w", err)
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 auth rejected: version=%d method=%d", resp[0], resp[1])
	}

	connectReq, err := buildSOCKS5Connect(targetAddr)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("build SOCKS5 connect: %w", err)
	}
	if _, err := conn.Write(connectReq); err != nil {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect write: %w", err)
	}

	rep, err := readSOCKS5Reply(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect read: %w", err)
	}
	if rep != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect to %s via %s failed: reply %d", targetAddr, proxyAddr, rep)
	}

	return conn, nil
}

func buildSOCKS5Connect(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("parse address %s: %w", addr, err)
	}

	portNum := 0
	fmt.Sscanf(portStr, "%d", &portNum)

	req := []byte{0x05, 0x01, 0x00}

	ip := net.ParseIP(host)
	if ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			req = append(req, 0x01)
			req = append(req, ipv4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 0x03)
		req = append(req, byte(len(host)))
		req = append(req, []byte(host)...)
	}

	req = append(req, byte(portNum>>8), byte(portNum))
	return req, nil
}

func (tp *TransparentProxy) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp4", tp.listenAddr)
	if err != nil {
		return fmt.Errorf("transparent proxy listen %s: %w", tp.listenAddr, err)
	}
	tp.listener = ln

	go func() {
		<-ctx.Done()
		tp.mu.Lock()
		tp.closed = true
		tp.mu.Unlock()
		ln.Close()
	}()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				tp.mu.Lock()
				closed := tp.closed
				tp.mu.Unlock()
				if closed {
					return
				}
				continue
			}
			tp.connTrack.Add(1)
			go func(c net.Conn) {
				defer tp.connTrack.Done()
				defer c.Close()
				tp.handleConn(c)
			}(conn)
		}
	}()

	return nil
}

func (tp *TransparentProxy) handleConn(clientConn net.Conn) {
	origDst, err := getOriginalDst(clientConn)
	if err != nil {
		fmt.Printf("[proxify] getOriginalDst: %v\n", err)
		return
	}

	var proxyConn net.Conn
	if tp.nextHop != "" {
		// Chain: connect to next-hop SOCKS5, then CONNECT through it to our local SOCKS5, then to target.
		// This creates: proxify -> next-hop SOCKS5 -> local SOCKS5 -> target
		conn, err := net.DialTimeout("tcp4", tp.nextHop, 10*time.Second)
		if err != nil {
			fmt.Printf("[proxify] next-hop connect %s: %v\n", tp.nextHop, err)
			return
		}
		relay.TuneConn(conn)
		hopConn, err := socks5Handshake(conn, tp.nextHop, tp.socks5Addr)
		if err != nil {
			conn.Close()
			fmt.Printf("[proxify] next-hop SOCKS5 chain %s->%s: %v\n", tp.nextHop, tp.socks5Addr, err)
			return
		}
		proxyConn, err = socks5Handshake(hopConn, tp.socks5Addr, origDst)
		if err != nil {
			conn.Close()
			fmt.Printf("[proxify] SOCKS5 connect through chain: %v\n", err)
			return
		}
	} else {
		proxyConn, err = socks5Connect(tp.socks5Addr, origDst)
		if err != nil {
			fmt.Printf("[proxify] socks5Connect %s: %v\n", origDst, err)
			return
		}
	}
	defer proxyConn.Close()

	// Bidirectional relay: client ↔ SOCKS5 proxy ↔ target.
	// The previous one-directional CopyBuffered(proxyConn, clientConn) only
	// forwarded client→proxy and silently discarded all server responses.
	relay.Relay(context.Background(), clientConn, proxyConn)
}

func (tp *TransparentProxy) Stop() {
	if tp.listener != nil {
		tp.listener.Close()
	}
	tp.mu.Lock()
	tp.closed = true
	tp.mu.Unlock()

	done := make(chan struct{})
	go func() {
		tp.connTrack.Wait()
		close(done)
	}()

	stopTimer := time.NewTimer(5 * time.Second)
	defer stopTimer.Stop()
	select {
	case <-done:
	case <-stopTimer.C:
	}
}