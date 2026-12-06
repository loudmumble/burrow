// Package netstack provides a userspace TCP/IP stack using gvisor for
// agent-side raw IP packet termination. It receives raw IP packets (from a
// yamux stream), processes them through gvisor's netstack, and creates real
// outbound TCP/UDP connections on the agent's network.
//
// This is the agent-side counterpart to the operator's TUN interface: the
// operator captures packets via TUN and forwards them over yamux; this package
// terminates those packets and dials the real destinations.
package netstack

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/loudmumble/burrow/internal/protocol"
	"github.com/loudmumble/burrow/internal/relay"
	"github.com/loudmumble/burrow/internal/transport"
	"github.com/nicocha30/gvisor-ligolo/pkg/buffer"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip/adapters/gonet"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip/header"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip/link/channel"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip/network/ipv4"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip/network/ipv6"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip/stack"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip/transport/icmp"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip/transport/tcp"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip/transport/udp"
	"github.com/nicocha30/gvisor-ligolo/pkg/waiter"
	"golang.org/x/time/rate"
)

const (
	// nicID is the fixed NIC identifier for the single virtual interface.
	nicID tcpip.NICID = 1

	// channelSize is the outbound packet queue depth for the channel endpoint.
	channelSize = 4096

	// tcpDialTimeout is how long to wait when dialing a real TCP connection.
	tcpDialTimeout = 15 * time.Second

	// udpDialTimeout is how long to wait when dialing a real UDP connection.
	udpDialTimeout = 5 * time.Second

	// udpIdleTimeout is the idle timeout for UDP relay. After this duration
	// with no traffic in either direction, the relay is torn down.
	udpIdleTimeout = 30 * time.Second
)

// udpBufPool pools 64KB buffers for UDP relay goroutines to reduce GC pressure.
var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

// Stack wraps gvisor's netstack for userspace TCP/IP processing.
// It receives raw IP packets, terminates TCP/UDP connections, and
// dials real connections on the agent's network (or opens yamux streams
// when DialFunc is set, for server-side use).
type Stack struct {
	ns         *stack.Stack
	ep         *channel.Endpoint
	mtu        uint32
	logger     *log.Logger
	debugRelay bool
	enableIPv6 bool
	dialFunc   func(ctx context.Context, proto, addr string) (net.Conn, error)
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	logMu      sync.Mutex
	lastLog    time.Time
}

// Opts configures the netstack.
type Opts struct {
	// MTU is the Maximum Transmission Unit. Default: 1500.
	MTU uint32

	// TCPBufSize is the TCP receive window size in bytes. 0 uses gvisor's default.
	TCPBufSize int

	// MaxInFlight is the maximum number of half-open TCP connections.
	// Default: 4096.
	MaxInFlight int

	// Logger is used for connection logging. Default: log.Default().
	Logger *log.Logger

	// DebugRelay enables per-read/write logging on TCP relays.
	DebugRelay bool

	// EnableIPv6 enables IPv6 and ICMPv6 support. Default: false (mandate IPv4).
	EnableIPv6 bool

	// DialFunc overrides how outbound connections are made. If nil, net.Dial is
	// used directly. Server-side stacks set this to open yamux streams instead.
	DialFunc func(ctx context.Context, proto, addr string) (net.Conn, error)
}

// New creates a gvisor userspace network stack configured for packet
// termination. The stack intercepts raw IP packets injected via InjectPacket,
// completes the TCP/UDP handshake internally, and dials real outbound
// connections on the host network.
func New(opts Opts) (*Stack, error) {
	if opts.MTU == 0 {
		opts.MTU = 1500
	}
	if opts.TCPBufSize == 0 {
		opts.TCPBufSize = 4 * 1024 * 1024 // 4MB receive window for high throughput
	}
	if opts.MaxInFlight == 0 {
		opts.MaxInFlight = 4096
	}
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}

	netProtos := []stack.NetworkProtocolFactory{ipv4.NewProtocol}
	transProtos := []stack.TransportProtocolFactory{
		tcp.NewProtocol,
		udp.NewProtocol,
		icmp.NewProtocol4,
	}

	if opts.EnableIPv6 {
		netProtos = append(netProtos, ipv6.NewProtocol)
		transProtos = append(transProtos, icmp.NewProtocol6)
	}

	ns := stack.New(stack.Options{
		NetworkProtocols:   netProtos,
		TransportProtocols: transProtos,
		HandleLocal:        false,
	})

	// Disable ICMP rate limiting so all ICMP messages are delivered.
	// rate.Inf means no limit.
	ns.SetICMPLimit(rate.Inf)
	ns.SetICMPBurst(1 << 30) // effectively unlimited burst

	// Create the channel-backed virtual NIC.
	// Enable RX checksum offloading: inbound packets arrive from the Linux kernel
	// which already validated their checksums, so gvisor doesn't need to re-verify.
	// TX checksum offloading is intentionally NOT set: TUN is not real hardware and
	// the kernel validates checksums on packets it receives from the TUN interface.
	// Setting CapabilityTXChecksumOffload would cause gvisor to omit computing
	// outbound checksums, producing invalid packets the kernel silently drops.
	ep := channel.New(channelSize, opts.MTU, "")
	ep.LinkEPCapabilities = stack.CapabilityRXChecksumOffload
	if tcpipErr := ns.CreateNIC(nicID, ep); tcpipErr != nil {
		return nil, fmt.Errorf("netstack: create NIC: %v", tcpipErr)
	}

	// Route all traffic through our NIC.
	routes := []tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
	}
	if opts.EnableIPv6 {
		routes = append(routes, tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})
	}
	ns.SetRouteTable(routes)

	// Enable promiscuous mode: accept packets addressed to any IP.
	if tcpipErr := ns.SetPromiscuousMode(nicID, true); tcpipErr != nil {
		return nil, fmt.Errorf("netstack: set promiscuous mode: %v", tcpipErr)
	}

	// Enable spoofing: allow sending packets from any source IP.
	if tcpipErr := ns.SetSpoofing(nicID, true); tcpipErr != nil {
		return nil, fmt.Errorf("netstack: set spoofing: %v", tcpipErr)
	}

	// Disable forwarding: we terminate connections, not route them.
	ns.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, false)
	ns.SetForwardingDefaultAndAllNICs(ipv6.ProtocolNumber, false)

	// Enable TCP SACK for better loss recovery and throughput.
	sackOpt := tcpip.TCPSACKEnabled(true)
	ns.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)

	// Set TCP send buffer range to match receive buffer for symmetric throughput.
	// Default ~208KB is too small for RDP activation bursts (server→client).
	sndBufOpt := tcpip.TCPSendBufferSizeRangeOption{
		Min:     65536,
		Default: 4 * 1024 * 1024,
		Max:     4 * 1024 * 1024,
	}
	ns.SetTransportProtocolOption(tcp.ProtocolNumber, &sndBufOpt)

	// Set stack-level receive buffer range (supplements the forwarder rcvWnd).
	rcvBufOpt := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     65536,
		Default: 4 * 1024 * 1024,
		Max:     4 * 1024 * 1024,
	}
	ns.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBufOpt)

	// Disable TCP SYN cookies — SYN cookies prevent proper connection tracking
	// which breaks scan tools (nmap) that rely on seeing SYN-ACK responses.
	synCookies := tcpip.TCPAlwaysUseSynCookies(false)
	ns.SetTransportProtocolOption(tcp.ProtocolNumber, &synCookies)

	ctx, cancel := context.WithCancel(context.Background())

	dialFn := opts.DialFunc
	if dialFn == nil {
		dialFn = func(ctx context.Context, proto, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: tcpDialTimeout}
			return d.DialContext(ctx, proto, addr)
		}
	}

	s := &Stack{
		ns:         ns,
		ep:         ep,
		mtu:        opts.MTU,
		logger:     opts.Logger,
		debugRelay: opts.DebugRelay,
		enableIPv6: opts.EnableIPv6,
		dialFunc:   dialFn,
		ctx:        ctx,
		cancel:     cancel,
	}

	// Register TCP forwarder: intercepts SYN packets and spawns handlers.
	tcpFwd := tcp.NewForwarder(ns, opts.TCPBufSize, opts.MaxInFlight, s.handleTCP)
	ns.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// Register UDP forwarder: intercepts inbound UDP datagrams.
	udpFwd := udp.NewForwarder(ns, s.handleUDP)
	ns.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return s, nil
}

// InjectPacket injects a raw IP packet into the netstack for processing.
// The packet is parsed to determine the IP version and delivered to the
// appropriate protocol handler. Invalid or unrecognized packets are silently
// dropped. This method is safe for concurrent use.
func (s *Stack) InjectPacket(raw []byte) {
	if len(raw) == 0 {
		return
	}

	cp := make([]byte, len(raw))
	copy(cp, raw)

	buf := buffer.MakeWithData(cp)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buf,
	})
	defer pkt.DecRef()

	switch header.IPVersion(raw) {
	case 4:
		s.ep.InjectInbound(header.IPv4ProtocolNumber, pkt)
	case 6:
		// Silently drop IPv6 if not enabled to prevent protocol confusion/leaks.
		if s.enableIPv6 {
			s.ep.InjectInbound(header.IPv6ProtocolNumber, pkt)
		}
	}
}

// ReadPacket reads an outbound packet from the netstack (the return path).
// It blocks until a packet is available or ctx is cancelled. The returned
// byte slice is a copy safe for the caller to retain.
func (s *Stack) ReadPacket(ctx context.Context) ([]byte, error) {
	pkt := s.ep.ReadContext(ctx)
	if pkt == nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("netstack: endpoint closed")
	}
	defer pkt.DecRef()

	view := pkt.ToView()
	defer view.Release()

	size := view.Size()
	data := protocol.GetPacketBuf(size)
	copy(data, view.AsSlice())
	return data, nil
}

// Close shuts down the netstack, cancels pending operations, and waits for
// all relay goroutines to finish.
func (s *Stack) Close() error {
	s.cancel()
	s.ep.Close() // close channel endpoint first to unblock all gvisor reads/writes
	s.wg.Wait()  // now safe — relay goroutines will exit on endpoint close
	s.ns.Close()
	return nil
}

// canLog returns true if at least 200ms have passed since the last connection
// log. Used to rate-limit per-connection logging during scan floods while
// preserving visibility during normal operation.
func (s *Stack) canLog() bool {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	now := time.Now()
	if now.Sub(s.lastLog) < 200*time.Millisecond {
		return false
	}
	s.lastLog = now
	return true
}

// handleTCP is called by the TCP forwarder for each new inbound SYN.
// It completes the TCP handshake via gvisor, then dials the real destination
// on the agent's network and relays data bidirectionally.
func (s *Stack) handleTCP(req *tcp.ForwarderRequest) {
	if s.ctx.Err() != nil {
		req.Complete(true)
		return
	}

	id := req.ID()
	dst := net.JoinHostPort(
		id.LocalAddress.String(),
		fmt.Sprintf("%d", id.LocalPort),
	)

	var wq waiter.Queue
	ep, tcpipErr := req.CreateEndpoint(&wq)
	if tcpipErr != nil {
		req.Complete(true) // send RST
		s.logger.Printf("netstack: tcp: endpoint for %s: %v", dst, tcpipErr)
		return
	}
	req.Complete(false)
	ep.SocketOptions().SetDelayOption(false)
	ep.SocketOptions().SetKeepAlive(true)

	netstackConn := gonet.NewTCPConn(&wq, ep)

	network := transport.NetworkForAddr(dst, "tcp")
	if !s.enableIPv6 {
		network = "tcp4"
	}
	remote, err := s.dialFunc(s.ctx, network, dst)
	if err != nil {
		netstackConn.Close()
		if s.debugRelay {
			s.logger.Printf("netstack: tcp: dial %s: %v", dst, err)
		}
		return
	}
	relay.TuneConn(remote)

	if s.canLog() {
		s.logger.Printf("netstack: tcp: %s:%d -> %s",
			id.RemoteAddress, id.RemotePort, dst)
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		relayTCP(netstackConn, remote, s.debugRelay, s.logger)
	}()
}

// handleUDP is called by the UDP forwarder for each new inbound UDP flow.
// It creates a connected UDP endpoint via gvisor, dials the real destination,
// and relays datagrams bidirectionally with an idle timeout.
func (s *Stack) handleUDP(req *udp.ForwarderRequest) {
	if s.ctx.Err() != nil {
		return
	}

	id := req.ID()
	dst := net.JoinHostPort(
		id.LocalAddress.String(),
		fmt.Sprintf("%d", id.LocalPort),
	)

	var wq waiter.Queue
	ep, tcpipErr := req.CreateEndpoint(&wq)
	if tcpipErr != nil {
		s.logger.Printf("netstack: udp: endpoint for %s: %v", dst, tcpipErr)
		return
	}

	netstackConn := gonet.NewUDPConn(s.ns, &wq, ep)

	network := "udp"
	if !s.enableIPv6 {
		network = "udp4"
	}
	remote, err := s.dialFunc(s.ctx, network, dst)
	if err != nil {
		netstackConn.Close()
		if s.canLog() {
			s.logger.Printf("netstack: udp: dial %s: %v", dst, err)
		}
		return
	}
	relay.TuneConn(remote)

	if s.canLog() {
		s.logger.Printf("netstack: udp: %s:%d -> %s",
			id.RemoteAddress, id.RemotePort, dst)
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		relayUDP(netstackConn, remote, udpIdleTimeout)
	}()
}

// debugConn wraps a net.Conn with per-read/write logging (only used when DebugRelay is true).
type debugConn struct {
	net.Conn
	label  string
	logger *log.Logger
}

func (d *debugConn) Read(p []byte) (int, error) {
	n, err := d.Conn.Read(p)
	if n > 0 || err != nil {
		d.logger.Printf("relay-debug [%s] Read %d bytes, err=%v", d.label, n, err)
	}
	return n, err
}

func (d *debugConn) Write(p []byte) (int, error) {
	n, err := d.Conn.Write(p)
	if n > 0 || err != nil {
		d.logger.Printf("relay-debug [%s] Write %d bytes, err=%v", d.label, n, err)
	}
	return n, err
}

func (d *debugConn) Close() error {
	d.logger.Printf("relay-debug [%s] Close", d.label)
	return d.Conn.Close()
}

// relayTCP copies data bidirectionally between two connections. Both connections
// are closed when relay returns. If debug is true, wraps connections with logging.
func relayTCP(a, b net.Conn, debug bool, logger *log.Logger) {
	var ra, rb net.Conn = a, b
	if debug {
		ra = &debugConn{Conn: a, label: "netstack", logger: logger}
		rb = &debugConn{Conn: b, label: "target", logger: logger}
	}

	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		relay.CopyBuffered(rb, ra)
		if tc, ok := rb.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		relay.CopyBuffered(ra, rb)
		if tc, ok := ra.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		}
	}()
	<-done
	time.Sleep(50 * time.Millisecond)
	a.Close()
	b.Close()
	<-done

}

// relayUDP copies datagrams bidirectionally between two connections with an
// idle timeout. Both connections are closed when relay returns.
func relayUDP(a, b net.Conn, idleTimeout time.Duration) {
	defer a.Close()
	defer b.Close()

	done := make(chan struct{}, 2)

	// a -> b
	go func() {
		defer func() { done <- struct{}{} }()
		bp := udpBufPool.Get().(*[]byte)
		buf := *bp
		defer udpBufPool.Put(bp)
		a.SetReadDeadline(time.Now().Add(idleTimeout))
		for {
			n, err := a.Read(buf)
			if err != nil {
				break
			}
			a.SetReadDeadline(time.Now().Add(idleTimeout))
			b.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := b.Write(buf[:n]); err != nil {
				break
			}
		}
	}()

	// b -> a
	go func() {
		defer func() { done <- struct{}{} }()
		bp := udpBufPool.Get().(*[]byte)
		buf := *bp
		defer udpBufPool.Put(bp)
		b.SetReadDeadline(time.Now().Add(idleTimeout))
		for {
			n, err := b.Read(buf)
			if err != nil {
				break
			}
			b.SetReadDeadline(time.Now().Add(idleTimeout))
			a.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := a.Write(buf[:n]); err != nil {
				break
			}
		}
	}()

	<-done
	time.Sleep(50 * time.Millisecond)
	a.Close()
	b.Close()
	<-done

}

type icmpEchoResult struct {
	Reply []byte
}

var icmpProbePorts = []int{80, 443, 445}

// icmpAliveCache caches host liveness results to avoid repeated TCP probes.
// Key: host IP, Value: (alive bool, timestamp time.Time)
var icmpAliveCache = struct {
	sync.RWMutex
	data map[string]struct {
		alive bool
		when  time.Time
	}
}{data: make(map[string]struct {
	alive bool
	when  time.Time
})}

const icmpCacheTTL = 30 * time.Second

// HandleICMPEcho intercepts ICMP Echo Request packets that gvisor silently
// drops. It checks host liveness via TCP probe and returns a crafted Echo
// Reply only if the host is reachable. Returns nil for non-echo-request
// packets or unreachable hosts.
func HandleICMPEcho(raw []byte) *icmpEchoResult {
	if len(raw) < 28 {
		return nil
	}
	if raw[0]>>4 != 4 {
		return nil
	}
	ihl := int(raw[0]&0x0F) * 4
	if ihl < 20 || len(raw) < ihl+8 {
		return nil
	}
	if raw[9] != 1 {
		return nil
	}
	if raw[ihl] != 8 {
		return nil
	}

	// Verify IP header checksum — a valid checksum must produce 0
	if internetChecksum(raw[:ihl]) != 0 {
		return nil
	}

	// Verify ICMP checksum — a valid checksum must produce 0
	if internetChecksum(raw[ihl:]) != 0 {
		return nil
	}

	dstIP := net.IP(raw[16:20])

	if !HostIsAlive(dstIP.String()) {
		return nil
	}

	reply := protocol.GetPacketBuf(len(raw))
	copy(reply, raw)
	copy(reply[12:16], raw[16:20])
	copy(reply[16:20], raw[12:16])
	// Set fresh TTL=64 so reply can traverse back to operator
	reply[8] = 64
	// Set DF=1, fragment offset=0
	reply[6] = 0x40
	reply[7] = 0x00
	// Randomize IP Identification field
	binary.BigEndian.PutUint16(reply[4:6], uint16(rand.IntN(65536)))
	reply[10] = 0
	reply[11] = 0
	ipCSum := internetChecksum(reply[:ihl])
	reply[10] = byte(ipCSum >> 8)
	reply[11] = byte(ipCSum)
	// Change ICMP type to Echo Reply (0) and recompute ICMP checksum
	reply[ihl] = 0
	reply[ihl+2] = 0
	reply[ihl+3] = 0
	icmpCSum := internetChecksum(reply[ihl:])
	reply[ihl+2] = byte(icmpCSum >> 8)
	reply[ihl+3] = byte(icmpCSum)

	return &icmpEchoResult{Reply: reply}
}

// HostIsAlive probes a host via TCP to common ports. Returns true if any
// port accepts a connection within 500ms.
var HostIsAlive = hostIsAlive

func hostIsAlive(host string) bool {
	icmpAliveCache.RLock()
	if cached, ok := icmpAliveCache.data[host]; ok && time.Since(cached.when) < icmpCacheTTL {
		icmpAliveCache.RUnlock()
		return cached.alive
	}
	icmpAliveCache.RUnlock()

	result := make(chan bool, len(icmpProbePorts))
	for _, port := range icmpProbePorts {
		go func(p int) {
			conn, err := net.DialTimeout("tcp4", net.JoinHostPort(host, strconv.Itoa(p)), 500*time.Millisecond)
			if err == nil {
				conn.Close()
				result <- true
			} else {
				result <- false
			}
		}(port)
	}

	alive := false
	for i := 0; i < len(icmpProbePorts); i++ {
		if <-result {
			alive = true
			break
		}
	}

	icmpAliveCache.Lock()
	icmpAliveCache.data[host] = struct {
		alive bool
		when  time.Time
	}{alive: alive, when: time.Now()}
	if len(icmpAliveCache.data) > 100 {
		now := time.Now()
		for k, v := range icmpAliveCache.data {
			if now.Sub(v.when) > 2*icmpCacheTTL {
				delete(icmpAliveCache.data, k)
			}
		}
	}
	icmpAliveCache.Unlock()

	return alive
}

// internetChecksum computes the Internet checksum per RFC 1071.
func internetChecksum(data []byte) uint16 {
	var sum uint32
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if n%2 != 0 {
		sum += uint32(data[n-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

