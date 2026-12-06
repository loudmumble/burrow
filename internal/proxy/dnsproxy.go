package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type DNSProxy struct {
	listenAddr string
	forwardAddr string
	socks5Addr  string
	server      *dns.Server
	mu          sync.Mutex
	queries     int64
	bytes       int64
}

type DNSProxyConfig struct {
	ListenAddr  string
	ForwardAddr string
	SOCKS5Addr  string
}

func NewDNSProxy(cfg DNSProxyConfig) *DNSProxy {
	return &DNSProxy{
		listenAddr:   cfg.ListenAddr,
		forwardAddr:  cfg.ForwardAddr,
		socks5Addr:   cfg.SOCKS5Addr,
	}
}

func (dp *DNSProxy) Start(ctx context.Context) error {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", dp.handleQuery)

	dp.server = &dns.Server{
		Addr:    dp.listenAddr,
		Net:     "udp",
		Handler: mux,
	}

	go func() {
		<-ctx.Done()
		dp.mu.Lock()
		srv := dp.server
		dp.mu.Unlock()
		if srv != nil {
			srv.Shutdown()
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		if err := dp.server.ListenAndServe(); err != nil {
			select {
			case errCh <- err:
			default:
			}
		}
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("DNS proxy listen %s: %w", dp.listenAddr, err)
	case <-time.After(500 * time.Millisecond):
		return nil
	}
}

func (dp *DNSProxy) handleQuery(w dns.ResponseWriter, r *dns.Msg) {
	dp.mu.Lock()
	dp.queries++
	dp.mu.Unlock()

	var resp *dns.Msg
	var err error

	if dp.socks5Addr != "" {
		resp, err = dp.forwardViaSOCKS5(r)
	} else {
		resp, err = dp.forwardDirect(r)
	}

	if err != nil {
		resp = new(dns.Msg)
		resp.SetRcode(r, dns.RcodeServerFailure)
	}

	dp.mu.Lock()
	dp.bytes += int64(resp.Len())
	dp.mu.Unlock()

	w.WriteMsg(resp)
}

func (dp *DNSProxy) forwardDirect(r *dns.Msg) (*dns.Msg, error) {
	c := new(dns.Client)
	c.Timeout = 5 * time.Second
	resp, _, err := c.Exchange(r, dp.forwardAddr)
	if err != nil {
		return nil, fmt.Errorf("DNS forward to %s: %w", dp.forwardAddr, err)
	}
	return resp, nil
}

func (dp *DNSProxy) forwardViaSOCKS5(r *dns.Msg) (*dns.Msg, error) {
	conn, err := net.DialTimeout("tcp4", dp.socks5Addr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("SOCKS5 connect for DNS: %w", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return nil, fmt.Errorf("SOCKS5 greeting: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, fmt.Errorf("SOCKS5 greeting response: %w", err)
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 auth rejected: version=%d method=%d", resp[0], resp[1])
	}

	host, portStr, err := net.SplitHostPort(dp.forwardAddr)
	if err != nil {
		return nil, fmt.Errorf("parse forward address %s: %w", dp.forwardAddr, err)
	}
	portNum := 0
	fmt.Sscanf(portStr, "%d", &portNum)

	connectReq := []byte{0x05, 0x01, 0x00}
	ip := net.ParseIP(host)
	if ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			connectReq = append(connectReq, 0x01)
			connectReq = append(connectReq, ipv4...)
		} else {
			connectReq = append(connectReq, 0x04)
			connectReq = append(connectReq, ip.To16()...)
		}
	} else {
		connectReq = append(connectReq, 0x03)
		connectReq = append(connectReq, byte(len(host)))
		connectReq = append(connectReq, []byte(host)...)
	}
	connectReq = append(connectReq, byte(portNum>>8), byte(portNum))

	if _, err := conn.Write(connectReq); err != nil {
		return nil, fmt.Errorf("SOCKS5 connect request: %w", err)
	}

	connectResp := make([]byte, 256)
	n, err := conn.Read(connectResp)
	if err != nil {
		return nil, fmt.Errorf("SOCKS5 connect response: %w", err)
	}
	if n < 4 || connectResp[1] != 0x00 {
		rep := byte(0xFF)
		if n >= 2 {
			rep = connectResp[1]
		}
		return nil, fmt.Errorf("SOCKS5 connect failed: reply %d", rep)
	}

	packed, err := r.Pack()
	if err != nil {
		return nil, fmt.Errorf("DNS pack: %w", err)
	}

	dnsLen := []byte{byte(len(packed) >> 8), byte(len(packed))}
	if _, err := conn.Write(dnsLen); err != nil {
		return nil, fmt.Errorf("DNS length write via SOCKS5: %w", err)
	}
	if _, err := conn.Write(packed); err != nil {
		return nil, fmt.Errorf("DNS write via SOCKS5: %w", err)
	}

	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		return nil, fmt.Errorf("DNS length read via SOCKS5: %w", err)
	}
	respLen := int(lenBuf[0])<<8 | int(lenBuf[1])
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		return nil, fmt.Errorf("DNS read via SOCKS5: %w", err)
	}

	dnsResp := new(dns.Msg)
	if err := dnsResp.Unpack(respBuf); err != nil {
		return nil, fmt.Errorf("DNS unpack: %w", err)
	}

	return dnsResp, nil
}

func (dp *DNSProxy) Stats() (queries int64, bytes int64) {
	dp.mu.Lock()
	defer dp.mu.Unlock()
	return dp.queries, dp.bytes
}

func (dp *DNSProxy) Stop() {
	dp.mu.Lock()
	srv := dp.server
	dp.mu.Unlock()
	if srv != nil {
		srv.Shutdown()
	}
}