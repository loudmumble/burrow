//go:build windows

package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"

	"github.com/songgao/water"
)

// Ethernet protocol numbers.
const (
	ethPIP   = 0x0800
	ethPIPv6 = 0x86DD
)

// Known TAP driver ComponentIDs. These are registry values that identify
// TAP virtual adapters on Windows. water uses these to locate the adapter
// in HKLM\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-...}.
var knownComponentIDs = []string{
	"tap0901",      // TAP-Windows v8/v9 (OpenVPN) — default
	"root\\tap0901", // TAP-Windows v9 (newer OpenVPN, prefixed)
	"tap0801",      // TAP-Windows v7 (legacy)
	"root\\tap0801", // TAP-Windows v7 (legacy, prefixed)
}

// RawSocket on Windows uses a TAP adapter via the water library.
// This provides Layer 2 Ethernet frame capture and injection on Windows,
// equivalent to AF_PACKET on Linux.
//
// Requires a pre-installed TAP driver (OpenVPN TAP or Npcap TAP).
// The adapter is auto-detected by scanning known ComponentIDs in the registry.
type RawSocket struct {
	ifce      *water.Interface
	ifName    string
	filterIP  net.IP // tunnel endpoint IPv4 — frames to/from this IP are filtered out
	filterIP6 net.IP // tunnel endpoint IPv6 (16-byte form)
	mac       net.HardwareAddr
}

// NewRawSocket opens a TAP adapter on Windows for Layer 2 frame I/O.
// ifName is the friendly name of the adapter (e.g., "Ethernet 2").
// If ifName is empty, auto-detects by trying known ComponentIDs.
// filterIP is the tunnel server IP — frames to/from this IP are silently dropped.
func NewRawSocket(ifName string, filterIP net.IP) (*RawSocket, error) {
	// Check environment variable as override for adapter name.
	if envIface := os.Getenv("TAP_IFACE"); envIface != "" {
		ifName = envIface
	}

	var ifce *water.Interface
	var err error

	if ifName != "" {
		// User specified a friendly name — try each ComponentID with that name.
		ifce, err = openTAPByFriendlyName(ifName)
		if err != nil {
			return nil, fmt.Errorf("rawsock: open TAP adapter %q: %w\n"+
				"Ensure a TAP adapter is installed (OpenVPN TAP or Npcap TAP). "+
				"Run 'Get-NetAdapter' in PowerShell to see available adapters.", ifName, err)
		}
	} else {
		// Auto-detect: try each known ComponentID.
		ifce, err = openTAPAutoDetect()
		if err != nil {
			return nil, fmt.Errorf("rawsock: no TAP adapter found: %w\n"+
				"To use TAP mode on Windows:\n"+
				"  1. Install a TAP adapter (OpenVPN installer includes TAP driver)\n"+
				"  2. Or install Npcap with TAP support\n"+
				"  3. Specify adapter with TAP_IFACE=<friendly-name> env var\n"+
				"Run 'Get-NetAdapter' in PowerShell to see adapter names.", err)
		}
	}

	// Resolve the interface name from water's result.
	netIface, resolveErr := resolveTAPInterface(ifce)
	if resolveErr != nil {
		ifce.Close()
		return nil, fmt.Errorf("rawsock: resolve interface: %w", resolveErr)
	}

	rs := &RawSocket{
		ifce:      ifce,
		ifName:    netIface.Name,
		filterIP:  filterIP.To4(),
		filterIP6: filterIP.To16(),
		mac:       netIface.HardwareAddr,
	}

	return rs, nil
}

// openTAPByFriendlyName tries each known ComponentID with the given friendly name.
func openTAPByFriendlyName(name string) (*water.Interface, error) {
	var lastErr error
	for _, compID := range knownComponentIDs {
		cfg := water.Config{
			DeviceType: water.TAP,
			PlatformSpecificParams: water.PlatformSpecificParams{
				ComponentID:   compID,
				InterfaceName: name,
			},
		}
		ifce, err := water.New(cfg)
		if err == nil {
			return ifce, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// openTAPAutoDetect tries each known ComponentID without a specific name.
func openTAPAutoDetect() (*water.Interface, error) {
	var lastErr error
	for _, compID := range knownComponentIDs {
		cfg := water.Config{
			DeviceType: water.TAP,
			PlatformSpecificParams: water.PlatformSpecificParams{
				ComponentID: compID,
			},
		}
		ifce, err := water.New(cfg)
		if err == nil {
			return ifce, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// resolveTAPInterface finds the net.Interface matching the water TAP device.
func resolveTAPInterface(ifce *water.Interface) (*net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	// water on Windows resolves the name by matching MAC. Use ifce.Name() first.
	for _, iface := range ifaces {
		if iface.Name == ifce.Name() && ifce.Name() != "" {
			return &iface, nil
		}
	}
	// Fallback: first non-loopback UP interface with a MAC.
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		if len(iface.HardwareAddr) >= 6 {
			return &iface, nil
		}
	}
	return nil, errors.New("cannot resolve TAP interface")
}

// Read reads the next Ethernet frame from the TAP adapter, skipping tunnel traffic.
func (r *RawSocket) Read(buf []byte) (int, error) {
	for {
		n, err := r.ifce.Read(buf)
		if err != nil {
			return 0, fmt.Errorf("rawsock: read: %w", err)
		}
		if n == 0 {
			continue
		}
		if r.isTunnelTraffic(buf[:n]) {
			continue
		}
		return n, nil
	}
}

// Write injects an Ethernet frame onto the TAP adapter.
func (r *RawSocket) Write(buf []byte) (int, error) {
	if len(buf) < 14 {
		return 0, fmt.Errorf("rawsock: frame too short (%d bytes)", len(buf))
	}
	n, err := r.ifce.Write(buf)
	if err != nil {
		return 0, fmt.Errorf("rawsock: write: %w", err)
	}
	return n, nil
}

// Close closes the TAP adapter.
func (r *RawSocket) Close() error {
	return r.ifce.Close()
}

// isTunnelTraffic returns true if the frame is IP traffic to/from the
// tunnel endpoint, which must not be forwarded to prevent loops.
func (r *RawSocket) isTunnelTraffic(frame []byte) bool {
	if len(frame) < 14+20 {
		return false
	}
	etherType := binary.BigEndian.Uint16(frame[12:14])
	ip := frame[14:]

	switch etherType {
	case ethPIP:
		if r.filterIP == nil || len(ip) < 20 {
			return false
		}
		srcIP := net.IP(ip[12:16])
		dstIP := net.IP(ip[16:20])
		return srcIP.Equal(r.filterIP) || dstIP.Equal(r.filterIP)
	case ethPIPv6:
		if r.filterIP6 == nil || len(ip) < 40 {
			return false
		}
		srcIP := net.IP(ip[8:24])
		dstIP := net.IP(ip[24:40])
		return srcIP.Equal(r.filterIP6) || dstIP.Equal(r.filterIP6)
	default:
		return false // ARP, etc. — always forward
	}
}

// DefaultInterface returns the name of the default route interface on Windows.
// It skips TAP/TUN virtual adapters and link-local addresses.
func DefaultInterface() (string, error) {
	// Try "route print" to find the default route's interface index.
	if name := findDefaultRouteInterface(); name != "" {
		return name, nil
	}

	// Fallback: first non-loopback UP interface with a routable IPv4 address.
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		if isVirtualTapTunAdapter(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil || len(addrs) == 0 {
			continue
		}
		for _, addr := range addrs {
			_, ipnet, err := net.ParseCIDR(addr.String())
			if err != nil {
				continue
			}
			ip := ipnet.IP.To4()
			if ip == nil {
				continue
			}
			// Skip link-local (169.254.x.x) and magic IP (240.x.x.x).
			if ip[0] == 169 && ip[1] == 254 {
				continue
			}
			if ip[0] == 240 {
				continue
			}
			return iface.Name, nil
		}
	}
	return "", fmt.Errorf("no suitable network interface found")
}

// isVirtualTapTunAdapter identifies Windows virtual TAP/TUN adapters so they
// are not selected as the physical egress interface for L2 bridging.
func isVirtualTapTunAdapter(name string) bool {
	lower := strings.ToLower(name)
	for _, pat := range []string{"tap", "tun", "wintun", "wireguard", "openvpn", "burrow", "utun"} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// findDefaultRouteInterface parses "route print -4" output to find the default route's interface.
func findDefaultRouteInterface() string {
	cmd := exec.Command("route", "print", "-4")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}

	lines := strings.Split(string(out), "\n")
	inDefaultSection := false
	var ifaceIP string

	for _, line := range lines {
		line = strings.TrimSpace(line)

		// Find the "Active Routes" section.
		if strings.Contains(line, "Active Routes") {
			inDefaultSection = true
			continue
		}

		if !inDefaultSection {
			continue
		}

		// Parse route table lines. Format:
		// NetworkDest  Netmask      Gateway      Interface  Metric
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}

		if fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			ifaceIP = strings.TrimSuffix(fields[3], "\r")
			break
		}
	}

	if ifaceIP == "" {
		return ""
	}

	// Look up interface matching the default route's Interface IP.
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 || isVirtualTapTunAdapter(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.String() == ifaceIP {
				return iface.Name
			}
		}
	}
	return ""
}

func parseUint(s string) (int, error) {
	var n int
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}