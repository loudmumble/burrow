//go:build darwin

package tun

import (
	"fmt"
	"net"
)

// RawSocket is not supported on macOS.
// macOS lacks AF_PACKET and does not have reliable TAP support via water.
type RawSocket struct{}

func NewRawSocket(ifName string, filterIP net.IP) (*RawSocket, error) {
	return nil, fmt.Errorf("rawsock: TAP mode not supported on macOS\n"+
		"TAP (Layer 2 bridging) requires Linux (AF_PACKET) or Windows (TAP adapter via water/Npcap). "+
		"Use TUN mode instead, or run the agent on Linux/Windows.")
}

func (r *RawSocket) Read(buf []byte) (int, error)  { return 0, fmt.Errorf("not supported on macOS") }
func (r *RawSocket) Write(buf []byte) (int, error) { return 0, fmt.Errorf("not supported on macOS") }
func (r *RawSocket) Close() error                  { return nil }

// DefaultInterface returns the first non-loopback UP interface on macOS.
func DefaultInterface() (string, error) {
	return "", fmt.Errorf("rawsock: TAP mode not supported on macOS")
}