//go:build !linux

package netstack

import "fmt"

type ICMPForwarder struct{}

func NewICMPForwarder(_ func([]byte)) (*ICMPForwarder, error) {
	return nil, fmt.Errorf("icmp forwarder: not supported on this platform")
}

func (f *ICMPForwarder) Send(_ []byte) error {
	return fmt.Errorf("icmp forwarder: not supported on this platform")
}

func (f *ICMPForwarder) Close() error {
	return nil
}

func IsICMPEchoRequest(_ []byte) bool {
	return false
}