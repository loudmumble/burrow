//go:build !linux

package proxify

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"sync"
)

func CreateNamespace(name string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func DeleteNamespace(name string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func CreateVethPair(hostName, nsName string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func DeleteVeth(hostName string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func MoveVethToNS(vethName, nsName string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func NSExec(nsName string, args ...string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func SetupHostVeth(hostName, hostIP string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func SetupNSVeth(nsName, vethName, nsIP string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func SetupDefaultRoute(nsName, vethName string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func SetupNAT(nsName, hostIP string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func CleanupNAT(nsName, hostIP string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func SetupNameserver(nsName, dnsAddr string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func EnableIPForwarding() error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func SetupHostNAT(hostVethIP string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

func CleanupHostNAT(hostVethIP string) error {
	return fmt.Errorf("network namespaces not supported on %s", runtime.GOOS)
}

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
	return &TransparentProxy{listenAddr: listenAddr, socks5Addr: socks5Addr}
}

func NewTransparentProxyWithNextHop(listenAddr, socks5Addr, nextHop string) *TransparentProxy {
	return &TransparentProxy{listenAddr: listenAddr, socks5Addr: socks5Addr, nextHop: nextHop}
}

func (tp *TransparentProxy) Start(_ context.Context) error {
	return fmt.Errorf("transparent proxy not supported on %s", runtime.GOOS)
}

func (tp *TransparentProxy) Stop() {}