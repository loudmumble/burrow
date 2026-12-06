//go:build linux

package proxify

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func CreateNamespace(name string) error {
	if err := runCmd("ip", "netns", "add", name); err != nil {
		return fmt.Errorf("create namespace %s: %w", name, err)
	}
	return nil
}

func DeleteNamespace(name string) error {
	if err := runCmd("ip", "netns", "delete", name); err != nil {
		return fmt.Errorf("delete namespace %s: %w", name, err)
	}
	if name != "" && !strings.ContainsAny(name, "/\\ \t\r\n") && name != "." && name != ".." {
		_ = os.RemoveAll(filepath.Join("/etc/netns", name))
	}
	return nil
}

func CreateVethPair(hostName, nsName string) error {
	if err := runCmd("ip", "link", "add", hostName, "type", "veth", "peer", "name", nsName); err != nil {
		return fmt.Errorf("create veth pair %s/%s: %w", hostName, nsName, err)
	}
	return nil
}

func DeleteVeth(hostName string) error {
	if err := runCmd("ip", "link", "delete", hostName); err != nil {
		if strings.Contains(err.Error(), "Cannot find device") {
			return nil
		}
		return fmt.Errorf("delete veth %s: %w", hostName, err)
	}
	return nil
}

func MoveVethToNS(vethName, nsName string) error {
	if err := runCmd("ip", "link", "set", vethName, "netns", nsName); err != nil {
		return fmt.Errorf("move veth %s to ns %s: %w", vethName, nsName, err)
	}
	return nil
}

func NSExec(nsName string, args ...string) error {
	allArgs := append([]string{"netns", "exec", nsName}, args...)
	return runCmd("ip", allArgs...)
}

func SetupHostVeth(hostName, hostIP string) error {
	if err := runCmd("ip", "addr", "add", hostIP, "dev", hostName); err != nil {
		return fmt.Errorf("add addr %s to %s: %w", hostIP, hostName, err)
	}
	if err := runCmd("ip", "link", "set", hostName, "up"); err != nil {
		return fmt.Errorf("bring up %s: %w", hostName, err)
	}
	return nil
}

func SetupNSVeth(nsName, vethName, nsIP string) error {
	if err := NSExec(nsName, "ip", "addr", "add", nsIP, "dev", vethName); err != nil {
		return fmt.Errorf("add addr %s to %s in ns %s: %w", nsIP, vethName, nsName, err)
	}
	if err := NSExec(nsName, "ip", "link", "set", vethName, "up"); err != nil {
		return fmt.Errorf("bring up %s in ns %s: %w", vethName, nsName, err)
	}
	if err := NSExec(nsName, "ip", "link", "set", "lo", "up"); err != nil {
		return fmt.Errorf("bring up lo in ns %s: %w", nsName, err)
	}
	return nil
}

func SetupDefaultRoute(nsName, vethName string) error {
	if err := NSExec(nsName, "ip", "route", "add", "default", "dev", vethName); err != nil {
		return fmt.Errorf("add default route in ns %s: %w", nsName, err)
	}
	return nil
}

// SetupNAT installs a DNAT rule inside the namespace that redirects all TCP
// to hostIP:12345, where the transparent proxy listens on the host-side veth.
// DNAT (not REDIRECT) is required because REDIRECT targets the namespace's own
// loopback — the transparent proxy is unreachable from there.
func SetupNAT(nsName, hostIP string) error {
	dest := hostIP + ":12345"
	if err := NSExec(nsName, "iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-j", "DNAT", "--to-destination", dest); err != nil {
		return fmt.Errorf("setup nat dnat in ns %s: %w", nsName, err)
	}
	return nil
}

func CleanupNAT(nsName, hostIP string) error {
	dest := hostIP + ":12345"
	_ = NSExec(nsName, "iptables", "-t", "nat", "-D", "OUTPUT", "-p", "tcp", "-j", "DNAT", "--to-destination", dest)
	return nil
}

func SetupNameserver(nsName, dnsAddr string) error {
	host := dnsAddr
	if h, _, err := net.SplitHostPort(dnsAddr); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("invalid nameserver IP %q", dnsAddr)
	}
	if nsName == "" || strings.ContainsAny(nsName, "/\\ \t\r\n") || nsName == "." || nsName == ".." {
		return fmt.Errorf("invalid namespace name %q", nsName)
	}
	// ip netns exec automatically bind-mounts /etc/netns/<nsName>/resolv.conf
	// onto /etc/resolv.conf inside the namespace without modifying the host's /etc/resolv.conf.
	nsDir := filepath.Join("/etc/netns", nsName)
	if err := os.MkdirAll(nsDir, 0755); err != nil {
		return fmt.Errorf("create netns config dir %s: %w", nsDir, err)
	}
	resolvPath := filepath.Join(nsDir, "resolv.conf")
	if err := os.WriteFile(resolvPath, []byte("nameserver "+ip.String()+"\n"), 0644); err != nil {
		return fmt.Errorf("write %s: %w", resolvPath, err)
	}
	return nil
}

func EnableIPForwarding() error {
	return runCmd("sysctl", "-w", "net.ipv4.ip_forward=1")
}

// SetupHostNAT masquerades traffic from the veth subnet so the namespace's
// outbound packets (e.g., UDP DNS) reach the internet through the host.
// Must use the full subnet, not just hostIP — traffic originates from nsIP.
func SetupHostNAT(subnet string) error {
	if err := runCmd("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", subnet, "-j", "MASQUERADE"); err != nil {
		return fmt.Errorf("setup host masquerade for %s: %w", subnet, err)
	}
	return nil
}

func CleanupHostNAT(subnet string) error {
	_ = runCmd("iptables", "-t", "nat", "-D", "POSTROUTING", "-s", subnet, "-j", "MASQUERADE")
	return nil
}