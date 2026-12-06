package cmd

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/loudmumble/burrow/internal/proxify"
	"github.com/spf13/cobra"
)

var proxifyCmd = &cobra.Command{
	Use:   "proxify --socks5 <addr> [--next-hop <addr>] [--no-dns] [-q] -- <command> [args...]",
	Short: "Force a command's network traffic through a SOCKS5 proxy",
	Long: `Force a single process's network traffic through a SOCKS5 proxy.

Root (Linux): creates a network namespace, sets up a veth pair,
routes all traffic through a transparent SOCKS5 proxy inside the namespace.

Non-root (Linux): tries LD_PRELOAD first, falls back to proxy env vars
(ALL_PROXY, HTTP_PROXY, HTTPS_PROXY) if the preload library is unavailable.

Windows: sets proxy environment variables (ALL_PROXY, HTTP_PROXY, HTTPS_PROXY).
Only tools that respect these variables will be proxied.

Use --next-hop to chain through an upstream SOCKS5 proxy:
traffic flows: proxify -> next-hop SOCKS5 -> local SOCKS5 -> target.`,
	Example: `  burrow proxify --socks5 127.0.0.1:1080 -- curl http://10.0.0.2/
  burrow proxify --socks5 127.0.0.1:1080 -- nmap -sT -Pn 10.0.0.0/24
  burrow proxify --socks5 127.0.0.1:1080 --no-dns -- ssh user@10.0.0.5
  sudo burrow proxify --socks5 127.0.0.1:1080 -- curl http://internal.corp/
  burrow proxify --socks5 127.0.0.1:1080 --next-hop 127.0.0.1:9050 -- curl http://10.0.0.2/`,
	Run: runProxify,
}

func init() {
	rootCmd.AddCommand(proxifyCmd)
	proxifyCmd.Flags().StringP("socks5", "s", "", "SOCKS5 proxy address (required)")
	proxifyCmd.Flags().Bool("no-dns", false, "Disable DNS proxy in namespace (DNS proxy is enabled by default)")
	proxifyCmd.Flags().String("dns-forward", "8.8.8.8:53", "Upstream DNS server for namespace DNS proxy")
	proxifyCmd.Flags().String("next-hop", "", "Upstream SOCKS5 proxy address for chaining (e.g., 127.0.0.1:9050)")
	proxifyCmd.Flags().Bool("allow-env-only", false, "Allow environment-variable-only proxying on macOS (non-enforced)")
	proxifyCmd.Flags().BoolP("quiet", "q", false, "Suppress all non-error output")
}

func runProxify(cmd *cobra.Command, args []string) {
	socks5Addr, _ := cmd.Flags().GetString("socks5")
	if socks5Addr == "" {
		fmt.Fprintln(os.Stderr, "[!] Required flag: --socks5 <addr>")
		os.Exit(1)
	}
	noDNS, _ := cmd.Flags().GetBool("no-dns")
	dnsForward, _ := cmd.Flags().GetString("dns-forward")
	quiet, _ := cmd.Flags().GetBool("quiet")
	nextHop, _ := cmd.Flags().GetString("next-hop")
	allowEnvOnly, _ := cmd.Flags().GetBool("allow-env-only")

	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "[!] No command specified. Usage: burrow proxify --socks5 <addr> -- <command> [args...]")
		os.Exit(1)
	}

	log := func(format string, a ...interface{}) {
		if !quiet {
			fmt.Fprintf(os.Stderr, format, a...)
		}
	}

	if runtime.GOOS != "linux" {
		if nextHop != "" {
			fmt.Fprintf(os.Stderr, "[!] --next-hop is only supported with Linux root network namespaces (unsupported on %s)\n", runtime.GOOS)
			os.Exit(1)
		}
		if runtime.GOOS == "darwin" && !allowEnvOnly {
			fmt.Fprintln(os.Stderr, "[!] Transparent traffic enforcement is not supported on macOS; pass --allow-env-only to run with ALL_PROXY/HTTP_PROXY environment variables only.")
			os.Exit(1)
		}
		runProxifyEnv(socks5Addr, args, log)
	} else if os.Geteuid() == 0 {
		runProxifyNetNS(socks5Addr, noDNS, dnsForward, nextHop, args, log)
	} else {
		runProxifyPreload(socks5Addr, args, log)
	}
}

func runProxifyNetNS(socks5Addr string, noDNS bool, dnsForward string, nextHop string, args []string, log func(string, ...interface{})) {
	nsName := fmt.Sprintf("brw%d", rand.Int31n(999999))
	hostVeth := nsName + "h"
	nsVeth := nsName + "v"
	hostIP := "240.0.0.1"
	nsIP := "240.0.0.2"
	subnet := "240.0.0.0/4"

	cleanup := func() {
		proxify.CleanupNAT(nsName, hostIP)
		proxify.DeleteVeth(hostVeth)
		proxify.DeleteNamespace(nsName)
		proxify.CleanupHostNAT(subnet)
	}
	defer cleanup()

	log("[*] Creating network namespace %s...\n", nsName)
	if err := proxify.CreateNamespace(nsName); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}

	log("[*] Creating veth pair %s/%s...\n", hostVeth, nsVeth)
	if err := proxify.CreateVethPair(hostVeth, nsVeth); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		cleanup()
		os.Exit(1)
	}

	log("[*] Moving %s into namespace %s...\n", nsVeth, nsName)
	if err := proxify.MoveVethToNS(nsVeth, nsName); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		cleanup()
		os.Exit(1)
	}

	log("[*] Configuring host veth %s (%s)...\n", hostVeth, hostIP)
	if err := proxify.SetupHostVeth(hostVeth, hostIP+"/30"); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		cleanup()
		os.Exit(1)
	}

	log("[*] Configuring namespace veth %s (%s)...\n", nsVeth, nsIP)
	if err := proxify.SetupNSVeth(nsName, nsVeth, nsIP+"/30"); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		cleanup()
		os.Exit(1)
	}

	log("[*] Setting default route in namespace...\n")
	if err := proxify.SetupDefaultRoute(nsName, nsVeth); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		cleanup()
		os.Exit(1)
	}

	log("[*] Enabling IP forwarding...\n")
	if err := proxify.EnableIPForwarding(); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		cleanup()
		os.Exit(1)
	}

	log("[*] Setting up host NAT for %s...\n", subnet)
	if err := proxify.SetupHostNAT(subnet); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		cleanup()
		os.Exit(1)
	}

	log("[*] Setting up DNAT in namespace → %s:12345...\n", hostIP)
	if err := proxify.SetupNAT(nsName, hostIP); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		cleanup()
		os.Exit(1)
	}

	if !noDNS {
		log("[*] Setting DNS to %s in namespace...\n", dnsForward)
		if err := proxify.SetupNameserver(nsName, dnsForward); err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v\n", err)
			cleanup()
			os.Exit(1)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// The transparent proxy must listen on the host-side veth IP so it is
	// reachable from inside the namespace via the DNAT rule.
	proxyListenAddr := hostIP + ":12345"
	log("[*] Starting transparent SOCKS5 proxy on %s...\n", proxyListenAddr)
	if nextHop != "" {
		log("[*] Chaining through next-hop SOCKS5: %s\n", nextHop)
	}
	var tp *proxify.TransparentProxy
	if nextHop != "" {
		tp = proxify.NewTransparentProxyWithNextHop(proxyListenAddr, socks5Addr, nextHop)
	} else {
		tp = proxify.NewTransparentProxy(proxyListenAddr, socks5Addr)
	}
	if err := tp.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Transparent proxy: %v\n", err)
		cleanup()
		os.Exit(1)
	}

	log("[*] Running command in namespace: %s\n", strings.Join(args, " "))
	nsArgs := append([]string{"netns", "exec", nsName}, args...)
	childCmd := exec.Command("ip", nsArgs...)
	childCmd.Stdin = os.Stdin
	childCmd.Stdout = os.Stdout
	childCmd.Stderr = os.Stderr

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigChan)
	go func() {
		<-sigChan
		if childCmd.Process != nil {
			_ = childCmd.Process.Signal(syscall.SIGTERM)
		}
	}()

	err := childCmd.Run()

	tp.Stop()

	if err != nil {
		exitCode := 1
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		}
		log("[*] Command exited with code %d\n", exitCode)
		cleanup()
		os.Exit(exitCode)
	}

	log("[*] Command completed successfully\n")
}

func runProxifyPreload(socks5Addr string, args []string, log func(string, ...interface{})) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		runProxifyEnv(socks5Addr, args, log)
		return
	}

	soPath := homeDir + "/.burrow/burrow-preload.so"
	if _, err := os.Stat(soPath); err != nil {
		fmt.Fprintln(os.Stderr, "[!] LD_PRELOAD library not found, falling back to proxy environment variables.")
		fmt.Fprintln(os.Stderr, "[!] Note: only tools that respect ALL_PROXY/HTTP_PROXY will be proxied.")
		fmt.Fprintf(os.Stderr, "[!] For full transparent proxying, run as root or install burrow-preload.so to %s\n", soPath)
		runProxifyEnv(socks5Addr, args, log)
		return
	}

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(),
		"LD_PRELOAD="+soPath,
		"BURROW_SOCKS5="+socks5Addr,
	)

	if err := cmd.Run(); err != nil {
		exitCode := 1
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		}
		os.Exit(exitCode)
	}
}

func runProxifyEnv(socks5Addr string, args []string, log func(string, ...interface{})) {
	log("[*] Setting proxy environment variables for %s\n", socks5Addr)

	proxyURL := "socks5h://" + socks5Addr

	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(),
		"ALL_PROXY="+proxyURL,
		"all_proxy="+proxyURL,
		"HTTP_PROXY="+proxyURL,
		"http_proxy="+proxyURL,
		"HTTPS_PROXY="+proxyURL,
		"https_proxy="+proxyURL,
	)

	if err := cmd.Run(); err != nil {
		exitCode := 1
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		}
		os.Exit(exitCode)
	}
}

func mustParsePort(s string) uint16 {
	p, _ := strconv.Atoi(s)
	if p <= 0 || p > 65535 {
		return 0
	}
	return uint16(p)
}