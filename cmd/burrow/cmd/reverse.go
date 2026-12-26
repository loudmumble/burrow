package cmd

import (
	"context"
	"crypto/x509"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/loudmumble/burrow/internal/certgen"
	"github.com/loudmumble/burrow/internal/tunnel"
	"github.com/spf13/cobra"
)

var tunnelReverseCmd = &cobra.Command{
	Use:   "reverse",
	Short: "Reverse tunnel with keepalive and auto-reconnect",
	Long: `Create a reverse tunnel that connects outbound to an agent/controller
with keepalive heartbeats and exponential backoff reconnection.

Example:
	burrow tunnel reverse -l 0.0.0.0:8443 --expose 127.0.0.1:2222 --cert server.pem --key server-key.pem --client-ca ca.pem --client-fp <connector-fingerprint>
	burrow tunnel reverse -c 10.0.0.1:8443 -r 127.0.0.1:22 --client-cert agent.pem --client-key agent-key.pem --fp <controller-fingerprint>`,
	Example: `  burrow tunnel reverse -l 0.0.0.0:8443 --expose 127.0.0.1:2222 --cert server.pem --key server-key.pem --client-ca ca.pem --client-fp <connector-fingerprint>
  burrow tunnel reverse -c 10.0.0.1:8443 -r 127.0.0.1:22 --client-cert agent.pem --client-key agent-key.pem --fp <controller-fingerprint>`,
	Run: func(cmd *cobra.Command, args []string) {
		listenAddr, _ := cmd.Flags().GetString("listen")
		exposeAddr, _ := cmd.Flags().GetString("expose")
		connectAddr, _ := cmd.Flags().GetString("connect")
		remote, _ := cmd.Flags().GetString("remote")
		maxRetries, _ := cmd.Flags().GetInt("max-retries")
		certPath, _ := cmd.Flags().GetString("cert")
		keyPath, _ := cmd.Flags().GetString("key")
		clientCAPath, _ := cmd.Flags().GetString("client-ca")
		clientFingerprint, _ := cmd.Flags().GetString("client-fp")
		clientCertPath, _ := cmd.Flags().GetString("client-cert")
		clientKeyPath, _ := cmd.Flags().GetString("client-key")
		controllerFingerprint, _ := cmd.Flags().GetString("fp")

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			select {
			case <-sigChan:
				cancel()
			case <-ctx.Done():
			}
		}()

		if listenAddr != "" {
			if exposeAddr == "" {
				fmt.Fprintln(os.Stderr, "[!] --expose is required when using --listen controller mode")
				os.Exit(1)
			}
			if certPath == "" || keyPath == "" || clientCAPath == "" || clientFingerprint == "" {
				fmt.Fprintln(os.Stderr, "[!] controller mode requires --cert, --key, --client-ca, and the connector's full --client-fp fingerprint for mutual TLS")
				os.Exit(1)
			}
			serverCert, err := certgen.LoadPEM(certPath, keyPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] Load controller TLS certificate: %v\n", err)
				os.Exit(1)
			}
			clientCAs, err := loadReverseClientCAs(clientCAPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] Load trusted client CA: %v\n", err)
				os.Exit(1)
			}
			fingerprint, err := certgen.FingerprintFromTLSCert(serverCert)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] Read controller certificate fingerprint: %v\n", err)
				os.Exit(1)
			}

			ctrl := tunnel.NewReverseControllerWithTLS(listenAddr, exposeAddr, serverCert, clientCAs, clientFingerprint)
			if err := ctrl.StartWithContext(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "[!] Error: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("[*] Reverse controller listening on %s, exposing remote target on %s\n",
				ctrl.ControlListenAddr(), ctrl.PublicListenAddr())
			fmt.Printf("[*] Controller certificate fingerprint: %s\n", fingerprint)
			<-ctx.Done()
			fmt.Println("\n[*] Shutting down...")
			ctrl.Stop()
			return
		}
		if clientCertPath == "" || clientKeyPath == "" || controllerFingerprint == "" {
			fmt.Fprintln(os.Stderr, "[!] outbound mode requires --client-cert, --client-key, and the controller's full --fp fingerprint for mutual TLS")
			os.Exit(1)
		}
		clientCert, err := certgen.LoadPEM(clientCertPath, clientKeyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Load client TLS certificate: %v\n", err)
			os.Exit(1)
		}

		cfg := tunnel.DefaultReverseConfig()
		cfg.AgentAddr = connectAddr
		cfg.LocalTarget = remote
		cfg.MaxRetries = maxRetries
		cfg.TLSCertificate = clientCert
		cfg.ControllerFingerprint = controllerFingerprint

		rt := tunnel.NewReverseTunnelWithConfig(cfg)

		fmt.Printf("[*] Reverse tunnel: connecting outbound to %s -> %s\n", connectAddr, remote)
		fmt.Printf("[*] Max retries: %d, Keepalive: %v\n", maxRetries, cfg.KeepaliveInterval)

		if err := rt.ConnectOutbound(ctx); err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "[!] Error: %v\n", err)
			os.Exit(1)
		}

		fmt.Println("\n[*] Shutting down...")
		rt.Stop()
	},
}

func init() {
	tunnelCmd.AddCommand(tunnelReverseCmd)

	tunnelReverseCmd.Flags().StringP("listen", "l", "", "Controller mode: listen address for outbound reverse tunnel")
	tunnelReverseCmd.Flags().String("expose", "", "Controller mode: local address exposing the remote target")
	tunnelReverseCmd.Flags().StringP("connect", "c", "0.0.0.0:8443", "Outbound mode: controller address to connect to")
	tunnelReverseCmd.Flags().StringP("remote", "r", "127.0.0.1:22", "Outbound mode: local target to forward streams to")
	tunnelReverseCmd.Flags().Int("max-retries", 10, "Maximum reconnection attempts")
	tunnelReverseCmd.Flags().String("cert", "", "Controller mode: PEM server certificate")
	tunnelReverseCmd.Flags().String("key", "", "Controller mode: PEM server private key")
	tunnelReverseCmd.Flags().String("client-ca", "", "Controller mode: PEM CA trusted to sign connector certificates")
	tunnelReverseCmd.Flags().String("client-fp", "", "Controller mode: full SHA-256 connector certificate fingerprint")
	tunnelReverseCmd.Flags().String("client-cert", "", "Outbound mode: PEM client certificate")
	tunnelReverseCmd.Flags().String("client-key", "", "Outbound mode: PEM client private key")
	tunnelReverseCmd.Flags().StringP("fp", "f", "", "Outbound mode: full SHA-256 controller certificate fingerprint")
}

func loadReverseClientCAs(path string) (*x509.CertPool, error) {
	caPEM, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("invalid CA certificate PEM in %q", path)
	}
	return pool, nil
}
