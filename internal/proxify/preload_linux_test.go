//go:build linux

package proxify

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/loudmumble/burrow/internal/proxy"
)

func TestPreloadSOCKS5_BannerAndNonBlocking(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not available; skipping preload integration test")
	}

	tmpDir := t.TempDir()
	soPath := filepath.Join(tmpDir, "preload.so")
	srcPath := filepath.Join("..", "..", "contrib", "preload.c")

	// Compile preload.c with strict warnings as errors.
	gccCmd := exec.Command("gcc",
		"-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
		"-fstack-protector-strong", "-D_FORTIFY_SOURCE=2",
		"-shared", "-fPIC", "-Wl,-z,relro,-z,now",
		"-o", soPath, srcPath, "-ldl",
	)
	if out, err := gccCmd.CombinedOutput(); err != nil {
		t.Fatalf("compile preload.c: %v\n%s", err, string(out))
	}

	// Compile a small C client that connects with O_NONBLOCK, checks O_NONBLOCK
	// preservation, and reads a server-first banner.
	clientSrc := filepath.Join(tmpDir, "client.c")
	clientBin := filepath.Join(tmpDir, "client")
	const clientCode = `
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) { perror("socket"); return 3; }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((unsigned short)atoi(argv[2]));
    inet_pton(AF_INET, argv[1], &dst.sin_addr);

    int rc = connect(fd, (struct sockaddr *)&dst, sizeof(dst));
    if (rc < 0 && errno != EINPROGRESS) { perror("connect"); return 4; }

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || !(fl & O_NONBLOCK)) {
        fprintf(stderr, "O_NONBLOCK was lost after connect (flags=0x%x)\n", fl);
        return 5;
    }

    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    if (poll(&pfd, 1, 3000) <= 0) { fprintf(stderr, "poll timeout\n"); return 6; }

    char buf[128];
    ssize_t n = recv(fd, buf, sizeof(buf) - 1, 0);
    if (n <= 0) { perror("recv"); return 7; }
    buf[n] = '\0';
    printf("%s", buf);
    close(fd);
    return 0;
}
`
	if err := os.WriteFile(clientSrc, []byte(clientCode), 0644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-o", clientBin, clientSrc).CombinedOutput(); err != nil {
		t.Fatalf("compile test client: %v\n%s", err, string(out))
	}

	// Start server-first banner TCP server (simulates SSH/SMTP).
	const wantBanner = "220 BANNER-INTACT\r\n"
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte(wantBanner))
			}(c)
		}
	}()
	targetHost, targetPort, _ := net.SplitHostPort(ln.Addr().String())

	// Start local SOCKS5 proxy.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s5 := proxy.NewSOCKS5("127.0.0.1", 0, "", "")
	go s5.StartWithContext(ctx)

	var s5Addr string
	for i := 0; i < 50; i++ {
		if s5Addr = s5.Addr(); s5Addr != "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s5Addr == "" {
		t.Fatal("SOCKS5 proxy did not start")
	}

	// 1. With BURROW_PROXY_LOOPBACK=1, traffic must go through SOCKS5 and
	// preserve both O_NONBLOCK and the full server-first banner.
	runCmd := exec.Command(clientBin, targetHost, targetPort)
	runCmd.Env = append(os.Environ(),
		"LD_PRELOAD="+soPath,
		"BURROW_SOCKS5="+s5Addr,
		"BURROW_PROXY_LOOPBACK=1",
	)
	out, err := runCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("preloaded client failed: %v\noutput: %s", err, string(out))
	}
	if string(out) != wantBanner {
		t.Fatalf("banner = %q, want %q", string(out), wantBanner)
	}
	_, totalConns, _, _ := s5.Stats()
	if totalConns < 1 {
		t.Fatalf("expected SOCKS5 proxy to handle >=1 connection, got %d", totalConns)
	}

	// 2. Without BURROW_PROXY_LOOPBACK, 127.0.0.1 must bypass the proxy.
	beforeConns := totalConns
	bypassCmd := exec.Command(clientBin, targetHost, targetPort)
	bypassCmd.Env = append(os.Environ(),
		"LD_PRELOAD="+soPath,
		"BURROW_SOCKS5="+s5Addr,
	)
	out2, err := bypassCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("loopback bypass client failed: %v\noutput: %s", err, string(out2))
	}
	if !strings.Contains(string(out2), wantBanner) {
		t.Fatalf("bypass banner = %q, want %q", string(out2), wantBanner)
	}
	_, afterConns, _, _ := s5.Stats()
	if afterConns != beforeConns {
		t.Fatalf("loopback should have bypassed SOCKS5: conns before=%d after=%d", beforeConns, afterConns)
	}
	fmt.Printf("")
}
