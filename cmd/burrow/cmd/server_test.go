package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenServerLogFileCreatesPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.log")
	f, err := openServerLogFile(path)
	if err != nil {
		t.Fatalf("openServerLogFile: %v", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		t.Fatalf("stat log file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("log permissions = %04o, want 0600", got)
	}
}

func TestOpenServerLogFileRejectsUnsafeExistingMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.log")
	if err := os.WriteFile(path, []byte("existing\n"), 0600); err != nil {
		t.Fatalf("write existing log: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatalf("chmod existing log: %v", err)
	}

	f, err := openServerLogFile(path)
	if f != nil {
		f.Close()
	}
	if err == nil {
		t.Fatal("expected group-readable log file to be rejected")
	}
}

func TestOpenServerLogFilePreservesPrivateAppend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.log")
	if err := os.WriteFile(path, []byte("before\n"), 0600); err != nil {
		t.Fatalf("write existing log: %v", err)
	}

	f, err := openServerLogFile(path)
	if err != nil {
		t.Fatalf("openServerLogFile: %v", err)
	}
	if _, err := f.WriteString("after\n"); err != nil {
		f.Close()
		t.Fatalf("append log: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close log: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if got, want := string(data), "before\nafter\n"; got != want {
		t.Fatalf("log contents = %q, want %q", got, want)
	}
}

func TestManagementStartupInfoOmitsCredentials(t *testing.T) {
	tests := []struct {
		name        string
		enableAPI   bool
		enableWebUI bool
	}{
		{name: "webui and api", enableAPI: true, enableWebUI: true},
		{name: "api only", enableAPI: true},
		{name: "webui only", enableWebUI: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer
			logManagementStartupInfo(&output, "https", "127.0.0.1:9099", tt.enableAPI, tt.enableWebUI)
			got := output.String()
			for _, forbidden := range []string{"?token=", "API Token:"} {
				if strings.Contains(got, forbidden) {
					t.Fatalf("startup log contains credential form %q: %q", forbidden, got)
				}
			}
			if !strings.Contains(got, "https://127.0.0.1:9099/") {
				t.Fatalf("startup log omitted management address: %q", got)
			}
		})
	}
}

func TestGeneratedTokenDisplayRejectsPersistentOutput(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "output-*.log")
	if err != nil {
		t.Fatalf("create output file: %v", err)
	}
	defer f.Close()

	if canDisplayGeneratedAPIToken(f, false) {
		t.Fatal("regular files must not receive generated API tokens")
	}
	if canDisplayGeneratedAPIToken(os.Stdout, true) {
		t.Fatal("daemon children must not display generated API tokens")
	}
}
