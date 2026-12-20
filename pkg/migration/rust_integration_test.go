//go:build rust_integration

package migration

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoClientAgainstRealRustMigrator(t *testing.T) {
	bin := strings.TrimSpace(os.Getenv("ARK_MIGRATOR_BIN"))
	if bin == "" {
		bin = filepath.Clean(filepath.Join("..", "..", "..", "ark-migrator", "target", "debug", "ark-migrator"))
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("ark-migrator binary not found at %s: %v", bin, err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	dir := t.TempDir()
	tok := "integration-bearer-token"
	cmd := exec.Command(
		bin,
		"serve",
		"--listen", addr,
		"--checkpoint-dir", filepath.Join(dir, "ckpts"),
		"--scratch-dir", filepath.Join(dir, "scratch"),
	)
	cmd.Env = append(os.Environ(), "MIGRATOR_AUTH_TOKEN="+tok)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start ark-migrator: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	baseURL := fmt.Sprintf("http://%s", addr)
	healthy := false
	for range 50 {
		resp, gErr := http.Get(baseURL + "/healthz")
		if gErr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				healthy = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !healthy {
		t.Fatalf("ark-migrator did not become healthy at %s", baseURL)
	}

	ctx := context.Background()
	client := NewClient()

	if _, err := client.Discover(ctx, baseURL, tok, WireDiscoverRequest{
		Provider:        "vmware",
		EndpointURL:     "https://192.0.2.10:8006",
		TokenID:         "id",
		TokenSecret:     "sec",
		AllowPrivateLAN: true,
	}); !errors.Is(err, ErrMigratorBadReq) {
		t.Fatalf("expected 400 for vmware discover, got %v", err)
	}

	if _, err := client.Discover(ctx, baseURL, tok, WireDiscoverRequest{
		Provider:        "proxmox",
		EndpointURL:     "https://169.254.169.254:8006",
		TokenID:         "id",
		TokenSecret:     "sec",
		AllowPrivateLAN: true,
	}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected SSRF 403 from real Rust discover, got %v", err)
	}

	created, err := client.CreateMigration(ctx, baseURL, tok, WireCreateMigrationRequest{
		ID:       "mig-go-rust",
		Name:     "wire-vm",
		TenantID: "prod",
		Provider: "nbd",
		Disks: []WireDiskSpec{{
			DiskID:    "disk-0",
			SourceURI: "nbd://192.0.2.10:10809/disk0",
		}},
	})
	if err != nil {
		t.Fatalf("CreateMigration against real Rust router failed: %v", err)
	}
	if created.ID != "mig-go-rust" || created.Provider != "nbd" || len(created.Disks) != 1 {
		t.Fatalf("unexpected created wire job: %+v", created)
	}

	fetched, err := client.GetMigration(ctx, baseURL, tok, created.ID)
	if err != nil || fetched.ID != created.ID {
		t.Fatalf("GetMigration failed: job=%+v err=%v", fetched, err)
	}

	rb, err := client.Rollback(ctx, baseURL, tok, created.ID, WireRollbackRequest{})
	if err != nil || rb.State != "rolled_back" {
		t.Fatalf("Rollback failed: job=%+v err=%v", rb, err)
	}
}
