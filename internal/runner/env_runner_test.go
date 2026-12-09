package runner

import (
	"bytes"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/YangXuran/keep-my-token/internal/catalog"
	"github.com/YangXuran/keep-my-token/internal/vault"
)

func TestEnvRunnerInjectsScrubsAndEnforcesTiers(t *testing.T) {
	dir := t.TempDir()
	store := catalog.NewStore(filepath.Join(dir, "catalog.yaml"), filepath.Join(dir, "profiles.yaml"))
	fv, err := vault.NewFileVault(filepath.Join(dir, "vault.enc"), filepath.Join(dir, ".vault.key"))
	if err != nil {
		t.Fatalf("vault: %v", err)
	}

	secret := "tok_AbCdEfGhIjKlMnOpQrStUvWx"
	if err := fv.Set("api-dev", []byte(secret)); err != nil {
		t.Fatalf("set: %v", err)
	}
	if err := store.Upsert(catalog.CredentialMeta{
		ID:      "api-dev",
		Service: "dev-api",
		Tier:    catalog.TierStandard,
		Mode:    catalog.ModeEnv,
		EnvVar:  "DEV_API_TOKEN",
	}); err != nil {
		t.Fatalf("upsert api-dev: %v", err)
	}
	if err := store.Upsert(catalog.CredentialMeta{
		ID:      "ssh-prod",
		Service: "ssh",
		Tier:    catalog.TierHigh,
		Mode:    catalog.ModeSession,
	}); err != nil {
		t.Fatalf("upsert ssh-prod: %v", err)
	}

	// 1. High-security credential must be rejected by env runner.
	if _, err := Execute(store, fv, RunOptions{
		CredentialIDs: []string{"ssh-prod"},
		Command:       []string{"echo", "hi"},
	}); err == nil {
		t.Fatalf("expected high-tier credential to be rejected in env runner")
	}

	// 2. Blocked command (`printenv`) must be rejected.
	if _, err := Execute(store, fv, RunOptions{
		CredentialIDs: []string{"api-dev"},
		Command:       []string{"printenv"},
	}); err == nil {
		t.Fatalf("expected printenv to be blocked")
	}

	// 3. Running a child command that tries to echo the env var must be redacted in stdout!
	if runtime.GOOS != "windows" {
		var stdout, stderr bytes.Buffer
		code, err := Execute(store, fv, RunOptions{
			CredentialIDs: []string{"api-dev"},
			Command:       []string{"sh", "-c", "printf 'len=%d val=%s\\n' ${#DEV_API_TOKEN} \"$DEV_API_TOKEN\""},
			Stdout:        &stdout,
			Stderr:        &stderr,
		})
		if err != nil || code != 0 {
			t.Fatalf("execute failed: code=%d err=%v stderr=%s", code, err, stderr.String())
		}
		out := stdout.String()
		if !strings.Contains(out, "len=28") {
			t.Fatalf("expected env var to be injected with length 28, got %q", out)
		}
		if strings.Contains(out, secret) {
			t.Fatalf("raw secret leaked in stdout: %q", out)
		}
		if !strings.Contains(out, "[REDACTED:api-dev]") {
			t.Fatalf("expected [REDACTED:api-dev] in stdout, got %q", out)
		}
	}
}
