package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileVaultEncryptsAtRest(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.enc")
	keyPath := filepath.Join(dir, ".vault.key")

	fv, err := NewFileVault(vaultPath, keyPath)
	if err != nil {
		t.Fatalf("new file vault: %v", err)
	}

	secret := "sk-live-VerySensitiveSecretValue12345"
	if err := fv.Set("openai-prod", []byte(secret)); err != nil {
		t.Fatalf("set: %v", err)
	}

	// Verify ciphertext on disk does not contain plaintext secret.
	rawDisk, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read vault file: %v", err)
	}
	if strings.Contains(string(rawDisk), secret) {
		t.Fatalf("vault.enc leaked plaintext secret on disk!")
	}

	got, err := fv.Get("openai-prod")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if string(got) != secret {
		t.Fatalf("got %q, want %q", string(got), secret)
	}
}
