package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileVaultRefusesDiskKeyfileByDefaultAndEncryptsInMemory(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.enc")
	keyPath := filepath.Join(dir, ".vault.key")

	// 1. Without KMT_MASTER_KEY or memory unlock, FileVault must return ErrVaultLocked
	// and NEVER create a plaintext .vault.key on disk.
	lockedVault, err := NewFileVault(vaultPath, keyPath)
	if err != nil {
		t.Fatalf("new file vault: %v", err)
	}
	if err := lockedVault.Set("test-key", []byte("val")); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("expected ErrVaultLocked when no master key is active, got: %v", err)
	}
	if _, err := os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected NO .vault.key created on disk, but stat returned: %v", err)
	}

	// 2. With in-memory key, encryption/decryption works and disk contains zero plaintext secret or keyfile.
	fv := NewFileVaultWithKey(vaultPath, []byte("my-strong-memory-only-passphrase"))

	secret := "sk-live-VerySensitiveSecretValue12345"
	if err := fv.Set("openai-prod", []byte(secret)); err != nil {
		t.Fatalf("set: %v", err)
	}

	rawDisk, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("read vault file: %v", err)
	}
	if strings.Contains(string(rawDisk), secret) {
		t.Fatalf("vault.enc leaked plaintext secret on disk!")
	}
	if _, err := os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected NO .vault.key created on disk!")
	}

	got, err := fv.Get("openai-prod")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if string(got) != secret {
		t.Fatalf("got %q, want %q", string(got), secret)
	}

	// 3. Wrong master passphrase must fail decryption cleanly.
	wrong := NewFileVaultWithKey(vaultPath, []byte("wrong-passphrase"))
	if _, err := wrong.Get("openai-prod"); err == nil {
		t.Fatalf("expected decryption with wrong passphrase to fail")
	}
}
