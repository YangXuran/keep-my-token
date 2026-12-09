package vault

import (
	"errors"
	"fmt"
	"os"

	"github.com/YangXuran/keep-my-token/internal/config"
)

var ErrSecretNotFound = errors.New("secret not found")

// Vault stores and retrieves raw secret values indexed by credential ID (and optional slot key).
type Vault interface {
	Set(key string, value []byte) error
	Get(key string) ([]byte, error)
	Delete(key string) error
	BackendName() string
}

// SecretKey composes the vault storage key for a credential ID and optional slot name.
func SecretKey(credID, slot string) string {
	if slot == "" || slot == "default" {
		return credID
	}
	return credID + "::" + slot
}

// Open selects and initializes the best available Vault backend.
// Controlled by KMT_VAULT_BACKEND: "auto" (default), "keyring", or "file".
func Open(paths *config.Paths) (Vault, error) {
	if err := paths.EnsureDirs(); err != nil {
		return nil, err
	}
	mode := os.Getenv("KMT_VAULT_BACKEND")
	if mode == "" {
		mode = "auto"
	}
	switch mode {
	case "file":
		return NewFileVault(paths.VaultFile, paths.VaultKeyFile)
	case "keyring":
		kv := NewKeyringVault()
		if err := kv.Probe(); err != nil {
			return nil, fmt.Errorf("keyring backend unavailable: %w", err)
		}
		return kv, nil
	case "auto":
		kv := NewKeyringVault()
		if err := kv.Probe(); err == nil {
			return kv, nil
		}
		// Seamless fallback for headless Linux, containers, or CI environments.
		return NewFileVault(paths.VaultFile, paths.VaultKeyFile)
	default:
		return nil, fmt.Errorf("unknown KMT_VAULT_BACKEND %q (expected auto, keyring, or file)", mode)
	}
}

// ZeroBytes overwrites a byte slice in place to minimize secret lifetime in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
