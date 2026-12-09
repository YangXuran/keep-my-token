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
// Controlled by KPT_VAULT_BACKEND: "auto" (default), "keyring", or "file".
func Open(paths *config.Paths) (Vault, error) {
	if err := paths.EnsureDirs(); err != nil {
		return nil, err
	}
	mode := os.Getenv("KPT_VAULT_BACKEND")
	if mode == "" {
		mode = "auto"
	}
	switch mode {
	case "file":
		return openFileOrAgent(paths)
	case "keyring":
		kv := NewKeyringVault()
		if err := kv.Probe(); err != nil {
			return nil, fmt.Errorf("keyring backend unavailable: %w", err)
		}
		return kv, nil
	case "auto":
		// If user explicitly unlocked an in-memory file vault, prefer it.
		if rec, err := LoadAgentRecord(paths.AgentFile); err == nil && PingAgent(rec) {
			return NewAgentClientVault(rec), nil
		}
		kv := NewKeyringVault()
		if err := kv.Probe(); err == nil {
			return kv, nil
		}
		// Seamless fallback for headless Linux, containers, or CI environments.
		return openFileOrAgent(paths)
	default:
		return nil, fmt.Errorf("unknown KPT_VAULT_BACKEND %q (expected auto, keyring, or file)", mode)
	}
}

func openFileOrAgent(paths *config.Paths) (Vault, error) {
	if os.Getenv("KPT_MASTER_KEY") != "" {
		return NewFileVault(paths.VaultFile, paths.VaultKeyFile)
	}
	if rec, err := LoadAgentRecord(paths.AgentFile); err == nil && PingAgent(rec) {
		return NewAgentClientVault(rec), nil
	}
	return NewFileVault(paths.VaultFile, paths.VaultKeyFile)
}

// ZeroBytes overwrites a byte slice in place to minimize secret lifetime in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
