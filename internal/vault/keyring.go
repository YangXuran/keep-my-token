package vault

import (
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
)

const keyringService = "keep-my-token"

// KeyringVault stores secrets in the OS native credential store:
// macOS Keychain, Windows Credential Manager, or Linux Secret Service.
type KeyringVault struct{}

func NewKeyringVault() *KeyringVault {
	return &KeyringVault{}
}

func (k *KeyringVault) BackendName() string {
	return "os-keyring"
}

// Probe checks whether the OS keyring is reachable (e.g. fails cleanly on headless Linux).
func (k *KeyringVault) Probe() error {
	_, err := keyring.Get(keyringService, "__kpt_probe__")
	if err == nil || errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}

func (k *KeyringVault) Set(key string, value []byte) error {
	return keyring.Set(keyringService, key, string(value))
}

func (k *KeyringVault) Get(key string) ([]byte, error) {
	v, err := keyring.Get(keyringService, key)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return nil, fmt.Errorf("%w: %s", ErrSecretNotFound, key)
		}
		return nil, err
	}
	return []byte(v), nil
}

func (k *KeyringVault) Delete(key string) error {
	err := keyring.Delete(keyringService, key)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}
