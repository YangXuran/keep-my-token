package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32
	saltLen      = 16
)

type encryptedEnvelope struct {
	Version    int    `json:"version"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// FileVault stores secrets encrypted with AES-256-GCM in a local file.
// It is used on headless Linux servers, containers, or when KMT_VAULT_BACKEND=file.
type FileVault struct {
	mu        sync.Mutex
	vaultPath string
	keyPath   string
}

// NewFileVault creates a FileVault backed by vaultPath and keyPath.
func NewFileVault(vaultPath, keyPath string) (*FileVault, error) {
	return &FileVault{
		vaultPath: vaultPath,
		keyPath:   keyPath,
	}, nil
}

func (f *FileVault) BackendName() string {
	return "file(aes-256-gcm)"
}

func (f *FileVault) masterMaterial() ([]byte, error) {
	if envKey := os.Getenv("KMT_MASTER_KEY"); envKey != "" {
		return []byte(envKey), nil
	}
	data, err := os.ReadFile(f.keyPath)
	if err == nil && len(data) > 0 {
		return data, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// Generate a random 32-byte machine key stored with 0600 permissions.
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	encoded := []byte(base64.StdEncoding.EncodeToString(raw))
	if err := os.WriteFile(f.keyPath, encoded, 0o600); err != nil {
		return nil, fmt.Errorf("create vault keyfile: %w", err)
	}
	return encoded, nil
}

func (f *FileVault) loadMap() (map[string]string, error) {
	raw, err := os.ReadFile(f.vaultPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	var env encryptedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("corrupt vault file: %w", err)
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, err
	}
	material, err := f.masterMaterial()
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(material)

	key := argon2.IDKey(material, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer ZeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt vault (check KMT_MASTER_KEY or keyfile): %w", err)
	}
	defer ZeroBytes(pt)

	secrets := map[string]string{}
	if err := json.Unmarshal(pt, &secrets); err != nil {
		return nil, err
	}
	return secrets, nil
}

func (f *FileVault) saveMap(secrets map[string]string) error {
	pt, err := json.Marshal(secrets)
	if err != nil {
		return err
	}
	defer ZeroBytes(pt)

	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	material, err := f.masterMaterial()
	if err != nil {
		return err
	}
	defer ZeroBytes(material)

	key := argon2.IDKey(material, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer ZeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := gcm.Seal(nil, nonce, pt, nil)

	env := encryptedEnvelope{
		Version:    1,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	tmp := f.vaultPath + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.vaultPath)
}

func (f *FileVault) Set(key string, value []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.loadMap()
	if err != nil {
		return err
	}
	m[key] = string(value)
	return f.saveMap(m)
}

func (f *FileVault) Get(key string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.loadMap()
	if err != nil {
		return nil, err
	}
	val, ok := m[key]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrSecretNotFound, key)
	}
	return []byte(val), nil
}

func (f *FileVault) Delete(key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.loadMap()
	if err != nil {
		return err
	}
	delete(m, key)
	return f.saveMap(m)
}
