package config

import (
	"os"
	"path/filepath"
)

// Paths holds all filesystem locations used by keep-my-token.
type Paths struct {
	HomeDir      string
	CatalogFile  string
	ProfilesFile string
	VaultFile    string
	VaultKeyFile string
	AgentFile    string
	QuirksDir    string
	SessionsDir  string
	LeasesFile   string
}

// Resolve returns the resolved Paths, respecting KMT_HOME if set.
func Resolve() (*Paths, error) {
	home := os.Getenv("KMT_HOME")
	if home == "" {
		userHome, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		home = filepath.Join(userHome, ".kmt")
	}
	absHome, err := filepath.Abs(home)
	if err != nil {
		return nil, err
	}
	return &Paths{
		HomeDir:      absHome,
		CatalogFile:  filepath.Join(absHome, "catalog.yaml"),
		ProfilesFile: filepath.Join(absHome, "profiles.yaml"),
		VaultFile:    filepath.Join(absHome, "vault.enc"),
		VaultKeyFile: filepath.Join(absHome, ".vault.key"),
		AgentFile:    filepath.Join(absHome, ".agent.json"),
		QuirksDir:    filepath.Join(absHome, "quirks"),
		SessionsDir:  filepath.Join(absHome, "sessions"),
		LeasesFile:   filepath.Join(absHome, "leases.json"),
	}, nil
}

// EnsureDirs creates all required directories with restricted permissions (0700).
func (p *Paths) EnsureDirs() error {
	for _, dir := range []string{p.HomeDir, p.QuirksDir, p.SessionsDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}
