package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/YangXuran/keep-my-token/internal/vault"
	"github.com/gofrs/flock"
)

// Serialize catalog and secret changes across CLI processes. The native keyring
// shares its service namespace even when processes use different KPT_HOME values.
func (a *appContext) lockCredentials(ctx context.Context, v vault.Vault) (func(), error) {
	paths := []string{filepath.Join(a.paths.HomeDir, ".credentials.lock")}
	if _, keyring := v.(*vault.KeyringVault); keyring {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		paths = append(paths, filepath.Join(home, ".kpt-keyring.lock"))
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var held []*flock.Flock
	release := func() {
		for i := len(held) - 1; i >= 0; i-- {
			_ = held[i].Close()
		}
	}
	for _, path := range paths {
		lock := flock.New(path)
		if _, err := lock.TryLockContext(ctx, 100*time.Millisecond); err != nil {
			_ = lock.Close()
			release()
			return nil, fmt.Errorf("lock credential store: %w", err)
		}
		held = append(held, lock)
	}
	return release, nil
}
