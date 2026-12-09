package approval

import (
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/YangXuran/keep-my-token/internal/vault"
)

func TestHMACBindingPreventsTamperingSwapAndReplay(t *testing.T) {
	dir := t.TempDir()
	fv, err := vault.NewFileVault(filepath.Join(dir, "vault.enc"), filepath.Join(dir, ".vault.key"))
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	hexKey := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if err := fv.Set(MasterKeyVaultID, []byte(hexKey)); err != nil {
		t.Fatalf("set master key: %v", err)
	}
	key, _ := hex.DecodeString(hexKey)

	store := NewStore(filepath.Join(dir, "leases.json"))
	now := time.Unix(1796800000, 0)

	// Human signs a 15m token for dev-db.
	tok, _, err := SignToken(key, "dev-db", "15m", now)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	_, code, _ := strings.Cut(tok, "-")

	// 1. AI tries to lie and stretch TTL from 15m -> 2h using the same code.
	if _, err := store.VerifyAndGrant(fv, "dev-db", "2h-"+code, now); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected TTL tampering to fail with ErrInvalidToken, got: %v", err)
	}

	// 2. AI tries to bait-and-switch target from dev-db -> prod-db.
	if _, err := store.VerifyAndGrant(fv, "prod-db", tok, now); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected target swap to fail with ErrInvalidToken, got: %v", err)
	}

	// 3. Valid grant for dev-db succeeds.
	lease, err := store.VerifyAndGrant(fv, "dev-db", tok, now)
	if err != nil {
		t.Fatalf("valid grant failed: %v", err)
	}
	if lease.Grant != "15m" || lease.RemainingUses != -1 {
		t.Fatalf("unexpected lease: %+v", lease)
	}

	// 4. Replaying the exact same token immediately must be blocked.
	if _, err := store.VerifyAndGrant(fv, "dev-db", tok, now); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected on replay, got: %v", err)
	}

	// 5. Lease is valid at +10m, expired at +16m.
	if _, err := store.CheckAndConsume(fv, "dev-db", "", now.Add(10*time.Minute)); err != nil {
		t.Fatalf("expected lease valid at +10m: %v", err)
	}
	if _, err := store.CheckAndConsume(fv, "dev-db", "", now.Add(16*time.Minute)); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("expected ErrApprovalRequired after expiry, got: %v", err)
	}
}

func TestSingleUseLeaseConsumesOnce(t *testing.T) {
	dir := t.TempDir()
	fv, err := vault.NewFileVault(filepath.Join(dir, "vault.enc"), filepath.Join(dir, ".vault.key"))
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	hexKey := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	_ = fv.Set(MasterKeyVaultID, []byte(hexKey))
	key, _ := hex.DecodeString(hexKey)

	store := NewStore(filepath.Join(dir, "leases.json"))
	now := time.Unix(1796800100, 0)

	tok, _, err := SignToken(key, "prod-ssh", "1x", now)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	// First use via inline token succeeds and consumes the 1x grant.
	if _, err := store.CheckAndConsume(fv, "prod-ssh", tok, now); err != nil {
		t.Fatalf("first 1x use failed: %v", err)
	}
	// Second use must fail because 1x is exhausted.
	if _, err := store.CheckAndConsume(fv, "prod-ssh", "", now.Add(5*time.Second)); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("expected 1x lease to be exhausted on second use, got: %v", err)
	}
}

func TestDeterministicVectorForJSParity(t *testing.T) {
	key, _ := hex.DecodeString("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	code := ComputeCode(key, 59893333, "prod-bastion", "15m")
	t.Logf("deterministic vector code=%s", code)
	if len(code) != 6 {
		t.Fatalf("expected 6-digit code, got %q", code)
	}
}
