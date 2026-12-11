package approval

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/YangXuran/keep-my-token/internal/vault"
	"github.com/gofrs/flock"
)

// Lease represents an active time-limited and/or use-limited approval for a credential.
type Lease struct {
	CredID        string    `json:"cred_id"`
	Grant         string    `json:"grant"`
	GrantedAt     time.Time `json:"granted_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	RemainingUses int       `json:"remaining_uses"` // -1 = unlimited until ExpiresAt
}

type leaseState struct {
	Leases   map[string]Lease `json:"leases"`
	Consumed map[string]int64 `json:"consumed"` // fingerprint -> expiry unix timestamp
}

// Store manages approval leases and replay protection in ~/.kpt/leases.json.
type Store struct {
	path string
}

func NewStore(leasesPath string) *Store {
	return &Store{path: leasesPath}
}

func (s *Store) lock() (func(), error) {
	lock := flock.New(s.path + ".lock")
	if err := lock.Lock(); err != nil {
		return nil, fmt.Errorf("lock approval leases: %w", err)
	}
	return func() { _ = lock.Close() }, nil
}

func (s *Store) load() (*leaseState, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &leaseState{
				Leases:   map[string]Lease{},
				Consumed: map[string]int64{},
			}, nil
		}
		return nil, err
	}
	var st leaseState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	if st.Leases == nil {
		st.Leases = map[string]Lease{}
	}
	if st.Consumed == nil {
		st.Consumed = map[string]int64{}
	}
	return &st, nil
}

func (s *Store) save(st *leaseState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func prune(st *leaseState, now time.Time) {
	nowUnix := now.Unix()
	for id, l := range st.Leases {
		if now.After(l.ExpiresAt) || l.RemainingUses == 0 {
			delete(st.Leases, id)
		}
	}
	for fp, exp := range st.Consumed {
		if nowUnix > exp {
			delete(st.Consumed, fp)
		}
	}
}

// LoadMasterKey retrieves and hex-decodes the approval master key from the vault.
func LoadMasterKey(v vault.Vault) ([]byte, error) {
	raw, err := v.Get(MasterKeyVaultID)
	if err != nil {
		if errors.Is(err, vault.ErrSecretNotFound) {
			return nil, ErrMasterKeyMissing
		}
		return nil, err
	}
	defer vault.ZeroBytes(raw)
	key, err := hex.DecodeString(string(raw))
	if err != nil {
		return nil, fmt.Errorf("corrupt approval master key: %w", err)
	}
	return key, nil
}

// VerifyAndGrant verifies a signed token for credID, prevents replay, and stores the lease.
func (s *Store) VerifyAndGrant(v vault.Vault, credID, tokenStr string, now time.Time) (*Lease, error) {
	key, err := LoadMasterKey(v)
	if err != nil {
		return nil, err
	}
	defer vault.ZeroBytes(key)

	step, pg, code, err := VerifyToken(key, credID, tokenStr, now)
	if err != nil {
		return nil, err
	}

	release, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer release()
	st, err := s.load()
	if err != nil {
		return nil, err
	}
	prune(st, now)

	fp := fmt.Sprintf("%d|%s|%s|%s", step, credID, pg.Raw, code)
	if _, used := st.Consumed[fp]; used {
		return nil, ErrReplayDetected
	}
	// Remember consumed token for 5 minutes (covers full ±30s skew window safely).
	st.Consumed[fp] = now.Add(5 * time.Minute).Unix()

	lease := Lease{
		CredID:        credID,
		Grant:         pg.Raw,
		GrantedAt:     now.UTC(),
		ExpiresAt:     now.UTC().Add(pg.Duration),
		RemainingUses: pg.Uses,
	}
	st.Leases[credID] = lease
	if err := s.save(st); err != nil {
		return nil, err
	}
	return &lease, nil
}

// CheckAndConsume checks whether credID currently has a valid lease (or validates an inline token).
// If the lease is count-based (e.g. 1x), one use is consumed atomically.
func (s *Store) CheckAndConsume(v vault.Vault, credID, inlineToken string, now time.Time) (*Lease, error) {
	if inlineToken != "" {
		if _, err := s.VerifyAndGrant(v, credID, inlineToken, now); err != nil {
			return nil, err
		}
	}

	release, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer release()
	st, err := s.load()
	if err != nil {
		return nil, err
	}
	prune(st, now)

	l, ok := st.Leases[credID]
	if !ok {
		return nil, fmt.Errorf("%w: credential %q requires human approval.\nAsk the human for a signed approval token for cred_id=%q (e.g. 15m-XXXXXX or 1x-XXXXXX), then retry with `--approval <token>` or run `kpt approval grant --id %s --token <token>`",
			ErrApprovalRequired, credID, credID, credID)
	}

	if l.RemainingUses > 0 {
		l.RemainingUses--
		if l.RemainingUses == 0 {
			delete(st.Leases, credID)
		} else {
			st.Leases[credID] = l
		}
		if err := s.save(st); err != nil {
			return nil, err
		}
	}
	return &l, nil
}

// ListActive returns all non-expired active leases.
func (s *Store) ListActive(now time.Time) ([]Lease, error) {
	release, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer release()
	st, err := s.load()
	if err != nil {
		return nil, err
	}
	prune(st, now)
	_ = s.save(st)

	res := make([]Lease, 0, len(st.Leases))
	for _, l := range st.Leases {
		res = append(res, l)
	}
	return res, nil
}

// Revoke removes one lease or all leases.
func (s *Store) Revoke(credID string, all bool) error {
	release, err := s.lock()
	if err != nil {
		return err
	}
	defer release()
	st, err := s.load()
	if err != nil {
		return err
	}
	if all {
		st.Leases = map[string]Lease{}
	} else {
		delete(st.Leases, credID)
	}
	return s.save(st)
}
