package approval

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	MasterKeyVaultID = "__kpt_approval_master_key__"
	StepSeconds      = 30
	ClockSkewSteps   = 1 // Allow -30s, 0, +30s window tolerance
	CountLeaseMaxTTL = 2 * time.Hour
)

var (
	ErrApprovalRequired = errors.New("APPROVAL_REQUIRED")
	ErrInvalidToken     = errors.New("invalid approval token")
	ErrReplayDetected   = errors.New("approval token already used (replay blocked)")
	ErrMasterKeyMissing = errors.New("approval master key not initialized (run `kpt approval init` first)")
)

// ParsedGrant represents a validated lease grant specification (either duration or use-count).
type ParsedGrant struct {
	Raw      string        // Canonical normalized string, e.g. "15m" or "1x"
	Duration time.Duration // Positive for time-based grants; CountLeaseMaxTTL for count-based grants
	Uses     int           // -1 for unlimited (time-based), >0 for count-based (e.g. 1x)
}

// ParseGrant validates and normalizes a grant spec like "15m", "1h", or "1x".
func ParseGrant(raw string) (*ParsedGrant, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return nil, errors.New("grant cannot be empty (e.g. 15m, 1h, 1x)")
	}
	if strings.HasSuffix(s, "x") {
		nStr := strings.TrimSuffix(s, "x")
		n, err := strconv.Atoi(nStr)
		if err != nil || n <= 0 || n > 1000 {
			return nil, fmt.Errorf("invalid count grant %q (expected 1x..1000x)", raw)
		}
		return &ParsedGrant{
			Raw:      fmt.Sprintf("%dx", n),
			Duration: CountLeaseMaxTTL,
			Uses:     n,
		}, nil
	}
	dur, err := time.ParseDuration(s)
	if err != nil || dur <= 0 {
		return nil, fmt.Errorf("invalid duration grant %q (expected e.g. 15m, 30m, 1h, or 1x)", raw)
	}
	return &ParsedGrant{
		Raw:      s,
		Duration: dur,
		Uses:     -1,
	}, nil
}

// GenerateMasterKeyHex creates a new 32-byte cryptographically random key encoded as hex.
func GenerateMasterKeyHex() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ComputeCode computes the 6-digit HMAC-SHA256 code bound to (timeStep, credID, grant).
// Canonical message format: "<timeStep>|<credID>|<grant>"
// This exact formula is mirrored in web/signer.html via Web Crypto API.
func ComputeCode(key []byte, timeStep int64, credID, grant string) string {
	msg := fmt.Sprintf("%d|%s|%s", timeStep, credID, grant)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(msg))
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", binCode%1_000_000)
}

// SignToken creates a formatted approval token "<grant>-<code>" for now.
func SignToken(key []byte, credID, grant string, now time.Time) (token string, remaining time.Duration, err error) {
	pg, err := ParseGrant(grant)
	if err != nil {
		return "", 0, err
	}
	sec := now.Unix()
	step := sec / StepSeconds
	code := ComputeCode(key, step, credID, pg.Raw)
	remSec := StepSeconds - (sec % StepSeconds)
	return fmt.Sprintf("%s-%s", pg.Raw, code), time.Duration(remSec) * time.Second, nil
}

// ParseTokenString parses "<grant>-<code>" or "<cred_id>:<grant>-<code>".
func ParseTokenString(tokenStr string, expectedCredID string) (grant *ParsedGrant, code string, err error) {
	s := strings.TrimSpace(tokenStr)
	if s == "" {
		return nil, "", ErrInvalidToken
	}
	// Support optional "cred_id:grant-code" prefix.
	if prefix, rest, hasColon := strings.Cut(s, ":"); hasColon {
		if strings.TrimSpace(prefix) != expectedCredID {
			return nil, "", fmt.Errorf("%w: token is scoped to %q, not %q", ErrInvalidToken, prefix, expectedCredID)
		}
		s = strings.TrimSpace(rest)
	}
	grantRaw, codePart, ok := strings.Cut(s, "-")
	if !ok {
		return nil, "", fmt.Errorf("%w: expected format <grant>-<6digits> (e.g. 15m-482913 or 1x-482913)", ErrInvalidToken)
	}
	pg, err := ParseGrant(grantRaw)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	codePart = strings.TrimSpace(codePart)
	if len(codePart) != 6 {
		return nil, "", fmt.Errorf("%w: code must be 6 digits", ErrInvalidToken)
	}
	for _, ch := range codePart {
		if ch < '0' || ch > '9' {
			return nil, "", fmt.Errorf("%w: code must be numeric", ErrInvalidToken)
		}
	}
	return pg, codePart, nil
}

// VerifyToken checks whether tokenStr is a valid HMAC-bound token for expectedCredID at time now.
// Returns the matched timeStep and ParsedGrant on success.
func VerifyToken(key []byte, expectedCredID, tokenStr string, now time.Time) (matchedStep int64, grant *ParsedGrant, code string, err error) {
	pg, codePart, err := ParseTokenString(tokenStr, expectedCredID)
	if err != nil {
		return 0, nil, "", err
	}
	nowStep := now.Unix() / StepSeconds
	for delta := int64(-ClockSkewSteps); delta <= ClockSkewSteps; delta++ {
		step := nowStep + delta
		expected := ComputeCode(key, step, expectedCredID, pg.Raw)
		if hmac.Equal([]byte(expected), []byte(codePart)) {
			return step, pg, codePart, nil
		}
	}
	return 0, nil, "", fmt.Errorf("%w: signature mismatch or expired (check credential ID, grant, and clock)", ErrInvalidToken)
}
