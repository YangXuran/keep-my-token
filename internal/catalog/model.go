package catalog

import "time"

// Tier represents the security tier of a credential.
type Tier string

const (
	TierStandard Tier = "standard" // Env injection + output scrubbing
	TierHigh     Tier = "high"     // Pre-authenticated shared session (tmux / PTY), never exported to env
)

// Mode represents how the credential is consumed by agents.
type Mode string

const (
	ModeEnv     Mode = "env"
	ModeSession Mode = "session"
)

// CredentialMeta stores non-sensitive metadata for agent discovery and policy enforcement.
// Raw secret values are NEVER stored here.
type CredentialMeta struct {
	ID             string    `yaml:"id" json:"id"`
	Service        string    `yaml:"service" json:"service"`
	Description    string    `yaml:"description,omitempty" json:"description,omitempty"`
	Tags           []string  `yaml:"tags,omitempty" json:"tags,omitempty"`
	Tier           Tier      `yaml:"tier" json:"tier"`
	Mode           Mode      `yaml:"mode" json:"mode"`
	EnvVar         string    `yaml:"env_var,omitempty" json:"env_var,omitempty"`                   // Used in env mode (e.g. GITHUB_TOKEN)
	SecretKeys     []string  `yaml:"secret_keys,omitempty" json:"secret_keys,omitempty"`           // Extra secret slot names (e.g. sudo_pass, passphrase)
	QuirkID        string    `yaml:"quirk_id,omitempty" json:"quirk_id,omitempty"`                 // Linked quirk YAML/MD name (defaults to ID)
	AllowedBins    []string  `yaml:"allowed_bins,omitempty" json:"allowed_bins,omitempty"`         // Optional allowlist of executables for env mode
	AllowedHosts    []string  `yaml:"allowed_hosts,omitempty" json:"allowed_hosts,omitempty"`       // Informational/policy host list
	RequireApproval bool      `yaml:"require_approval,omitempty" json:"require_approval,omitempty"` // Requires HMAC-signed human approval lease
	CreatedAt       time.Time `yaml:"created_at" json:"created_at"`
	UpdatedAt      time.Time `yaml:"updated_at" json:"updated_at"`
}

// EffectiveQuirkID returns the quirk identifier associated with this credential.
func (c *CredentialMeta) EffectiveQuirkID() string {
	if c.QuirkID != "" {
		return c.QuirkID
	}
	return c.ID
}

// Catalog is the root YAML document stored in ~/.kpt/catalog.yaml.
type Catalog struct {
	Version     int              `yaml:"version"`
	Credentials []CredentialMeta `yaml:"credentials"`
}

// Profile defines an agent access policy (static RBAC without requiring interactive approval).
type Profile struct {
	Name         string   `yaml:"name" json:"name"`
	Description  string   `yaml:"description,omitempty" json:"description,omitempty"`
	AllowedTiers []Tier   `yaml:"allowed_tiers,omitempty" json:"allowed_tiers,omitempty"` // Empty means none unless AllowAll
	AllowedTags  []string `yaml:"allowed_tags,omitempty" json:"allowed_tags,omitempty"`   // Empty means any tag allowed
	DeniedTags   []string `yaml:"denied_tags,omitempty" json:"denied_tags,omitempty"`
	AllowedIDs   []string `yaml:"allowed_ids,omitempty" json:"allowed_ids,omitempty"`
	AllowAll     bool     `yaml:"allow_all,omitempty" json:"allow_all,omitempty"`
}

// ProfilesConfig is stored in ~/.kpt/profiles.yaml.
type ProfilesConfig struct {
	Version        int       `yaml:"version"`
	DefaultProfile string    `yaml:"default_profile"`
	Profiles       []Profile `yaml:"profiles"`
}
