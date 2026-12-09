package catalog

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var (
	ErrNotFound     = errors.New("credential not found")
	ErrAccessDenied = errors.New("access denied by profile policy")
)

// Store manages catalog.yaml and profiles.yaml.
type Store struct {
	catalogPath  string
	profilesPath string
}

// NewStore creates a Store for the given file paths.
func NewStore(catalogPath, profilesPath string) *Store {
	return &Store{
		catalogPath:  catalogPath,
		profilesPath: profilesPath,
	}
}

// LoadCatalog loads catalog.yaml, returning an empty catalog if it doesn't exist yet.
func (s *Store) LoadCatalog() (*Catalog, error) {
	data, err := os.ReadFile(s.catalogPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &Catalog{Version: 1}, nil
		}
		return nil, err
	}
	var cat Catalog
	if err := yaml.Unmarshal(data, &cat); err != nil {
		return nil, fmt.Errorf("parse catalog: %w", err)
	}
	if cat.Version == 0 {
		cat.Version = 1
	}
	return &cat, nil
}

// SaveCatalog writes catalog.yaml atomically.
func (s *Store) SaveCatalog(cat *Catalog) error {
	if cat.Version == 0 {
		cat.Version = 1
	}
	data, err := yaml.Marshal(cat)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.catalogPath, data, 0o600)
}

// Upsert inserts or updates a credential metadata entry.
func (s *Store) Upsert(meta CredentialMeta) error {
	cat, err := s.LoadCatalog()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for i := range cat.Credentials {
		if cat.Credentials[i].ID == meta.ID {
			meta.CreatedAt = cat.Credentials[i].CreatedAt
			meta.UpdatedAt = now
			cat.Credentials[i] = meta
			return s.SaveCatalog(cat)
		}
	}
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = now
	}
	meta.UpdatedAt = now
	cat.Credentials = append(cat.Credentials, meta)
	return s.SaveCatalog(cat)
}

// Get returns a credential by exact ID.
func (s *Store) Get(id string) (*CredentialMeta, error) {
	cat, err := s.LoadCatalog()
	if err != nil {
		return nil, err
	}
	for i := range cat.Credentials {
		if cat.Credentials[i].ID == id {
			c := cat.Credentials[i]
			return &c, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
}

// Delete removes a credential by ID.
func (s *Store) Delete(id string) error {
	cat, err := s.LoadCatalog()
	if err != nil {
		return err
	}
	idx := -1
	for i := range cat.Credentials {
		if cat.Credentials[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	cat.Credentials = append(cat.Credentials[:idx], cat.Credentials[idx+1:]...)
	return s.SaveCatalog(cat)
}

// Search performs case-insensitive multi-term search across ID, service, description, tags, and env var.
// If profileName is non-empty (or default profile restricts access), only accessible entries are returned.
func (s *Store) Search(query string, profileName string) ([]CredentialMeta, error) {
	cat, err := s.LoadCatalog()
	if err != nil {
		return nil, err
	}
	prof, err := s.ResolveProfile(profileName)
	if err != nil {
		return nil, err
	}
	terms := strings.Fields(strings.ToLower(strings.TrimSpace(query)))
	var results []CredentialMeta
	for _, c := range cat.Credentials {
		if !ProfileAllows(prof, &c) {
			continue
		}
		if len(terms) == 0 || matchesAllTerms(&c, terms) {
			results = append(results, c)
		}
	}
	return results, nil
}

func matchesAllTerms(c *CredentialMeta, terms []string) bool {
	haystack := strings.ToLower(strings.Join([]string{
		c.ID,
		c.Service,
		c.Description,
		string(c.Tier),
		string(c.Mode),
		c.EnvVar,
		strings.Join(c.Tags, " "),
		strings.Join(c.AllowedHosts, " "),
	}, " "))
	for _, t := range terms {
		if !strings.Contains(haystack, t) {
			return false
		}
	}
	return true
}

// DefaultProfilesConfig returns sensible built-in RBAC profiles.
func DefaultProfilesConfig() *ProfilesConfig {
	return &ProfilesConfig{
		Version:        1,
		DefaultProfile: "default",
		Profiles: []Profile{
			{
				Name:         "default",
				Description:  "Default local profile with access to standard and high credentials",
				AllowedTiers: []Tier{TierStandard, TierHigh},
			},
			{
				Name:         "standard-only",
				Description:  "Restricted agent profile: only standard-tier env credentials (blocks high-security SSH/session)",
				AllowedTiers: []Tier{TierStandard},
				DeniedTags:   []string{"prod", "production"},
			},
			{
				Name:         "readonly",
				Description:  "Read-only agent profile: only standard-tier credentials tagged readonly",
				AllowedTiers: []Tier{TierStandard},
				AllowedTags:  []string{"readonly"},
			},
			{
				Name:         "ops",
				Description:  "Operations profile: full access to standard and high-security session credentials",
				AllowAll:     true,
				AllowedTiers: []Tier{TierStandard, TierHigh},
			},
		},
	}
}

// LoadProfiles loads profiles.yaml or returns built-in defaults if absent.
func (s *Store) LoadProfiles() (*ProfilesConfig, error) {
	data, err := os.ReadFile(s.profilesPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultProfilesConfig(), nil
		}
		return nil, err
	}
	var cfg ProfilesConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse profiles: %w", err)
	}
	if cfg.Version == 0 {
		cfg.Version = 1
	}
	return &cfg, nil
}

// SaveProfiles persists profiles.yaml.
func (s *Store) SaveProfiles(cfg *ProfilesConfig) error {
	if cfg.Version == 0 {
		cfg.Version = 1
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.profilesPath, data, 0o600)
}

// ResolveProfile looks up the effective profile using explicit flag -> KMT_PROFILE env -> default_profile.
func (s *Store) ResolveProfile(explicit string) (*Profile, error) {
	cfg, err := s.LoadProfiles()
	if err != nil {
		return nil, err
	}
	name := explicit
	if name == "" {
		name = os.Getenv("KMT_PROFILE")
	}
	if name == "" {
		name = cfg.DefaultProfile
	}
	if name == "" {
		name = "default"
	}
	for i := range cfg.Profiles {
		if cfg.Profiles[i].Name == name {
			p := cfg.Profiles[i]
			return &p, nil
		}
	}
	return nil, fmt.Errorf("unknown profile %q", name)
}

// CheckAccess verifies whether profileName can access cred.
func (s *Store) CheckAccess(profileName string, cred *CredentialMeta) error {
	prof, err := s.ResolveProfile(profileName)
	if err != nil {
		return err
	}
	if !ProfileAllows(prof, cred) {
		return fmt.Errorf("%w: profile %q is not permitted to access credential %q (tier=%s)", ErrAccessDenied, prof.Name, cred.ID, cred.Tier)
	}
	return nil
}

// ProfileAllows evaluates static RBAC rules for a profile against a credential.
func ProfileAllows(p *Profile, c *CredentialMeta) bool {
	if p == nil {
		return true
	}
	if p.AllowAll {
		return true
	}
	// Explicit ID allowlist overrides tier/tag filters if matched.
	if len(p.AllowedIDs) > 0 && slices.Contains(p.AllowedIDs, c.ID) {
		return true
	}
	// Denied tags always win.
	for _, denied := range p.DeniedTags {
		for _, tag := range c.Tags {
			if strings.EqualFold(tag, denied) {
				return false
			}
		}
	}
	// Tier check.
	if len(p.AllowedTiers) > 0 && !slices.Contains(p.AllowedTiers, c.Tier) {
		return false
	}
	// Allowed tags check (if specified, credential must have at least one matching tag).
	if len(p.AllowedTags) > 0 {
		matched := false
		for _, allowed := range p.AllowedTags {
			for _, tag := range c.Tags {
				if strings.EqualFold(tag, allowed) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
