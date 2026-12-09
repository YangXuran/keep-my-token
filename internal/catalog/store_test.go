package catalog

import (
	"path/filepath"
	"testing"
)

func TestCatalogSearchAndProfileRBAC(t *testing.T) {
	dir := t.TempDir()
	store := NewStore(filepath.Join(dir, "catalog.yaml"), filepath.Join(dir, "profiles.yaml"))

	creds := []CredentialMeta{
		{ID: "gh-read", Service: "github", Tier: TierStandard, Mode: ModeEnv, EnvVar: "GITHUB_TOKEN", Tags: []string{"git", "readonly"}, Description: "Read GitHub repos"},
		{ID: "stripe-prod", Service: "stripe", Tier: TierStandard, Mode: ModeEnv, EnvVar: "STRIPE_KEY", Tags: []string{"prod", "billing"}, Description: "Production Stripe"},
		{ID: "prod-ssh", Service: "ssh", Tier: TierHigh, Mode: ModeSession, Tags: []string{"prod", "ssh"}, Description: "Prod bastion SSH"},
	}
	for _, c := range creds {
		if err := store.Upsert(c); err != nil {
			t.Fatalf("upsert %s: %v", c.ID, err)
		}
	}

	// readonly profile should only see gh-read.
	res, err := store.Search("", "readonly")
	if err != nil {
		t.Fatalf("search readonly: %v", err)
	}
	if len(res) != 1 || res[0].ID != "gh-read" {
		t.Fatalf("expected only gh-read for readonly profile, got %+v", res)
	}

	// standard-only denies prod tag and high tier.
	res, err = store.Search("", "standard-only")
	if err != nil {
		t.Fatalf("search standard-only: %v", err)
	}
	if len(res) != 1 || res[0].ID != "gh-read" {
		t.Fatalf("expected only gh-read for standard-only profile, got %+v", res)
	}

	// ops profile sees all 3, and fuzzy search narrows down.
	res, err = store.Search("bastion ssh", "ops")
	if err != nil {
		t.Fatalf("search ops: %v", err)
	}
	if len(res) != 1 || res[0].ID != "prod-ssh" {
		t.Fatalf("expected prod-ssh, got %+v", res)
	}
}
