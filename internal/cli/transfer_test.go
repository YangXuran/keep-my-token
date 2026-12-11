package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/YangXuran/keep-my-token/internal/approval"
	"github.com/YangXuran/keep-my-token/internal/catalog"
	"github.com/YangXuran/keep-my-token/internal/vault"
	"github.com/spf13/cobra"
)

func TestCredentialArchiveCLI(t *testing.T) {
	t.Setenv("KPT_VAULT_BACKEND", "file")
	t.Setenv("KPT_PROFILE", "")
	t.Setenv("KPT_HOME", t.TempDir())
	t.Setenv("KPT_MASTER_KEY", "source-vault-passphrase")
	source, v := transferTestApp(t)
	meta := catalog.CredentialMeta{
		ID: "ssh-test", Tier: catalog.TierHigh, Mode: catalog.ModeSession,
		QuirkID: "test-host", SecretKeys: []string{"passphrase"},
	}
	if err := source.store.Upsert(meta); err != nil {
		t.Fatal(err)
	}
	secrets := map[string][]byte{
		"ssh-test":             []byte("disposable-private-key\nwith-newline\n"),
		"ssh-test::passphrase": []byte("disposable-ssh-passphrase"),
	}
	for key, value := range secrets {
		if err := v.Set(key, value); err != nil {
			t.Fatal(err)
		}
	}
	recipe := []byte("host: test.invalid\nuser: example\n")
	if err := os.WriteFile(source.quirks.RecipePath("test-host"), recipe, 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "credentials.kpt")
	const pass = "different-archive-passphrase"
	profile := "standard-only"
	if err := runTransferTestCmd(newExportCmd(&profile), archive, pass); !errors.Is(err, catalog.ErrAccessDenied) {
		t.Fatalf("restricted export: %v", err)
	}
	profile = "default"
	meta.RequireApproval = true
	if err := source.store.Upsert(meta); err != nil {
		t.Fatal(err)
	}
	if err := runTransferTestCmd(newExportCmd(&profile), archive, pass); err == nil || !strings.Contains(err.Error(), "APPROVAL_REQUIRED") {
		t.Fatalf("protected export without approval: %v", err)
	}
	now := time.Now()
	key, err := approval.GenerateMasterKeyHex()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Set(approval.MasterKeyVaultID, []byte(key)); err != nil {
		t.Fatal(err)
	}
	secret, err := approval.LoadMasterKey(v)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.ZeroBytes(secret)
	code, _, err := approval.SignToken(secret, meta.ID, "1x", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.approvals.VerifyAndGrant(v, meta.ID, code, now); err != nil {
		t.Fatal(err)
	}
	if err := runTransferTestCmd(newExportCmd(&profile), archive, pass, "--id", "ssh-test"); err != nil {
		t.Fatal(err)
	}
	sealed, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, secrets["ssh-test"]) || bytes.Contains(sealed, recipe) || bytes.Contains(sealed, []byte(meta.ID)) {
		t.Fatal("archive contains plaintext")
	}
	if err := runTransferTestCmd(newExportCmd(&profile), archive, pass); err == nil {
		t.Fatal("export overwrote an existing archive")
	}
	if err := runTransferTestCmd(newExportCmd(&profile), archive+".second", pass); !errors.Is(err, approval.ErrApprovalRequired) {
		t.Fatalf("export reused a single-use approval: %v", err)
	}
	t.Setenv("KPT_HOME", t.TempDir())
	t.Setenv("KPT_MASTER_KEY", "destination-vault-passphrase")
	destination, v := transferTestApp(t)
	if err := runTransferTestCmd(newImportCmd(&profile), archive, "wrong-passphrase"); err == nil {
		t.Fatal("wrong passphrase was accepted")
	}
	tampered := filepath.Join(t.TempDir(), "tampered.kpt")
	sealed[len(sealed)-1] ^= 1
	if err := os.WriteFile(tampered, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runTransferTestCmd(newImportCmd(&profile), tampered, pass); err == nil {
		t.Fatal("tampered archive was accepted")
	}
	if _, err := destination.store.Get(meta.ID); !errors.Is(err, catalog.ErrNotFound) {
		t.Fatalf("failed import changed catalog: %v", err)
	}
	if err := runTransferTestCmd(newImportCmd(&profile), archive, pass); err != nil {
		t.Fatal(err)
	}
	loaded, err := destination.store.Get(meta.ID)
	if err != nil || loaded.QuirkID != meta.QuirkID || loaded.Mode != meta.Mode || !loaded.RequireApproval {
		t.Fatalf("restore credential metadata: %+v, %v", loaded, err)
	}
	if _, err := v.Get(approval.MasterKeyVaultID); !errors.Is(err, vault.ErrSecretNotFound) {
		t.Fatalf("approval signing key was migrated: %v", err)
	}
	for key, want := range secrets {
		got, err := v.Get(key)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("restore secret %q: %v", key, err)
		}
	}
	if got, err := os.ReadFile(destination.quirks.RecipePath("test-host")); err != nil || !bytes.Equal(got, recipe) {
		t.Fatalf("restore linked recipe: %v", err)
	}
	if err := runTransferTestCmd(newImportCmd(&profile), archive, pass); err == nil || !strings.Contains(err.Error(), "duplicate credential ID") {
		t.Fatalf("duplicate import: %v", err)
	}
}

func TestRestoreArchiveRollsBackAfterCatalogWriteFailure(t *testing.T) {
	t.Setenv("KPT_HOME", t.TempDir())
	t.Setenv("KPT_VAULT_BACKEND", "file")
	t.Setenv("KPT_MASTER_KEY", "destination-vault-passphrase")
	t.Setenv("KPT_PROFILE", "")
	app, v := transferTestApp(t)
	if err := v.Set("unrelated", []byte("keep")); err != nil {
		t.Fatal(err)
	}
	if err := app.store.Upsert(catalog.CredentialMeta{ID: "unrelated", Tier: catalog.TierStandard, Mode: catalog.ModeEnv}); err != nil {
		t.Fatal(err)
	}
	archive := &credentialArchive{
		Credentials: []catalog.CredentialMeta{{ID: "new", Tier: catalog.TierStandard, Mode: catalog.ModeEnv}},
		Secrets:     map[string][]byte{"new": []byte("new-secret")},
		Quirks:      map[string][]byte{"new.md": []byte("test note")},
	}
	blocked := app.paths.CatalogFile + ".tmp"
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := app.restoreArchive(v, archive); err == nil {
		t.Fatal("expected catalog write failure")
	}
	if _, err := v.Get("new"); !errors.Is(err, vault.ErrSecretNotFound) {
		t.Fatalf("secret was not rolled back: %v", err)
	}
	if v, err := v.Get("unrelated"); err != nil || string(v) != "keep" {
		t.Fatalf("existing secret was changed: %v", err)
	}
	if _, err := os.Stat(app.quirks.NotePath("new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("quirk was not rolled back: %v", err)
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if err := app.restoreArchive(v, archive); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	cat, err := app.store.LoadCatalog()
	if err != nil || len(cat.Credentials) != 2 || cat.Credentials[0].ID != "unrelated" || cat.Credentials[1].ID != "new" {
		t.Fatalf("import did not merge credentials: %+v, %v", cat, err)
	}
}

func transferTestApp(t *testing.T) (*appContext, vault.Vault) {
	t.Helper()
	app, err := loadApp("default")
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(app.paths)
	if err != nil {
		t.Fatal(err)
	}
	return app, v
}

func runTransferTestCmd(cmd *cobra.Command, archive, pass string, flags ...string) error {
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	cmd.SetArgs(append([]string{archive, "--pass-stdin"}, flags...))
	cmd.SetIn(strings.NewReader(pass + "\r\n"))
	cmd.SetOut(&bytes.Buffer{})
	return cmd.Execute()
}
