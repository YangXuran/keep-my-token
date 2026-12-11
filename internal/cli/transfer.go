package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/YangXuran/keep-my-token/internal/approval"
	"github.com/YangXuran/keep-my-token/internal/catalog"
	"github.com/YangXuran/keep-my-token/internal/vault"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

type credentialArchive struct {
	Credentials []catalog.CredentialMeta `json:"credentials"`
	Secrets     map[string][]byte        `json:"secrets"`
	Quirks      map[string][]byte        `json:"quirks,omitempty"`
}

func newExportCmd(profile *string) *cobra.Command {
	var ids []string
	var passStdin bool
	cmd := &cobra.Command{
		Use:   "export <archive>",
		Short: "Export credentials to a passphrase-encrypted archive",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := args[0]
			if _, err := os.Lstat(path); err == nil || !errors.Is(err, os.ErrNotExist) {
				if err == nil {
					return fmt.Errorf("archive already exists at %q", path)
				}
				return err
			}
			pass, err := archivePassphrase(cmd, passStdin, true)
			if err != nil {
				return err
			}
			defer vault.ZeroBytes(pass)
			app, v, release, err := openTransfer(cmd, *profile)
			if err != nil {
				return err
			}
			defer release()
			archive, err := app.collectArchive(v, ids)
			if err != nil {
				return err
			}
			defer archive.clear()
			payload, err := json.Marshal(archive)
			if err != nil {
				return err
			}
			defer vault.ZeroBytes(payload)
			sealed, err := vault.SealArchive(payload, pass)
			if err != nil {
				return err
			}
			if err := writeNewFile(path, sealed); err != nil {
				return fmt.Errorf("write archive: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Exported %d credential(s) from %s to %q.\n", len(archive.Credentials), v.BackendName(), path)
			return nil
		},
	}
	cmd.Flags().StringArrayVarP(&ids, "id", "i", nil, "Credential ID to export (repeatable, defaults to all)")
	cmd.Flags().BoolVar(&passStdin, "pass-stdin", false, "Read the archive passphrase from stdin")
	return cmd
}

func newImportCmd(profile *string) *cobra.Command {
	var passStdin bool
	cmd := &cobra.Command{
		Use:   "import <archive>",
		Short: "Restore credentials from an encrypted archive without overwriting existing entries",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pass, err := archivePassphrase(cmd, passStdin, false)
			if err != nil {
				return err
			}
			payload, err := vault.ReadArchive(args[0], pass)
			vault.ZeroBytes(pass)
			if err != nil {
				return err
			}
			var archive credentialArchive
			defer archive.clear()
			err = json.Unmarshal(payload, &archive)
			vault.ZeroBytes(payload)
			if err != nil {
				return errors.New("invalid credential archive payload")
			}
			app, v, release, err := openTransfer(cmd, *profile)
			if err != nil {
				return err
			}
			defer release()
			if err := app.restoreArchive(v, &archive); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Imported %d credential(s) into %s.\n", len(archive.Credentials), v.BackendName())
			return nil
		},
	}
	cmd.Flags().BoolVar(&passStdin, "pass-stdin", false, "Read the archive passphrase from stdin")
	return cmd
}

func archivePassphrase(cmd *cobra.Command, fromStdin, confirm bool) ([]byte, error) {
	if fromStdin {
		data, err := io.ReadAll(cmd.InOrStdin())
		if err != nil {
			vault.ZeroBytes(data)
			return nil, err
		}
		pass := bytes.TrimRight(data, "\r\n")
		if len(pass) == 0 {
			return nil, errors.New("archive passphrase cannot be empty")
		}
		return pass, nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("a terminal is required to enter the archive passphrase, or use --pass-stdin")
	}
	fmt.Fprint(cmd.ErrOrStderr(), "Enter archive passphrase (hidden): ")
	pass, err := term.ReadPassword(fd)
	fmt.Fprintln(cmd.ErrOrStderr())
	if err != nil {
		vault.ZeroBytes(pass)
		return nil, err
	}
	if len(pass) == 0 {
		return nil, errors.New("archive passphrase cannot be empty")
	}
	if !confirm {
		return pass, nil
	}
	fmt.Fprint(cmd.ErrOrStderr(), "Confirm archive passphrase (hidden): ")
	repeat, err := term.ReadPassword(fd)
	fmt.Fprintln(cmd.ErrOrStderr())
	defer vault.ZeroBytes(repeat)
	if err == nil && !bytes.Equal(pass, repeat) {
		err = errors.New("archive passphrases do not match")
	}
	if err != nil {
		vault.ZeroBytes(pass)
		return nil, err
	}
	return pass, nil
}

func openTransfer(cmd *cobra.Command, profile string) (*appContext, vault.Vault, func(), error) {
	app, err := loadApp(profile)
	if err != nil {
		return nil, nil, nil, err
	}
	v, err := vault.Open(app.paths)
	if err != nil {
		return nil, nil, nil, err
	}
	release, err := app.lockCredentials(cmd.Context(), v)
	if err != nil {
		return nil, nil, nil, err
	}
	return app, v, release, nil
}

func (a *appContext) collectArchive(v vault.Vault, ids []string) (*credentialArchive, error) {
	cat, err := a.store.LoadCatalog()
	if err != nil {
		return nil, err
	}
	if _, err := archiveKeys(v, cat.Credentials); err != nil {
		return nil, err
	}
	selected := cat.Credentials
	if len(ids) > 0 {
		selected = nil
		for _, id := range slices.Compact(slices.Sorted(slices.Values(ids))) {
			idx := slices.IndexFunc(cat.Credentials, func(meta catalog.CredentialMeta) bool { return meta.ID == id })
			if idx < 0 {
				return nil, fmt.Errorf("%w: %q", catalog.ErrNotFound, id)
			}
			selected = append(selected, cat.Credentials[idx])
		}
	}
	if len(selected) == 0 {
		return nil, errors.New("no credentials to export")
	}
	if err := a.checkArchiveProfile(selected); err != nil {
		return nil, err
	}
	names := a.archiveQuirkNames(selected)
	root, err := os.OpenRoot(a.paths.QuirksDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	archive := &credentialArchive{Credentials: selected, Secrets: make(map[string][]byte), Quirks: make(map[string][]byte)}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		data, err := readQuirk(root, name)
		if err != nil {
			archive.clear()
			return nil, err
		}
		if data != nil {
			archive.Quirks[name] = data
		}
	}
	for _, meta := range selected {
		if meta.RequireApproval {
			if _, err := a.approvals.CheckAndConsume(v, meta.ID, "", time.Now()); err != nil {
				archive.clear()
				return nil, err
			}
		}
		for _, key := range credentialKeys(meta) {
			data, err := v.Get(key)
			if err != nil {
				archive.clear()
				return nil, fmt.Errorf("read secret %q from %s: %w", key, v.BackendName(), err)
			}
			archive.Secrets[key] = data
		}
	}
	return archive, nil
}

func (a *appContext) restoreArchive(v vault.Vault, archive *credentialArchive) (result error) {
	if len(archive.Credentials) == 0 {
		return errors.New("archive has no credentials")
	}
	if err := a.checkArchiveProfile(archive.Credentials); err != nil {
		return err
	}
	cat, err := a.store.LoadCatalog()
	if err != nil {
		return err
	}
	all := slices.Concat(cat.Credentials, archive.Credentials)
	if _, err := archiveKeys(v, all); err != nil {
		return err
	}
	keys, err := archiveKeys(v, archive.Credentials)
	if err != nil {
		return err
	}
	if len(keys) != len(archive.Secrets) {
		return errors.New("archive secrets do not match the credential catalog")
	}
	orderedKeys := slices.Sorted(maps.Values(keys))
	_, keyring := v.(*vault.KeyringVault)
	for _, key := range orderedKeys {
		value, ok := archive.Secrets[key]
		if !ok || len(value) == 0 {
			return fmt.Errorf("archive is missing secret %q", key)
		}
		if !keyring && !utf8.Valid(value) {
			return fmt.Errorf("secret %q is not UTF-8 and cannot be stored in the file vault", key)
		}
		data, err := v.Get(key)
		vault.ZeroBytes(data)
		if err == nil {
			return fmt.Errorf("destination already has secret %q", key)
		}
		if !errors.Is(err, vault.ErrSecretNotFound) {
			return fmt.Errorf("check destination secret %q: %w", key, err)
		}
	}
	root, err := os.OpenRoot(a.paths.QuirksDir)
	if err != nil {
		return err
	}
	defer root.Close()
	newQuirks, err := a.planQuirkRestore(root, archive, cat.Credentials)
	if err != nil {
		return err
	}
	var writtenKeys, writtenQuirks []string
	defer func() {
		if result == nil {
			return
		}
		for _, name := range writtenQuirks {
			if err := root.Remove(name); err != nil {
				result = errors.Join(result, fmt.Errorf("roll back quirk %q: %w", name, err))
			}
		}
		for _, key := range writtenKeys {
			if err := v.Delete(key); err != nil {
				result = errors.Join(result, fmt.Errorf("roll back secret %q: %w", key, err))
			}
		}
	}()
	for _, key := range orderedKeys {
		if err := v.Set(key, archive.Secrets[key]); err != nil {
			return fmt.Errorf("restore secret %q: %w", key, err)
		}
		writtenKeys = append(writtenKeys, key)
	}
	for _, name := range newQuirks {
		f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		writtenQuirks = append(writtenQuirks, name)
		_, err = f.Write(archive.Quirks[name])
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	cat.Credentials = all
	return a.store.SaveCatalog(cat)
}

func (a *appContext) checkArchiveProfile(creds []catalog.CredentialMeta) error {
	profile, err := a.store.ResolveProfile(a.profile)
	if err != nil {
		return err
	}
	for _, meta := range creds {
		if !catalog.ProfileAllows(profile, &meta) {
			return fmt.Errorf("%w: profile %q cannot access credential %q", catalog.ErrAccessDenied, profile.Name, meta.ID)
		}
	}
	return nil
}

func credentialKeys(meta catalog.CredentialMeta) []string {
	keys := []string{vault.SecretKey(meta.ID, "")}
	for _, slot := range meta.SecretKeys {
		keys = append(keys, vault.SecretKey(meta.ID, slot))
	}
	return keys
}

func archiveKeys(v vault.Vault, creds []catalog.CredentialMeta) (map[string]string, error) {
	keys := make(map[string]string)
	_, keyring := v.(*vault.KeyringVault)
	for _, meta := range creds {
		if strings.TrimSpace(meta.ID) == "" || strings.ContainsRune(meta.ID, 0) {
			return nil, fmt.Errorf("invalid credential ID %q", meta.ID)
		}
		for _, key := range credentialKeys(meta) {
			if strings.EqualFold(key, approval.MasterKeyVaultID) || strings.EqualFold(key, "__kpt_probe__") || strings.ContainsRune(key, 0) {
				return nil, fmt.Errorf("reserved or invalid vault key %q", key)
			}
			index := key
			if keyring && runtime.GOOS == "windows" {
				index = strings.ToUpper(index)
			}
			if _, exists := keys[index]; exists {
				return nil, fmt.Errorf("duplicate credential ID or conflicting vault key %q", key)
			}
			keys[index] = key
		}
	}
	return keys, nil
}

func (a *appContext) archiveQuirkNames(creds []catalog.CredentialMeta) map[string]bool {
	names := make(map[string]bool)
	for _, meta := range creds {
		id := meta.EffectiveQuirkID()
		names[filepath.Base(a.quirks.RecipePath(id))] = true
		names[filepath.Base(a.quirks.NotePath(id))] = true
	}
	return names
}

func (a *appContext) planQuirkRestore(root *os.Root, archive *credentialArchive, existing []catalog.CredentialMeta) ([]string, error) {
	names := a.archiveQuirkNames(archive.Credentials)
	for name := range archive.Quirks {
		if !names[name] || archive.Quirks[name] == nil {
			return nil, fmt.Errorf("invalid archived quirk %q", name)
		}
	}
	byFold := make(map[string]string)
	linked := make(map[string]bool)
	for name := range a.archiveQuirkNames(existing) {
		linked[strings.ToUpper(name)] = true
	}
	var create []string
	for _, name := range slices.Sorted(maps.Keys(names)) {
		dst, err := readQuirk(root, name)
		if err != nil {
			return nil, err
		}
		src, archived := archive.Quirks[name]
		folded := strings.ToUpper(name)
		if dst != nil {
			if !archived || !bytes.Equal(dst, src) {
				return nil, fmt.Errorf("destination already has a different quirk %q", name)
			}
		} else if archived {
			if linked[folded] {
				return nil, fmt.Errorf("quirk %q is linked to an existing credential", name)
			}
			create = append(create, name)
		}
		if archived {
			if other, exists := byFold[folded]; exists && other != name && runtime.GOOS == "windows" {
				return nil, fmt.Errorf("quirk names %q and %q conflict", name, other)
			}
			byFold[folded] = name
		}
	}
	return create, nil
}

func readQuirk(root *os.Root, name string) ([]byte, error) {
	if !filepath.IsLocal(name) || (runtime.GOOS == "windows" && strings.ContainsRune(name, ':')) {
		return nil, fmt.Errorf("invalid quirk file name %q", name)
	}
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("quirk %q is not a regular file", name)
	}
	return root.ReadFile(name)
}

func (archive *credentialArchive) clear() {
	for _, data := range archive.Secrets {
		vault.ZeroBytes(data)
	}
	for _, data := range archive.Quirks {
		vault.ZeroBytes(data)
	}
}

func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}
