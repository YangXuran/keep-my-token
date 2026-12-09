package runner

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/YangXuran/keep-my-token/internal/approval"
	"github.com/YangXuran/keep-my-token/internal/catalog"
	"github.com/YangXuran/keep-my-token/internal/redactor"
	"github.com/YangXuran/keep-my-token/internal/vault"
)

// defaultBlockedBins prevents trivial environment variable dumping by agents.
var defaultBlockedBins = []string{
	"env",
	"printenv",
	"set",
	"export",
}

// RunOptions configures a standard-tier env-injected command execution.
type RunOptions struct {
	CredentialIDs []string
	Profile       string
	ApprovalStore *approval.Store
	ApprovalToken string
	Command       []string
	Stdin         io.Reader
	Stdout        io.Writer
	Stderr        io.Writer
}

// Execute runs a child process with standard-tier credentials injected into its environment
// and scrubs any accidental secret echo from stdout/stderr.
func Execute(store *catalog.Store, v vault.Vault, opts RunOptions) (int, error) {
	if len(opts.CredentialIDs) == 0 {
		return 1, errors.New("at least one credential --id is required")
	}
	if len(opts.Command) == 0 {
		return 1, errors.New("no command specified after --")
	}

	binName := normalizeBinName(opts.Command[0])
	if slices.Contains(defaultBlockedBins, binName) {
		return 1, fmt.Errorf("command %q is blocked by kmt env-mode policy to prevent secret dumping", opts.Command[0])
	}

	injectedEnv := make(map[string]string)
	var secretEntries []redactor.SecretEntry

	for _, id := range opts.CredentialIDs {
		meta, err := store.Get(id)
		if err != nil {
			return 1, err
		}
		if err := store.CheckAccess(opts.Profile, meta); err != nil {
			return 1, err
		}
		if meta.RequireApproval {
			if opts.ApprovalStore == nil {
				return 1, fmt.Errorf("approval store not configured for credential %q", meta.ID)
			}
			if _, err := opts.ApprovalStore.CheckAndConsume(v, meta.ID, opts.ApprovalToken, time.Now()); err != nil {
				return 1, err
			}
		}
		if meta.Tier == catalog.TierHigh || meta.Mode == catalog.ModeSession {
			return 1, fmt.Errorf("credential %q is high-security (mode=%s) and cannot be exported to env; use `kmt session open --id %s` instead", meta.ID, meta.Mode, meta.ID)
		}
		if len(meta.AllowedBins) > 0 && !binAllowed(opts.Command[0], meta.AllowedBins) {
			return 1, fmt.Errorf("executable %q is not in allowed_bins for credential %q (%v)", opts.Command[0], meta.ID, meta.AllowedBins)
		}

		envVar := meta.EnvVar
		if envVar == "" {
			envVar = defaultEnvVarName(meta.ID)
		}
		raw, err := v.Get(vault.SecretKey(meta.ID, ""))
		if err != nil {
			return 1, fmt.Errorf("load secret for %q: %w", meta.ID, err)
		}
		valCopy := append([]byte(nil), raw...)
		vault.ZeroBytes(raw)

		injectedEnv[envVar] = string(valCopy)
		secretEntries = append(secretEntries, redactor.SecretEntry{
			Label: meta.ID,
			Value: valCopy,
		})
	}
	defer func() {
		for i := range secretEntries {
			vault.ZeroBytes(secretEntries[i].Value)
		}
	}()

	cmd := exec.Command(opts.Command[0], opts.Command[1:]...)
	cmd.Env = mergeEnv(os.Environ(), injectedEnv)
	cmd.Stdin = opts.Stdin

	scrub := redactor.New(secretEntries)
	outDst := opts.Stdout
	if outDst == nil {
		outDst = os.Stdout
	}
	errDst := opts.Stderr
	if errDst == nil {
		errDst = os.Stderr
	}
	outWriter := redactor.NewStreamWriter(outDst, scrub)
	errWriter := redactor.NewStreamWriter(errDst, scrub)
	cmd.Stdout = outWriter
	cmd.Stderr = errWriter

	runErr := cmd.Run()
	_ = outWriter.Flush()
	_ = errWriter.Flush()

	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, runErr
	}
	return 0, nil
}

func normalizeBinName(arg0 string) string {
	base := strings.ToLower(filepath.Base(arg0))
	if runtime.GOOS == "windows" {
		base = strings.TrimSuffix(base, ".exe")
		base = strings.TrimSuffix(base, ".cmd")
		base = strings.TrimSuffix(base, ".bat")
	}
	return base
}

func binAllowed(arg0 string, allowed []string) bool {
	norm := normalizeBinName(arg0)
	for _, a := range allowed {
		if a == arg0 || normalizeBinName(a) == norm {
			return true
		}
	}
	return false
}

func defaultEnvVarName(id string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(id) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func mergeEnv(base []string, overrides map[string]string) []string {
	result := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok {
			if _, replaced := overrides[k]; replaced {
				continue
			}
		}
		result = append(result, kv)
	}
	for k, v := range overrides {
		result = append(result, k+"="+v)
	}
	return result
}
