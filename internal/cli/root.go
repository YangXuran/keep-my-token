package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/YangXuran/keep-my-token/internal/approval"
	"github.com/YangXuran/keep-my-token/internal/catalog"
	"github.com/YangXuran/keep-my-token/internal/config"
	"github.com/YangXuran/keep-my-token/internal/quirk"
	"github.com/YangXuran/keep-my-token/internal/redactor"
	"github.com/YangXuran/keep-my-token/internal/runner"
	"github.com/YangXuran/keep-my-token/internal/session"
	"github.com/YangXuran/keep-my-token/internal/vault"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

type appContext struct {
	paths     *config.Paths
	store     *catalog.Store
	quirks    *quirk.Store
	approvals *approval.Store
	profile   string
}

func loadApp(profile string) (*appContext, error) {
	paths, err := config.Resolve()
	if err != nil {
		return nil, err
	}
	if err := paths.EnsureDirs(); err != nil {
		return nil, err
	}
	return &appContext{
		paths:     paths,
		store:     catalog.NewStore(paths.CatalogFile, paths.ProfilesFile),
		quirks:    quirk.NewStore(paths.QuirksDir),
		approvals: approval.NewStore(paths.LeasesFile),
		profile:   profile,
	}, nil
}

// Execute builds and runs the root cobra command, returning the process exit code.
func Execute() int {
	var globalProfile string
	var exitCode int

	rootCmd := &cobra.Command{
		Use:           "kpt",
		Short:         "keep-my-token: Zero-leak credential manager for global AI agents",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	rootCmd.PersistentFlags().StringVarP(&globalProfile, "profile", "p", "", "Agent RBAC profile (overrides KPT_PROFILE)")

	rootCmd.AddCommand(
		newAddCmd(&globalProfile),
		newExportCmd(&globalProfile),
		newImportCmd(&globalProfile),
		newDeleteCmd(&globalProfile),
		newSearchCmd(&globalProfile),
		newInfoCmd(&globalProfile),
		newRunCmd(&globalProfile, &exitCode),
		newQuirkCmd(&globalProfile),
		newSessionCmd(&globalProfile),
		newApprovalCmd(&globalProfile),
		newUnlockCmd(&globalProfile),
		newLockCmd(&globalProfile),
		newVaultCmd(&globalProfile),
		newProfileCmd(&globalProfile),
		newAuthDriverCmd(),
		newKeyAgentCmd(),
	)

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		if exitCode == 0 {
			return 1
		}
		return exitCode
	}
	return exitCode
}

func newAddCmd(globalProfile *string) *cobra.Command {
	var (
		service      string
		desc         string
		tagsCSV      string
		tierStr      string
		envVar       string
		allowedBins  string
		slot         string
		secretStdin  bool
		secretFile   string
		sshHost      string
		sshUser      string
		authMethod   string
		legacyKex       bool
		kbInter         bool
		requireApproval bool
	)

	cmd := &cobra.Command{
		Use:   "add <id>",
		Short: "Store a credential securely (never pass raw secrets as CLI args)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := strings.TrimSpace(args[0])
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			v, err := vault.Open(app.paths)
			if err != nil {
				return err
			}

			secretBytes, err := readSecretInput(secretStdin, secretFile, id, slot)
			if err != nil {
				return err
			}
			defer vault.ZeroBytes(secretBytes)
			if len(strings.TrimSpace(string(secretBytes))) == 0 {
				return errors.New("secret value cannot be empty")
			}
			release, err := app.lockCredentials(cmd.Context(), v)
			if err != nil {
				return err
			}
			defer release()

			// If adding an extra slot (e.g. sudo_pass / passphrase) to an existing credential.
			if slot != "" && slot != "default" {
				meta, err := app.store.Get(id)
				if err != nil {
					return fmt.Errorf("credential %q must exist before adding slot %q: %w", id, slot, err)
				}
				if err := v.Set(vault.SecretKey(id, slot), secretBytes); err != nil {
					return err
				}
				found := false
				for _, k := range meta.SecretKeys {
					if k == slot {
						found = true
						break
					}
				}
				if !found {
					meta.SecretKeys = append(meta.SecretKeys, slot)
					if err := app.store.Upsert(*meta); err != nil {
						return err
					}
				}
				fmt.Printf("Stored secret slot %q for %q in %s.\n", slot, id, v.BackendName())
				return nil
			}

			tier := catalog.Tier(strings.ToLower(tierStr))
			mode := catalog.ModeEnv
			switch tier {
			case catalog.TierStandard:
				mode = catalog.ModeEnv
			case catalog.TierHigh:
				mode = catalog.ModeSession
			default:
				return fmt.Errorf("invalid --tier %q (expected standard or high)", tierStr)
			}

			if service == "" {
				service = id
			}
			var tags []string
			if tagsCSV != "" {
				for _, t := range strings.Split(tagsCSV, ",") {
					if trimmed := strings.TrimSpace(t); trimmed != "" {
						tags = append(tags, trimmed)
					}
				}
			}
			var bins []string
			if allowedBins != "" {
				for _, b := range strings.Split(allowedBins, ",") {
					if trimmed := strings.TrimSpace(b); trimmed != "" {
						bins = append(bins, trimmed)
					}
				}
			}

			if err := v.Set(vault.SecretKey(id, ""), secretBytes); err != nil {
				return err
			}

			meta := catalog.CredentialMeta{
				ID:              id,
				Service:         service,
				Description:     desc,
				Tags:            tags,
				Tier:            tier,
				Mode:            mode,
				EnvVar:          envVar,
				AllowedBins:     bins,
				RequireApproval: requireApproval,
			}
			if err := app.store.Upsert(meta); err != nil {
				return err
			}

			// Scaffold SSH quirk recipe automatically if host/user are provided.
			if sshHost != "" || sshUser != "" {
				rec := &quirk.Recipe{
					ID:         id,
					Transport:  "ssh",
					Host:       sshHost,
					User:       sshUser,
					AuthMethod: authMethod,
					AuthQuirks: quirk.AuthQuirks{
						LegacyKexAlgorithms:       legacyKex,
						PreferKeyboardInteractive: kbInter,
					},
				}
				if err := app.quirks.SaveRecipe(rec); err != nil {
					return err
				}
				fmt.Printf("Saved SSH login quirk recipe: %s\n", app.quirks.RecipePath(id))
			}

			fmt.Printf("Stored credential %q (tier=%s, mode=%s, backend=%s).\n", id, tier, mode, v.BackendName())
			return nil
		},
	}

	cmd.Flags().StringVar(&service, "service", "", "Service name (e.g. github, ssh-prod, qweather)")
	cmd.Flags().StringVar(&desc, "desc", "", "Human/Agent-readable description")
	cmd.Flags().StringVar(&tagsCSV, "tags", "", "Comma-separated tags (e.g. prod,ssh,readonly)")
	cmd.Flags().StringVar(&tierStr, "tier", "standard", "Security tier: standard (env) or high (shared session)")
	cmd.Flags().StringVar(&envVar, "env-var", "", "Target environment variable name for standard tier")
	cmd.Flags().StringVar(&allowedBins, "allowed-bins", "", "Comma-separated allowlist of executables for standard tier")
	cmd.Flags().StringVar(&slot, "slot", "", "Optional extra secret slot name (e.g. sudo_pass, passphrase)")
	cmd.Flags().BoolVar(&secretStdin, "secret-stdin", false, "Read secret from stdin (for scripts/pipes)")
	cmd.Flags().StringVar(&secretFile, "secret-file", "", "Read secret from file (e.g. SSH private key path)")
	cmd.Flags().StringVar(&sshHost, "host", "", "SSH host[:port] (scaffolds quirk recipe)")
	cmd.Flags().StringVar(&sshUser, "user", "", "SSH username (scaffolds quirk recipe)")
	cmd.Flags().StringVar(&authMethod, "auth-method", "auto", "SSH auth method: auto|password|key|keyboard-interactive")
	cmd.Flags().BoolVar(&legacyKex, "legacy-kex", false, "Enable legacy SSH kex/cipher algorithms")
	cmd.Flags().BoolVar(&kbInter, "kb-interactive", false, "Prefer keyboard-interactive auth")
	cmd.Flags().BoolVar(&requireApproval, "require-approval", false, "Require HMAC-signed human approval token before use")
	return cmd
}

func readSecretInput(fromStdin bool, fromFile, id, slot string) ([]byte, error) {
	if fromFile != "" {
		return os.ReadFile(fromFile)
	}
	if fromStdin {
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return nil, err
		}
		return []byte(strings.TrimRight(string(data), "\r\n")), nil
	}
	label := id
	if slot != "" {
		label = id + ":" + slot
	}
	fmt.Fprintf(os.Stderr, "Enter secret for %s (hidden): ", label)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return b, err
	}
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(string(data), "\r\n")), nil
}

func newDeleteCmd(globalProfile *string) *cobra.Command {
	return &cobra.Command{
		Use:   "delete <id>",
		Short: "Delete a credential and its stored secret(s)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			v, err := vault.Open(app.paths)
			if err != nil {
				return err
			}
			release, err := app.lockCredentials(cmd.Context(), v)
			if err != nil {
				return err
			}
			defer release()
			meta, _ := app.store.Get(id)
			_ = v.Delete(vault.SecretKey(id, ""))
			if meta != nil {
				for _, slot := range meta.SecretKeys {
					_ = v.Delete(vault.SecretKey(id, slot))
				}
			}
			if err := app.store.Delete(id); err != nil {
				return err
			}
			fmt.Printf("Deleted credential %q.\n", id)
			return nil
		},
	}
}

func newSearchCmd(globalProfile *string) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "search [query...]",
		Aliases: []string{"list", "ls"},
		Short:   "Search available credentials by keyword, service, or tag (metadata only)",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			query := strings.Join(args, " ")
			results, err := app.store.Search(query, app.profile)
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(results)
			}
			if len(results) == 0 {
				fmt.Println("No matching credentials accessible under current profile.")
				return nil
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tTIER\tMODE\tENV_VAR\tTAGS\tQUIRK\tDESCRIPTION")
			for _, c := range results {
				qFlag := "-"
				qid := c.EffectiveQuirkID()
				if app.quirks.HasRecipe(qid) || app.quirks.HasNote(qid) {
					qFlag = "yes"
				}
				envCol := c.EnvVar
				if envCol == "" {
					envCol = "-"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					c.ID, c.Tier, c.Mode, envCol, strings.Join(c.Tags, ","), qFlag, c.Description)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output as JSON")
	return cmd
}

func newInfoCmd(globalProfile *string) *cobra.Command {
	return &cobra.Command{
		Use:   "info <id>",
		Short: "Show credential metadata, usage hint, and linked Quirk Skill notes",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			meta, err := app.store.Get(args[0])
			if err != nil {
				return err
			}
			if err := app.store.CheckAccess(app.profile, meta); err != nil {
				return err
			}
			fmt.Printf("ID:          %s\n", meta.ID)
			fmt.Printf("Service:     %s\n", meta.Service)
			fmt.Printf("Tier / Mode: %s / %s\n", meta.Tier, meta.Mode)
			if meta.EnvVar != "" {
				fmt.Printf("Env Var:     %s\n", meta.EnvVar)
			}
			if len(meta.Tags) > 0 {
				fmt.Printf("Tags:        %s\n", strings.Join(meta.Tags, ", "))
			}
			if meta.Description != "" {
				fmt.Printf("Description: %s\n", meta.Description)
			}
			if meta.RequireApproval {
				fmt.Println("Approval:    required (ask human for HMAC token: <grant>-<6digits>)")
			}
			if meta.Mode == catalog.ModeEnv {
				fmt.Printf("Usage:       kpt run --id %s -- <command>\n", meta.ID)
			} else {
				fmt.Printf("Usage:       kpt session open --id %s\n", meta.ID)
			}

			note, err := app.quirks.LoadNote(meta.EffectiveQuirkID())
			if err == nil && strings.TrimSpace(note) != "" {
				fmt.Println("\n--- Quirk Skill Notes ---")
				fmt.Println(strings.TrimSpace(note))
			}
			return nil
		},
	}
}

func newRunCmd(globalProfile *string, exitCode *int) *cobra.Command {
	var ids []string
	var approvalToken string
	cmd := &cobra.Command{
		Use:   "run -i <id> [--] <command> [args...]",
		Short: "Run a command with standard-tier credential(s) injected as env vars + output redaction",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			v, err := vault.Open(app.paths)
			if err != nil {
				return err
			}
			code, err := runner.Execute(app.store, v, runner.RunOptions{
				CredentialIDs: ids,
				Profile:       app.profile,
				ApprovalStore: app.approvals,
				ApprovalToken: approvalToken,
				Command:       args,
				Stdin:         os.Stdin,
				Stdout:        os.Stdout,
				Stderr:        os.Stderr,
			})
			*exitCode = code
			return err
		},
	}
	cmd.Flags().StringSliceVarP(&ids, "id", "i", nil, "Credential ID(s) to inject (standard tier only)")
	cmd.Flags().StringVar(&approvalToken, "approval", "", "Optional HMAC-signed human approval token (e.g. 15m-482913)")
	_ = cmd.MarkFlagRequired("id")
	return cmd
}

func newQuirkCmd(globalProfile *string) *cobra.Command {
	qCmd := &cobra.Command{
		Use:   "quirk",
		Short: "Manage login quirk recipes (.yaml) and agent skill notes (.md)",
	}

	qCmd.AddCommand(&cobra.Command{
		Use:   "show <id>",
		Short: "Show login quirk recipe and agent skill notes for a credential",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			id := args[0]
			if app.quirks.HasRecipe(id) {
				raw, err := os.ReadFile(app.quirks.RecipePath(id))
				if err == nil {
					fmt.Println("--- Login Recipe (YAML) ---")
					fmt.Println(strings.TrimSpace(string(raw)))
				}
			}
			note, err := app.quirks.LoadNote(id)
			if err == nil && strings.TrimSpace(note) != "" {
				fmt.Println("\n--- Agent Quirk Skill (Markdown) ---")
				fmt.Println(strings.TrimSpace(note))
			}
			if !app.quirks.HasRecipe(id) && strings.TrimSpace(note) == "" {
				fmt.Printf("No quirk recipe or notes found for %q.\n", id)
			}
			return nil
		},
	})

	qCmd.AddCommand(&cobra.Command{
		Use:   "note <id> <text...>",
		Short: "Append a pitfall/quirk lesson for future agents (auto-redacts any secrets)",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			id := args[0]
			text := strings.Join(args[1:], " ")
			v, vaultErr := vault.Open(app.paths)
			release, err := app.lockCredentials(cmd.Context(), v)
			if err != nil {
				return err
			}
			defer release()

			// Build redactor from stored secrets for this credential so notes never leak secrets.
			var entries []redactor.SecretEntry
			if vaultErr == nil {
				if raw, err := v.Get(vault.SecretKey(id, "")); err == nil {
					entries = append(entries, redactor.SecretEntry{Label: id, Value: raw})
				}
				if meta, err := app.store.Get(id); err == nil {
					for _, slot := range meta.SecretKeys {
						if raw, err := v.Get(vault.SecretKey(id, slot)); err == nil {
							entries = append(entries, redactor.SecretEntry{Label: id + ":" + slot, Value: raw})
						}
					}
				}
			}
			scrub := redactor.New(entries)
			if err := app.quirks.AppendNote(id, text, scrub); err != nil {
				return err
			}
			for i := range entries {
				vault.ZeroBytes(entries[i].Value)
			}
			fmt.Printf("Recorded quirk note in %s\n", app.quirks.NotePath(id))
			return nil
		},
	})

	var host, user, authMethod string
	var legacyKex, kbInter bool
	initCmd := &cobra.Command{
		Use:   "init <id>",
		Short: "Create or update a structured SSH login quirk recipe (.yaml)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			release, err := app.lockCredentials(cmd.Context(), nil)
			if err != nil {
				return err
			}
			defer release()
			rec := &quirk.Recipe{
				ID:         args[0],
				Transport:  "ssh",
				Host:       host,
				User:       user,
				AuthMethod: authMethod,
				AuthQuirks: quirk.AuthQuirks{
					LegacyKexAlgorithms:       legacyKex,
					PreferKeyboardInteractive: kbInter,
				},
			}
			if err := app.quirks.SaveRecipe(rec); err != nil {
				return err
			}
			fmt.Printf("Saved quirk recipe: %s\n", app.quirks.RecipePath(args[0]))
			return nil
		},
	}
	initCmd.Flags().StringVar(&host, "host", "", "Target host[:port]")
	initCmd.Flags().StringVar(&user, "user", "", "SSH username")
	initCmd.Flags().StringVar(&authMethod, "auth-method", "auto", "auto|password|key|keyboard-interactive")
	initCmd.Flags().BoolVar(&legacyKex, "legacy-kex", false, "Enable legacy SSH algorithms")
	initCmd.Flags().BoolVar(&kbInter, "kb-interactive", false, "Prefer keyboard-interactive auth")
	_ = initCmd.MarkFlagRequired("host")
	_ = initCmd.MarkFlagRequired("user")
	qCmd.AddCommand(initCmd)

	return qCmd
}

func newSessionCmd(globalProfile *string) *cobra.Command {
	sCmd := &cobra.Command{
		Use:   "session",
		Short: "Manage pre-authenticated high-security shared sessions (tmux / cross-platform builtin)",
	}

	var openID, backendPref, openApproval string
	openCmd := &cobra.Command{
		Use:   "open --id <id>",
		Short: "Authenticate in background and open a shared session without exposing secrets",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			meta, err := app.store.Get(openID)
			if err != nil {
				return err
			}
			if err := app.store.CheckAccess(app.profile, meta); err != nil {
				return err
			}
			v, err := vault.Open(app.paths)
			if err != nil {
				return err
			}
			if meta.RequireApproval {
				if _, err := app.approvals.CheckAndConsume(v, meta.ID, openApproval, time.Now()); err != nil {
					return err
				}
			}
			rec, err := app.quirks.LoadRecipe(meta.EffectiveQuirkID())
			if err != nil {
				return fmt.Errorf("load login quirk recipe for %q: %w (create one with `kpt quirk init %s --host ... --user ...`)", meta.ID, err, meta.ID)
			}
			secrets := make(map[string]string)
			defRaw, err := v.Get(vault.SecretKey(meta.ID, ""))
			if err != nil {
				return err
			}
			secrets["default"] = string(defRaw)
			vault.ZeroBytes(defRaw)
			for _, slot := range meta.SecretKeys {
				if raw, err := v.Get(vault.SecretKey(meta.ID, slot)); err == nil {
					secrets[slot] = string(raw)
					vault.ZeroBytes(raw)
				}
			}

			mgr, err := session.NewManager(app.paths.SessionsDir)
			if err != nil {
				return err
			}
			sessRec, err := mgr.Open(&session.AuthPayload{
				CredentialID: meta.ID,
				Recipe:       *rec,
				Secrets:      secrets,
			}, backendPref)
			if err != nil {
				return err
			}

			fmt.Printf("Session ready: id=%s backend=%s\n", sessRec.ID, sessRec.Backend)
			if sessRec.Backend == "tmux" {
				fmt.Printf("Shared tmux:   tmux -L %s attach -t %s\n", sessRec.TmuxSocket, sessRec.TmuxName)
			}
			fmt.Printf("Run commands:  kpt session exec --id %s \"<command>\"\n", sessRec.ID)

			if note, err := app.quirks.LoadNote(meta.EffectiveQuirkID()); err == nil && strings.TrimSpace(note) != "" {
				fmt.Println("\n--- Quirk Skill Notes ---")
				fmt.Println(strings.TrimSpace(note))
			}
			return nil
		},
	}
	openCmd.Flags().StringVarP(&openID, "id", "i", "", "Credential ID")
	openCmd.Flags().StringVar(&backendPref, "backend", "auto", "Session backend: auto|tmux|builtin")
	openCmd.Flags().StringVar(&openApproval, "approval", "", "Optional HMAC-signed human approval token (e.g. 15m-482913)")
	_ = openCmd.MarkFlagRequired("id")

	var execID, execApproval string
	var timeoutSec int
	execCmd := &cobra.Command{
		Use:   "exec --id <id> <command...>",
		Short: "Execute a command inside an active pre-authenticated session",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			if meta, err := app.store.Get(execID); err == nil && meta.RequireApproval {
				v, err := vault.Open(app.paths)
				if err != nil {
					return err
				}
				if _, err := app.approvals.CheckAndConsume(v, meta.ID, execApproval, time.Now()); err != nil {
					return err
				}
			}
			mgr, err := session.NewManager(app.paths.SessionsDir)
			if err != nil {
				return err
			}
			out, err := mgr.Exec(execID, strings.Join(args, " "), time.Duration(timeoutSec)*time.Second)
			if out != "" {
				fmt.Println(out)
			}
			return err
		},
	}
	execCmd.Flags().StringVarP(&execID, "id", "i", "", "Session / Credential ID")
	execCmd.Flags().IntVar(&timeoutSec, "timeout", 30, "Command timeout in seconds")
	execCmd.Flags().StringVar(&execApproval, "approval", "", "Optional HMAC-signed human approval token")
	_ = execCmd.MarkFlagRequired("id")

	var readID string
	var readLines int
	readCmd := &cobra.Command{
		Use:   "read --id <id>",
		Short: "Capture recent terminal output from an active session",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			mgr, err := session.NewManager(app.paths.SessionsDir)
			if err != nil {
				return err
			}
			out, err := mgr.Read(readID, readLines)
			if err != nil {
				return err
			}
			fmt.Print(out)
			return nil
		},
	}
	readCmd.Flags().StringVarP(&readID, "id", "i", "", "Session / Credential ID")
	readCmd.Flags().IntVar(&readLines, "lines", 100, "Number of lines to capture")
	_ = readCmd.MarkFlagRequired("id")

	var attachID string
	attachCmd := &cobra.Command{
		Use:   "attach --id <id>",
		Short: "Attach interactively to a shared tmux session (for human observation or takeover)",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			mgr, err := session.NewManager(app.paths.SessionsDir)
			if err != nil {
				return err
			}
			return mgr.Attach(attachID)
		},
	}
	attachCmd.Flags().StringVarP(&attachID, "id", "i", "", "Session / Credential ID")
	_ = attachCmd.MarkFlagRequired("id")

	listCmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List active high-security sessions",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			mgr, err := session.NewManager(app.paths.SessionsDir)
			if err != nil {
				return err
			}
			items, err := mgr.List()
			if err != nil {
				return err
			}
			if len(items) == 0 {
				fmt.Println("No active sessions.")
				return nil
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tBACKEND\tHANDLE\tCREATED")
			for _, it := range items {
				handle := it.ControlAddr
				if it.Backend == "tmux" {
					handle = fmt.Sprintf("tmux -L %s -t %s", it.TmuxSocket, it.TmuxName)
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", it.ID, it.Backend, handle, it.CreatedAt.Format(time.RFC3339))
			}
			return tw.Flush()
		},
	}

	var closeID string
	closeCmd := &cobra.Command{
		Use:   "close --id <id>",
		Short: "Close an active session",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			mgr, err := session.NewManager(app.paths.SessionsDir)
			if err != nil {
				return err
			}
			if err := mgr.Close(closeID); err != nil {
				return err
			}
			fmt.Printf("Closed session %q.\n", closeID)
			return nil
		},
	}
	closeCmd.Flags().StringVarP(&closeID, "id", "i", "", "Session / Credential ID")
	_ = closeCmd.MarkFlagRequired("id")

	sCmd.AddCommand(openCmd, execCmd, readCmd, attachCmd, listCmd, closeCmd)
	return sCmd
}

func newProfileCmd(globalProfile *string) *cobra.Command {
	pCmd := &cobra.Command{
		Use:   "profile",
		Short: "Inspect or initialize static RBAC agent profiles",
	}

	pCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List configured RBAC profiles",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			cfg, err := app.store.LoadProfiles()
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "PROFILE\tTIERS\tALLOWED_TAGS\tDENIED_TAGS\tDESCRIPTION")
			for _, p := range cfg.Profiles {
				var tiers []string
				for _, t := range p.AllowedTiers {
					tiers = append(tiers, string(t))
				}
				if p.AllowAll {
					tiers = []string{"*"}
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
					p.Name,
					strings.Join(tiers, ","),
					strings.Join(p.AllowedTags, ","),
					strings.Join(p.DeniedTags, ","),
					p.Description)
			}
			return tw.Flush()
		},
	})

	pCmd.AddCommand(&cobra.Command{
		Use:   "init",
		Short: "Write default profiles.yaml to ~/.kpt/profiles.yaml for customization",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			if err := app.store.SaveProfiles(catalog.DefaultProfilesConfig()); err != nil {
				return err
			}
			fmt.Printf("Wrote default RBAC profiles to %s\n", app.paths.ProfilesFile)
			return nil
		},
	})
	return pCmd
}

func newAuthDriverCmd() *cobra.Command {
	var mode, brokerAddr, ticket string
	cmd := &cobra.Command{
		Use:    "_auth-driver",
		Hidden: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return session.RunAuthDriver(mode, brokerAddr, ticket)
		},
	}
	cmd.Flags().StringVar(&mode, "mode", "builtin", "tmux or builtin")
	cmd.Flags().StringVar(&brokerAddr, "broker", "", "broker loopback addr")
	cmd.Flags().StringVar(&ticket, "ticket", "", "one-time ticket")
	return cmd
}
