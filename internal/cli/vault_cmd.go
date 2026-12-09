package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/YangXuran/keep-my-token/internal/vault"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func newUnlockCmd(globalProfile *string) *cobra.Command {
	var ttlStr string
	var passStdin bool

	cmd := &cobra.Command{
		Use:   "unlock",
		Short: "Unlock encrypted file vault in memory only (master passphrase never touches disk)",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			ttl, err := time.ParseDuration(ttlStr)
			if err != nil || ttl <= 0 {
				return fmt.Errorf("invalid --ttl %q (expected e.g. 8h, 12h, 30m)", ttlStr)
			}

			var pass []byte
			if passStdin {
				b, err := io.ReadAll(os.Stdin)
				if err != nil {
					return err
				}
				pass = []byte(strings.TrimRight(string(b), "\r\n"))
			} else {
				fmt.Fprint(os.Stderr, "Enter vault master passphrase (memory-only, hidden): ")
				fd := int(os.Stdin.Fd())
				if term.IsTerminal(fd) {
					pass, err = term.ReadPassword(fd)
					fmt.Fprintln(os.Stderr)
					if err != nil {
						return err
					}
				} else {
					b, err := io.ReadAll(os.Stdin)
					if err != nil {
						return err
					}
					pass = []byte(strings.TrimRight(string(b), "\r\n"))
				}
			}
			defer vault.ZeroBytes(pass)

			rec, err := vault.StartKeyAgent(app.paths.VaultFile, app.paths.AgentFile, pass, ttl)
			if err != nil {
				return err
			}
			fmt.Printf("Vault unlocked in memory (zero key on disk). Auto-locks at %s (TTL=%s).\n",
				rec.ExpiresAt.Local().Format(time.RFC3339), ttl)
			fmt.Println("Run `kpt lock` anytime to immediately wipe the key from memory.")
			return nil
		},
	}
	cmd.Flags().StringVar(&ttlStr, "ttl", "12h", "Auto-lock duration (e.g. 4h, 12h, 30m)")
	cmd.Flags().BoolVar(&passStdin, "pass-stdin", false, "Read master passphrase from stdin")
	return cmd
}

func newLockCmd(globalProfile *string) *cobra.Command {
	return &cobra.Command{
		Use:   "lock",
		Short: "Immediately wipe the in-memory vault key and stop the key agent",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			if err := vault.StopKeyAgent(app.paths.AgentFile); err != nil {
				return err
			}
			fmt.Println("Vault locked (in-memory key wiped).")
			return nil
		},
	}
}

func newVaultCmd(globalProfile *string) *cobra.Command {
	vCmd := &cobra.Command{
		Use:   "vault",
		Short: "Inspect vault security posture and lock status",
	}

	vCmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show active vault backend, memory-lock state, and disk security checks",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			v, err := vault.Open(app.paths)
			if err != nil {
				fmt.Printf("Active Backend: unavailable (%v)\n", err)
			} else {
				fmt.Printf("Active Backend: %s\n", v.BackendName())
			}

			if rec, err := vault.LoadAgentRecord(app.paths.AgentFile); err == nil && vault.PingAgent(rec) {
				rem := time.Until(rec.ExpiresAt).Round(time.Second)
				fmt.Printf("Memory Agent:   UNLOCKED (pid=%d, auto-lock in %s)\n", rec.PID, rem)
			} else {
				fmt.Println("Memory Agent:   LOCKED (run `kpt unlock` to unlock file vault in memory)")
			}

			if _, err := os.Stat(app.paths.VaultFile); err == nil {
				fmt.Printf("Vault File:     %s (encrypted AES-256-GCM)\n", app.paths.VaultFile)
			} else {
				fmt.Println("Vault File:     not created yet")
			}

			if _, err := os.Stat(app.paths.VaultKeyFile); err == nil {
				fmt.Printf("WARNING:        Legacy plaintext keyfile exists at %s!\n", app.paths.VaultKeyFile)
				fmt.Println("                Remove it and use `kpt unlock` (memory-only) to prevent offline malware scanning.")
			} else {
				fmt.Println("Disk Keyfile:   NONE (safe against offline disk scanning)")
			}
			return nil
		},
	})

	return vCmd
}

func newKeyAgentCmd() *cobra.Command {
	var vaultPath, agentFile, ttlStr string
	cmd := &cobra.Command{
		Use:    "_key-agent",
		Hidden: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ttl, err := time.ParseDuration(ttlStr)
			if err != nil || ttl <= 0 {
				ttl = 12 * time.Hour
			}
			return vault.RunKeyAgentDaemon(vaultPath, agentFile, ttl)
		},
	}
	cmd.Flags().StringVar(&vaultPath, "vault", "", "path to vault.enc")
	cmd.Flags().StringVar(&agentFile, "agent-file", "", "path to .agent.json")
	cmd.Flags().StringVar(&ttlStr, "ttl", "12h", "auto-lock TTL")
	return cmd
}
