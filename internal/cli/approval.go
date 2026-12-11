package cli

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"text/tabwriter"
	"time"

	"github.com/YangXuran/keep-my-token/internal/approval"
	"github.com/YangXuran/keep-my-token/internal/vault"
	"github.com/spf13/cobra"
)

func newApprovalCmd(globalProfile *string) *cobra.Command {
	aCmd := &cobra.Command{
		Use:   "approval",
		Short: "Manage HMAC-bound chat approvals, leases, and offline iPhone PWA signer",
	}

	var forceInit bool
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Generate and store the master HMAC approval key (import once into your iPhone signer)",
		RunE: func(cmd *cobra.Command, args []string) error {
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
			if !forceInit {
				if existing, err := v.Get(approval.MasterKeyVaultID); err == nil && len(existing) > 0 {
					vault.ZeroBytes(existing)
					return errors.New("approval master key already exists (pass --force to rotate it)")
				}
			}
			hexKey, err := approval.GenerateMasterKeyHex()
			if err != nil {
				return err
			}
			if err := v.Set(approval.MasterKeyVaultID, []byte(hexKey)); err != nil {
				return err
			}
			fmt.Println("Initialized approval master key in", v.BackendName())
			fmt.Println("Import this 64-char Hex key into your iPhone offline PWA signer (shown once):")
			fmt.Println()
			fmt.Println("  " + hexKey)
			fmt.Println()
			fmt.Println("Tip: run `kpt approval serve-signer` to open the signer on your iPhone Safari and tap 'Add to Home Screen'.")
			return nil
		},
	}
	initCmd.Flags().BoolVar(&forceInit, "force", false, "Overwrite/rotate existing master approval key")

	var signID, signGrant string
	signCmd := &cobra.Command{
		Use:   "sign --id <cred_id> --grant <15m|30m|1x>",
		Short: "Generate an HMAC-signed approval token bound to credential ID and lease grant (for humans)",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			v, err := vault.Open(app.paths)
			if err != nil {
				return err
			}
			key, err := approval.LoadMasterKey(v)
			if err != nil {
				return err
			}
			defer vault.ZeroBytes(key)

			tok, rem, err := approval.SignToken(key, signID, signGrant, time.Now())
			if err != nil {
				return err
			}
			fmt.Printf("%s  (cred=%s, window remaining: %ds)\n", tok, signID, int(rem.Seconds()))
			return nil
		},
	}
	signCmd.Flags().StringVarP(&signID, "id", "i", "", "Target credential ID")
	signCmd.Flags().StringVarP(&signGrant, "grant", "g", "15m", "Lease duration or use count (e.g. 15m, 1h, 1x)")
	_ = signCmd.MarkFlagRequired("id")

	var grantID, grantToken string
	grantCmd := &cobra.Command{
		Use:   "grant --id <cred_id> --token <grant-code>",
		Short: "Verify a human-signed approval token and activate the time/use-limited lease",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			v, err := vault.Open(app.paths)
			if err != nil {
				return err
			}
			lease, err := app.approvals.VerifyAndGrant(v, grantID, grantToken, time.Now())
			if err != nil {
				return err
			}
			if lease.RemainingUses > 0 {
				fmt.Printf("Approved %q: %d use(s) remaining (expires %s).\n",
					lease.CredID, lease.RemainingUses, lease.ExpiresAt.Local().Format(time.RFC3339))
			} else {
				fmt.Printf("Approved %q: grant=%s (expires %s).\n",
					lease.CredID, lease.Grant, lease.ExpiresAt.Local().Format(time.RFC3339))
			}
			return nil
		},
	}
	grantCmd.Flags().StringVarP(&grantID, "id", "i", "", "Target credential ID")
	grantCmd.Flags().StringVarP(&grantToken, "token", "t", "", "Signed token from human (e.g. 15m-482913 or 1x-482913)")
	_ = grantCmd.MarkFlagRequired("id")
	_ = grantCmd.MarkFlagRequired("token")

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "List currently active approval leases",
		RunE: func(cmd *cobra.Command, args []string) error {
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			leases, err := app.approvals.ListActive(time.Now())
			if err != nil {
				return err
			}
			if len(leases) == 0 {
				fmt.Println("No active approval leases.")
				return nil
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "CRED_ID\tGRANT\tREMAINING_USES\tEXPIRES_IN")
			now := time.Now()
			for _, l := range leases {
				uses := "unlimited"
				if l.RemainingUses > 0 {
					uses = fmt.Sprintf("%d", l.RemainingUses)
				}
				rem := time.Until(l.ExpiresAt).Round(time.Second)
				if rem < 0 {
					rem = 0
				}
				_ = now
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", l.CredID, l.Grant, uses, rem)
			}
			return tw.Flush()
		},
	}

	var revokeID string
	var revokeAll bool
	revokeCmd := &cobra.Command{
		Use:   "revoke",
		Short: "Immediately revoke active approval lease(s)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !revokeAll && revokeID == "" {
				return errors.New("specify --id <cred_id> or --all")
			}
			app, err := loadApp(*globalProfile)
			if err != nil {
				return err
			}
			if err := app.approvals.Revoke(revokeID, revokeAll); err != nil {
				return err
			}
			if revokeAll {
				fmt.Println("Revoked all active approval leases.")
			} else {
				fmt.Printf("Revoked approval lease for %q.\n", revokeID)
			}
			return nil
		},
	}
	revokeCmd.Flags().StringVarP(&revokeID, "id", "i", "", "Credential ID to revoke")
	revokeCmd.Flags().BoolVar(&revokeAll, "all", false, "Revoke all active leases")

	var exportOut string
	exportCmd := &cobra.Command{
		Use:   "export-signer",
		Short: "Export the standalone offline iPhone PWA HTML file",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := os.WriteFile(exportOut, approval.SignerHTML, 0o644); err != nil {
				return err
			}
			fmt.Printf("Exported offline iPhone PWA signer to %s\n", exportOut)
			return nil
		},
	}
	exportCmd.Flags().StringVarP(&exportOut, "out", "o", "kpt-signer.html", "Output HTML file path")

	var serveAddr string
	serveCmd := &cobra.Command{
		Use:   "serve-signer",
		Short: "Temporarily serve the offline iPhone PWA signer over LAN so Safari can 'Add to Home Screen'",
		RunE: func(cmd *cobra.Command, args []string) error {
			mux := http.NewServeMux()
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write(approval.SignerHTML)
			})
			fmt.Printf("Serving offline iPhone PWA signer at http://%s (Ctrl+C to stop)\n", serveAddr)
			fmt.Println("Open your machine's LAN IP on iPhone Safari and tap Share -> 'Add to Home Screen'.")
			srv := &http.Server{
				Addr:              serveAddr,
				Handler:           mux,
				ReadHeaderTimeout: 5 * time.Second,
			}
			return srv.ListenAndServe()
		},
	}
	serveCmd.Flags().StringVar(&serveAddr, "addr", "0.0.0.0:8787", "Listen address")

	aCmd.AddCommand(initCmd, signCmd, grantCmd, statusCmd, revokeCmd, exportCmd, serveCmd)
	return aCmd
}
