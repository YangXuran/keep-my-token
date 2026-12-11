package session

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/YangXuran/keep-my-token/internal/quirk"
	"golang.org/x/crypto/ssh"
)

func TestAttachPipesStreamsPastHistoryLimit(t *testing.T) {
	remote, send := io.Pipe()
	input, keys := io.Pipe()
	terminal, output := io.Pipe()
	defer remote.Close()
	defer send.Close()
	defer input.Close()
	defer keys.Close()
	defer terminal.Close()
	defer output.Close()

	live := &LiveSSH{
		stdin:   keys,
		stdout:  remote,
		maxBuf:  64,
		closeCh: make(chan struct{}),
		notify:  make(chan struct{}, 1),
	}
	go live.readLoop()
	const prompt = "fixture$ "
	if _, err := io.WriteString(send, prompt); err != nil {
		t.Fatal(err)
	}
	if err := live.WaitForRegex(`fixture\$ `, time.Second); err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = output.CloseWithError(live.AttachPipes(input, output))
	}()

	payload := strings.Repeat("x", 5000) + "\r\nvisible after history rolled\r\n"
	type result struct {
		text string
		err  error
	}
	got := make(chan result, 1)
	go func() {
		// Ensure the prompt has been handed off before flooding the retained history.
		prefix := make([]byte, len(prompt))
		if _, err := io.ReadFull(terminal, prefix); err != nil {
			got <- result{err: err}
			return
		}
		go func() {
			_, err := io.WriteString(send, payload)
			_ = send.CloseWithError(err)
		}()
		rest, err := io.ReadAll(terminal)
		got <- result{text: string(prefix) + string(rest), err: err}
	}()
	select {
	case out := <-got:
		if out.err != nil {
			t.Fatal(out.err)
		}
		if want := prompt + payload; out.text != want {
			t.Fatalf("interactive output: got %d bytes, want %d", len(out.text), len(want))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for interactive output")
	}
}

// startMockBastionSSH starts an in-process SSH server that simulates:
// 1. Password authentication
// 2. Bastion menu ("Opt>") requiring selection "2"
// 3. Secondary sudo password prompt ("sudo password:")
// 4. Interactive shell executing simple commands
func startMockBastionSSH(t *testing.T, wantUser, wantPass, wantSudo string) (string, func()) {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == wantUser && string(pass) == wantPass {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("invalid credentials")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	go func() {
		for {
			nConn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockSSHConn(nConn, cfg, wantSudo)
		}
	}()

	return ln.Addr().String(), func() { _ = ln.Close() }
}

func handleMockSSHConn(nConn net.Conn, cfg *ssh.ServerConfig, wantSudo string) {
	defer nConn.Close()
	sConn, chans, reqs, err := ssh.NewServerConn(nConn, cfg)
	if err != nil {
		return
	}
	defer sConn.Close()
	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for req := range requests {
				switch req.Type {
				case "pty-req":
					_ = req.Reply(true, nil)
				case "shell":
					_ = req.Reply(true, nil)
					runMockBastionShell(ch, wantSudo)
					return
				default:
					_ = req.Reply(false, nil)
				}
			}
		}()
	}
}

func runMockBastionShell(rw io.ReadWriter, wantSudo string) {
	sc := bufio.NewScanner(rw)
	_, _ = io.WriteString(rw, "Welcome to Bastion!\r\nOpt> ")
	if !sc.Scan() || strings.TrimSpace(sc.Text()) != "2" {
		return
	}
	_, _ = io.WriteString(rw, "sudo password: ")
	if !sc.Scan() || strings.TrimSpace(sc.Text()) != wantSudo {
		_, _ = io.WriteString(rw, "Denied\r\n")
		return
	}
	_, _ = io.WriteString(rw, "ops@prod:~$ ")
	for sc.Scan() {
		line := sc.Text()
		// Echo marker-wrapped command format used by LiveSSH.Exec.
		if strings.Contains(line, "_START__") && strings.Contains(line, "_END__") {
			// Extract start and end markers and simulate running the inner command.
			parts := strings.Split(line, ";")
			if len(parts) == 3 {
				startMark := extractMark(parts[0])
				innerCmd := strings.TrimSpace(parts[1])
				endMark := extractMark(parts[2])
				var output string
				switch innerCmd {
				case "whoami":
					output = "ops-prod-root"
				case "echo-secret-test":
					output = "leaked:" + wantSudo
				default:
					output = "ran:" + innerCmd
				}
				_, _ = io.WriteString(rw, "\r\n"+startMark+"\r\n"+output+"\r\n"+endMark+"\r\nops@prod:~$ ")
			}
		}
	}
}

func extractMark(s string) string {
	idx := strings.Index(s, "__KPT_")
	if idx < 0 {
		return ""
	}
	rest := s[idx:]
	end := strings.Index(rest, "\\n")
	if end > 0 {
		return rest[:end]
	}
	return rest
}

func TestTicketBrokerAndBastionQuirkSSHFlow(t *testing.T) {
	sshPass := "SuperSecretSSHPass_2026"
	sudoPass := "UltraSecretSudo_9999"

	addr, stop := startMockBastionSSH(t, "ops", sshPass, sudoPass)
	defer stop()

	payload := &AuthPayload{
		CredentialID: "prod-bastion",
		Recipe: quirk.Recipe{
			ID:        "prod-bastion",
			Transport: "ssh",
			Host:      addr,
			User:      "ops",
			LoginSteps: []quirk.LoginStep{
				{Expect: `Opt>`, Send: "2\n"},
				{Expect: `sudo password:`, Send: "{{secret:sudo_pass}}\n"},
				{Expect: `ops@prod:~\$`, Send: ""},
			},
		},
		Secrets: map[string]string{
			"default":   sshPass,
			"sudo_pass": sudoPass,
		},
	}

	// Test one-time TicketBroker handoff.
	broker, err := StartTicketBroker(payload)
	if err != nil {
		t.Fatalf("start broker: %v", err)
	}
	defer broker.Close()

	redeemed, err := RedeemTicket(broker.Addr(), broker.Ticket())
	if err != nil {
		t.Fatalf("redeem ticket: %v", err)
	}
	// Second redemption must fail (single-use ticket).
	if _, err := RedeemTicket(broker.Addr(), broker.Ticket()); err == nil {
		t.Fatalf("expected second ticket redemption to fail")
	}

	// Connect and execute bastion quirk login steps.
	live, err := ConnectAndLogin(redeemed)
	if err != nil {
		t.Fatalf("connect and login: %v", err)
	}
	defer live.Close()

	// Verify secrets were wiped from redeemed payload after login.
	if len(redeemed.Secrets) != 0 {
		t.Fatalf("expected secrets map to be wiped after login, still has %d entries", len(redeemed.Secrets))
	}

	// Execute normal command.
	out, err := live.Exec("whoami", 5*time.Second)
	if err != nil {
		t.Fatalf("exec whoami: %v", err)
	}
	if strings.TrimSpace(out) != "ops-prod-root" {
		t.Fatalf("expected ops-prod-root, got %q", out)
	}

	// Verify even if remote shell echoes sudoPass, LiveSSH scrubs it automatically!
	out, err = live.Exec("echo-secret-test", 5*time.Second)
	if err != nil {
		t.Fatalf("exec echo-secret-test: %v", err)
	}
	if strings.Contains(out, sudoPass) {
		t.Fatalf("sudoPass leaked in SSH output: %q", out)
	}
	if !strings.Contains(out, "[REDACTED:prod-bastion:sudo_pass]") {
		t.Fatalf("expected redacted placeholder, got %q", out)
	}
}
