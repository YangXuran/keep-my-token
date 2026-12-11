package session

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/YangXuran/keep-my-token/internal/quirk"
	"github.com/YangXuran/keep-my-token/internal/redactor"
	"golang.org/x/crypto/ssh"
)

// LiveSSH wraps an authenticated interactive SSH shell session.
type LiveSSH struct {
	client   *ssh.Client
	session  *ssh.Session
	stdin    io.WriteCloser
	stdout   io.Reader
	redactor *redactor.Redactor

	mu          sync.Mutex
	buf         bytes.Buffer
	maxBuf      int
	closed      bool
	closeCh     chan struct{}
	notify      chan struct{}
	terminalOut *io.PipeWriter
}

type ptySize struct {
	width, height int
}

var defaultPTYSize = ptySize{width: 120, height: 40}

// ConnectAndLogin establishes an SSH session, runs any Quirk expect/send steps and post-login init,
// and returns a clean authenticated shell with all secret references scrubbed.
func ConnectAndLogin(payload *AuthPayload) (*LiveSSH, error) {
	return connectAndLogin(payload, defaultPTYSize)
}

func connectAndLogin(payload *AuthPayload, size ptySize) (*LiveSSH, error) {
	rec := payload.Recipe
	host := rec.Host
	if host == "" {
		return nil, errors.New("quirk recipe missing host")
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "22")
	}
	user := rec.User
	if user == "" {
		return nil, errors.New("quirk recipe missing user")
	}

	// Build redactor from all secrets before wiping payload.
	var entries []redactor.SecretEntry
	for slot, val := range payload.Secrets {
		label := payload.CredentialID
		if slot != "" && slot != "default" {
			label = label + ":" + slot
		}
		entries = append(entries, redactor.SecretEntry{
			Label: label,
			Value: []byte(val),
		})
	}
	scrub := redactor.New(entries)

	authMethods, err := buildAuthMethods(rec, payload.Secrets)
	if err != nil {
		return nil, err
	}

	timeout := time.Duration(rec.AuthQuirks.ConnectTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // Local/bastion compatibility; strict known_hosts can be added via config
		Timeout:         timeout,
	}
	if rec.AuthQuirks.LegacyKexAlgorithms {
		cfg.Config.SetDefaults()
		cfg.Config.KeyExchanges = append(cfg.Config.KeyExchanges,
			"diffie-hellman-group14-sha1",
			"diffie-hellman-group1-sha1",
			"diffie-hellman-group-exchange-sha1",
			"diffie-hellman-group-exchange-sha256",
		)
		cfg.Config.Ciphers = append(cfg.Config.Ciphers,
			"aes128-cbc",
			"aes256-cbc",
			"3des-cbc",
		)
	}

	client, err := ssh.Dial("tcp", host, cfg)
	if err != nil {
		return nil, fmt.Errorf("ssh dial %s@%s: %w", user, host, err)
	}

	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ssh new session: %w", err)
	}

	termType := rec.AuthQuirks.Term
	if termType == "" {
		termType = "xterm-256color"
	}
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty(termType, size.height, size.width, modes); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, fmt.Errorf("ssh request pty: %w", err)
	}

	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, err
	}
	sess.Stderr = nil // PTY merges stderr into stdout

	if err := sess.Shell(); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, fmt.Errorf("ssh start shell: %w", err)
	}

	live := &LiveSSH{
		client:   client,
		session:  sess,
		stdin:    stdin,
		stdout:   stdout,
		redactor: scrub,
		maxBuf:   256 * 1024,
		closeCh:  make(chan struct{}),
		notify:   make(chan struct{}, 1),
	}
	go live.readLoop()

	// Execute Quirk login_steps (expect/send state machine).
	for i, step := range rec.LoginSteps {
		stepTimeout := time.Duration(step.TimeoutSec) * time.Second
		if stepTimeout <= 0 {
			stepTimeout = 15 * time.Second
		}
		if step.Expect != "" {
			if err := live.WaitForRegex(step.Expect, stepTimeout); err != nil {
				_ = live.Close()
				return nil, fmt.Errorf("login step %d expect %q: %w", i+1, step.Expect, err)
			}
		}
		if step.Send != "" {
			expanded := expandSecretPlaceholders(step.Send, payload.Secrets)
			if _, err := io.WriteString(live.stdin, expanded); err != nil {
				_ = live.Close()
				return nil, fmt.Errorf("login step %d send: %w", i+1, err)
			}
		}
	}

	// Execute post_login_init commands if configured.
	for _, initCmd := range rec.PostLoginInit {
		if strings.TrimSpace(initCmd) == "" {
			continue
		}
		if _, err := io.WriteString(live.stdin, initCmd+"\n"); err != nil {
			_ = live.Close()
			return nil, fmt.Errorf("post_login_init %q: %w", initCmd, err)
		}
		time.Sleep(120 * time.Millisecond)
	}

	// Wipe secrets from payload map once authentication completes.
	for k := range payload.Secrets {
		payload.Secrets[k] = ""
		delete(payload.Secrets, k)
	}

	return live, nil
}

func buildAuthMethods(rec quirk.Recipe, secrets map[string]string) ([]ssh.AuthMethod, error) {
	defSecret := secrets["default"]
	passphrase := secrets["passphrase"]
	method := strings.ToLower(strings.TrimSpace(rec.AuthMethod))
	if method == "" {
		method = "auto"
	}

	var methods []ssh.AuthMethod

	tryKey := func() error {
		var signer ssh.Signer
		var err error
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(defSecret), []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(defSecret))
		}
		if err != nil {
			return err
		}
		methods = append(methods, ssh.PublicKeys(signer))
		return nil
	}

	kbInteractive := ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
		answers := make([]string, len(questions))
		for i := range questions {
			answers[i] = defSecret
		}
		return answers, nil
	})

	switch method {
	case "key":
		if err := tryKey(); err != nil {
			return nil, fmt.Errorf("parse ssh private key: %w", err)
		}
	case "password":
		methods = append(methods, ssh.Password(defSecret))
	case "keyboard-interactive":
		methods = append(methods, kbInteractive)
	case "auto":
		if strings.Contains(defSecret, "-----BEGIN") {
			if err := tryKey(); err != nil {
				return nil, fmt.Errorf("parse ssh private key: %w", err)
			}
		} else {
			if rec.AuthQuirks.PreferKeyboardInteractive {
				methods = append(methods, kbInteractive, ssh.Password(defSecret))
			} else {
				methods = append(methods, ssh.Password(defSecret), kbInteractive)
			}
		}
	default:
		return nil, fmt.Errorf("unsupported auth_method %q", method)
	}
	return methods, nil
}

var secretPlaceholderRe = regexp.MustCompile(`\{\{secret(?::([a-zA-Z0-9_-]+))?\}\}`)

func expandSecretPlaceholders(tpl string, secrets map[string]string) string {
	return secretPlaceholderRe.ReplaceAllStringFunc(tpl, func(m string) string {
		sub := secretPlaceholderRe.FindStringSubmatch(m)
		slot := "default"
		if len(sub) > 1 && sub[1] != "" {
			slot = sub[1]
		}
		if v, ok := secrets[slot]; ok {
			return v
		}
		return ""
	})
}

func (l *LiveSSH) readLoop() {
	defer func() {
		l.mu.Lock()
		close(l.closeCh)
		terminalOut := l.terminalOut
		l.mu.Unlock()
		if terminalOut != nil {
			_ = terminalOut.Close()
		}
	}()
	tmp := make([]byte, 4096)
	for {
		n, err := l.stdout.Read(tmp)
		if n > 0 {
			clean := l.redactor.ScrubBytes(append([]byte(nil), tmp[:n]...))
			l.mu.Lock()
			l.buf.Write(clean)
			if l.buf.Len() > l.maxBuf {
				excess := l.buf.Len() - l.maxBuf
				l.buf.Next(excess)
			}
			terminalOut := l.terminalOut
			l.mu.Unlock()
			select {
			case l.notify <- struct{}{}:
			default:
			}
			if terminalOut != nil {
				if _, err := terminalOut.Write(clean); err != nil {
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

// WaitForRegex waits until the rolling buffer matches pattern or timeout expires.
func (l *LiveSSH) WaitForRegex(pattern string, timeout time.Duration) error {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("invalid regex %q: %w", pattern, err)
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()

	for {
		l.mu.Lock()
		matched := re.Match(l.buf.Bytes())
		l.mu.Unlock()
		if matched {
			return nil
		}
		select {
		case <-l.notify:
		case <-l.closeCh:
			return errors.New("ssh session closed before pattern matched")
		case <-deadline.C:
			return fmt.Errorf("timed out after %s waiting for %q", timeout, pattern)
		}
	}
}

// Send writes raw bytes into the remote shell.
func (l *LiveSSH) Send(input string) error {
	_, err := io.WriteString(l.stdin, input)
	return err
}

// Snapshot returns the current scrubbed terminal buffer.
func (l *LiveSSH) Snapshot() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// ClearBuffer resets the rolling output buffer (e.g. right after login).
func (l *LiveSSH) ClearBuffer() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf.Reset()
}

// Exec runs a shell command and captures output cleanly between unique start/end markers.
func (l *LiveSSH) Exec(cmd string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tag := fmt.Sprintf("KPT_%d", time.Now().UnixNano())
	startMark := "__" + tag + "_START__"
	endMark := "__" + tag + "_END__"

	l.mu.Lock()
	startPos := l.buf.Len()
	l.mu.Unlock()

	line := fmt.Sprintf("printf '\\n%s\\n'; %s; printf '\\n%s\\n'\n", startMark, cmd, endMark)
	if err := l.Send(line); err != nil {
		return "", err
	}

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		l.mu.Lock()
		full := l.buf.String()
		l.mu.Unlock()

		var slice string
		if startPos <= len(full) {
			slice = full[startPos:]
		} else {
			slice = full
		}
		// Match the echoed output markers on their own lines (after the echoed command line).
		sIdx := strings.LastIndex(slice, "\n"+startMark)
		if sIdx >= 0 {
			afterStart := slice[sIdx+len("\n"+startMark):]
			afterStart = strings.TrimLeft(afterStart, "\r\n")
			eIdx := strings.Index(afterStart, endMark)
			if eIdx >= 0 {
				return strings.TrimRight(afterStart[:eIdx], "\r\n"), nil
			}
		}

		select {
		case <-l.notify:
		case <-l.closeCh:
			return "", errors.New("ssh session closed while running command")
		case <-deadline.C:
			return "", fmt.Errorf("command timed out after %s", timeout)
		}
	}
}

// AttachPipes bridges an interactive terminal (stdin/stdout) directly to the live SSH session.
func (l *LiveSSH) AttachPipes(in io.Reader, out io.Writer) error {
	reader, writer := io.Pipe()
	defer reader.Close()

	// Subscribe under the same lock as the snapshot so no output is lost or replayed.
	l.mu.Lock()
	snapshot := l.buf.String()
	select {
	case <-l.closeCh:
		_ = writer.Close()
	default:
		l.terminalOut = writer
	}
	l.mu.Unlock()
	if _, err := io.WriteString(out, snapshot); err != nil {
		return err
	}

	go func() {
		if _, err := io.Copy(l.stdin, in); err != nil {
			_ = writer.CloseWithError(err)
			return
		}
		if err := l.stdin.Close(); err != nil {
			_ = writer.CloseWithError(err)
		}
	}()

	_, err := io.Copy(out, reader)
	return err
}

// Wait blocks until the SSH session closes.
func (l *LiveSSH) Wait() {
	<-l.closeCh
}

// Close tears down the SSH session and underlying connection.
func (l *LiveSSH) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	l.mu.Unlock()

	_ = l.stdin.Close()
	_ = l.session.Close()
	return l.client.Close()
}
