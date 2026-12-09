package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const tmuxSocketName = "kpt"

// SessionRecord persists metadata about an active high-security session in ~/.kpt/sessions/<id>.json.
type SessionRecord struct {
	ID          string    `json:"id"`
	Backend     string    `json:"backend"` // "tmux" or "builtin"
	TmuxName    string    `json:"tmux_name,omitempty"`
	TmuxSocket  string    `json:"tmux_socket,omitempty"`
	ControlAddr string    `json:"control_addr,omitempty"` // For builtin daemon backend
	ControlAuth string    `json:"control_auth,omitempty"` // Per-session bearer token (0600 file)
	PID         int       `json:"pid,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// Manager orchestrates opening, querying, executing in, attaching to, and closing sessions.
type Manager struct {
	sessionsDir string
	selfExe     string
}

func NewManager(sessionsDir string) (*Manager, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return &Manager{
		sessionsDir: sessionsDir,
		selfExe:     exe,
	}, nil
}

func (m *Manager) recordPath(id string) string {
	safe := strings.NewReplacer("/", "_", "\\", "_", "..", "_").Replace(id)
	return filepath.Join(m.sessionsDir, safe+".json")
}

func (m *Manager) SaveRecord(rec *SessionRecord) error {
	if err := os.MkdirAll(m.sessionsDir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(m.recordPath(rec.ID), data, 0o600)
}

func (m *Manager) LoadRecord(id string) (*SessionRecord, error) {
	data, err := os.ReadFile(m.recordPath(id))
	if err != nil {
		return nil, err
	}
	var rec SessionRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (m *Manager) RemoveRecord(id string) error {
	err := os.Remove(m.recordPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// HasTmux reports whether tmux is available on PATH (macOS / Linux / WSL).
func HasTmux() bool {
	if runtime.GOOS == "windows" {
		return false
	}
	_, err := exec.LookPath("tmux")
	return err == nil
}

// Open launches a pre-authenticated high-security session using either tmux or builtin backend.
// backendPref can be "auto" (default), "tmux", or "builtin".
func (m *Manager) Open(payload *AuthPayload, backendPref string) (*SessionRecord, error) {
	if backendPref == "" || backendPref == "auto" {
		if HasTmux() {
			backendPref = "tmux"
		} else {
			backendPref = "builtin"
		}
	}

	// If an existing healthy session is already open, reuse it.
	if existing, err := m.LoadRecord(payload.CredentialID); err == nil {
		if m.isAlive(existing) {
			return existing, nil
		}
		_ = m.RemoveRecord(payload.CredentialID)
	}

	broker, err := StartTicketBroker(payload)
	if err != nil {
		return nil, err
	}
	defer broker.Close()

	switch backendPref {
	case "tmux":
		if !HasTmux() {
			return nil, errors.New("tmux backend requested but tmux is not installed on PATH")
		}
		return m.openTmux(payload.CredentialID, broker)
	case "builtin":
		return m.openBuiltin(payload.CredentialID, broker)
	default:
		return nil, fmt.Errorf("unknown session backend %q (expected auto, tmux, or builtin)", backendPref)
	}
}

func (m *Manager) openTmux(credID string, broker *TicketBroker) (*SessionRecord, error) {
	sessName := "kpt_" + strings.NewReplacer("/", "_", "-", "_", ".", "_", ":", "_").Replace(credID)
	// Kill stale tmux session with same name if any.
	_ = exec.Command("tmux", "-L", tmuxSocketName, "kill-session", "-t", sessName).Run()

	driverCmd := fmt.Sprintf("%s _auth-driver --mode tmux --broker %s --ticket %s",
		shellQuote(m.selfExe), shellQuote(broker.Addr()), shellQuote(broker.Ticket()))

	cmd := exec.Command("tmux", "-L", tmuxSocketName, "new-session", "-d", "-s", sessName, driverCmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("start tmux session: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	rep, err := broker.WaitReady(45 * time.Second)
	if err != nil {
		_ = exec.Command("tmux", "-L", tmuxSocketName, "kill-session", "-t", sessName).Run()
		return nil, err
	}
	if !rep.OK {
		_ = exec.Command("tmux", "-L", tmuxSocketName, "kill-session", "-t", sessName).Run()
		return nil, fmt.Errorf("authentication failed: %s", rep.Error)
	}

	// Clear scrollback history right after auth so login banners/prompts are clean.
	_ = exec.Command("tmux", "-L", tmuxSocketName, "clear-history", "-t", sessName).Run()

	rec := &SessionRecord{
		ID:         credID,
		Backend:    "tmux",
		TmuxName:   sessName,
		TmuxSocket: tmuxSocketName,
		PID:        rep.PID,
		CreatedAt:  time.Now().UTC(),
	}
	if err := m.SaveRecord(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func (m *Manager) openBuiltin(credID string, broker *TicketBroker) (*SessionRecord, error) {
	cmd := exec.Command(m.selfExe, "_auth-driver",
		"--mode", "builtin",
		"--broker", broker.Addr(),
		"--ticket", broker.Ticket(),
	)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start builtin session daemon: %w", err)
	}
	// Release child process so it survives after CLI exits.
	_ = cmd.Process.Release()

	rep, err := broker.WaitReady(45 * time.Second)
	if err != nil {
		return nil, err
	}
	if !rep.OK {
		return nil, fmt.Errorf("authentication failed: %s", rep.Error)
	}

	rec := &SessionRecord{
		ID:          credID,
		Backend:     "builtin",
		ControlAddr: rep.Control,
		ControlAuth: rep.Token,
		PID:         rep.PID,
		CreatedAt:   time.Now().UTC(),
	}
	if err := m.SaveRecord(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func (m *Manager) isAlive(rec *SessionRecord) bool {
	switch rec.Backend {
	case "tmux":
		err := exec.Command("tmux", "-L", rec.TmuxSocket, "has-session", "-t", rec.TmuxName).Run()
		return err == nil
	case "builtin":
		req, err := http.NewRequest(http.MethodGet, "http://"+rec.ControlAddr+"/health", nil)
		if err != nil {
			return false
		}
		req.Header.Set("Authorization", "Bearer "+rec.ControlAuth)
		client := &http.Client{Timeout: 2 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	default:
		return false
	}
}

// List returns all active sessions, pruning dead session records automatically.
func (m *Manager) List() ([]SessionRecord, error) {
	entries, err := os.ReadDir(m.sessionsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var active []SessionRecord
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(m.sessionsDir, e.Name()))
		if err != nil {
			continue
		}
		var rec SessionRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			continue
		}
		if m.isAlive(&rec) {
			active = append(active, rec)
		} else {
			_ = os.Remove(filepath.Join(m.sessionsDir, e.Name()))
		}
	}
	return active, nil
}

// Exec runs a command inside the pre-authenticated session and returns its output.
func (m *Manager) Exec(id string, command string, timeout time.Duration) (string, error) {
	rec, err := m.LoadRecord(id)
	if err != nil {
		return "", fmt.Errorf("no active session for %q (run `kpt session open --id %s` first)", id, id)
	}
	if !m.isAlive(rec) {
		_ = m.RemoveRecord(id)
		return "", fmt.Errorf("session %q is no longer active; please reopen it", id)
	}
	switch rec.Backend {
	case "tmux":
		return m.execTmux(rec, command, timeout)
	case "builtin":
		return m.execBuiltin(rec, command, timeout)
	default:
		return "", fmt.Errorf("unsupported backend %q", rec.Backend)
	}
}

func (m *Manager) execTmux(rec *SessionRecord, command string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tag := fmt.Sprintf("KPT_%d", time.Now().UnixNano())
	startMark := "__" + tag + "_START__"
	endMark := "__" + tag + "_END__"

	line := fmt.Sprintf("printf '\\n%s\\n'; %s; printf '\\n%s\\n'", startMark, command, endMark)
	if err := exec.Command("tmux", "-L", rec.TmuxSocket, "send-keys", "-t", rec.TmuxName, "-l", line).Run(); err != nil {
		return "", err
	}
	if err := exec.Command("tmux", "-L", rec.TmuxSocket, "send-keys", "-t", rec.TmuxName, "Enter").Run(); err != nil {
		return "", err
	}

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out, err := exec.Command("tmux", "-L", rec.TmuxSocket, "capture-pane", "-t", rec.TmuxName, "-p", "-S", "-500").Output()
		if err != nil {
			return "", err
		}
		text := string(out)
		sIdx := strings.LastIndex(text, "\n"+startMark+"\n")
		if sIdx >= 0 {
			afterStart := text[sIdx+len("\n"+startMark+"\n"):]
			eIdx := strings.Index(afterStart, endMark)
			if eIdx >= 0 {
				return strings.TrimRight(afterStart[:eIdx], "\r\n"), nil
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	return "", fmt.Errorf("tmux command timed out after %s", timeout)
}

func (m *Manager) execBuiltin(rec *SessionRecord, command string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	body, _ := json.Marshal(daemonExecReq{
		Command:    command,
		TimeoutSec: int(timeout.Seconds()),
	})
	req, err := http.NewRequest(http.MethodPost, "http://"+rec.ControlAddr+"/exec", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+rec.ControlAuth)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: timeout + 5*time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var res daemonExecResp
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return "", err
	}
	if res.Error != "" {
		return res.Output, errors.New(res.Error)
	}
	return res.Output, nil
}

// Read captures recent terminal output from the session.
func (m *Manager) Read(id string, lines int) (string, error) {
	rec, err := m.LoadRecord(id)
	if err != nil {
		return "", fmt.Errorf("no active session for %q", id)
	}
	if lines <= 0 {
		lines = 100
	}
	switch rec.Backend {
	case "tmux":
		out, err := exec.Command("tmux", "-L", rec.TmuxSocket, "capture-pane", "-t", rec.TmuxName, "-p", "-S", fmt.Sprintf("-%d", lines)).Output()
		return string(out), err
	case "builtin":
		req, err := http.NewRequest(http.MethodGet, "http://"+rec.ControlAddr+"/read", nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+rec.ControlAuth)
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		var res daemonExecResp
		if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
			return "", err
		}
		return res.Output, nil
	default:
		return "", fmt.Errorf("unsupported backend %q", rec.Backend)
	}
}

// Attach connects the current human terminal interactively to the shared tmux session.
func (m *Manager) Attach(id string) error {
	rec, err := m.LoadRecord(id)
	if err != nil {
		return fmt.Errorf("no active session for %q", id)
	}
	if rec.Backend != "tmux" {
		return fmt.Errorf("interactive attach requires tmux backend (current backend is %q; use `kpt session exec` or `kpt session read`, or install tmux for shared window attach)", rec.Backend)
	}
	cmd := exec.Command("tmux", "-L", rec.TmuxSocket, "attach-session", "-t", rec.TmuxName)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// Close terminates the active session and removes its metadata record.
func (m *Manager) Close(id string) error {
	rec, err := m.LoadRecord(id)
	if err != nil {
		return m.RemoveRecord(id)
	}
	switch rec.Backend {
	case "tmux":
		_ = exec.Command("tmux", "-L", rec.TmuxSocket, "kill-session", "-t", rec.TmuxName).Run()
	case "builtin":
		req, err := http.NewRequest(http.MethodPost, "http://"+rec.ControlAddr+"/close", nil)
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+rec.ControlAuth)
			client := &http.Client{Timeout: 3 * time.Second}
			if resp, err := client.Do(req); err == nil {
				_ = resp.Body.Close()
			}
		}
	}
	return m.RemoveRecord(id)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
