package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

var ErrVaultLocked = errors.New("vault is locked: run `kpt unlock` to unlock in memory (zero key on disk)")

// AgentRecord stores connection metadata for the in-memory key agent (~/.kpt/.agent.json).
// It contains NO master passphrase or secret material.
type AgentRecord struct {
	Addr      string    `json:"addr"`
	Token     string    `json:"token"`
	PID       int       `json:"pid"`
	ExpiresAt time.Time `json:"expires_at"`
}

type agentOpReq struct {
	Key   string `json:"key"`
	Value string `json:"value,omitempty"`
}

type agentOpResp struct {
	Value string `json:"value,omitempty"`
	Error string `json:"error,omitempty"`
}

// StartKeyAgent spawns a detached `kpt _key-agent` process, hands off masterPass once over stdin
// (never via CLI args, env vars, or disk), and waits until the agent is ready.
func StartKeyAgent(vaultPath, agentFile string, masterPass []byte, ttl time.Duration) (*AgentRecord, error) {
	if len(masterPass) == 0 {
		return nil, errors.New("master passphrase cannot be empty")
	}
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}

	// Verify passphrase right away if vault.enc already exists.
	if _, err := os.Stat(vaultPath); err == nil {
		fv := &FileVault{
			vaultPath: vaultPath,
			directKey: append([]byte(nil), masterPass...),
		}
		defer ZeroBytes(fv.directKey)
		if _, err := fv.loadMap(); err != nil {
			return nil, fmt.Errorf("incorrect master passphrase: %w", err)
		}
	}

	// Stop any existing agent first.
	_ = StopKeyAgent(agentFile)

	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}

	cmd := exec.Command(exe, "_key-agent",
		"--vault", vaultPath,
		"--agent-file", agentFile,
		"--ttl", ttl.String(),
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stdout = nil
	cmd.Stderr = nil

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start key agent: %w", err)
	}
	// Transfer master passphrase once over anonymous OS pipe and close immediately.
	_, writeErr := stdin.Write(masterPass)
	_ = stdin.Close()
	if writeErr != nil {
		_ = cmd.Process.Kill()
		return nil, writeErr
	}
	_ = cmd.Process.Release()

	// Wait up to 5 seconds for agentFile to appear and pass health check.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if rec, err := LoadAgentRecord(agentFile); err == nil && PingAgent(rec) {
			return rec, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, errors.New("timed out waiting for in-memory key agent to start")
}

// RunKeyAgentDaemon is the internal entrypoint (`kpt _key-agent`) that holds the master passphrase
// strictly in RAM and serves vault operations over loopback until locked, signaled, or TTL expires.
func RunKeyAgentDaemon(vaultPath, agentFile string, ttl time.Duration) error {
	passBytes, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	passBytes = []byte(strings.TrimRight(string(passBytes), "\r\n"))
	if len(passBytes) == 0 {
		return errors.New("empty passphrase on stdin")
	}
	defer ZeroBytes(passBytes)

	fv := &FileVault{
		vaultPath: vaultPath,
		directKey: passBytes,
	}

	// Ensure vault can be opened (or initialized on first Set).
	if _, err := os.Stat(vaultPath); err == nil {
		if _, err := fv.loadMap(); err != nil {
			return err
		}
	}

	tokRaw := make([]byte, 24)
	if _, err := rand.Read(tokRaw); err != nil {
		return err
	}
	token := hex.EncodeToString(tokRaw)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}

	expiresAt := time.Now().UTC().Add(ttl)
	rec := AgentRecord{
		Addr:      ln.Addr().String(),
		Token:     token,
		PID:       os.Getpid(),
		ExpiresAt: expiresAt,
	}
	recBytes, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(agentFile, recBytes, 0o600); err != nil {
		return err
	}
	defer func() { _ = os.Remove(agentFile) }()

	stopCh := make(chan struct{})
	stopOnce := func() {
		select {
		case <-stopCh:
		default:
			close(stopCh)
		}
	}

	mux := http.NewServeMux()
	authOK := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(w, r) {
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/get", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(w, r) {
			return
		}
		var req agentOpReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		val, err := fv.Get(req.Key)
		resp := agentOpResp{}
		if err != nil {
			resp.Error = err.Error()
		} else {
			resp.Value = string(val)
			ZeroBytes(val)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/set", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(w, r) {
			return
		}
		var req agentOpReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		err := fv.Set(req.Key, []byte(req.Value))
		resp := agentOpResp{}
		if err != nil {
			resp.Error = err.Error()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/delete", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(w, r) {
			return
		}
		var req agentOpReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		err := fv.Delete(req.Key)
		resp := agentOpResp{}
		if err != nil {
			resp.Error = err.Error()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/lock", func(w http.ResponseWriter, r *http.Request) {
		if !authOK(w, r) {
			return
		}
		w.WriteHeader(http.StatusOK)
		go stopOnce()
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	timer := time.NewTimer(ttl)
	defer timer.Stop()

	select {
	case <-stopCh:
	case <-timer.C:
	case <-sigCh:
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	return nil
}

// LoadAgentRecord reads ~/.kpt/.agent.json.
func LoadAgentRecord(agentFile string) (*AgentRecord, error) {
	data, err := os.ReadFile(agentFile)
	if err != nil {
		return nil, err
	}
	var rec AgentRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, err
	}
	if time.Now().After(rec.ExpiresAt) {
		_ = os.Remove(agentFile)
		return nil, ErrVaultLocked
	}
	return &rec, nil
}

// PingAgent verifies the in-memory key agent is alive and reachable.
func PingAgent(rec *AgentRecord) bool {
	if rec == nil || rec.Addr == "" {
		return false
	}
	req, err := http.NewRequest(http.MethodGet, "http://"+rec.Addr+"/health", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+rec.Token)
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// StopKeyAgent asks the running key agent to zero its memory and exit.
func StopKeyAgent(agentFile string) error {
	rec, err := LoadAgentRecord(agentFile)
	if err != nil {
		_ = os.Remove(agentFile)
		return nil
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+rec.Addr+"/lock", nil)
	if err == nil {
		req.Header.Set("Authorization", "Bearer "+rec.Token)
		client := &http.Client{Timeout: 2 * time.Second}
		if resp, err := client.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}
	_ = os.Remove(agentFile)
	return nil
}

// AgentClientVault delegates vault operations to the in-memory key agent.
type AgentClientVault struct {
	rec *AgentRecord
}

func NewAgentClientVault(rec *AgentRecord) *AgentClientVault {
	return &AgentClientVault{rec: rec}
}

func (a *AgentClientVault) BackendName() string {
	return "file(aes-256-gcm, memory-unlocked)"
}

func (a *AgentClientVault) call(endpoint string, reqBody agentOpReq) (*agentOpResp, error) {
	b, _ := json.Marshal(reqBody)
	req, err := http.NewRequest(http.MethodPost, "http://"+a.rec.Addr+endpoint, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.rec.Token)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, ErrVaultLocked
	}
	defer resp.Body.Close()
	var out agentOpResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (a *AgentClientVault) Get(key string) ([]byte, error) {
	out, err := a.call("/get", agentOpReq{Key: key})
	if err != nil {
		return nil, err
	}
	if out.Error != "" {
		if strings.Contains(out.Error, ErrSecretNotFound.Error()) {
			return nil, fmt.Errorf("%w: %s", ErrSecretNotFound, key)
		}
		return nil, errors.New(out.Error)
	}
	return []byte(out.Value), nil
}

func (a *AgentClientVault) Set(key string, value []byte) error {
	out, err := a.call("/set", agentOpReq{Key: key, Value: string(value)})
	if err != nil {
		return err
	}
	if out.Error != "" {
		return errors.New(out.Error)
	}
	return nil
}

func (a *AgentClientVault) Delete(key string) error {
	out, err := a.call("/delete", agentOpReq{Key: key})
	if err != nil {
		return err
	}
	if out.Error != "" {
		return errors.New(out.Error)
	}
	return nil
}
