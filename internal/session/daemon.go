package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"golang.org/x/term"
)

type daemonExecReq struct {
	Command    string `json:"command"`
	TimeoutSec int    `json:"timeout_sec"`
}

type daemonExecResp struct {
	Output string `json:"output"`
	Error  string `json:"error,omitempty"`
}

// RunAuthDriver is the internal entrypoint (`kpt _auth-driver`) executed inside tmux
// or as a detached cross-platform builtin session daemon.
func RunAuthDriver(mode, brokerAddr, ticket string) error {
	payload, err := RedeemTicket(brokerAddr, ticket)
	if err != nil {
		_ = ReportReady(brokerAddr, ticket, ReadyReport{OK: false, Error: err.Error()})
		return err
	}

	fd := int(os.Stdin.Fd())
	size := defaultPTYSize
	if mode == "tmux" {
		state, err := term.MakeRaw(fd)
		if err != nil {
			err = fmt.Errorf("set tmux pane to raw mode: %w", err)
			_ = ReportReady(brokerAddr, ticket, ReadyReport{OK: false, Error: err.Error()})
			return err
		}
		defer term.Restore(fd, state)
		if width, height, err := term.GetSize(fd); err == nil && width > 0 && height > 0 {
			size = ptySize{width: width, height: height}
		}
	}

	live, err := connectAndLogin(payload, size)
	if err != nil {
		_ = ReportReady(brokerAddr, ticket, ReadyReport{OK: false, Error: err.Error()})
		return err
	}
	defer func() { _ = live.Close() }()

	// Clear login output before exposing the session.
	live.ClearBuffer()

	switch mode {
	case "tmux":
		stopResize := live.trackTerminalResize(fd, size)
		defer stopResize()
		_ = ReportReady(brokerAddr, ticket, ReadyReport{
			OK:  true,
			PID: os.Getpid(),
		})
		return live.AttachPipes(os.Stdin, os.Stdout)
	case "builtin":
		return serveBuiltinDaemon(live, brokerAddr, ticket)
	default:
		err := fmt.Errorf("unknown driver mode %q", mode)
		_ = ReportReady(brokerAddr, ticket, ReadyReport{OK: false, Error: err.Error()})
		return err
	}
}

func serveBuiltinDaemon(live *LiveSSH, brokerAddr, ticket string) error {
	tokBytes := make([]byte, 24)
	if _, err := rand.Read(tokBytes); err != nil {
		_ = ReportReady(brokerAddr, ticket, ReadyReport{OK: false, Error: err.Error()})
		return err
	}
	token := hex.EncodeToString(tokBytes)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = ReportReady(brokerAddr, ticket, ReadyReport{OK: false, Error: err.Error()})
		return err
	}

	stopCh := make(chan struct{})
	mux := http.NewServeMux()

	authCheck := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if !authCheck(w, r) {
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/exec", func(w http.ResponseWriter, r *http.Request) {
		if !authCheck(w, r) {
			return
		}
		var req daemonExecReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		timeout := time.Duration(req.TimeoutSec) * time.Second
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		out, err := live.Exec(req.Command, timeout)
		resp := daemonExecResp{Output: out}
		if err != nil {
			resp.Error = err.Error()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/read", func(w http.ResponseWriter, r *http.Request) {
		if !authCheck(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(daemonExecResp{Output: live.Snapshot()})
	})

	mux.HandleFunc("/close", func(w http.ResponseWriter, r *http.Request) {
		if !authCheck(w, r) {
			return
		}
		w.WriteHeader(http.StatusOK)
		go func() {
			_ = live.Close()
			select {
			case <-stopCh:
			default:
				close(stopCh)
			}
		}()
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		_ = srv.Serve(ln)
	}()

	_ = ReportReady(brokerAddr, ticket, ReadyReport{
		OK:      true,
		Control: ln.Addr().String(),
		Token:   token,
		PID:     os.Getpid(),
	})

	select {
	case <-stopCh:
	case <-live.closeCh:
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	return nil
}
