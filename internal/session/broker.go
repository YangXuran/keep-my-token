package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/YangXuran/keep-my-token/internal/quirk"
)

// AuthPayload is transferred once over loopback IPC from the broker to the auth driver.
type AuthPayload struct {
	CredentialID string            `json:"credential_id"`
	Recipe       quirk.Recipe      `json:"recipe"`
	Secrets      map[string]string `json:"secrets"` // "default" and optional slot names
}

// ReadyReport is sent back by the auth driver once login succeeds or fails.
type ReadyReport struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Control string `json:"control,omitempty"` // Optional control endpoint for builtin daemon backend
	Token   string `json:"token,omitempty"`   // Optional session control bearer token
	PID     int    `json:"pid,omitempty"`
}

// TicketBroker serves a one-time AuthPayload over loopback HTTP and waits for the driver's ReadyReport.
type TicketBroker struct {
	mu       sync.Mutex
	ticket   string
	payload  *AuthPayload
	redeemed bool
	readyCh  chan ReadyReport
	server   *http.Server
	addr     string
}

// StartTicketBroker starts a short-lived loopback server for zero-leak credential handoff.
func StartTicketBroker(payload *AuthPayload) (*TicketBroker, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	ticket := hex.EncodeToString(raw)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}

	b := &TicketBroker{
		ticket:  ticket,
		payload: payload,
		readyCh: make(chan ReadyReport, 1),
		addr:    ln.Addr().String(),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/redeem", b.handleRedeem)
	mux.HandleFunc("/ready", b.handleReady)

	b.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = b.server.Serve(ln)
	}()
	return b, nil
}

func (b *TicketBroker) Addr() string   { return b.addr }
func (b *TicketBroker) Ticket() string { return b.ticket }

func (b *TicketBroker) handleRedeem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-KMT-Ticket") != b.ticket {
		http.Error(w, "invalid ticket", http.StatusUnauthorized)
		return
	}
	b.mu.Lock()
	if b.redeemed || b.payload == nil {
		b.mu.Unlock()
		http.Error(w, "ticket already redeemed", http.StatusGone)
		return
	}
	b.redeemed = true
	p := b.payload
	b.payload = nil // Wipe reference immediately after one-time handoff.
	b.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(p)
}

func (b *TicketBroker) handleReady(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-KMT-Ticket") != b.ticket {
		http.Error(w, "invalid ticket", http.StatusUnauthorized)
		return
	}
	var rep ReadyReport
	if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	select {
	case b.readyCh <- rep:
	default:
	}
	w.WriteHeader(http.StatusOK)
}

// WaitReady waits until the spawned driver reports login completion or timeout expires.
func (b *TicketBroker) WaitReady(timeout time.Duration) (ReadyReport, error) {
	select {
	case rep := <-b.readyCh:
		return rep, nil
	case <-time.After(timeout):
		return ReadyReport{}, errors.New("timed out waiting for auth driver to complete login")
	}
}

// Close shuts down the ephemeral broker server.
func (b *TicketBroker) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = b.server.Shutdown(ctx)
}

// RedeemTicket fetches the one-time AuthPayload from a running TicketBroker.
func RedeemTicket(brokerAddr, ticket string) (*AuthPayload, error) {
	req, err := http.NewRequest(http.MethodPost, "http://"+brokerAddr+"/redeem", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-KMT-Ticket", ticket)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ticket redemption failed: HTTP %d", resp.StatusCode)
	}
	var payload AuthPayload
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	return &payload, nil
}

// ReportReady notifies the TicketBroker that authentication succeeded or failed.
func ReportReady(brokerAddr, ticket string, rep ReadyReport) error {
	body, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+brokerAddr+"/ready", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-KMT-Ticket", ticket)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}
