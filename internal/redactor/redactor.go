package redactor

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/url"
	"sort"
	"strings"
	"sync"
)

type pattern struct {
	needle      []byte
	replacement []byte
}

// Redactor scrubs raw and encoded forms of secrets from text and byte streams.
type Redactor struct {
	patterns []pattern
	maxLen   int
}

// SecretEntry associates a credential label with its raw secret bytes.
type SecretEntry struct {
	Label string
	Value []byte
}

// New creates a Redactor that detects raw, trimmed, base64, and URL-encoded forms of each secret.
func New(entries []SecretEntry) *Redactor {
	seen := make(map[string]struct{})
	var pats []pattern

	add := func(raw string, label string) {
		if len(raw) < 4 {
			// Avoid false positives on tiny strings like "123" or single chars.
			return
		}
		if _, ok := seen[raw]; ok {
			return
		}
		seen[raw] = struct{}{}
		rep := "[REDACTED]"
		if label != "" {
			rep = "[REDACTED:" + label + "]"
		}
		pats = append(pats, pattern{
			needle:      []byte(raw),
			replacement: []byte(rep),
		})
	}

	for _, e := range entries {
		if len(e.Value) == 0 {
			continue
		}
		raw := string(e.Value)
		trimmed := strings.TrimSpace(raw)

		add(raw, e.Label)
		if trimmed != raw {
			add(trimmed, e.Label)
		}
		if len(trimmed) >= 4 {
			add(base64.StdEncoding.EncodeToString([]byte(trimmed)), e.Label)
			add(base64.RawStdEncoding.EncodeToString([]byte(trimmed)), e.Label)
			add(base64.URLEncoding.EncodeToString([]byte(trimmed)), e.Label)
			add(url.QueryEscape(trimmed), e.Label)
		}
	}

	// Longest patterns first so full matches win over substrings.
	sort.Slice(pats, func(i, j int) bool {
		return len(pats[i].needle) > len(pats[j].needle)
	})

	maxLen := 0
	if len(pats) > 0 {
		maxLen = len(pats[0].needle)
	}
	return &Redactor{
		patterns: pats,
		maxLen:   maxLen,
	}
}

// ScrubBytes replaces all secret patterns in b.
func (r *Redactor) ScrubBytes(b []byte) []byte {
	if r == nil || len(r.patterns) == 0 || len(b) == 0 {
		return b
	}
	out := b
	for _, p := range r.patterns {
		if bytes.Contains(out, p.needle) {
			out = bytes.ReplaceAll(out, p.needle, p.replacement)
		}
	}
	return out
}

// ScrubString replaces all secret patterns in s.
func (r *Redactor) ScrubString(s string) string {
	if r == nil || len(r.patterns) == 0 || s == "" {
		return s
	}
	return string(r.ScrubBytes([]byte(s)))
}

// ContainsSecret reports whether s contains any registered secret pattern.
func (r *Redactor) ContainsSecret(s string) bool {
	if r == nil || len(r.patterns) == 0 || s == "" {
		return false
	}
	b := []byte(s)
	for _, p := range r.patterns {
		if bytes.Contains(b, p.needle) {
			return true
		}
	}
	return false
}

// StreamWriter wraps an io.Writer and scrubs secrets even when split across Write boundaries.
type StreamWriter struct {
	mu       sync.Mutex
	dst      io.Writer
	redactor *Redactor
	pending  []byte
}

// NewStreamWriter creates a boundary-safe streaming redactor writer.
func NewStreamWriter(dst io.Writer, r *Redactor) *StreamWriter {
	return &StreamWriter{
		dst:      dst,
		redactor: r,
	}
}

func (w *StreamWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.redactor == nil || w.redactor.maxLen == 0 {
		return w.dst.Write(p)
	}

	w.pending = append(w.pending, p...)
	w.pending = w.redactor.ScrubBytes(w.pending)

	// Retain up to (maxLen - 1) tail bytes to catch secrets split across chunks.
	keep := w.redactor.maxLen - 1
	if len(w.pending) <= keep {
		return len(p), nil
	}

	flushLen := len(w.pending) - keep
	if _, err := w.dst.Write(w.pending[:flushLen]); err != nil {
		return 0, err
	}
	w.pending = append([]byte(nil), w.pending[flushLen:]...)
	return len(p), nil
}

// Flush writes any remaining buffered bytes after final redaction.
func (w *StreamWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.pending) == 0 {
		return nil
	}
	cleaned := w.redactor.ScrubBytes(w.pending)
	w.pending = nil
	_, err := w.dst.Write(cleaned)
	return err
}
