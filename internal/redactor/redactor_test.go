package redactor

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestRedactorScrubsRawAndBase64AcrossChunkBoundaries(t *testing.T) {
	secret := "ghp_SuperSecretToken987654321"
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))

	r := New([]SecretEntry{{Label: "github", Value: []byte(secret)}})

	var dst bytes.Buffer
	sw := NewStreamWriter(&dst, r)

	// Feed payload 5 bytes at a time so both raw and base64 secrets are split across writes.
	payload := "header: Bearer " + secret + " | encoded=" + b64 + " | done\n"
	for i := 0; i < len(payload); i += 5 {
		end := i + 5
		if end > len(payload) {
			end = len(payload)
		}
		if _, err := sw.Write([]byte(payload[i:end])); err != nil {
			t.Fatalf("write failed: %v", err)
		}
	}
	if err := sw.Flush(); err != nil {
		t.Fatalf("flush failed: %v", err)
	}

	out := dst.String()
	if strings.Contains(out, secret) {
		t.Fatalf("raw secret leaked in output: %q", out)
	}
	if strings.Contains(out, b64) {
		t.Fatalf("base64 secret leaked in output: %q", out)
	}
	if strings.Count(out, "[REDACTED:github]") != 2 {
		t.Fatalf("expected 2 redactions, got output: %q", out)
	}
}
