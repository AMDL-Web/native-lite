// Package groundtruth holds the platform-neutral parts of the native-lite
// verification harnesses: envelope/HTTP plumbing, HLS lane discovery, sample
// extraction and the shared license check.  The per-platform commands
// (macos/groundtruth, windows/groundtruth) decide how a decrypted sample is
// proven correct: Windows compares against pure-Go Temari using the template
// /key returned for the same lane, macOS compares against a private x86-oracle
// pair or falls back to codec plausibility plus repeat stability.
package groundtruth

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// Envelope is wrapper-lite's response shape.
type Envelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"message"`
	Data json.RawMessage `json:"data"`
}

// EnvelopeGet performs a GET and decodes the envelope. Error text never
// includes a query string: those can carry tokens or signed URLs.
func EnvelopeGet(client *http.Client, u string) (Envelope, error) {
	res, err := client.Get(u)
	if err != nil {
		return Envelope{}, fmt.Errorf("GET %s: transport error", Redact(u))
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return Envelope{}, err
	}
	if res.StatusCode/100 != 2 {
		return Envelope{}, fmt.Errorf("GET %s status %d", Redact(u), res.StatusCode)
	}
	var env Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		return Envelope{}, err
	}
	return env, nil
}

// PostJSON posts a JSON body and returns the raw response and status.
func PostJSON(client *http.Client, u string, payload any) ([]byte, int, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, err
	}
	res, err := client.Post(u, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, 0, fmt.Errorf("POST %s: transport error", Redact(u))
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	return raw, res.StatusCode, err
}

// Redact drops the query and keeps only a loopback-or-remote host label.
func Redact(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return "<url>"
	}
	host := p.Host
	if host != "" && host != "127.0.0.1" && host != "localhost" && host != "::1" {
		host = "remote"
	}
	return p.Scheme + "://" + host + p.Path
}

// Fetch downloads a media playlist/segment (optionally a byte range).
func Fetch(client *http.Client, u string) ([]byte, error) {
	res, err := client.Get(u)
	if err != nil {
		return nil, fmt.Errorf("GET %s: transport error", Redact(u))
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("GET %s status %d", Redact(u), res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, 8<<20))
}

// Hash returns a short SHA-256 prefix, safe to print for ciphertext/plaintext.
func Hash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// WritePrivate writes a private file, replacing it atomically enough for a
// single-writer harness.
func WritePrivate(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}

func readPrivate(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// ErrNotAvailable marks a catalog-side "this item is not offered here" miss,
// which is not a backend error.
var ErrNotAvailable = errors.New("not available for this item")
