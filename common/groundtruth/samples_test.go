package groundtruth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestFetchKeyTemplateAndDecryptWithTemplate(t *testing.T) {
	ctx := make([]byte, 0x8000)
	state := make([]byte, 0x2100)
	payload := map[string]any{
		"code": 0,
		"msg":  "SUCCESS",
		"data": map[string]any{
			"adamId":     "12345",
			"keyUri":     "skd://itunes.apple.com/test",
			"contentKey": "0011223344556677",
			"ctx":        base64.StdEncoding.EncodeToString(ctx),
			"state":      base64.StdEncoding.EncodeToString(state),
			"rcx":        "0x1",
			"rax":        "0x2",
			"rdx":        "0x3",
			"r9":         "0x4",
			"rbp":        "0x5",
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/key" {
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("adamId") != "12345" || r.URL.Query().Get("uri") != "skd://itunes.apple.com/test" {
			t.Errorf("unexpected query %q", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
	}))
	defer srv.Close()

	workPath := filepath.Join(t.TempDir(), "key.json")
	got, err := FetchKeyTemplate(srv.Client(), srv.URL, "12345", "skd://itunes.apple.com/test", workPath)
	if err != nil {
		t.Fatalf("FetchKeyTemplate failed: %v", err)
	}
	if got.Arch != "x86_64" {
		t.Fatalf("arch = %q, want x86_64", got.Arch)
	}
	if got.KeyBytes != len("0011223344556677") {
		t.Fatalf("KeyBytes = %d, want %d", got.KeyBytes, len("0011223344556677"))
	}
	if got.Template == nil {
		t.Fatal("Template is nil")
	}

	sample := make([]byte, 37)
	for i := range sample {
		sample[i] = byte(i + 1)
	}
	plain, aligned, err := DecryptWithTemplate(got.Template, sample)
	if err != nil {
		t.Fatalf("DecryptWithTemplate failed: %v", err)
	}
	if aligned != 32 {
		t.Fatalf("aligned = %d, want 32", aligned)
	}
	if !bytes.Equal(plain[aligned:], sample[aligned:]) {
		t.Fatalf("unaligned tail changed")
	}

	if _, _, err := DecryptWithTemplate(got.Template, make([]byte, 15)); err == nil {
		t.Fatal("expected error for sample shorter than 16 bytes")
	}
}

func TestFetchKeyTemplateEnvelopeError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":500,"msg":"key retrieval failed"}`))
	}))
	defer srv.Close()

	if _, err := FetchKeyTemplate(srv.Client(), srv.URL, "12345", "skd://x", ""); err == nil {
		t.Fatal("expected error on nonzero envelope code")
	}
}
