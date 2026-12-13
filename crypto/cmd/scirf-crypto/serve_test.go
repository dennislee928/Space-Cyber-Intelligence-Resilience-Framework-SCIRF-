package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// post drives the handler in-process (no network client): the request never
// leaves the test, and the path is a fixed route.
func post(t *testing.T, h http.Handler, path string, body any, out any) int {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if out != nil {
		_ = json.NewDecoder(rec.Body).Decode(out)
	}
	return rec.Code
}

func TestSignVerifyOverHTTP(t *testing.T) {
	ks, _ := loadKeyStore(filepath.Join(t.TempDir(), "keys.json"))
	srv := newMux(ks)

	msg := []byte(`{"command":"ORBIT_ADJUST"}`)
	var s signResp
	if code := post(t, srv, "/v1/sign", signReq{"ml-dsa-65", msg}, &s); code != 200 {
		t.Fatalf("sign status %d", code)
	}
	var v verifyResp
	post(t, srv, "/v1/verify", verifyReq{Algorithm: "ml-dsa-65", Message: msg, Signature: s.Signature}, &v)
	if !v.Valid {
		t.Fatalf("valid signature rejected: %+v", v)
	}
	post(t, srv, "/v1/verify", verifyReq{Algorithm: "ml-dsa-65", Message: []byte("forged"), Signature: s.Signature}, &v)
	if v.Valid {
		t.Fatal("forged message accepted")
	}

	// Keys persist across restarts.
	ks2, err := loadKeyStore(ks.path)
	if err != nil || !bytes.Equal(ks2.Sig["ml-dsa-65"].Public, s.PublicKey) {
		t.Fatal("key not persisted")
	}
}

func TestKEMOverHTTP(t *testing.T) {
	ks, _ := loadKeyStore("")
	srv := newMux(ks)
	var e encapResp
	post(t, srv, "/v1/kem/encapsulate", encapReq{Algorithm: "hpke-mlkem768-x25519"}, &e)
	var d decapResp
	post(t, srv, "/v1/kem/decapsulate", decapReq{"hpke-mlkem768-x25519", e.Ciphertext}, &d)
	if e.SecretFingerprint == "" || e.SecretFingerprint != d.SecretFingerprint {
		t.Fatalf("fingerprints differ: %q vs %q", e.SecretFingerprint, d.SecretFingerprint)
	}
}

func TestRejectsUnknownFieldsAndAlgorithms(t *testing.T) {
	ks, _ := loadKeyStore("")
	srv := newMux(ks)
	if code := post(t, srv, "/v1/sign", map[string]any{"algorithm": "ed25519", "message": "", "x": 1}, nil); code != 400 {
		t.Fatalf("unknown field: status %d", code)
	}
	if code := post(t, srv, "/v1/sign", signReq{"rsa-512", []byte("m")}, nil); code != 400 {
		t.Fatalf("unknown alg: status %d", code)
	}
}
