package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/dennislee928/Space-Cyber-Intelligence-Resilience-Framework-SCIRF-/crypto/agility"
)

// keyPair holds base64 key material for one algorithm.
type keyPair struct {
	Public  []byte `json:"public"`
	Private []byte `json:"private"`
}

// keyStore keeps one lab key pair per algorithm, optionally persisted to a
// 0600 JSON file. It is for the isolated research environment only; real
// deployments would use an HSM / KMS behind the same interface.
type keyStore struct {
	mu   sync.Mutex
	path string
	Sig  map[string]keyPair `json:"sig"`
	KEM  map[string]keyPair `json:"kem"`
}

func loadKeyStore(path string) (*keyStore, error) {
	ks := &keyStore{path: path, Sig: map[string]keyPair{}, KEM: map[string]keyPair{}}
	if path == "" {
		return ks, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ks, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, ks); err != nil {
		return nil, fmt.Errorf("keyfile %s: %w", path, err)
	}
	return ks, nil
}

func (ks *keyStore) save() error {
	if ks.path == "" {
		return nil
	}
	b, err := json.Marshal(ks)
	if err != nil {
		return err
	}
	return os.WriteFile(ks.path, b, 0o600)
}

func (ks *keyStore) signer(alg string) (agility.Signer, keyPair, error) {
	s, err := agility.LookupSigner(alg)
	if err != nil {
		return nil, keyPair{}, err
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	kp, ok := ks.Sig[alg]
	if !ok {
		pub, priv, err := s.GenerateKey()
		if err != nil {
			return nil, keyPair{}, err
		}
		kp = keyPair{pub, priv}
		ks.Sig[alg] = kp
		if err := ks.save(); err != nil {
			return nil, keyPair{}, err
		}
	}
	return s, kp, nil
}

func (ks *keyStore) kem(alg string) (agility.KEM, keyPair, error) {
	k, err := agility.LookupKEM(alg)
	if err != nil {
		return nil, keyPair{}, err
	}
	ks.mu.Lock()
	defer ks.mu.Unlock()
	kp, ok := ks.KEM[alg]
	if !ok {
		pub, priv, err := k.GenerateKey()
		if err != nil {
			return nil, keyPair{}, err
		}
		kp = keyPair{pub, priv}
		ks.KEM[alg] = kp
		if err := ks.save(); err != nil {
			return nil, keyPair{}, err
		}
	}
	return k, kp, nil
}

// Request/response bodies. []byte fields are base64 in JSON.
type signReq struct {
	Algorithm string `json:"algorithm"`
	Message   []byte `json:"message"`
}
type signResp struct {
	Algorithm string  `json:"algorithm"`
	Signature []byte  `json:"signature"`
	PublicKey []byte  `json:"publicKey"`
	LatencyUs float64 `json:"latencyUs"`
}
type verifyReq struct {
	Algorithm string `json:"algorithm"`
	Message   []byte `json:"message"`
	Signature []byte `json:"signature"`
	PublicKey []byte `json:"publicKey,omitempty"` // default: server's key for this algorithm
}
type verifyResp struct {
	Algorithm string  `json:"algorithm"`
	Valid     bool    `json:"valid"`
	Reason    string  `json:"reason,omitempty"`
	LatencyUs float64 `json:"latencyUs"`
}
type encapReq struct {
	Algorithm string `json:"algorithm"`
	PublicKey []byte `json:"publicKey,omitempty"`
}
type encapResp struct {
	Algorithm string `json:"algorithm"`
	// Ciphertext is a KEM ciphertext; only a fingerprint of the shared secret
	// is returned, never the secret itself.
	Ciphertext        []byte `json:"ciphertext"`
	SecretFingerprint string `json:"secretFingerprint"`
}
type decapReq struct {
	Algorithm  string `json:"algorithm"`
	Ciphertext []byte `json:"ciphertext"`
}
type decapResp struct {
	Algorithm         string `json:"algorithm"`
	SecretFingerprint string `json:"secretFingerprint"`
}

func fingerprint(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

const maxBody = 1 << 20

func decode[T any](w http.ResponseWriter, r *http.Request) (T, bool) {
	var v T
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		httpError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return v, false
	}
	return v, true
}

func httpError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func newMux(ks *keyStore) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /v1/algorithms", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, listing())
	})
	mux.HandleFunc("GET /v1/keys/sig/{alg}", func(w http.ResponseWriter, r *http.Request) {
		_, kp, err := ks.signer(r.PathValue("alg"))
		if err != nil {
			httpError(w, http.StatusNotFound, err.Error())
			return
		}
		reply(w, map[string]any{"algorithm": r.PathValue("alg"), "publicKey": base64.StdEncoding.EncodeToString(kp.Public)})
	})
	mux.HandleFunc("GET /v1/keys/kem/{alg}", func(w http.ResponseWriter, r *http.Request) {
		_, kp, err := ks.kem(r.PathValue("alg"))
		if err != nil {
			httpError(w, http.StatusNotFound, err.Error())
			return
		}
		reply(w, map[string]any{"algorithm": r.PathValue("alg"), "publicKey": base64.StdEncoding.EncodeToString(kp.Public)})
	})
	mux.HandleFunc("POST /v1/sign", func(w http.ResponseWriter, r *http.Request) {
		req, ok := decode[signReq](w, r)
		if !ok {
			return
		}
		s, kp, err := ks.signer(req.Algorithm)
		if err != nil {
			httpError(w, http.StatusBadRequest, err.Error())
			return
		}
		t := time.Now()
		sig, err := s.Sign(kp.Private, req.Message)
		if err != nil {
			httpError(w, http.StatusInternalServerError, err.Error())
			return
		}
		reply(w, signResp{req.Algorithm, sig, kp.Public, us(t)})
	})
	mux.HandleFunc("POST /v1/verify", func(w http.ResponseWriter, r *http.Request) {
		req, ok := decode[verifyReq](w, r)
		if !ok {
			return
		}
		s, kp, err := ks.signer(req.Algorithm)
		if err != nil {
			httpError(w, http.StatusBadRequest, err.Error())
			return
		}
		pub := req.PublicKey
		if len(pub) == 0 {
			pub = kp.Public
		}
		t := time.Now()
		verr := s.Verify(pub, req.Message, req.Signature)
		resp := verifyResp{Algorithm: req.Algorithm, Valid: verr == nil, LatencyUs: us(t)}
		if verr != nil {
			resp.Reason = verr.Error()
		}
		reply(w, resp)
	})
	mux.HandleFunc("POST /v1/kem/encapsulate", func(w http.ResponseWriter, r *http.Request) {
		req, ok := decode[encapReq](w, r)
		if !ok {
			return
		}
		k, kp, err := ks.kem(req.Algorithm)
		if err != nil {
			httpError(w, http.StatusBadRequest, err.Error())
			return
		}
		pub := req.PublicKey
		if len(pub) == 0 {
			pub = kp.Public
		}
		ss, ct, err := k.Encapsulate(pub)
		if err != nil {
			httpError(w, http.StatusBadRequest, err.Error())
			return
		}
		reply(w, encapResp{req.Algorithm, ct, fingerprint(ss)})
	})
	mux.HandleFunc("POST /v1/kem/decapsulate", func(w http.ResponseWriter, r *http.Request) {
		req, ok := decode[decapReq](w, r)
		if !ok {
			return
		}
		k, kp, err := ks.kem(req.Algorithm)
		if err != nil {
			httpError(w, http.StatusBadRequest, err.Error())
			return
		}
		ss, err := k.Decapsulate(kp.Private, req.Ciphertext)
		if err != nil {
			httpError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		reply(w, decapResp{req.Algorithm, fingerprint(ss)})
	})
	return mux
}

func us(t time.Time) float64 { return float64(time.Since(t).Nanoseconds()) / 1e3 }

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:8090", "listen address")
	keyfile := fs.String("keyfile", "", "persist lab keys to this file (0600); empty keeps keys in memory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ks, err := loadKeyStore(*keyfile)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           newMux(ks),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	log.Printf("scirf-crypto serving on %s", *addr)
	return srv.ListenAndServe()
}
