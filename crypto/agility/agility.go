// Package agility is the SCIRF crypto-agility layer: one interface for
// classical, post-quantum (FIPS 203 / FIPS 204) and hybrid mechanisms, so the
// same TT&C command-authentication and key-establishment code can swap
// algorithms by name.
//
// Every primitive comes from the Go standard library (crypto/mlkem,
// crypto/mldsa, crypto/hpke, crypto/ecdh, crypto/ed25519, crypto/ecdsa).
// This package only composes them; it implements no cryptographic algorithm.
package agility

import (
	"fmt"
	"sort"
)

// Family classifies a mechanism for reporting.
type Family string

const (
	Classical Family = "classical"
	PQC       Family = "pqc"
	Hybrid    Family = "hybrid"
)

// KEM is a key-encapsulation mechanism. Keys and ciphertexts are opaque
// byte strings so they can be carried over any transport.
type KEM interface {
	Name() string
	Family() Family
	Standard() string
	GenerateKey() (pub, priv []byte, err error)
	Encapsulate(pub []byte) (sharedSecret, ciphertext []byte, err error)
	Decapsulate(priv, ciphertext []byte) (sharedSecret []byte, err error)
}

// Signer is a digital-signature mechanism.
type Signer interface {
	Name() string
	Family() Family
	Standard() string
	GenerateKey() (pub, priv []byte, err error)
	Sign(priv, message []byte) ([]byte, error)
	Verify(pub, message, signature []byte) error
}

var (
	kems    = map[string]KEM{}
	signers = map[string]Signer{}
)

func registerKEM(k KEM) {
	if _, dup := kems[k.Name()]; dup {
		panic("agility: duplicate KEM " + k.Name())
	}
	kems[k.Name()] = k
}

func registerSigner(s Signer) {
	if _, dup := signers[s.Name()]; dup {
		panic("agility: duplicate signer " + s.Name())
	}
	signers[s.Name()] = s
}

// LookupKEM returns the KEM registered under name.
func LookupKEM(name string) (KEM, error) {
	if k, ok := kems[name]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("unknown KEM %q (known: %v)", name, KEMNames())
}

// LookupSigner returns the signer registered under name.
func LookupSigner(name string) (Signer, error) {
	if s, ok := signers[name]; ok {
		return s, nil
	}
	return nil, fmt.Errorf("unknown signer %q (known: %v)", name, SignerNames())
}

// KEMNames lists registered KEMs, sorted.
func KEMNames() []string { return sortedKeys(kems) }

// SignerNames lists registered signers, sorted.
func SignerNames() []string { return sortedKeys(signers) }

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
