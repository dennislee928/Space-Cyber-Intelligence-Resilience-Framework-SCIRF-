package agility

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

func init() {
	registerKEM(ecdhKEM{name: "ecdh-x25519", curve: ecdh.X25519(), std: "RFC 7748"})
	registerKEM(ecdhKEM{name: "ecdh-p256", curve: ecdh.P256(), std: "SP 800-56A"})
	registerKEM(mlkem768{})
	registerKEM(mlkem1024{})

	// HPKE (RFC 9180) suites: KEM + HKDF-SHA256 + AES-256-GCM sealing a fresh
	// 32-byte secret. Use these for like-for-like classical / PQ / hybrid
	// comparisons, because each one includes the same KDF and AEAD cost.
	registerKEM(hpkeKEM{name: "hpke-x25519", kem: hpke.DHKEM(ecdh.X25519()), fam: Classical, std: "RFC 9180 DHKEM(X25519)"})
	registerKEM(hpkeKEM{name: "hpke-mlkem768", kem: hpke.MLKEM768(), fam: PQC, std: "RFC 9180 + FIPS 203"})
	registerKEM(hpkeKEM{name: "hpke-mlkem768-x25519", kem: hpke.MLKEM768X25519(), fam: Hybrid, std: "RFC 9180 + FIPS 203 hybrid (X25519)"})
	registerKEM(hpkeKEM{name: "hpke-mlkem768-p256", kem: hpke.MLKEM768P256(), fam: Hybrid, std: "RFC 9180 + FIPS 203 hybrid (P-256)"})
	registerKEM(hpkeKEM{name: "hpke-mlkem1024", kem: hpke.MLKEM1024(), fam: PQC, std: "RFC 9180 + FIPS 203"})
}

// ---------------------------------------------------------------- ECDH as KEM

// ecdhKEM is ephemeral-static ECDH: ciphertext = ephemeral public key,
// shared secret = SHA-256(Z || ephemeral pub || static pub).
type ecdhKEM struct {
	name  string
	curve ecdh.Curve
	std   string
}

func (k ecdhKEM) Name() string     { return k.name }
func (k ecdhKEM) Family() Family   { return Classical }
func (k ecdhKEM) Standard() string { return k.std }

func (k ecdhKEM) GenerateKey() ([]byte, []byte, error) {
	priv, err := k.curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv.PublicKey().Bytes(), priv.Bytes(), nil
}

func (k ecdhKEM) Encapsulate(pub []byte) ([]byte, []byte, error) {
	peer, err := k.curve.NewPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	eph, err := k.curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	z, err := eph.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	ct := eph.PublicKey().Bytes()
	return kdf(z, ct, pub), ct, nil
}

func (k ecdhKEM) Decapsulate(privBytes, ct []byte) ([]byte, error) {
	priv, err := k.curve.NewPrivateKey(privBytes)
	if err != nil {
		return nil, err
	}
	eph, err := k.curve.NewPublicKey(ct)
	if err != nil {
		return nil, err
	}
	z, err := priv.ECDH(eph)
	if err != nil {
		return nil, err
	}
	return kdf(z, ct, priv.PublicKey().Bytes()), nil
}

func kdf(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// ---------------------------------------------------------------- ML-KEM (FIPS 203)

type mlkem768 struct{}

func (mlkem768) Name() string     { return "ml-kem-768" }
func (mlkem768) Family() Family   { return PQC }
func (mlkem768) Standard() string { return "FIPS 203" }
func (mlkem768) GenerateKey() ([]byte, []byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	return dk.EncapsulationKey().Bytes(), dk.Bytes(), nil
}
func (mlkem768) Encapsulate(pub []byte) ([]byte, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey768(pub)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	return ss, ct, nil
}
func (mlkem768) Decapsulate(priv, ct []byte) ([]byte, error) {
	dk, err := mlkem.NewDecapsulationKey768(priv)
	if err != nil {
		return nil, err
	}
	return dk.Decapsulate(ct)
}

type mlkem1024 struct{}

func (mlkem1024) Name() string     { return "ml-kem-1024" }
func (mlkem1024) Family() Family   { return PQC }
func (mlkem1024) Standard() string { return "FIPS 203" }
func (mlkem1024) GenerateKey() ([]byte, []byte, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, nil, err
	}
	return dk.EncapsulationKey().Bytes(), dk.Bytes(), nil
}
func (mlkem1024) Encapsulate(pub []byte) ([]byte, []byte, error) {
	ek, err := mlkem.NewEncapsulationKey1024(pub)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	return ss, ct, nil
}
func (mlkem1024) Decapsulate(priv, ct []byte) ([]byte, error) {
	dk, err := mlkem.NewDecapsulationKey1024(priv)
	if err != nil {
		return nil, err
	}
	return dk.Decapsulate(ct)
}

// ---------------------------------------------------------------- HPKE suites

var hpkeInfo = []byte("SCIRF key establishment v1")

type hpkeKEM struct {
	name string
	kem  hpke.KEM
	fam  Family
	std  string
}

func (k hpkeKEM) Name() string     { return k.name }
func (k hpkeKEM) Family() Family   { return k.fam }
func (k hpkeKEM) Standard() string { return k.std }

func (k hpkeKEM) GenerateKey() ([]byte, []byte, error) {
	sk, err := k.kem.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	priv, err := sk.Bytes()
	if err != nil {
		return nil, nil, err
	}
	return sk.PublicKey().Bytes(), priv, nil
}

func (k hpkeKEM) Encapsulate(pub []byte) ([]byte, []byte, error) {
	pk, err := k.kem.NewPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, nil, err
	}
	ct, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), hpkeInfo, secret)
	if err != nil {
		return nil, nil, err
	}
	return secret, ct, nil
}

func (k hpkeKEM) Decapsulate(priv, ct []byte) ([]byte, error) {
	sk, err := k.kem.NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	secret, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.AES256GCM(), hpkeInfo, ct)
	if err != nil {
		return nil, errors.Join(ErrDecapsulation, err)
	}
	return secret, nil
}

// ErrDecapsulation is returned when an authenticated KEM rejects a ciphertext.
var ErrDecapsulation = errors.New("agility: decapsulation failed")
