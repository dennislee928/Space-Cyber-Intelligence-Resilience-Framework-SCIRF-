package agility

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
)

// ErrInvalidSignature is returned by Verify when a signature does not verify.
var ErrInvalidSignature = errors.New("agility: invalid signature")

func init() {
	registerSigner(ed25519Signer{})
	registerSigner(ecdsaP256Signer{})
	registerSigner(mldsaSigner{name: "ml-dsa-44", params: mldsa.MLDSA44()})
	registerSigner(mldsaSigner{name: "ml-dsa-65", params: mldsa.MLDSA65()})
	registerSigner(mldsaSigner{name: "ml-dsa-87", params: mldsa.MLDSA87()})
	registerSigner(compositeSigner{
		name: "ed25519+ml-dsa-65",
		a:    ed25519Signer{},
		b:    mldsaSigner{name: "ml-dsa-65", params: mldsa.MLDSA65()},
	})
}

// ---------------------------------------------------------------- Ed25519

type ed25519Signer struct{}

func (ed25519Signer) Name() string     { return "ed25519" }
func (ed25519Signer) Family() Family   { return Classical }
func (ed25519Signer) Standard() string { return "RFC 8032 / FIPS 186-5" }
func (ed25519Signer) GenerateKey() ([]byte, []byte, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	return pub, priv.Seed(), err
}
func (ed25519Signer) Sign(seed, msg []byte) ([]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("ed25519: bad private key length %d", len(seed))
	}
	return ed25519.Sign(ed25519.NewKeyFromSeed(seed), msg), nil
}
func (ed25519Signer) Verify(pub, msg, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, msg, sig) {
		return ErrInvalidSignature
	}
	return nil
}

// ---------------------------------------------------------------- ECDSA P-256

type ecdsaP256Signer struct{}

func (ecdsaP256Signer) Name() string     { return "ecdsa-p256" }
func (ecdsaP256Signer) Family() Family   { return Classical }
func (ecdsaP256Signer) Standard() string { return "FIPS 186-5" }
func (ecdsaP256Signer) GenerateKey() ([]byte, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	priv, err := x509.MarshalPKCS8PrivateKey(k)
	return pub, priv, err
}
func (ecdsaP256Signer) Sign(priv, msg []byte) ([]byte, error) {
	k, err := x509.ParsePKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("ecdsa-p256: not an ECDSA key")
	}
	d := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, ek, d[:])
}
func (ecdsaP256Signer) Verify(pub, msg, sig []byte) error {
	k, err := x509.ParsePKIXPublicKey(pub)
	if err != nil {
		return ErrInvalidSignature
	}
	ek, ok := k.(*ecdsa.PublicKey)
	d := sha256.Sum256(msg)
	if !ok || !ecdsa.VerifyASN1(ek, d[:], sig) {
		return ErrInvalidSignature
	}
	return nil
}

// ---------------------------------------------------------------- ML-DSA (FIPS 204)

// mldsaContext domain-separates SCIRF signatures (FIPS 204 ctx string).
const mldsaContext = "SCIRF-TTC-v1"

type mldsaSigner struct {
	name   string
	params mldsa.Parameters
}

func (s mldsaSigner) Name() string     { return s.name }
func (s mldsaSigner) Family() Family   { return PQC }
func (s mldsaSigner) Standard() string { return "FIPS 204" }
func (s mldsaSigner) GenerateKey() ([]byte, []byte, error) {
	sk, err := mldsa.GenerateKey(s.params)
	if err != nil {
		return nil, nil, err
	}
	return sk.PublicKey().Bytes(), sk.Bytes(), nil
}
func (s mldsaSigner) Sign(priv, msg []byte) ([]byte, error) {
	sk, err := mldsa.NewPrivateKey(s.params, priv)
	if err != nil {
		return nil, err
	}
	return sk.Sign(rand.Reader, msg, &mldsa.Options{Context: mldsaContext})
}
func (s mldsaSigner) Verify(pub, msg, sig []byte) error {
	pk, err := mldsa.NewPublicKey(s.params, pub)
	if err != nil {
		return ErrInvalidSignature
	}
	if err := mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: mldsaContext}); err != nil {
		return ErrInvalidSignature
	}
	return nil
}

// ---------------------------------------------------------------- composite

// compositeSigner concatenates two independent signatures; both must verify.
// Encoding: 2-byte big-endian length of component A, then A, then B — for
// keys and for signatures. This is a SCIRF research construction for
// measuring hybrid cost, not the IETF LAMPS composite-signature format.
type compositeSigner struct {
	name string
	a, b Signer
}

func (c compositeSigner) Name() string   { return c.name }
func (c compositeSigner) Family() Family { return Hybrid }
func (c compositeSigner) Standard() string {
	return "experimental: " + c.a.Standard() + " AND " + c.b.Standard()
}

func (c compositeSigner) GenerateKey() ([]byte, []byte, error) {
	pa, sa, err := c.a.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	pb, sb, err := c.b.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	return join(pa, pb), join(sa, sb), nil
}

func (c compositeSigner) Sign(priv, msg []byte) ([]byte, error) {
	sa, sb, err := split(priv)
	if err != nil {
		return nil, err
	}
	m := c.bind(msg)
	sigA, err := c.a.Sign(sa, m)
	if err != nil {
		return nil, err
	}
	sigB, err := c.b.Sign(sb, m)
	if err != nil {
		return nil, err
	}
	return join(sigA, sigB), nil
}

func (c compositeSigner) Verify(pub, msg, sig []byte) error {
	pa, pb, err := split(pub)
	if err != nil {
		return ErrInvalidSignature
	}
	sigA, sigB, err := split(sig)
	if err != nil {
		return ErrInvalidSignature
	}
	m := c.bind(msg)
	if c.a.Verify(pa, m, sigA) != nil || c.b.Verify(pb, m, sigB) != nil {
		return ErrInvalidSignature
	}
	return nil
}

// bind prefixes the algorithm name so a component signature cannot be
// stripped out and replayed as a standalone signature.
func (c compositeSigner) bind(msg []byte) []byte {
	return append([]byte("SCIRF-composite:"+c.name+":"), msg...)
}

func join(a, b []byte) []byte {
	out := make([]byte, 0, 2+len(a)+len(b))
	out = append(out, byte(len(a)>>8), byte(len(a)))
	out = append(out, a...)
	return append(out, b...)
}

func split(x []byte) ([]byte, []byte, error) {
	if len(x) < 2 {
		return nil, nil, errors.New("composite: truncated")
	}
	n := int(x[0])<<8 | int(x[1])
	if len(x) < 2+n {
		return nil, nil, errors.New("composite: truncated")
	}
	return x[2 : 2+n], x[2+n:], nil
}
