package agility

// Mechanisms the Go standard library does not provide, taken from Cloudflare
// CIRCL (no SCIRF-written cryptography):
//   - ML-KEM-512 (FIPS 203): crypto/mlkem only ships 768 and 1024.
//   - X-Wing (draft-connolly-cfrg-xwing-kem): the X25519+ML-KEM-768 hybrid
//     KEM with a SHA3 combiner, usable directly as a raw KEM. The stdlib
//     MLKEM768X25519 is only reachable through HPKE (hpke-mlkem768-x25519).

import (
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/xwing"
)

func init() {
	registerKEM(circlKEM{name: "ml-kem-512", scheme: mlkem512.Scheme(), fam: PQC, std: "FIPS 203 (CIRCL)"})
	registerKEM(circlKEM{name: "x-wing", scheme: xwing.Scheme(), fam: Hybrid,
		std: "draft-connolly-cfrg-xwing-kem (X25519+ML-KEM-768, CIRCL)"})
}

type circlKEM struct {
	name   string
	scheme kem.Scheme
	fam    Family
	std    string
}

func (k circlKEM) Name() string     { return k.name }
func (k circlKEM) Family() Family   { return k.fam }
func (k circlKEM) Standard() string { return k.std }

func (k circlKEM) GenerateKey() ([]byte, []byte, error) {
	pk, sk, err := k.scheme.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	pub, err := pk.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	priv, err := sk.MarshalBinary()
	return pub, priv, err
}

func (k circlKEM) Encapsulate(pub []byte) ([]byte, []byte, error) {
	pk, err := k.scheme.UnmarshalBinaryPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	ct, ss, err := k.scheme.Encapsulate(pk) // CIRCL order: (ciphertext, shared secret)
	return ss, ct, err
}

func (k circlKEM) Decapsulate(priv, ct []byte) ([]byte, error) {
	sk, err := k.scheme.UnmarshalBinaryPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return k.scheme.Decapsulate(sk, ct)
}
