package agility

import (
	"bytes"
	"testing"
)

func TestKEMRoundTripAndTamper(t *testing.T) {
	for _, name := range KEMNames() {
		t.Run(name, func(t *testing.T) {
			k, _ := LookupKEM(name)
			pub, priv, err := k.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			ss, ct, err := k.Encapsulate(pub)
			if err != nil {
				t.Fatal(err)
			}
			got, err := k.Decapsulate(priv, ct)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(ss, got) {
				t.Fatal("shared secret mismatch")
			}
			// A tampered ciphertext must not yield the same secret
			// (ML-KEM uses implicit rejection; HPKE returns an error).
			bad := bytes.Clone(ct)
			bad[len(bad)-1] ^= 0x01
			got2, err := k.Decapsulate(priv, bad)
			if err == nil && bytes.Equal(ss, got2) {
				t.Fatal("tampered ciphertext accepted")
			}
		})
	}
}

func TestSignerRoundTripAndTamper(t *testing.T) {
	msg := []byte(`{"command":"SET_MODE","params":{"mode":"SAFE"},"satelliteId":"SAT-1"}`)
	for _, name := range SignerNames() {
		t.Run(name, func(t *testing.T) {
			s, _ := LookupSigner(name)
			pub, priv, err := s.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			sig, err := s.Sign(priv, msg)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Verify(pub, msg, sig); err != nil {
				t.Fatalf("valid signature rejected: %v", err)
			}
			tampered := bytes.Clone(msg)
			tampered[5] ^= 0x01
			if s.Verify(pub, tampered, sig) == nil {
				t.Fatal("tampered message accepted")
			}
			badSig := bytes.Clone(sig)
			badSig[len(badSig)/2] ^= 0x01
			if s.Verify(pub, msg, badSig) == nil {
				t.Fatal("tampered signature accepted")
			}
		})
	}
}

// Sizes must match FIPS 203 / FIPS 204 parameter tables.
func TestStandardSizes(t *testing.T) {
	kemCases := map[string][2]int{ // public key, ciphertext
		"ml-kem-512":  {800, 768},
		"ml-kem-768":  {1184, 1088},
		"ml-kem-1024": {1568, 1568},
		"x-wing":      {1216, 1120}, // ML-KEM-768 + X25519 (draft-connolly-cfrg-xwing-kem)
	}
	for name, want := range kemCases {
		k, _ := LookupKEM(name)
		pub, _, _ := k.GenerateKey()
		_, ct, _ := k.Encapsulate(pub)
		if len(pub) != want[0] || len(ct) != want[1] {
			t.Errorf("%s: pk=%d ct=%d, want %v", name, len(pub), len(ct), want)
		}
	}
	sigCases := map[string][2]int{ // public key, signature
		"ml-dsa-44": {1312, 2420},
		"ml-dsa-65": {1952, 3309},
		"ml-dsa-87": {2592, 4627},
		"ed25519":   {32, 64},
	}
	for name, want := range sigCases {
		s, _ := LookupSigner(name)
		pub, priv, _ := s.GenerateKey()
		sig, _ := s.Sign(priv, []byte("x"))
		if len(pub) != want[0] || len(sig) != want[1] {
			t.Errorf("%s: pk=%d sig=%d, want %v", name, len(pub), len(sig), want)
		}
	}
}

func TestCompositeRejectsStrippedComponent(t *testing.T) {
	c, _ := LookupSigner("ed25519+ml-dsa-65")
	ed, _ := LookupSigner("ed25519")
	pub, priv, _ := c.GenerateKey()
	msg := []byte("cmd")
	sig, _ := c.Sign(priv, msg)
	pa, _, _ := split(pub)
	sa, _, _ := split(sig)
	if ed.Verify(pa, msg, sa) == nil {
		t.Fatal("composite component verified standalone; binding missing")
	}
}

func TestLookupUnknown(t *testing.T) {
	if _, err := LookupKEM("rsa-512"); err == nil {
		t.Fatal("expected error")
	}
	if _, err := LookupSigner("rsa-512"); err == nil {
		t.Fatal("expected error")
	}
}
