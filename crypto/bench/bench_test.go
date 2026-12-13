package bench

import (
	"testing"

	"github.com/dennislee928/Space-Cyber-Intelligence-Resilience-Framework-SCIRF-/crypto/agility"
	"github.com/dennislee928/Space-Cyber-Intelligence-Resilience-Framework-SCIRF-/crypto/linksim"
)

func TestBenchmarksProduceSizesAndLinks(t *testing.T) {
	cfg := Config{Iterations: 5, LinkTrials: 10, CommandBytes: 128, Links: []linksim.Link{linksim.Profiles["leo-sband"]}}
	k, _ := agility.LookupKEM("ml-kem-768")
	r, err := KEM(k, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if r.Sizes.Ciphertext != 1088 || len(r.Links) != 1 || r.Ops["decapsulate"].Iterations != 5 {
		t.Fatalf("unexpected KEM result %+v", r)
	}
	s, _ := agility.LookupSigner("ml-dsa-44")
	r, err = Signer(s, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if r.Sizes.Signature != 2420 || r.Links[0].PayloadBytes != 128+2420 {
		t.Fatalf("unexpected signer result %+v", r)
	}
}
