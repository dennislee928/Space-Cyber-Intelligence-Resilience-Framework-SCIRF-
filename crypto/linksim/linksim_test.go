package linksim

import (
	"math/rand/v2"
	"testing"
	"time"
)

func TestDeterministicForSeed(t *testing.T) {
	l := Profiles["leo-uhf"]
	a := l.Run([]int{1184, 1088}, 200, 7)
	b := l.Run([]int{1184, 1088}, 200, 7)
	if a != b {
		t.Fatalf("same seed gave different results: %+v vs %+v", a, b)
	}
}

func TestLosslessIsAnalytic(t *testing.T) {
	l := Link{Name: "x", BandwidthBps: 8000, RTT: 100 * time.Millisecond, MTU: 110, HeaderBytes: 10}
	r := l.Simulate([]int{200}, rand.New(rand.NewPCG(1, 2)))
	// 2 packets → 220 wire bytes → 1760 bits / 8000 bps = 220 ms, + 50 ms propagation.
	if r.Packets != 2 || r.WireBytes != 220 || r.Duration != 270*time.Millisecond {
		t.Fatalf("unexpected result %+v", r)
	}
}

func TestLargerPayloadIsSlower(t *testing.T) {
	l := Profiles["leo-sband"]
	small := l.Run([]int{64 + 64}, 500, 1)   // Ed25519 command
	large := l.Run([]int{64 + 3309}, 500, 1) // ML-DSA-65 command
	if large.MeanMs <= small.MeanMs {
		t.Fatalf("expected ML-DSA-65 exchange slower: %v vs %v", large.MeanMs, small.MeanMs)
	}
}

func TestProfilesValid(t *testing.T) {
	for name, l := range Profiles {
		if err := l.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
