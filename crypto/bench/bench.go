// Package bench measures computational cost (latency, CPU, allocations) and
// size overhead of agility mechanisms, and combines it with linksim to give
// end-to-end cost under constrained links.
package bench

import (
	"fmt"
	"runtime"
	"slices"
	"syscall"
	"time"

	"github.com/dennislee928/Space-Cyber-Intelligence-Resilience-Framework-SCIRF-/crypto/agility"
	"github.com/dennislee928/Space-Cyber-Intelligence-Resilience-Framework-SCIRF-/crypto/linksim"
)

// OpStats summarizes one operation over many iterations.
type OpStats struct {
	Iterations    int     `json:"iterations"`
	MeanUs        float64 `json:"meanUs"`
	P50Us         float64 `json:"p50Us"`
	P95Us         float64 `json:"p95Us"`
	P99Us         float64 `json:"p99Us"`
	OpsPerSec     float64 `json:"opsPerSec"`
	CPUUsPerOp    float64 `json:"cpuUsPerOp"`
	AllocsPerOp   float64 `json:"allocsPerOp"`
	BytesAllocdOp float64 `json:"bytesAllocatedPerOp"`
}

// Sizes in bytes.
type Sizes struct {
	PublicKey  int `json:"publicKey"`
	PrivateKey int `json:"privateKey"`
	Ciphertext int `json:"ciphertext,omitempty"`
	Signature  int `json:"signature,omitempty"`
}

// Result for one mechanism.
type Result struct {
	Kind      string             `json:"kind"` // kem | sig
	Algorithm string             `json:"algorithm"`
	Family    agility.Family     `json:"family"`
	Standard  string             `json:"standard"`
	Sizes     Sizes              `json:"sizes"`
	Ops       map[string]OpStats `json:"ops"`
	Links     []linksim.Summary  `json:"links,omitempty"`
}

// Config controls a benchmark run.
type Config struct {
	Iterations   int
	Links        []linksim.Link
	LinkTrials   int
	Seed         uint64
	CommandBytes int // size of the TT&C command being authenticated
}

func measure(iters int, op func() error) (OpStats, error) {
	// Warm up so one-time init does not skew results.
	for range min(iters/10+1, 50) {
		if err := op(); err != nil {
			return OpStats{}, err
		}
	}
	lat := make([]float64, iters)
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	cpu0 := cpuTime()
	start := time.Now()
	for i := range iters {
		t := time.Now()
		if err := op(); err != nil {
			return OpStats{}, err
		}
		lat[i] = float64(time.Since(t).Nanoseconds()) / 1e3
	}
	wall := time.Since(start)
	cpu := cpuTime() - cpu0
	runtime.ReadMemStats(&m1)
	slices.Sort(lat)
	var sum float64
	for _, v := range lat {
		sum += v
	}
	n := float64(iters)
	return OpStats{
		Iterations:    iters,
		MeanUs:        sum / n,
		P50Us:         linksim.Percentile(lat, 0.50),
		P95Us:         linksim.Percentile(lat, 0.95),
		P99Us:         linksim.Percentile(lat, 0.99),
		OpsPerSec:     n / wall.Seconds(),
		CPUUsPerOp:    float64(cpu.Microseconds()) / n,
		AllocsPerOp:   float64(m1.Mallocs-m0.Mallocs) / n,
		BytesAllocdOp: float64(m1.TotalAlloc-m0.TotalAlloc) / n,
	}, nil
}

func cpuTime() time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// KEM benchmarks a key-encapsulation mechanism. The link exchange modelled
// is a one-round key establishment: public key one way, ciphertext back.
func KEM(k agility.KEM, cfg Config) (Result, error) {
	pub, priv, err := k.GenerateKey()
	if err != nil {
		return Result{}, err
	}
	_, ct, err := k.Encapsulate(pub)
	if err != nil {
		return Result{}, err
	}
	r := Result{Kind: "kem", Algorithm: k.Name(), Family: k.Family(), Standard: k.Standard(),
		Sizes: Sizes{PublicKey: len(pub), PrivateKey: len(priv), Ciphertext: len(ct)}, Ops: map[string]OpStats{}}
	ops := map[string]func() error{
		"keygen":      func() error { _, _, e := k.GenerateKey(); return e },
		"encapsulate": func() error { _, _, e := k.Encapsulate(pub); return e },
		"decapsulate": func() error { _, e := k.Decapsulate(priv, ct); return e },
	}
	for _, name := range []string{"keygen", "encapsulate", "decapsulate"} {
		if r.Ops[name], err = measure(cfg.Iterations, ops[name]); err != nil {
			return Result{}, fmt.Errorf("%s %s: %w", k.Name(), name, err)
		}
	}
	for _, l := range cfg.Links {
		r.Links = append(r.Links, l.Run([]int{len(pub), len(ct)}, cfg.LinkTrials, cfg.Seed))
	}
	return r, nil
}

// Signer benchmarks a signature scheme. The link exchange modelled is one
// authenticated TT&C command uplink: command + signature (key pre-shared).
func Signer(s agility.Signer, cfg Config) (Result, error) {
	pub, priv, err := s.GenerateKey()
	if err != nil {
		return Result{}, err
	}
	msg := make([]byte, max(cfg.CommandBytes, 1))
	sig, err := s.Sign(priv, msg)
	if err != nil {
		return Result{}, err
	}
	r := Result{Kind: "sig", Algorithm: s.Name(), Family: s.Family(), Standard: s.Standard(),
		Sizes: Sizes{PublicKey: len(pub), PrivateKey: len(priv), Signature: len(sig)}, Ops: map[string]OpStats{}}
	ops := map[string]func() error{
		"keygen": func() error { _, _, e := s.GenerateKey(); return e },
		"sign":   func() error { _, e := s.Sign(priv, msg); return e },
		"verify": func() error { return s.Verify(pub, msg, sig) },
	}
	for _, name := range []string{"keygen", "sign", "verify"} {
		if r.Ops[name], err = measure(cfg.Iterations, ops[name]); err != nil {
			return Result{}, fmt.Errorf("%s %s: %w", s.Name(), name, err)
		}
	}
	for _, l := range cfg.Links {
		r.Links = append(r.Links, l.Run([]int{len(msg) + len(sig)}, cfg.LinkTrials, cfg.Seed))
	}
	return r, nil
}
