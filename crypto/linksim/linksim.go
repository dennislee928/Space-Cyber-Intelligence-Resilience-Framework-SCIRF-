// Package linksim is a deterministic, seeded model of a constrained space
// link. Given the message sizes of a protocol exchange it estimates the
// completion time, the bytes on the wire and the retransmissions. That lets
// the research compare cryptographic overhead under bandwidth, latency and
// loss without real RF hardware.
//
// Model: messages are sent sequentially, alternating direction. Each message
// is fragmented into MTU-sized packets carrying HeaderBytes of overhead. Each
// packet is lost independently with probability Loss and resent after a
// timeout of 2×RTT until it arrives. A message's time is its serialization
// time plus one-way propagation (RTT/2) plus any retransmission timeouts.
package linksim

import (
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
	"time"
)

// Link describes a channel.
type Link struct {
	Name         string        `json:"name"`
	BandwidthBps float64       `json:"bandwidthBps"`
	RTT          time.Duration `json:"rtt"`
	Loss         float64       `json:"loss"`
	MTU          int           `json:"mtu"`
	HeaderBytes  int           `json:"headerBytes"`
}

// Profiles are illustrative presets. They are order-of-magnitude values for
// comparison, not measurements of a specific mission.
var Profiles = map[string]Link{
	"leo-uhf":     {Name: "leo-uhf", BandwidthBps: 9_600, RTT: 40 * time.Millisecond, Loss: 0.02, MTU: 256, HeaderBytes: 16},
	"leo-sband":   {Name: "leo-sband", BandwidthBps: 256_000, RTT: 30 * time.Millisecond, Loss: 0.01, MTU: 1024, HeaderBytes: 24},
	"leo-xband":   {Name: "leo-xband", BandwidthBps: 50_000_000, RTT: 25 * time.Millisecond, Loss: 0.001, MTU: 1500, HeaderBytes: 40},
	"geo-ka":      {Name: "geo-ka", BandwidthBps: 20_000_000, RTT: 600 * time.Millisecond, Loss: 0.001, MTU: 1500, HeaderBytes: 40},
	"terrestrial": {Name: "terrestrial", BandwidthBps: 100_000_000, RTT: 10 * time.Millisecond, Loss: 0, MTU: 1500, HeaderBytes: 40},
}

// ProfileNames lists the preset names, sorted.
func ProfileNames() []string {
	out := make([]string, 0, len(Profiles))
	for k := range Profiles {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Lookup returns a preset profile.
func Lookup(name string) (Link, error) {
	if l, ok := Profiles[name]; ok {
		return l, nil
	}
	return Link{}, fmt.Errorf("unknown link profile %q (known: %v)", name, ProfileNames())
}

// Validate checks that the link parameters are usable.
func (l Link) Validate() error {
	switch {
	case l.BandwidthBps <= 0:
		return fmt.Errorf("link %s: bandwidth must be > 0", l.Name)
	case l.Loss < 0 || l.Loss >= 1:
		return fmt.Errorf("link %s: loss must be in [0,1)", l.Name)
	case l.MTU <= l.HeaderBytes:
		return fmt.Errorf("link %s: MTU must exceed header size", l.Name)
	}
	return nil
}

// Result of simulating one exchange.
type Result struct {
	Duration        time.Duration `json:"durationNs"`
	PayloadBytes    int           `json:"payloadBytes"`
	WireBytes       int           `json:"wireBytes"`
	Packets         int           `json:"packets"`
	Retransmissions int           `json:"retransmissions"`
}

// Simulate runs one exchange of the given message sizes (bytes).
func (l Link) Simulate(messages []int, rng *rand.Rand) Result {
	var r Result
	payloadPerPacket := l.MTU - l.HeaderBytes
	for _, size := range messages {
		packets := max(1, int(math.Ceil(float64(size)/float64(payloadPerPacket))))
		wire := size + packets*l.HeaderBytes
		sent := packets
		var timeouts time.Duration
		for range packets {
			for l.Loss > 0 && rng.Float64() < l.Loss {
				sent++
				timeouts += 2 * l.RTT
			}
		}
		// Retransmitted packets carry a full header plus an average payload.
		extraWire := (sent - packets) * (l.HeaderBytes + size/packets)
		ser := time.Duration(float64(wire+extraWire) * 8 / l.BandwidthBps * float64(time.Second))
		r.Duration += ser + l.RTT/2 + timeouts
		r.PayloadBytes += size
		r.WireBytes += wire + extraWire
		r.Packets += sent
		r.Retransmissions += sent - packets
	}
	return r
}

// Summary aggregates many seeded trials.
type Summary struct {
	Link            string  `json:"link"`
	Trials          int     `json:"trials"`
	MeanMs          float64 `json:"meanMs"`
	P50Ms           float64 `json:"p50Ms"`
	P95Ms           float64 `json:"p95Ms"`
	P99Ms           float64 `json:"p99Ms"`
	PayloadBytes    int     `json:"payloadBytes"`
	MeanWireBytes   float64 `json:"meanWireBytes"`
	MeanRetransmits float64 `json:"meanRetransmits"`
}

// Run simulates trials exchanges with a seeded RNG and summarizes them.
func (l Link) Run(messages []int, trials int, seed uint64) Summary {
	rng := rand.New(rand.NewPCG(seed, seed^0x5c1f))
	durs := make([]float64, trials)
	s := Summary{Link: l.Name, Trials: trials}
	var sumWire, sumRe float64
	for i := range trials {
		r := l.Simulate(messages, rng)
		durs[i] = float64(r.Duration) / float64(time.Millisecond)
		s.PayloadBytes = r.PayloadBytes
		sumWire += float64(r.WireBytes)
		sumRe += float64(r.Retransmissions)
	}
	sort.Float64s(durs)
	var sum float64
	for _, d := range durs {
		sum += d
	}
	s.MeanMs = sum / float64(trials)
	s.P50Ms = Percentile(durs, 0.50)
	s.P95Ms = Percentile(durs, 0.95)
	s.P99Ms = Percentile(durs, 0.99)
	s.MeanWireBytes = sumWire / float64(trials)
	s.MeanRetransmits = sumRe / float64(trials)
	return s
}

// Percentile returns the nearest-rank percentile of sorted data.
func Percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	return sorted[min(max(idx, 0), len(sorted)-1)]
}
