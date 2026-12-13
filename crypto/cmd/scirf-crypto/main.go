// Command scirf-crypto is the SCIRF PQC Crypto-Agility Adapter.
//
//	scirf-crypto list
//	scirf-crypto bench [-kem a,b] [-sig a,b] [-iters N] [-links p,q] [-trials N] [-seed S] [-command-bytes N]
//	scirf-crypto serve [-addr 127.0.0.1:8090] [-keyfile keys.json]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/dennislee928/Space-Cyber-Intelligence-Resilience-Framework-SCIRF-/crypto/agility"
	"github.com/dennislee928/Space-Cyber-Intelligence-Resilience-Framework-SCIRF-/crypto/bench"
	"github.com/dennislee928/Space-Cyber-Intelligence-Resilience-Framework-SCIRF-/crypto/linksim"
)

const usage = `usage: scirf-crypto <list|bench|serve> [flags]`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "list":
		err = cmdList()
	case "bench":
		err = cmdBench(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "scirf-crypto:", err)
		os.Exit(1)
	}
}

type algInfo struct {
	Name     string         `json:"name"`
	Family   agility.Family `json:"family"`
	Standard string         `json:"standard"`
}

func listing() map[string]any {
	var kems, sigs []algInfo
	for _, n := range agility.KEMNames() {
		k, _ := agility.LookupKEM(n)
		kems = append(kems, algInfo{n, k.Family(), k.Standard()})
	}
	for _, n := range agility.SignerNames() {
		s, _ := agility.LookupSigner(n)
		sigs = append(sigs, algInfo{n, s.Family(), s.Standard()})
	}
	return map[string]any{"kem": kems, "sig": sigs, "links": linksim.Profiles}
}

func cmdList() error {
	return writeJSON(os.Stdout, listing())
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cmdBench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	kemList := fs.String("kem", strings.Join(agility.KEMNames(), ","), "KEMs to benchmark (comma-separated, empty for none)")
	sigList := fs.String("sig", strings.Join(agility.SignerNames(), ","), "signers to benchmark (comma-separated, empty for none)")
	iters := fs.Int("iters", 200, "iterations per operation")
	links := fs.String("links", strings.Join(linksim.ProfileNames(), ","), "link profiles to simulate")
	trials := fs.Int("trials", 1000, "link-simulation trials")
	seed := fs.Uint64("seed", 0, "link-simulation seed")
	cmdBytes := fs.Int("command-bytes", 128, "TT&C command size for signature exchange")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *iters < 1 || *trials < 1 {
		return fmt.Errorf("iters and trials must be >= 1")
	}
	cfg := bench.Config{Iterations: *iters, LinkTrials: *trials, Seed: *seed, CommandBytes: *cmdBytes}
	for _, n := range splitList(*links) {
		l, err := linksim.Lookup(n)
		if err != nil {
			return err
		}
		cfg.Links = append(cfg.Links, l)
	}
	var results []bench.Result
	for _, n := range splitList(*kemList) {
		k, err := agility.LookupKEM(n)
		if err != nil {
			return err
		}
		r, err := bench.KEM(k, cfg)
		if err != nil {
			return err
		}
		results = append(results, r)
	}
	for _, n := range splitList(*sigList) {
		s, err := agility.LookupSigner(n)
		if err != nil {
			return err
		}
		r, err := bench.Signer(s, cfg)
		if err != nil {
			return err
		}
		results = append(results, r)
	}
	// Unauthenticated command uplink, the reference for signature overhead.
	var commandOnly []linksim.Summary
	for _, l := range cfg.Links {
		commandOnly = append(commandOnly, l.Run([]int{*cmdBytes}, *trials, *seed))
	}
	return writeJSON(os.Stdout, map[string]any{
		"schema":           "scirf.pqc-benchmark/v1",
		"commandOnlyLinks": commandOnly,
		"timestamp":        time.Now().UTC().Format(time.RFC3339),
		"env": map[string]any{
			"go": runtime.Version(), "goos": runtime.GOOS, "goarch": runtime.GOARCH, "cpus": runtime.NumCPU(),
		},
		"config": map[string]any{
			"iterations": *iters, "linkTrials": *trials, "seed": *seed, "commandBytes": *cmdBytes,
		},
		"results": results,
	})
}

func writeJSON(f *os.File, v any) error {
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
