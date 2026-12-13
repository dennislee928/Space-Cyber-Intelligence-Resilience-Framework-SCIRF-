# Threat model

Scope: the **ground segment** of a small LEO mission. That is the TT&C gateway, ground stations, mission-ops staff and AI agents, the SOC, and the CI/CD supply chain that builds them. The space segment and RF physical layer are out of scope, except for link budget and latency, which bound what authentication can cost.

Mapping follows NIST IR 8401 (*Satellite Ground Segment: Applying the Cybersecurity Framework*) and the ENISA *Space Threat Landscape* (2025).

| # | Threat | Example | NIST CSF fn / IR 8401 | Control in SCIRF | Scenario label |
|---|--------|---------|------------------------|-----------------|----------------|
| T1 | Command forgery | Unauthenticated or forged TT&C command | PR.AA, PR.DS | ML-DSA / composite command signature (`crypto_proof`) | `forged_command` |
| T2 | Replay | Valid signed command re-sent later | PR.DS | Nonce cache + freshness window | `replay` |
| T3 | Telemetry manipulation | Tampered housekeeping data hides an attack | PR.DS, DE.CM | Telemetry signature; GeoAI anomaly | `telemetry_tamper` |
| T4 | Off-window / off-site commanding | Command sent when the satellite is not visible to the claimed station, or from outside the station fence | PR.AA (location as attribute), DE.AE | Contact-window check + probabilistic geofence | `out_of_window`, `spoofed_location` |
| T5 | Location spoofing under uncertainty | IP geolocation errs by kilometres, so naive fences either block legitimate ops or admit attackers | DE.AE | Uncertainty-aware P(inside) using geo-context error profiles | `spoofed_location` |
| T6 | AI agent misuse | LLM agent issues a destructive TT&C command (prompt injection, tool misuse, evasion by wrappers) | PR.AA, GV.RR | AgentForge Guard policy; agent never gets an allow path for dangerous ops | `agent_misuse` |
| T7 | Harvest-now-decrypt-later / future CRQC | Recorded key exchange later broken | PR.DS | ML-KEM / hybrid HPKE via crypto-agility registry | — (benchmark) |
| T8 | Supply-chain compromise | Vulnerable dependency or secret in config | ID.RA, PR.PS | Vuln Sentinel, ConfigGuard, static validation, SBOM, provenance, cosign | — (CI gate) |
| T9 | External recon / web attack on ops portal | WAF-blocked scanning from IPs later seen at a station | DE.CM | CF WAF events as advisory intel (E7) | — |

## Assumptions and trust boundaries

- **Keys.** Signing keys live in `scirf-crypto`. Its keystore is in memory or in a 0600 file, so there is no HSM; the HSM gap is noted in [research-limitations](research-limitations.md).
- **Authority.** The policy stages (RBAC, crypto, geo, agent policy) are the only authority. ML and LLM components are advisory.
- **Offensive tests.** Offensive validation (Mutual-MCP) targets only loopback/RFC 1918 lab services. `mutual_mcp.assert_lab_target` refuses anything else.
- **Public data.** No live Cloudflare API and no quantum-hardware submissions are used. CF WAF input is a recorded, synthetic fixture.
