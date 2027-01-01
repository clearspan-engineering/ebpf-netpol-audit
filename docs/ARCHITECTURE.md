# Architecture (`ebpf-netpol-audit`)

This document outlines the C4 architecture of `ebpf-netpol-audit`, a read-only Cilium Hubble flow analyzer, enforcement blast-radius auditor, and least-privilege `CiliumNetworkPolicy` synthesizer.

## C4 Level 1 — System Context

```mermaid
flowchart LR
    SRE["Platform / Security Architect"] -->|"Captures Hubble JSONL flows"| Hubble["Cilium Hubble Relay (Read-Only)"]
    Hubble -->|"hubble observe -o json"| Audit["ebpf-netpol-audit CLI (Go Binary)"]
    Repo["GitOps Repo (Existing NetworkPolicies)"] -->|"--existing-policies"| Audit
    Audit -->|"Synthesized CiliumNetworkPolicy YAML"| GitPR["GitOps PR (Audit Mode -> Enforced)"]
    Audit -->|"Blast-Radius & Risk Report (Terminal/MD/JSON/SARIF)"| SRE
```

## C4 Level 2 — Container & Package Architecture

```mermaid
flowchart TB
    CLI["cmd/ebpf-netpol-audit (CLI & CI Gate)"]
    Hubble["internal/hubble (JSONL/Array Parser, DNS IP->FQDN Correlator & Label Normalizer)"]
    Pol["internal/policy (YAML Policy Loader, Rule Evaluator & CiliumNetworkPolicy Synthesizer)"]
    Anl["internal/analyzer (Blast-Radius Diff, Security Risk Engine & Readiness Scorer)"]
    Rep["internal/report (Terminal, Markdown, YAML, JSON & SARIF v2.1.0)"]

    CLI --> Hubble
    CLI --> Pol
    CLI --> Anl
    CLI --> Rep
    Pol --> Hubble
    Anl --> Hubble
    Anl --> Pol
    Rep --> Anl
```

## C4 Level 3 — Analysis & Synthesis Pipeline

```mermaid
flowchart LR
    Raw["Hubble JSONL Flows"] --> Pass1["Pass 1: Correlate L7 DNS Answer IPs -> FQDNs"]
    Pass1 --> Pass2["Pass 2: Skip Reply Packets & Normalize Workload Selectors"]
    Pass2 --> Risks["Security Risk Checks (IMDS / Raw World / Cleartext / Kube-API)"]
    Pass2 --> Diff["Blast-Radius Evaluator vs Existing Policies (BLAST-01)"]
    Pass2 --> Synth["Least-Privilege CiliumNetworkPolicy Synthesizer (L3/L4/L7 + Excludes IMDS/Raw-IP)"]
    Risks & Diff & Synth --> Report["Rollout Verdict (SAFE_TO_ENFORCE / AUDIT_MODE_FIRST / DO_NOT_ENFORCE)"]
```

## Security & Operational Guardrails
- **Never Auto-Allows Dangerous Observed Traffic:** Observed flows to Cloud IMDS (`169.254.169.254` / `169.254.170.2`) and unresolved raw internet IPs are intentionally excluded from synthesized allowlists and surfaced as inline YAML warnings plus `CRITICAL`/`HIGH` audit findings.
- **Filesystem & Capture Caps:** Flow captures are capped at 128 MiB (`4 MiB` per JSONL line); existing policy directory walks reject symlinks and enforce depth (16), file count (1,000), per-file (10 MiB), and total (64 MiB) bounds.
- **Safe Output Generation:** Synthesized policy filenames are strictly sanitized to RFC-1123 Kubernetes names, written with `0600` permissions, and untrusted Hubble/K8s labels are stripped of ANSI/control bytes before rendering.
