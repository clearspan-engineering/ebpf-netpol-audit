# ebpf-netpol-audit

[![CI](https://github.com/clearspan-engineering/ebpf-netpol-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/clearspan-engineering/ebpf-netpol-audit/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Go](https://img.shields.io/badge/Go-1.24-00ADD8?logo=go&logoColor=white)

> **Cilium eBPF Hubble flow analyzer, enforcement blast-radius auditor, and least-privilege `CiliumNetworkPolicy` synthesizer built in Go.**

Built by [Clearspan Engineering](https://clearspanengineering.com) to make Zero-Trust Kubernetes network policy rollouts safe, auditable, and repeatable.

## Why ebpf-netpol-audit?

Teams running Cilium eBPF want default-deny network policies, but applying hand-written policies directly to production risks breaking hidden dependencies (DNS lookups, payment webhooks, metrics scrapes, or internal sidecars). `ebpf-netpol-audit` consumes read-only Hubble JSON flow exports (`hubble observe -o json`), diffs live traffic against your existing policies to expose **exact enforcement blast radius**, flags high-risk flows, and synthesizes clean, least-privilege `CiliumNetworkPolicy` manifests.

### Capabilities
- **Enforcement Blast-Radius Diff (`BLAST-01`):** Evaluates live `FORWARDED` Hubble flows against `--existing-policies` (`CiliumNetworkPolicy` or Kubernetes `NetworkPolicy`) and lists every live flow that would break upon enforcement.
- **Security Flow Risk Checks:**
  - `RISK-IMDS-01` (`CRITICAL`): Pod egress to Cloud Instance Metadata (`169.254.169.254` / `169.254.170.2`).
  - `RISK-WORLD-01` (`HIGH`): Unresolved direct raw-IP internet egress bypassing DNS-aware `toFQDNs`.
  - `RISK-CLEARTEXT-01` (`HIGH`): Cross-namespace cleartext data-tier flows (PostgreSQL, MySQL, Redis, MongoDB, Elasticsearch, HTTP).
  - `RISK-KUBEAPI-01` (`MEDIUM`): Application workloads calling `reserved:kube-apiserver`.
  - `COVERAGE-01` & `RISK-DROPPED-01`: Unprotected workload coverage gaps and active policy drop tracking.
- **Least-Privilege `CiliumNetworkPolicy` Synthesis:** Generates deterministic, Git-diffable YAML per workload with `fromEndpoints`/`toEndpoints`, `toFQDNs` correlated from Hubble DNS responses, automatic `kube-dns` L7 DNS rules (`matchPattern: "*"`), optional L7 HTTP method/path rules (`--include-l7`), and automatic exclusion of risky IMDS/raw-IP flows from allowlists.

## Quickstart

```bash
make build

# 1. Run built-in multi-namespace demo with blast-radius diff & risk checks
./bin/ebpf-netpol-audit --demo

# 2. Export live Hubble flows and run offline audit + synthesize policies
hubble observe --since 24h -o json > hubble-24h.jsonl
./bin/ebpf-netpol-audit \
  --flows hubble-24h.jsonl \
  --existing-policies ./k8s/network-policies \
  --write-policies ./synthesized-policies \
  --format markdown \
  --output netpol-audit.md

# 3. Stream directly from stdin and gate CI on blast radius or critical risks
hubble observe --last 5000 -o json | ./bin/ebpf-netpol-audit \
  --flows - \
  --existing-policies ./k8s/network-policies \
  --fail-on-blast-radius \
  --fail-on-risk high \
  --format sarif \
  --output netpol-audit.sarif
```

## Output Formats & Exit Codes
- `--format terminal` (default, respects `NO_COLOR` and TTY auto-detection)
- `--format markdown` (executive audit report + Cilium Policy Audit Mode phased rollout plan)
- `--format yaml` (multi-document synthesized `CiliumNetworkPolicy` stream)
- `--format json` (`schemaVersion: "1.0"`)
- `--format sarif` (SARIF v2.1.0 for GitHub Code Scanning)

| Exit Code | Meaning |
|---:|---|
| `0` | Audit completed without tripping `--fail-on-blast-radius` or `--fail-on-risk` |
| `1` | CLI usage, YAML/JSON parse, or I/O error |
| `2` | Blast-radius drop or risk threshold breached |

## Architecture & Security
- See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for C4 Context, Container, and Component diagrams.
- Read-only offline flow processing with symlink-safe policy scanning, 128 MiB capture cap, ANSI/Markdown sanitization, and `0600` permissions on generated policy and report files.

## License
Apache License 2.0 — see [LICENSE](LICENSE).

---

### Maintained by [Clearspan Engineering](https://clearspanengineering.com)

Free to self-host under Apache License 2.0 with zero vendor lock-in. Need Cilium eBPF migration engineering, zero-trust L3–L7 rollout support, or ongoing platform stewardship? Contact James Greene at [james.greene@clearspanengineering.com](mailto:james.greene@clearspanengineering.com).
