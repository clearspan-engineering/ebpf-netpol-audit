# Changelog

## v0.1.0
- Initial release of `ebpf-netpol-audit`: Cilium eBPF Hubble flow analyzer, enforcement blast-radius auditor, and least-privilege `CiliumNetworkPolicy` synthesizer.
- Supports `hubble observe -o json` JSONL, JSON array, stdin streaming (`--flows -`), and `--demo` mode with automatic DNS answer IP-to-FQDN correlation.
- Blast-radius evaluation (`BLAST-01`) against existing `CiliumNetworkPolicy` and Kubernetes `NetworkPolicy` YAML manifests (`gopkg.in/yaml.v3`).
- Security risk detection (`RISK-IMDS-01`, `RISK-WORLD-01`, `RISK-CLEARTEXT-01`, `RISK-KUBEAPI-01`, `COVERAGE-01`, `RISK-DROPPED-01`).
- Deterministic per-workload YAML synthesis (`--write-policies`, `--format yaml`) plus Terminal, Markdown, JSON (`schemaVersion: "1.0"`), and SARIF v2.1.0 outputs.
