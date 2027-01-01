# Contributing to ebpf-netpol-audit

1. Keep external dependencies minimal (currently only `gopkg.in/yaml.v3`).
2. Add unit tests for every new Hubble flow normalization edge case, risk rule, or policy synthesis rule.
3. Run `go vet ./...` and `go test -race -cover ./...` before opening a pull request.
4. Preserve deterministic YAML output ordering so generated manifests diff cleanly in Git.
