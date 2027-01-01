#!/usr/bin/env bash
set -euo pipefail

# Read-only Cilium Hubble flow capture helper for offline ebpf-netpol-audit review.
# Usage: ./deploy/hubble-capture.sh [namespace] [since] [output-file]
NS="${1:-}"
SINCE="${2:-1h}"
OUT="${3:-hubble-flows.jsonl}"

ARGS=(observe --since "${SINCE}" -o json)
if [[ -n "${NS}" ]]; then
  ARGS+=(--namespace "${NS}")
fi

echo "Capturing read-only Hubble flows (${ARGS[*]}) -> ${OUT}"
hubble "${ARGS[@]}" > "${OUT}"
chmod 600 "${OUT}"
echo "Done. Run: ./bin/ebpf-netpol-audit --flows ${OUT} --existing-policies ./k8s/policies"
