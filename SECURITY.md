# Security Policy

## Supported Versions
Only the latest release on `main` receives security updates.

## Reporting a Vulnerability
Please report security issues privately to **james.greene@clearspanengineering.com** with reproduction details. Do not open public GitHub issues for suspected vulnerabilities.

## Security Design Notes
- Offline read-only flow analysis: never modifies cluster state or connects to live APIs directly.
- Never auto-allows Cloud IMDS (`169.254.169.254` / `169.254.170.2`) or unresolved raw-IP internet egress in synthesized `CiliumNetworkPolicy` manifests.
- Policy directory scans reject symlinks and bound depth, file count, per-file size, and total bytes.
- Synthesized policy YAML files and reports are created with `0600` permissions.
