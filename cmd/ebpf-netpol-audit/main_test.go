package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIDemoGatesAndWritePolicies(t *testing.T) {
	tmp := t.TempDir()
	polDir := filepath.Join(tmp, "policies")
	outSarif := filepath.Join(tmp, "audit.sarif")

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--demo",
		"--format", "sarif",
		"--output", outSarif,
		"--write-policies", polDir,
		"--fail-on-blast-radius",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("expected exit code 2 with --fail-on-blast-radius on demo, got %d (stderr=%s)", code, stderr.String())
	}

	info, err := os.Stat(outSarif)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms on sarif output, got err=%v mode=%v", err, info.Mode().Perm())
	}
	entries, err := os.ReadDir(polDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected generated policy files in %s", polDir)
	}

	// YAML format without fail flag exits 0
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"--demo", "--format", "yaml"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "kind: CiliumNetworkPolicy") {
		t.Fatalf("expected exit 0 yaml output, got code=%d", code)
	}
}
