package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/hubble"
)

func TestSynthesizePoliciesProducesValidYAMLAndExcludesIMDS(t *testing.T) {
	flows := hubble.DemoFlows()
	synthesized := SynthesizePolicies(flows, SynthesizeOptions{
		ExcludeSystem: true,
		IncludeL7:     true,
		AuditModeHint: true,
	})
	if len(synthesized) < 4 {
		t.Fatalf("expected at least 4 synthesized workload policies, got %d", len(synthesized))
	}

	foundCheckout := false
	foundWorker := false
	for _, p := range synthesized {
		// Verify every synthesized policy is valid YAML
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(p.YAML), &doc); err != nil {
			t.Fatalf("synthesized policy %s/%s invalid YAML: %v\n%s", p.Namespace, p.PolicyName, err, p.YAML)
		}
		if p.Namespace == "payments" && p.WorkloadName == "checkout-api" {
			foundCheckout = true
			if !strings.Contains(p.YAML, `matchName: "api.stripe.com"`) {
				t.Fatalf("checkout-api policy missing api.stripe.com FQDN rule")
			}
			if !strings.Contains(p.YAML, `method: "POST"`) || !strings.Contains(p.YAML, `path: "/v1/reconcile"`) {
				t.Fatalf("checkout-api policy missing L7 HTTP ingress rule")
			}
			if len(p.ExcludedRisk) == 0 {
				t.Fatalf("expected raw-IP egress excluded warning on checkout-api")
			}
		}
		if p.Namespace == "payments" && p.WorkloadName == "settlement-worker" {
			foundWorker = true
			if strings.Contains(p.YAML, "169.254.169.254") && !strings.Contains(p.YAML, "# WARNING: Excluded IMDS") {
				t.Fatalf("IMDS IP should only appear in excluded warning comment, never allowlist")
			}
		}
	}
	if !foundCheckout || !foundWorker {
		t.Fatalf("missing expected synthesized policies (checkout=%v, worker=%v)", foundCheckout, foundWorker)
	}
}

func TestLoadExistingPoliciesAndWritePoliciesDir(t *testing.T) {
	tmp := t.TempDir()
	polFile := filepath.Join(tmp, "existing.yaml")
	if err := os.WriteFile(polFile, DemoExistingPoliciesYAML(), 0o600); err != nil {
		t.Fatal(err)
	}
	parsed, warns, err := LoadExistingPolicies(tmp)
	if err != nil || len(warns) != 0 || len(parsed) != 1 {
		t.Fatalf("LoadExistingPolicies failed: err=%v warns=%v len=%d", err, warns, len(parsed))
	}

	outDir := filepath.Join(tmp, "generated")
	syn := SynthesizePolicies(hubble.DemoFlows(), SynthesizeOptions{ExcludeSystem: true})
	written, err := WritePoliciesDir(outDir, syn)
	if err != nil || len(written) != len(syn) {
		t.Fatalf("WritePoliciesDir failed: err=%v written=%d", err, len(written))
	}
	info, err := os.Stat(written[0])
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms on written policy YAML, got err=%v mode=%v", err, info.Mode().Perm())
	}
}
