package analyzer

import (
	"testing"

	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/hubble"
	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/policy"
)

func TestAnalyzeDemoDetectsBlastRadiusAndSecurityRisks(t *testing.T) {
	flows := hubble.DemoFlows()
	existing, _ := policy.ParsePoliciesYAML(policy.DemoExistingPoliciesYAML(), "demo.yaml")

	rep := Analyze(flows, existing, nil, policy.SynthesizeOptions{
		ExcludeSystem: true,
		IncludeL7:     true,
	}, "demo", "v0.1.0")

	if rep.Summary.RolloutVerdict != VerdictDoNotEnforce {
		t.Fatalf("expected DO_NOT_ENFORCE verdict on demo, got %s", rep.Summary.RolloutVerdict)
	}
	if rep.Summary.BlastRadiusDropCount < 1 {
		t.Fatalf("expected blast-radius drops (checkout-api -> api.stripe.com / raw IP), got 0")
	}

	ids := map[string]bool{}
	for _, f := range rep.Findings {
		ids[f.ID] = true
	}
	for _, want := range []string{"BLAST-01", "RISK-IMDS-01", "RISK-WORLD-01", "RISK-CLEARTEXT-01", "RISK-KUBEAPI-01", "COVERAGE-01", "RISK-DROPPED-01"} {
		if !ids[want] {
			t.Errorf("expected finding %s in demo audit report", want)
		}
	}
}
