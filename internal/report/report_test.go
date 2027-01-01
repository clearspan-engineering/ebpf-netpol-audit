package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/analyzer"
	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/hubble"
	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/policy"
)

func TestRenderAllFormats(t *testing.T) {
	existing, _ := policy.ParsePoliciesYAML(policy.DemoExistingPoliciesYAML(), "demo.yaml")
	rep := analyzer.Analyze(hubble.DemoFlows(), existing, nil, policy.SynthesizeOptions{ExcludeSystem: true, IncludeL7: true}, "demo", "v0.1.0")

	var term bytes.Buffer
	RenderTerminal(&term, rep, false)
	if !strings.Contains(term.String(), "DO_NOT_ENFORCE") || !strings.Contains(term.String(), "RISK-IMDS-01") {
		t.Fatalf("terminal output missing expected audit details")
	}

	var md bytes.Buffer
	RenderMarkdown(&md, rep)
	if !strings.Contains(md.String(), "Enforcement Blast-Radius Diff") || !strings.Contains(md.String(), "PolicyAuditMode") {
		t.Fatalf("markdown output missing blast-radius table or audit mode rollout plan")
	}

	var yml bytes.Buffer
	RenderYAML(&yml, rep)
	if !strings.Contains(yml.String(), "kind: CiliumNetworkPolicy") {
		t.Fatalf("yaml output missing CiliumNetworkPolicy")
	}

	var js bytes.Buffer
	if err := RenderJSON(&js, rep); err != nil {
		t.Fatalf("RenderJSON error: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(js.Bytes(), &parsed); err != nil || parsed["schemaVersion"] != "1.0" {
		t.Fatalf("invalid JSON report")
	}

	var sarif bytes.Buffer
	if err := RenderSARIF(&sarif, rep); err != nil {
		t.Fatalf("RenderSARIF error: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(sarif.Bytes(), &doc); err != nil || doc["version"] != "2.1.0" {
		t.Fatalf("invalid SARIF output")
	}
}
