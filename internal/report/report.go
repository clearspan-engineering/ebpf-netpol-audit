package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/analyzer"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
)

// Sanitize strips ANSI escape sequences and control characters from untrusted Hubble/K8s labels.
func Sanitize(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == 0x1b {
			if i+1 < len(s) && s[i+1] == '[' {
				i += 2
				for i < len(s) && !((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z')) {
					i++
				}
			}
			continue
		}
		if c < 0x20 || c == 0x7f {
			if c == '\t' || c == '\n' {
				b.WriteByte(' ')
			}
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func escapeMD(s string) string {
	return strings.NewReplacer("|", "\\|", "`", "'", "\r", " ", "\n", " ").Replace(Sanitize(s))
}

// RenderTerminal writes an ANSI or plain-text audit summary.
func RenderTerminal(w io.Writer, rep analyzer.AuditReport, color bool) {
	c := func(code, text string) string {
		if !color {
			return text
		}
		return code + text + ansiReset
	}

	s := rep.Summary
	verdictColor := ansiGreen + ansiBold
	if s.RolloutVerdict == analyzer.VerdictDoNotEnforce {
		verdictColor = ansiRed + ansiBold
	} else if s.RolloutVerdict == analyzer.VerdictAuditFirst {
		verdictColor = ansiYellow + ansiBold
	}

	fmt.Fprintf(w, "\n%s\n", c(ansiCyan+ansiBold, "Clearspan Engineering | ebpf-netpol-audit ("+rep.ToolVersion+")"))
	fmt.Fprintf(w, "Source: %s  |  Verdict: %s  |  Zero-Trust Readiness: %d/100 (Grade %s)\n\n",
		Sanitize(s.Source), c(verdictColor, string(s.RolloutVerdict)), s.ReadinessScore, s.ReadinessGrade)

	fmt.Fprintf(w, "%s\n", c(ansiBold, "Hubble Flow & Policy Coverage Summary"))
	fmt.Fprintf(w, "  Flows Analyzed:         %d total (%d forwarded, %d dropped)\n", s.TotalFlows, s.ForwardedFlows, s.DroppedFlows)
	fmt.Fprintf(w, "  Workloads Covered:      %d / %d (%d uncovered)\n", s.CoveredWorkloads, s.ObservedWorkloads, s.UncoveredWorkloads)
	fmt.Fprintf(w, "  Existing Policies:      %d parsed\n", s.ExistingPolicyCount)
	fmt.Fprintf(w, "  Blast-Radius Drops:     %d live flow(s) would break on enforcement\n", s.BlastRadiusDropCount)
	fmt.Fprintf(w, "  Synthesized Policies:   %d least-privilege CiliumNetworkPolicy manifests ready\n", s.SynthesizedCount)

	if len(s.Warnings) > 0 {
		fmt.Fprintf(w, "\n%s\n", c(ansiYellow+ansiBold, "Warnings"))
		for _, warn := range s.Warnings {
			fmt.Fprintf(w, "  - %s\n", Sanitize(warn))
		}
	}

	if len(rep.Findings) > 0 {
		fmt.Fprintf(w, "\n%s\n", c(ansiBold, "Audit Findings"))
		for _, f := range rep.Findings {
			sevColor := ansiCyan
			if f.Severity == analyzer.SeverityCritical {
				sevColor = ansiRed + ansiBold
			} else if f.Severity == analyzer.SeverityHigh {
				sevColor = ansiYellow + ansiBold
			}
			fmt.Fprintf(w, "  [%s] %s (%s): %s\n", c(sevColor, string(f.Severity)), f.ID, Sanitize(f.Category), Sanitize(f.Title))
			fmt.Fprintf(w, "      Action: %s\n", Sanitize(f.Recommendation))
			for _, af := range f.AffectedFlows {
				fmt.Fprintf(w, "        - %s\n", Sanitize(af))
			}
		}
	}

	if len(rep.SynthesizedPolicies) > 0 {
		fmt.Fprintf(w, "\n%s\n", c(ansiBold, "Synthesized Least-Privilege Policies"))
		for _, p := range rep.SynthesizedPolicies {
			fmt.Fprintf(w, "  - %s/%s (%d ingress, %d egress rules)\n", Sanitize(p.Namespace), Sanitize(p.PolicyName), p.IngressRules, p.EgressRules)
			for _, ex := range p.ExcludedRisk {
				fmt.Fprintf(w, "      %s %s\n", c(ansiYellow, "!"), Sanitize(ex))
			}
		}
	}
	fmt.Fprintln(w)
}

// RenderMarkdown writes an executive Markdown audit report and phased Cilium rollout runbook.
func RenderMarkdown(w io.Writer, rep analyzer.AuditReport) {
	s := rep.Summary
	fmt.Fprintf(w, "# Cilium eBPF Network Policy Audit Report\n\n")
	fmt.Fprintf(w, "- **Rollout Verdict:** **%s**\n", s.RolloutVerdict)
	fmt.Fprintf(w, "- **Zero-Trust Readiness Score:** %d/100 (Grade **%s**)\n", s.ReadinessScore, s.ReadinessGrade)
	fmt.Fprintf(w, "- **Hubble Flows Analyzed:** %d (%d forwarded, %d dropped)\n", s.TotalFlows, s.ForwardedFlows, s.DroppedFlows)
	fmt.Fprintf(w, "- **Workload Policy Coverage:** %d/%d covered (%d uncovered)\n", s.CoveredWorkloads, s.ObservedWorkloads, s.UncoveredWorkloads)
	fmt.Fprintf(w, "- **Blast-Radius Drops:** %d live forwarded flow(s)\n", s.BlastRadiusDropCount)
	fmt.Fprintf(w, "- **Synthesized CiliumNetworkPolicies:** %d\n\n", s.SynthesizedCount)

	if len(rep.BlastRadiusDrops) > 0 {
		fmt.Fprintf(w, "## Enforcement Blast-Radius Diff\n\n")
		fmt.Fprintf(w, "| Direction | Workload | Matching Policy | Observed Live Flow (Would Drop) |\n|---|---|---|---|\n")
		for _, bd := range rep.BlastRadiusDrops {
			fmt.Fprintf(w, "| `%s` | `%s` | `%s` | `%s` |\n", escapeMD(bd.Direction), escapeMD(bd.Workload), escapeMD(bd.PolicyName), escapeMD(bd.FlowSummary))
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "## Security & Governance Findings\n\n")
	for _, f := range rep.Findings {
		fmt.Fprintf(w, "### [%s] `%s` — %s\n\n", f.Severity, f.ID, escapeMD(f.Title))
		fmt.Fprintf(w, "%s\n\n- **Recommendation:** %s\n", escapeMD(f.Detail), escapeMD(f.Recommendation))
		if len(f.AffectedFlows) > 0 {
			fmt.Fprintf(w, "- **Affected Flows / Workloads:**\n")
			for _, af := range f.AffectedFlows {
				fmt.Fprintf(w, "  - `%s`\n", escapeMD(af))
			}
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "## Safe Phased Rollout Plan\n\n")
	fmt.Fprintf(w, "1. Remediate all `CRITICAL` findings (`RISK-IMDS-01` and `BLAST-01`) before enforcing default-deny.\n")
	fmt.Fprintf(w, "2. Enable Cilium Policy Audit Mode on target namespaces (`cilium endpoint config <id> PolicyAuditMode=Enabled`) and apply the synthesized policies.\n")
	fmt.Fprintf(w, "3. Watch Hubble for `AUDIT` verdicts over a full business cycle (`hubble observe --verdict AUDIT`), refine any missing batch/cron flows, then switch to enforced mode.\n")
}

// RenderYAML writes all synthesized CiliumNetworkPolicy manifests as a multi-document YAML stream.
func RenderYAML(w io.Writer, rep analyzer.AuditReport) {
	for i, p := range rep.SynthesizedPolicies {
		if i > 0 {
			fmt.Fprintln(w, "---")
		}
		fmt.Fprint(w, p.YAML)
	}
}

// RenderJSON outputs the schema-versioned AuditReport JSON.
func RenderJSON(w io.Writer, rep analyzer.AuditReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// RenderSARIF outputs SARIF v2.1.0 for GitHub Code Scanning.
func RenderSARIF(w io.Writer, rep analyzer.AuditReport) error {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID               string `json:"id"`
		ShortDescription msg    `json:"shortDescription"`
	}
	type result struct {
		RuleID  string `json:"ruleId"`
		Level   string `json:"level"`
		Message msg    `json:"message"`
	}

	rules := make([]rule, 0, len(rep.Findings))
	results := make([]result, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		rules = append(rules, rule{
			ID:               f.ID,
			ShortDescription: msg{Text: Sanitize(f.Title)},
		})
		lvl := "warning"
		if f.Severity == analyzer.SeverityCritical || f.Severity == analyzer.SeverityHigh {
			lvl = "error"
		} else if f.Severity == analyzer.SeverityLow {
			lvl = "note"
		}
		text := f.Title + ". " + f.Recommendation
		if len(f.AffectedFlows) > 0 {
			text += " Affected: " + strings.Join(f.AffectedFlows, "; ")
		}
		results = append(results, result{
			RuleID:  f.ID,
			Level:   lvl,
			Message: msg{Text: Sanitize(text)},
		})
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "ebpf-netpol-audit",
						"version":        rep.ToolVersion,
						"informationUri": "https://github.com/clearspan-engineering/ebpf-netpol-audit",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
