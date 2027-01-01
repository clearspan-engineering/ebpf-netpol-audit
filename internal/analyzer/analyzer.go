package analyzer

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/hubble"
	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/policy"
)

// ReportSchemaVersion identifies the JSON output contract version.
const ReportSchemaVersion = "1.0"

// Severity ranks security & blast-radius findings.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
)

// RolloutVerdict advises whether existing policies can be safely enforced without dropping live traffic.
type RolloutVerdict string

const (
	VerdictSafeToEnforce RolloutVerdict = "SAFE_TO_ENFORCE"
	VerdictAuditFirst    RolloutVerdict = "AUDIT_MODE_FIRST"
	VerdictDoNotEnforce  RolloutVerdict = "DO_NOT_ENFORCE"
)

// Finding describes a security risk, coverage gap, or enforcement blast-radius blocker.
type Finding struct {
	ID             string   `json:"id"`
	Category       string   `json:"category"`
	Severity       Severity `json:"severity"`
	Title          string   `json:"title"`
	Detail         string   `json:"detail"`
	Recommendation string   `json:"recommendation"`
	AffectedFlows  []string `json:"affectedFlows,omitempty"`
}

// BlastRadiusDrop describes an observed FORWARDED flow that an existing policy would drop upon enforcement.
type BlastRadiusDrop struct {
	Direction   string `json:"direction"` // egress | ingress
	Workload    string `json:"workload"`
	PolicyName  string `json:"policyName"`
	FlowSummary string `json:"flowSummary"`
}

// Summary aggregates Hubble capture telemetry, blast radius, coverage, and readiness score.
type Summary struct {
	Source                string         `json:"source"`
	NamespaceScope        string         `json:"namespaceScope,omitempty"`
	TotalFlows            int            `json:"totalFlows"`
	ForwardedFlows        int            `json:"forwardedFlows"`
	DroppedFlows          int            `json:"droppedFlows"`
	ObservedWorkloads     int            `json:"observedWorkloads"`
	ExistingPolicyCount   int            `json:"existingPolicyCount"`
	CoveredWorkloads      int            `json:"coveredWorkloads"`
	UncoveredWorkloads    int            `json:"uncoveredWorkloads"`
	BlastRadiusDropCount  int            `json:"blastRadiusDropCount"`
	SynthesizedCount      int            `json:"synthesizedPolicyCount"`
	ReadinessScore        int            `json:"readinessScore"`
	ReadinessGrade        string         `json:"readinessGrade"`
	RolloutVerdict        RolloutVerdict `json:"rolloutVerdict"`
	Warnings              []string       `json:"warnings,omitempty"`
}

// AuditReport is the top-level structured output of ebpf-netpol-audit.
type AuditReport struct {
	SchemaVersion       string                     `json:"schemaVersion"`
	ToolVersion         string                     `json:"toolVersion"`
	GeneratedAt         string                     `json:"generatedAt"`
	Summary             Summary                    `json:"summary"`
	Findings            []Finding                  `json:"findings"`
	BlastRadiusDrops    []BlastRadiusDrop          `json:"blastRadiusDrops,omitempty"`
	SynthesizedPolicies []policy.SynthesizedPolicy `json:"synthesizedPolicies,omitempty"`
}

// SeverityRank converts a Severity into a sortable integer (lower = more severe).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	default:
		return 3
	}
}

// ParseSeverity parses a CLI threshold flag (critical|high|medium|low).
func ParseSeverity(raw string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return SeverityCritical, nil
	case "high":
		return SeverityHigh, nil
	case "medium":
		return SeverityMedium, nil
	case "low":
		return SeverityLow, nil
	default:
		return "", fmt.Errorf("invalid severity %q (expected critical, high, medium, or low)", raw)
	}
}

var cleartextSensitivePorts = map[int]string{
	21:    "FTP",
	23:    "Telnet",
	80:    "HTTP",
	3306:  "MySQL",
	5432:  "PostgreSQL",
	6379:  "Redis",
	9200:  "Elasticsearch",
	27017: "MongoDB",
}

// Analyze audits Hubble flows against security risk rules and existing policies, and synthesizes least-privilege policies.
func Analyze(flows []hubble.Flow, existing []policy.ExistingPolicy, warnings []string, opts policy.SynthesizeOptions, source, version string) AuditReport {
	var (
		forwarded int
		dropped   int

		imdsFlows      []string
		rawWorldFlows  []string
		cleartextFlows []string
		kubeAPIFlows   []string
		droppedItems   []string

		workloads    = map[string]hubble.Endpoint{}
		blastDrops   []BlastRadiusDrop
		blastDropSet = map[string]bool{}
	)

	inScope := func(ep hubble.Endpoint) bool {
		if !ep.IsWorkload() {
			return false
		}
		if opts.NamespaceFilter != "" && ep.Namespace != opts.NamespaceFilter {
			return false
		}
		if opts.ExcludeSystem && policy.SystemNamespaces[ep.Namespace] {
			return false
		}
		return true
	}

	for _, f := range flows {
		if opts.NamespaceFilter != "" && f.Source.Namespace != opts.NamespaceFilter && f.Destination.Namespace != opts.NamespaceFilter {
			continue
		}

		flowDesc := formatFlow(f)

		if f.Verdict == "DROPPED" {
			dropped++
			droppedItems = appendUnique(droppedItems, fmt.Sprintf("%s (%s)", flowDesc, f.DropReason))
			continue
		}
		forwarded++

		if inScope(f.Source) {
			workloads[f.Source.Key()] = f.Source
		}
		if inScope(f.Destination) {
			workloads[f.Destination.Key()] = f.Destination
		}

		// 1. Security risk checks
		if f.Source.IsWorkload() && policy.IsIMDSIP(f.Destination.IP) {
			imdsFlows = appendUnique(imdsFlows, flowDesc)
		}
		if f.Source.IsWorkload() && f.Destination.Reserved == "world" && len(f.DestFQDNs) == 0 && !policy.IsIMDSIP(f.Destination.IP) {
			rawWorldFlows = appendUnique(rawWorldFlows, flowDesc)
		}
		if f.Source.IsWorkload() && f.Destination.IsWorkload() && f.Source.Namespace != f.Destination.Namespace {
			if svcName, sensitive := cleartextSensitivePorts[f.DestPort]; sensitive {
				cleartextFlows = appendUnique(cleartextFlows, fmt.Sprintf("%s [%s]", flowDesc, svcName))
			}
		}
		if f.Source.IsWorkload() && !policy.SystemNamespaces[f.Source.Namespace] && f.Destination.Reserved == "kube-apiserver" {
			kubeAPIFlows = appendUnique(kubeAPIFlows, flowDesc)
		}

		// 2. Blast-radius diff against existing policies
		if len(existing) > 0 {
			if inScope(f.Source) {
				if matched, allowed, pNames := evalExistingEgress(existing, f); matched && !allowed {
					key := "egress|" + f.Source.Key() + "|" + flowDesc
					if !blastDropSet[key] {
						blastDropSet[key] = true
						blastDrops = append(blastDrops, BlastRadiusDrop{
							Direction:   "egress",
							Workload:    f.Source.Key(),
							PolicyName:  strings.Join(pNames, ", "),
							FlowSummary: flowDesc,
						})
					}
				}
			}
			if inScope(f.Destination) {
				if matched, allowed, pNames := evalExistingIngress(existing, f); matched && !allowed {
					key := "ingress|" + f.Destination.Key() + "|" + flowDesc
					if !blastDropSet[key] {
						blastDropSet[key] = true
						blastDrops = append(blastDrops, BlastRadiusDrop{
							Direction:   "ingress",
							Workload:    f.Destination.Key(),
							PolicyName:  strings.Join(pNames, ", "),
							FlowSummary: flowDesc,
						})
					}
				}
			}
		}
	}

	// 3. Policy coverage calculation
	var uncovered []string
	coveredCount := 0
	wlKeys := make([]string, 0, len(workloads))
	for k := range workloads {
		wlKeys = append(wlKeys, k)
	}
	sort.Strings(wlKeys)
	for _, k := range wlKeys {
		ep := workloads[k]
		covered := false
		for _, p := range existing {
			if p.MatchesWorkload(ep) {
				covered = true
				break
			}
		}
		if covered {
			coveredCount++
		} else {
			uncovered = append(uncovered, k)
		}
	}

	var findings []Finding
	score := 100

	if len(blastDrops) > 0 {
		affected := make([]string, 0, len(blastDrops))
		for _, bd := range blastDrops {
			affected = append(affected, fmt.Sprintf("[%s via %s] %s", bd.Direction, bd.PolicyName, bd.FlowSummary))
		}
		findings = append(findings, Finding{
			ID:             "BLAST-01",
			Category:       "Enforcement Blast Radius",
			Severity:       SeverityCritical,
			Title:          fmt.Sprintf("%d live FORWARDED flow(s) would be dropped by existing policies", len(blastDrops)),
			Detail:         "Enforcing the current NetworkPolicy / CiliumNetworkPolicy manifests would break observed production traffic.",
			Recommendation: "Apply the synthesized least-privilege rules (or enable Cilium Policy Audit Mode first) and verify 0 audit drops before switching to enforcement.",
			AffectedFlows:  affected,
		})
		score -= 30
	}

	if len(imdsFlows) > 0 {
		findings = append(findings, Finding{
			ID:             "RISK-IMDS-01",
			Category:       "Cloud Credential Exposure",
			Severity:       SeverityCritical,
			Title:          fmt.Sprintf("%d workload flow(s) accessed cloud IMDS metadata endpoint", len(imdsFlows)),
			Detail:         "Direct pod access to 169.254.169.254 / 169.254.170.2 allows SSRF or compromised containers to steal node IAM role credentials.",
			Recommendation: "Block 169.254.169.254/32 egress in CiliumNetworkPolicy, enforce AWS IMDSv2 hop-limit=1, and migrate workloads to EKS Pod Identity / IRSA or Workload Identity.",
			AffectedFlows:  imdsFlows,
		})
		score -= 25
	}

	if len(rawWorldFlows) > 0 {
		findings = append(findings, Finding{
			ID:             "RISK-WORLD-01",
			Category:       "Egress Governance",
			Severity:       SeverityHigh,
			Title:          fmt.Sprintf("%d raw-IP external egress flow(s) without DNS/FQDN resolution", len(rawWorldFlows)),
			Detail:         "Workloads connecting directly to hardcoded internet IP addresses bypass Cilium DNS-aware `toFQDNs` controls and resemble C2 or misconfigured egress.",
			Recommendation: "Investigate ownership of raw IP destinations; replace hardcoded IPs with FQDNs where legitimate and intentionally exclude unverified IPs from allowlists.",
			AffectedFlows:  rawWorldFlows,
		})
		score -= 15
	}

	if len(cleartextFlows) > 0 {
		findings = append(findings, Finding{
			ID:             "RISK-CLEARTEXT-01",
			Category:       "Data in Transit",
			Severity:       SeverityHigh,
			Title:          fmt.Sprintf("%d cross-namespace cleartext data-tier flow(s) detected", len(cleartextFlows)),
			Detail:         "Cross-namespace traffic to database/cache/HTTP ports increases lateral-movement blast radius if Cilium transparent WireGuard encryption or TLS is not enforced.",
			Recommendation: "Enable Cilium transparent WireGuard node-to-node encryption and require TLS/mTLS + explicit cross-namespace CiliumNetworkPolicy rules.",
			AffectedFlows:  cleartextFlows,
		})
		score -= 12
	}

	if len(kubeAPIFlows) > 0 {
		findings = append(findings, Finding{
			ID:             "RISK-KUBEAPI-01",
			Category:       "Control Plane Surface",
			Severity:       SeverityMedium,
			Title:          fmt.Sprintf("%d application workload flow(s) connected directly to kube-apiserver", len(kubeAPIFlows)),
			Detail:         "Application pods talking to `reserved:kube-apiserver` should be strictly audited and paired with minimal RBAC + `automountServiceAccountToken: false` where unnecessary.",
			Recommendation: "Verify each caller genuinely requires Kubernetes API access and restrict egress strictly to required pods.",
			AffectedFlows:  kubeAPIFlows,
		})
		score -= 8
	}

	if len(uncovered) > 0 {
		sev := SeverityMedium
		if len(existing) == 0 {
			sev = SeverityHigh
		}
		findings = append(findings, Finding{
			ID:             "COVERAGE-01",
			Category:       "Zero-Trust Policy Coverage",
			Severity:       sev,
			Title:          fmt.Sprintf("%d of %d observed workloads lack network policy coverage", len(uncovered), len(workloads)),
			Detail:         "Unprotected workloads allow unrestricted lateral east-west movement and arbitrary internet egress by default.",
			Recommendation: "Review and roll out the synthesized CiliumNetworkPolicy manifests in audit mode, then transition to enforced default-deny.",
			AffectedFlows:  uncovered,
		})
		score -= 10
	}

	if len(droppedItems) > 0 {
		findings = append(findings, Finding{
			ID:             "RISK-DROPPED-01",
			Category:       "Active Policy Denials",
			Severity:       SeverityLow,
			Title:          fmt.Sprintf("%d already-dropped flow(s) observed during Hubble capture", len(droppedItems)),
			Detail:         "Hubble observed dropped packets during the capture window. Confirm these drops represent intended policy denials rather than silent production errors.",
			Recommendation: "Validate dropped flows with service owners before expanding default-deny enforcement.",
			AffectedFlows:  droppedItems,
		})
	}

	if score < 0 {
		score = 0
	}

	sort.Slice(findings, func(i, j int) bool {
		if SeverityRank(findings[i].Severity) != SeverityRank(findings[j].Severity) {
			return SeverityRank(findings[i].Severity) < SeverityRank(findings[j].Severity)
		}
		return findings[i].ID < findings[j].ID
	})

	verdict := VerdictSafeToEnforce
	if len(blastDrops) > 0 || len(imdsFlows) > 0 {
		verdict = VerdictDoNotEnforce
	} else if len(uncovered) > 0 || len(rawWorldFlows) > 0 || len(cleartextFlows) > 0 {
		verdict = VerdictAuditFirst
	}

	synthesized := policy.SynthesizePolicies(flows, opts)

	return AuditReport{
		SchemaVersion: ReportSchemaVersion,
		ToolVersion:   version,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Summary: Summary{
			Source:               source,
			NamespaceScope:       opts.NamespaceFilter,
			TotalFlows:           forwarded + dropped,
			ForwardedFlows:       forwarded,
			DroppedFlows:         dropped,
			ObservedWorkloads:    len(workloads),
			ExistingPolicyCount:  len(existing),
			CoveredWorkloads:     coveredCount,
			UncoveredWorkloads:   len(uncovered),
			BlastRadiusDropCount: len(blastDrops),
			SynthesizedCount:     len(synthesized),
			ReadinessScore:       score,
			ReadinessGrade:       gradeForScore(score),
			RolloutVerdict:       verdict,
			Warnings:             append([]string(nil), warnings...),
		},
		Findings:            findings,
		BlastRadiusDrops:    blastDrops,
		SynthesizedPolicies: synthesized,
	}
}

func evalExistingEgress(policies []policy.ExistingPolicy, f hubble.Flow) (matchedAny, allowed bool, matchedNames []string) {
	egressRestricted := false
	for _, p := range policies {
		if !p.MatchesWorkload(f.Source) {
			continue
		}
		matchedAny = true
		matchedNames = append(matchedNames, p.Namespace+"/"+p.Name)
		if p.HasEgress {
			egressRestricted = true
			if p.AllowsEgress(f) {
				allowed = true
			}
		}
	}
	if !egressRestricted {
		return matchedAny, true, matchedNames
	}
	return matchedAny, allowed, matchedNames
}

func evalExistingIngress(policies []policy.ExistingPolicy, f hubble.Flow) (matchedAny, allowed bool, matchedNames []string) {
	ingressRestricted := false
	for _, p := range policies {
		if !p.MatchesWorkload(f.Destination) {
			continue
		}
		matchedAny = true
		matchedNames = append(matchedNames, p.Namespace+"/"+p.Name)
		if p.HasIngress {
			ingressRestricted = true
			if p.AllowsIngress(f) {
				allowed = true
			}
		}
	}
	if !ingressRestricted {
		return matchedAny, true, matchedNames
	}
	return matchedAny, allowed, matchedNames
}

func formatFlow(f hubble.Flow) string {
	dst := f.Destination.Key()
	if len(f.DestFQDNs) > 0 {
		dst = f.DestFQDNs[0]
	} else if f.Destination.Reserved == "world" && f.Destination.IP != "" {
		dst = f.Destination.IP
	}
	extra := ""
	if f.HTTPMethod != "" && f.HTTPPath != "" {
		extra = fmt.Sprintf(" [%s %s]", f.HTTPMethod, f.HTTPPath)
	}
	return fmt.Sprintf("%s -> %s:%d/%s%s", f.Source.Key(), dst, f.DestPort, f.Protocol, extra)
}

func appendUnique(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}

func gradeForScore(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}
