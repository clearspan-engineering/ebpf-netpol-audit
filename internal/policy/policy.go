package policy

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/hubble"
)

const (
	MaxPolicyFileBytes  = 10 << 20 // 10 MiB per YAML file
	MaxPolicyTotalBytes = 64 << 20 // 64 MiB total
	MaxPolicyFiles      = 1000
	MaxPolicyDepth      = 16
)

// SynthesizeOptions controls how least-privilege CiliumNetworkPolicy manifests are generated.
type SynthesizeOptions struct {
	NamespaceFilter string
	ExcludeSystem   bool
	IncludeL7       bool
	AuditModeHint   bool
}

// ExistingPolicy represents a parsed CiliumNetworkPolicy or Kubernetes NetworkPolicy for blast-radius diffing.
type ExistingPolicy struct {
	APIVersion  string
	Kind        string
	Name        string
	Namespace   string
	MatchLabels map[string]string
	HasIngress  bool
	HasEgress   bool
	Ingress     []RuleMatcher
	Egress      []RuleMatcher
	SourceFile  string
}

// RuleMatcher captures simplified peer + port allowances from an existing policy.
type RuleMatcher struct {
	PeerNamespace string            // empty = same namespace as policy
	PeerLabels    map[string]string // empty = any pod in peer namespace
	Entities      []string
	FQDNs         []string
	AllowAllPeers bool
	Ports         []PortProto // empty = all ports allowed
}

// PortProto is a normalized L4 port + protocol tuple.
type PortProto struct {
	Port     int
	Protocol string // TCP | UDP | ANY
}

// SynthesizedPolicy holds a generated least-privilege CiliumNetworkPolicy and its metadata.
type SynthesizedPolicy struct {
	Namespace    string   `json:"namespace"`
	WorkloadName string   `json:"workloadName"`
	PolicyName   string   `json:"policyName"`
	IngressRules int      `json:"ingressRules"`
	EgressRules  int      `json:"egressRules"`
	ExcludedRisk []string `json:"excludedRiskFlows,omitempty"`
	YAML         string   `json:"yaml"`
}

// SystemNamespaces are skipped during synthesis when ExcludeSystem is true.
var SystemNamespaces = map[string]bool{
	"kube-system":     true,
	"kube-public":     true,
	"kube-node-lease": true,
	"cilium-system":   true,
	"cilium-secrets":  true,
}

// LoadExistingPolicies reads CiliumNetworkPolicy and Kubernetes NetworkPolicy YAML from a file or directory.
func LoadExistingPolicies(path string) ([]ExistingPolicy, []string, error) {
	absRoot, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve policy path %q: %w", path, err)
	}
	info, err := os.Lstat(absRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("stat policy path %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("refusing symlink policy path %q", path)
	}

	var (
		policies   []ExistingPolicy
		warnings   []string
		totalBytes int64
		fileCount  int
	)

	parseFile := func(fPath, rel string, size int64) error {
		if size > MaxPolicyFileBytes {
			warnings = append(warnings, fmt.Sprintf("Skipped policy file %q exceeding 10 MiB limit.", rel))
			return nil
		}
		totalBytes += size
		if totalBytes > MaxPolicyTotalBytes {
			return fmt.Errorf("policy scan exceeded 64 MiB total cap")
		}
		f, openErr := os.Open(fPath)
		if openErr != nil {
			return openErr
		}
		data, readErr := io.ReadAll(io.LimitReader(f, MaxPolicyFileBytes+1))
		_ = f.Close()
		if readErr != nil {
			return readErr
		}
		parsed, w := ParsePoliciesYAML(data, rel)
		policies = append(policies, parsed...)
		warnings = append(warnings, w...)
		return nil
	}

	if !info.IsDir() {
		if err := parseFile(absRoot, filepath.Base(absRoot), info.Size()); err != nil {
			return nil, warnings, err
		}
		return policies, warnings, nil
	}

	err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			warnings = append(warnings, fmt.Sprintf("Skipped symlink %q in policy dir.", filepath.Base(p)))
			return nil
		}
		rel, _ := filepath.Rel(absRoot, p)
		depth := strings.Count(rel, string(os.PathSeparator)) + 1
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			if rel != "." && depth > MaxPolicyDepth {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}
		fileCount++
		if fileCount > MaxPolicyFiles {
			return fmt.Errorf("policy directory exceeded %d files", MaxPolicyFiles)
		}
		fi, err := d.Info()
		if err != nil || !fi.Mode().IsRegular() {
			return err
		}
		return parseFile(p, rel, fi.Size())
	})
	return policies, warnings, err
}

// ParsePoliciesYAML parses multi-document YAML containing CiliumNetworkPolicy or NetworkPolicy objects.
func ParsePoliciesYAML(data []byte, sourceName string) ([]ExistingPolicy, []string) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var out []ExistingPolicy
	var warnings []string

	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if err == io.EOF {
			break
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Skipped invalid YAML doc in %q: %v", sourceName, err))
			break
		}
		if len(doc) == 0 {
			continue
		}
		kind := strField(doc, "kind")
		if kind == "CiliumNetworkPolicy" {
			out = append(out, parseCiliumNP(doc, sourceName))
		} else if kind == "NetworkPolicy" {
			out = append(out, parseK8sNP(doc, sourceName))
		}
	}
	return out, warnings
}

func parseCiliumNP(doc map[string]any, src string) ExistingPolicy {
	meta := mapField(doc, "metadata")
	spec := mapField(doc, "spec")
	ns := strField(meta, "namespace")
	if ns == "" {
		ns = "default"
	}
	ep := ExistingPolicy{
		APIVersion:  strField(doc, "apiVersion"),
		Kind:        "CiliumNetworkPolicy",
		Name:        strField(meta, "name"),
		Namespace:   ns,
		MatchLabels: extractMatchLabels(mapField(spec, "endpointSelector")),
		SourceFile:  src,
	}

	if ingList, ok := spec["ingress"].([]any); ok {
		ep.HasIngress = true
		for _, item := range ingList {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			ep.Ingress = append(ep.Ingress, parseCiliumRule(m, ns, "fromEndpoints", "fromEntities")...)
		}
	}
	if egList, ok := spec["egress"].([]any); ok {
		ep.HasEgress = true
		for _, item := range egList {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			ep.Egress = append(ep.Egress, parseCiliumRule(m, ns, "toEndpoints", "toEntities")...)
		}
	}
	return ep
}

func parseCiliumRule(rule map[string]any, policyNS, epKey, entKey string) []RuleMatcher {
	ports := extractCiliumPorts(rule["toPorts"])
	var matchers []RuleMatcher

	if eps, ok := rule[epKey].([]any); ok {
		for _, rawEP := range eps {
			epMap, ok := rawEP.(map[string]any)
			if !ok {
				continue
			}
			lbls := extractMatchLabels(epMap)
			peerNS := policyNS
			if v, ok := lbls["k8s:io.kubernetes.pod.namespace"]; ok {
				peerNS = v
				delete(lbls, "k8s:io.kubernetes.pod.namespace")
			} else if v, ok := lbls["io.kubernetes.pod.namespace"]; ok {
				peerNS = v
				delete(lbls, "io.kubernetes.pod.namespace")
			}
			clean := map[string]string{}
			for k, v := range lbls {
				clean[strings.TrimPrefix(k, "k8s:")] = v
			}
			matchers = append(matchers, RuleMatcher{
				PeerNamespace: peerNS,
				PeerLabels:    clean,
				Ports:         ports,
			})
		}
	}

	if ents, ok := rule[entKey].([]any); ok && len(ents) > 0 {
		var entStrs []string
		for _, e := range ents {
			entStrs = append(entStrs, strings.ToLower(fmt.Sprint(e)))
		}
		matchers = append(matchers, RuleMatcher{
			Entities: entStrs,
			Ports:    ports,
		})
	}

	if fqdns, ok := rule["toFQDNs"].([]any); ok && len(fqdns) > 0 {
		var names []string
		for _, item := range fqdns {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if mn := strField(m, "matchName"); mn != "" {
				names = append(names, strings.ToLower(strings.TrimSuffix(mn, ".")))
			}
			if mp := strField(m, "matchPattern"); mp != "" {
				names = append(names, strings.ToLower(mp))
			}
		}
		matchers = append(matchers, RuleMatcher{
			FQDNs: names,
			Ports: ports,
		})
	}

	if len(matchers) == 0 && len(ports) > 0 {
		matchers = append(matchers, RuleMatcher{AllowAllPeers: true, Ports: ports})
	}
	return matchers
}

func parseK8sNP(doc map[string]any, src string) ExistingPolicy {
	meta := mapField(doc, "metadata")
	spec := mapField(doc, "spec")
	ns := strField(meta, "namespace")
	if ns == "" {
		ns = "default"
	}
	ep := ExistingPolicy{
		APIVersion:  strField(doc, "apiVersion"),
		Kind:        "NetworkPolicy",
		Name:        strField(meta, "name"),
		Namespace:   ns,
		MatchLabels: extractMatchLabels(mapField(spec, "podSelector")),
		SourceFile:  src,
	}

	if pTypes, ok := spec["policyTypes"].([]any); ok {
		for _, pt := range pTypes {
			switch strings.ToLower(fmt.Sprint(pt)) {
			case "ingress":
				ep.HasIngress = true
			case "egress":
				ep.HasEgress = true
			}
		}
	}
	if _, ok := spec["ingress"]; ok {
		ep.HasIngress = true
	}
	if _, ok := spec["egress"]; ok {
		ep.HasEgress = true
	}
	return ep
}

func extractCiliumPorts(raw any) []PortProto {
	list, ok := raw.([]any)
	if !ok {
		return nil
	}
	var out []PortProto
	for _, entry := range list {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		portsList, ok := m["ports"].([]any)
		if !ok {
			continue
		}
		for _, pRaw := range portsList {
			pm, ok := pRaw.(map[string]any)
			if !ok {
				continue
			}
			pNum, err := strconv.Atoi(fmt.Sprint(pm["port"]))
			if err != nil {
				continue
			}
			proto := strings.ToUpper(strField(pm, "protocol"))
			if proto == "" {
				proto = "ANY"
			}
			out = append(out, PortProto{Port: pNum, Protocol: proto})
		}
	}
	return out
}

func extractMatchLabels(sel map[string]any) map[string]string {
	out := map[string]string{}
	if sel == nil {
		return out
	}
	if ml := mapField(sel, "matchLabels"); ml != nil {
		for k, v := range ml {
			out[k] = fmt.Sprint(v)
		}
	}
	return out
}

func mapField(m map[string]any, key string) map[string]any {
	if m == nil {
		return nil
	}
	v, _ := m[key].(map[string]any)
	return v
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key]; ok && v != nil {
		return strings.TrimSpace(fmt.Sprint(v))
	}
	return ""
}

// MatchesWorkload checks whether an ExistingPolicy applies to a Hubble workload Endpoint.
func (p ExistingPolicy) MatchesWorkload(ep hubble.Endpoint) bool {
	if !ep.IsWorkload() || p.Namespace != ep.Namespace {
		return false
	}
	if len(p.MatchLabels) == 0 {
		return true // empty selector selects all pods in namespace
	}
	for k, v := range p.MatchLabels {
		cleanK := strings.TrimPrefix(k, "k8s:")
		if ep.Selector[cleanK] != v {
			return false
		}
	}
	return true
}

// AllowsEgress evaluates whether an ExistingPolicy permits an observed egress flow.
func (p ExistingPolicy) AllowsEgress(f hubble.Flow) bool {
	if !p.HasEgress {
		return true // policy does not restrict egress
	}
	for _, rule := range p.Egress {
		if ruleMatchesPeer(rule, f.Destination, f.DestFQDNs) && ruleMatchesPort(rule, f.DestPort, f.Protocol) {
			return true
		}
	}
	return false
}

// AllowsIngress evaluates whether an ExistingPolicy permits an observed ingress flow.
func (p ExistingPolicy) AllowsIngress(f hubble.Flow) bool {
	if !p.HasIngress {
		return true // policy does not restrict ingress
	}
	for _, rule := range p.Ingress {
		if ruleMatchesPeer(rule, f.Source, nil) && ruleMatchesPort(rule, f.DestPort, f.Protocol) {
			return true
		}
	}
	return false
}

func ruleMatchesPeer(rule RuleMatcher, peer hubble.Endpoint, fqdns []string) bool {
	if rule.AllowAllPeers {
		return true
	}
	if len(rule.Entities) > 0 {
		for _, ent := range rule.Entities {
			if ent == "all" || (peer.Reserved != "" && ent == peer.Reserved) || (ent == "cluster" && peer.IsWorkload()) {
				return true
			}
		}
	}
	if len(rule.FQDNs) > 0 && len(fqdns) > 0 {
		for _, allowed := range rule.FQDNs {
			for _, obs := range fqdns {
				if matchFQDNPattern(allowed, obs) {
					return true
				}
			}
		}
	}
	if peer.IsWorkload() && rule.PeerNamespace != "" && rule.PeerNamespace == peer.Namespace {
		if len(rule.PeerLabels) == 0 {
			return true
		}
		allMatch := true
		for k, v := range rule.PeerLabels {
			if peer.Selector[k] != v {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

func matchFQDNPattern(pattern, host string) bool {
	if pattern == "*" || pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		return strings.HasSuffix(host, suffix)
	}
	return false
}

func ruleMatchesPort(rule RuleMatcher, port int, proto string) bool {
	if len(rule.Ports) == 0 {
		return true
	}
	for _, pp := range rule.Ports {
		if pp.Port == port && (pp.Protocol == "ANY" || pp.Protocol == proto) {
			return true
		}
	}
	return false
}

// IsIMDSIP returns true if the IP targets AWS/GCP/Azure link-local instance metadata endpoints.
func IsIMDSIP(ip string) bool {
	s := strings.TrimSpace(ip)
	return s == "169.254.169.254" || s == "169.254.170.2"
}

type workloadAccum struct {
	ep           hubble.Endpoint
	ingressPeers map[string]peerEdge
	egressPeers  map[string]peerEdge
	egressFQDNs  map[string]fqdnEdge
	egressEnts   map[string]entityEdge
	needsDNS     bool
	excludedRisk []string
}

type peerEdge struct {
	peer  hubble.Endpoint
	ports map[PortProto]bool
	http  map[string]bool // "METHOD /path"
}

type fqdnEdge struct {
	fqdn  string
	ports map[PortProto]bool
}

type entityEdge struct {
	entity string
	ports  map[PortProto]bool
}

// SynthesizePolicies creates minimal, least-privilege CiliumNetworkPolicy manifests from observed FORWARDED flows.
// High-risk flows (IMDS metadata calls, raw unresolved IP world egress) are intentionally excluded from allowlists.
func SynthesizePolicies(flows []hubble.Flow, opts SynthesizeOptions) []SynthesizedPolicy {
	workloads := map[string]*workloadAccum{}
	getWL := func(ep hubble.Endpoint) *workloadAccum {
		if !ep.IsWorkload() {
			return nil
		}
		if opts.NamespaceFilter != "" && ep.Namespace != opts.NamespaceFilter {
			return nil
		}
		if opts.ExcludeSystem && SystemNamespaces[ep.Namespace] {
			return nil
		}
		k := ep.Key()
		w, ok := workloads[k]
		if !ok {
			w = &workloadAccum{
				ep:           ep,
				ingressPeers: map[string]peerEdge{},
				egressPeers:  map[string]peerEdge{},
				egressFQDNs:  map[string]fqdnEdge{},
				egressEnts:   map[string]entityEdge{},
			}
			workloads[k] = w
		}
		return w
	}

	for _, f := range flows {
		if f.Verdict != "FORWARDED" {
			continue
		}
		pp := PortProto{Port: f.DestPort, Protocol: f.Protocol}

		// Record Egress for source workload
		if srcWL := getWL(f.Source); srcWL != nil {
			if IsIMDSIP(f.Destination.IP) {
				srcWL.excludedRisk = appendUnique(srcWL.excludedRisk, fmt.Sprintf("Excluded IMDS metadata egress %s:%d/%s", f.Destination.IP, f.DestPort, f.Protocol))
			} else if f.Destination.Namespace == "kube-system" && (f.Destination.WorkloadName == "kube-dns" || f.DestPort == 53) {
				srcWL.needsDNS = true
			} else if len(f.DestFQDNs) > 0 {
				srcWL.needsDNS = true
				for _, fqdn := range f.DestFQDNs {
					fe, ok := srcWL.egressFQDNs[fqdn]
					if !ok {
						fe = fqdnEdge{fqdn: fqdn, ports: map[PortProto]bool{}}
					}
					fe.ports[pp] = true
					srcWL.egressFQDNs[fqdn] = fe
				}
			} else if f.Destination.Reserved == "world" {
				srcWL.excludedRisk = appendUnique(srcWL.excludedRisk, fmt.Sprintf("Excluded unresolved raw-IP world egress %s:%d/%s", f.Destination.IP, f.DestPort, f.Protocol))
			} else if f.Destination.Reserved != "" {
				ee, ok := srcWL.egressEnts[f.Destination.Reserved]
				if !ok {
					ee = entityEdge{entity: f.Destination.Reserved, ports: map[PortProto]bool{}}
				}
				ee.ports[pp] = true
				srcWL.egressEnts[f.Destination.Reserved] = ee
			} else if f.Destination.IsWorkload() {
				pk := f.Destination.Key()
				pe, ok := srcWL.egressPeers[pk]
				if !ok {
					pe = peerEdge{peer: f.Destination, ports: map[PortProto]bool{}, http: map[string]bool{}}
				}
				pe.ports[pp] = true
				if opts.IncludeL7 && f.HTTPMethod != "" && f.HTTPPath != "" {
					pe.http[f.HTTPMethod+" "+f.HTTPPath] = true
				}
				srcWL.egressPeers[pk] = pe
			}
		}

		// Record Ingress for destination workload
		if dstWL := getWL(f.Destination); dstWL != nil {
			if f.Source.IsWorkload() {
				pk := f.Source.Key()
				pe, ok := dstWL.ingressPeers[pk]
				if !ok {
					pe = peerEdge{peer: f.Source, ports: map[PortProto]bool{}, http: map[string]bool{}}
				}
				pe.ports[pp] = true
				if opts.IncludeL7 && f.HTTPMethod != "" && f.HTTPPath != "" {
					pe.http[f.HTTPMethod+" "+f.HTTPPath] = true
				}
				dstWL.ingressPeers[pk] = pe
			}
		}
	}

	keys := make([]string, 0, len(workloads))
	for k := range workloads {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]SynthesizedPolicy, 0, len(keys))
	for _, k := range keys {
		w := workloads[k]
		out = append(out, buildCiliumYAML(w, opts))
	}
	return out
}

func buildCiliumYAML(w *workloadAccum, opts SynthesizeOptions) SynthesizedPolicy {
	policyName := sanitizeK8sName(w.ep.WorkloadName + "-least-privilege")
	var b strings.Builder
	b.WriteString("# Synthesized by ebpf-netpol-audit (Clearspan Engineering)\n")
	if opts.AuditModeHint {
		b.WriteString("# Rollout tip: test in Cilium Policy Audit Mode before enforcing default-deny.\n")
	}
	for _, risk := range w.excludedRisk {
		b.WriteString("# WARNING: " + risk + "\n")
	}
	b.WriteString("apiVersion: cilium.io/v2\n")
	b.WriteString("kind: CiliumNetworkPolicy\n")
	b.WriteString("metadata:\n")
	fmt.Fprintf(&b, "  name: %s\n", policyName)
	fmt.Fprintf(&b, "  namespace: %s\n", w.ep.Namespace)
	b.WriteString("  labels:\n")
	b.WriteString("    managed-by: ebpf-netpol-audit\n")
	b.WriteString("spec:\n")
	fmt.Fprintf(&b, "  description: \"Least-privilege L3/L4/L7 policy synthesized from Hubble flows for %s/%s\"\n", w.ep.Namespace, w.ep.WorkloadName)
	b.WriteString("  endpointSelector:\n")
	b.WriteString("    matchLabels:\n")
	writeSortedLabels(&b, "      ", w.ep.Selector)

	ingressCount := 0
	if len(w.ingressPeers) > 0 {
		b.WriteString("  ingress:\n")
		pKeys := sortedPeerKeys(w.ingressPeers)
		for _, pk := range pKeys {
			pe := w.ingressPeers[pk]
			ingressCount++
			b.WriteString("    - fromEndpoints:\n")
			b.WriteString("        - matchLabels:\n")
			fmt.Fprintf(&b, "            k8s:io.kubernetes.pod.namespace: %s\n", pe.peer.Namespace)
			writeSortedLabels(&b, "            ", pe.peer.Selector)
			writeToPorts(&b, "      ", pe.ports, pe.http)
		}
	}

	egressCount := 0
	hasEgress := w.needsDNS || len(w.egressPeers) > 0 || len(w.egressFQDNs) > 0 || len(w.egressEnts) > 0
	if hasEgress {
		b.WriteString("  egress:\n")
		if w.needsDNS {
			egressCount++
			b.WriteString("    - toEndpoints:\n")
			b.WriteString("        - matchLabels:\n")
			b.WriteString("            k8s:io.kubernetes.pod.namespace: kube-system\n")
			b.WriteString("            k8s-app: kube-dns\n")
			b.WriteString("      toPorts:\n")
			b.WriteString("        - ports:\n")
			b.WriteString("            - port: \"53\"\n")
			b.WriteString("              protocol: ANY\n")
			b.WriteString("          rules:\n")
			b.WriteString("            dns:\n")
			b.WriteString("              - matchPattern: \"*\"\n")
		}
		for _, pk := range sortedPeerKeys(w.egressPeers) {
			pe := w.egressPeers[pk]
			egressCount++
			b.WriteString("    - toEndpoints:\n")
			b.WriteString("        - matchLabels:\n")
			fmt.Fprintf(&b, "            k8s:io.kubernetes.pod.namespace: %s\n", pe.peer.Namespace)
			writeSortedLabels(&b, "            ", pe.peer.Selector)
			writeToPorts(&b, "      ", pe.ports, pe.http)
		}
		entKeys := make([]string, 0, len(w.egressEnts))
		for k := range w.egressEnts {
			entKeys = append(entKeys, k)
		}
		sort.Strings(entKeys)
		for _, ek := range entKeys {
			ee := w.egressEnts[ek]
			egressCount++
			b.WriteString("    - toEntities:\n")
			fmt.Fprintf(&b, "        - %s\n", ee.entity)
			writeToPorts(&b, "      ", ee.ports, nil)
		}
		fqKeys := make([]string, 0, len(w.egressFQDNs))
		for k := range w.egressFQDNs {
			fqKeys = append(fqKeys, k)
		}
		sort.Strings(fqKeys)
		for _, fk := range fqKeys {
			fe := w.egressFQDNs[fk]
			egressCount++
			b.WriteString("    - toFQDNs:\n")
			fmt.Fprintf(&b, "        - matchName: %q\n", fe.fqdn)
			writeToPorts(&b, "      ", fe.ports, nil)
		}
	}

	return SynthesizedPolicy{
		Namespace:    w.ep.Namespace,
		WorkloadName: w.ep.WorkloadName,
		PolicyName:   policyName,
		IngressRules: ingressCount,
		EgressRules:  egressCount,
		ExcludedRisk: w.excludedRisk,
		YAML:         b.String(),
	}
}

func writeSortedLabels(b *strings.Builder, indent string, labels map[string]string) {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(b, "%s%s: %q\n", indent, k, labels[k])
	}
}

func writeToPorts(b *strings.Builder, indent string, ports map[PortProto]bool, httpRules map[string]bool) {
	if len(ports) == 0 {
		return
	}
	list := make([]PortProto, 0, len(ports))
	for p := range ports {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Port != list[j].Port {
			return list[i].Port < list[j].Port
		}
		return list[i].Protocol < list[j].Protocol
	})
	fmt.Fprintf(b, "%stoPorts:\n", indent)
	fmt.Fprintf(b, "%s  - ports:\n", indent)
	for _, p := range list {
		fmt.Fprintf(b, "%s      - port: \"%d\"\n", indent, p.Port)
		fmt.Fprintf(b, "%s        protocol: %s\n", indent, p.Protocol)
	}
	if len(httpRules) > 0 {
		hList := make([]string, 0, len(httpRules))
		for h := range httpRules {
			hList = append(hList, h)
		}
		sort.Strings(hList)
		fmt.Fprintf(b, "%s    rules:\n", indent)
		fmt.Fprintf(b, "%s      http:\n", indent)
		for _, h := range hList {
			method, path, _ := strings.Cut(h, " ")
			fmt.Fprintf(b, "%s        - method: %q\n", indent, method)
			fmt.Fprintf(b, "%s          path: %q\n", indent, path)
		}
	}
}

func sortedPeerKeys(m map[string]peerEdge) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func appendUnique(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	return append(slice, item)
}

func sanitizeK8sName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "workload-policy"
	}
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}

// WritePoliciesDir safely writes each synthesized CiliumNetworkPolicy to `<dir>/<ns>-<policy>.yaml` with 0600 perms.
func WritePoliciesDir(dir string, policies []SynthesizedPolicy) ([]string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create output policies dir %q: %w", dir, err)
	}
	var written []string
	for _, p := range policies {
		fname := sanitizeK8sName(p.Namespace+"-"+p.PolicyName) + ".yaml"
		full := filepath.Join(dir, fname)
		if err := os.WriteFile(full, []byte(p.YAML), 0o600); err != nil {
			return written, fmt.Errorf("write policy %q: %w", full, err)
		}
		written = append(written, full)
	}
	return written, nil
}

// DemoExistingPoliciesYAML returns an intentionally incomplete CiliumNetworkPolicy for --demo blast-radius testing.
func DemoExistingPoliciesYAML() []byte {
	return []byte(`apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: checkout-api-partial
  namespace: payments
spec:
  endpointSelector:
    matchLabels:
      app: checkout-api
  egress:
    - toEndpoints:
        - matchLabels:
            k8s:io.kubernetes.pod.namespace: kube-system
            k8s-app: kube-dns
      toPorts:
        - ports:
            - port: "53"
              protocol: UDP
    - toEndpoints:
        - matchLabels:
            k8s:io.kubernetes.pod.namespace: payments
            app: ledger-db
      toPorts:
        - ports:
            - port: "5432"
              protocol: TCP
`)
}
