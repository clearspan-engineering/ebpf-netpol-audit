package hubble

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
)

const (
	MaxFlowFileBytes = 128 << 20 // 128 MiB capture cap
	MaxFlowLineBytes = 4 << 20   // 4 MiB per JSONL line
)

// Endpoint represents a normalized Hubble flow source or destination identity.
type Endpoint struct {
	Namespace    string            `json:"namespace,omitempty"`
	PodName      string            `json:"podName,omitempty"`
	WorkloadName string            `json:"workloadName,omitempty"`
	Selector     map[string]string `json:"selector,omitempty"`
	Reserved     string            `json:"reserved,omitempty"` // world, kube-apiserver, host, cluster, etc.
	IP           string            `json:"ip,omitempty"`
}

// Key uniquely identifies a Kubernetes workload (namespace/workload).
func (e Endpoint) Key() string {
	if e.Reserved != "" {
		return "reserved:" + e.Reserved
	}
	if e.Namespace != "" && e.WorkloadName != "" {
		return e.Namespace + "/" + e.WorkloadName
	}
	if e.IP != "" {
		return e.IP
	}
	return "unknown"
}

// IsWorkload returns true if the endpoint maps to a namespaced Kubernetes workload.
func (e Endpoint) IsWorkload() bool {
	return e.Reserved == "" && e.Namespace != "" && e.WorkloadName != ""
}

// Flow is a normalized L3/L4/L7 Cilium Hubble flow record.
type Flow struct {
	Time             string   `json:"time,omitempty"`
	Verdict          string   `json:"verdict"` // FORWARDED | DROPPED | AUDIT
	TrafficDirection string   `json:"trafficDirection,omitempty"`
	Source           Endpoint `json:"source"`
	Destination      Endpoint `json:"destination"`
	Protocol         string   `json:"protocol"` // TCP | UDP | ICMP
	DestPort         int      `json:"destPort"`
	DestFQDNs        []string `json:"destFqdns,omitempty"`
	HTTPMethod       string   `json:"httpMethod,omitempty"`
	HTTPPath         string   `json:"httpPath,omitempty"`
	DNSQuery         string   `json:"dnsQuery,omitempty"`
	DropReason       string   `json:"dropReason,omitempty"`
}

// ParseResult contains parsed Hubble flows plus any non-fatal parse warnings.
type ParseResult struct {
	Flows    []Flow
	Warnings []string
}

type rawEnvelope struct {
	Flow *rawFlow `json:"flow"`
	// Also support unwrapped flow objects directly
	Time             string       `json:"time"`
	Verdict          string       `json:"verdict"`
	TrafficDirection string       `json:"traffic_direction"`
	DropReasonDesc   string       `json:"drop_reason_desc"`
	IP               *rawIP       `json:"IP"`
	L4               *rawL4       `json:"l4"`
	Source           *rawEndpoint `json:"source"`
	Destination      *rawEndpoint `json:"destination"`
	DestinationNames []string     `json:"destination_names"`
	L7               *rawL7       `json:"l7"`
	IsReply          *bool        `json:"is_reply"`
}

type rawFlow struct {
	Time             string       `json:"time"`
	Verdict          string       `json:"verdict"`
	TrafficDirection string       `json:"traffic_direction"`
	DropReasonDesc   string       `json:"drop_reason_desc"`
	IP               *rawIP       `json:"IP"`
	L4               *rawL4       `json:"l4"`
	Source           *rawEndpoint `json:"source"`
	Destination      *rawEndpoint `json:"destination"`
	DestinationNames []string     `json:"destination_names"`
	L7               *rawL7       `json:"l7"`
	IsReply          *bool        `json:"is_reply"`
}

type rawIP struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
}

type rawL4 struct {
	TCP *struct {
		SourcePort      int `json:"source_port"`
		DestinationPort int `json:"destination_port"`
	} `json:"TCP"`
	UDP *struct {
		SourcePort      int `json:"source_port"`
		DestinationPort int `json:"destination_port"`
	} `json:"UDP"`
}

type rawEndpoint struct {
	Namespace string   `json:"namespace"`
	PodName   string   `json:"pod_name"`
	Labels    []string `json:"labels"`
	Workloads []struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	} `json:"workloads"`
}

type rawL7 struct {
	Type string `json:"type"`
	DNS  *struct {
		Query string   `json:"query"`
		IPs   []string `json:"ips"`
	} `json:"dns"`
	HTTP *struct {
		Method string `json:"method"`
		URL    string `json:"url"`
	} `json:"http"`
}

// LoadFlowsFile reads a Hubble JSONL or JSON array capture file (or "-" for stdin).
func LoadFlowsFile(path string, stdin io.Reader) (ParseResult, error) {
	var r io.Reader
	if path == "-" {
		r = stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return ParseResult{}, fmt.Errorf("open flows %q: %w", path, err)
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, MaxFlowFileBytes+1))
	if err != nil {
		return ParseResult{}, fmt.Errorf("read flows %q: %w", path, err)
	}
	if int64(len(data)) > MaxFlowFileBytes {
		return ParseResult{}, fmt.Errorf("flows input exceeds %d MiB cap", MaxFlowFileBytes/(1<<20))
	}
	return ParseFlows(data)
}

// ParseFlows parses `hubble observe -o json` JSONL or JSON array exports and correlates observed DNS IPs to FQDNs.
func ParseFlows(data []byte) (ParseResult, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return ParseResult{}, nil
	}

	var raws []*rawFlow
	var warnings []string

	if trimmed[0] == '[' {
		var envs []rawEnvelope
		if err := json.Unmarshal(trimmed, &envs); err != nil {
			return ParseResult{}, fmt.Errorf("decode Hubble JSON array: %w", err)
		}
		for i := range envs {
			raws = append(raws, unwrapEnvelope(&envs[i]))
		}
	} else {
		scanner := bufio.NewScanner(bytes.NewReader(trimmed))
		scanner.Buffer(make([]byte, 64*1024), MaxFlowLineBytes)
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			var env rawEnvelope
			if err := json.Unmarshal([]byte(line), &env); err != nil {
				warnings = append(warnings, fmt.Sprintf("Skipped malformed JSONL flow line %d: %v", lineNo, err))
				continue
			}
			raws = append(raws, unwrapEnvelope(&env))
		}
		if err := scanner.Err(); err != nil {
			return ParseResult{}, fmt.Errorf("scan Hubble JSONL: %w", err)
		}
	}

	// First pass: map DNS answer IPs -> normalized FQDNs for world-egress correlation
	ipToFQDN := map[string]string{}
	for _, rf := range raws {
		if rf == nil || rf.L7 == nil || rf.L7.DNS == nil {
			continue
		}
		q := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rf.L7.DNS.Query)), ".")
		if q == "" {
			continue
		}
		for _, ip := range rf.L7.DNS.IPs {
			ipToFQDN[strings.TrimSpace(ip)] = q
		}
	}

	flows := make([]Flow, 0, len(raws))
	for _, rf := range raws {
		if rf == nil {
			continue
		}
		// Skip reply packets to avoid synthesizing reversed rules
		if rf.IsReply != nil && *rf.IsReply {
			continue
		}
		f, ok := normalizeFlow(rf, ipToFQDN)
		if ok {
			flows = append(flows, f)
		}
	}

	return ParseResult{Flows: flows, Warnings: warnings}, nil
}

func unwrapEnvelope(env *rawEnvelope) *rawFlow {
	if env.Flow != nil {
		return env.Flow
	}
	return &rawFlow{
		Time:             env.Time,
		Verdict:          env.Verdict,
		TrafficDirection: env.TrafficDirection,
		DropReasonDesc:   env.DropReasonDesc,
		IP:               env.IP,
		L4:               env.L4,
		Source:           env.Source,
		Destination:      env.Destination,
		DestinationNames: env.DestinationNames,
		L7:               env.L7,
		IsReply:          env.IsReply,
	}
}

func normalizeFlow(rf *rawFlow, ipToFQDN map[string]string) (Flow, bool) {
	verdict := strings.ToUpper(strings.TrimSpace(rf.Verdict))
	if verdict == "" {
		verdict = "FORWARDED"
	}

	var srcIP, dstIP string
	if rf.IP != nil {
		srcIP = strings.TrimSpace(rf.IP.Source)
		dstIP = strings.TrimSpace(rf.IP.Destination)
	}

	src := normalizeEndpoint(rf.Source, srcIP)
	dst := normalizeEndpoint(rf.Destination, dstIP)

	var proto string
	var port int
	if rf.L4 != nil {
		switch {
		case rf.L4.TCP != nil:
			proto = "TCP"
			port = rf.L4.TCP.DestinationPort
		case rf.L4.UDP != nil:
			proto = "UDP"
			port = rf.L4.UDP.DestinationPort
		}
	}
	if proto == "" {
		return Flow{}, false
	}

	fqdnSet := map[string]bool{}
	for _, dn := range rf.DestinationNames {
		clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dn)), ".")
		if clean != "" {
			fqdnSet[clean] = true
		}
	}
	if dstIP != "" {
		if q, ok := ipToFQDN[dstIP]; ok && q != "" {
			fqdnSet[q] = true
		}
	}
	var fqdns []string
	for k := range fqdnSet {
		fqdns = append(fqdns, k)
	}
	sort.Strings(fqdns)

	var httpMethod, httpPath, dnsQuery string
	if rf.L7 != nil {
		if rf.L7.HTTP != nil {
			httpMethod = strings.ToUpper(strings.TrimSpace(rf.L7.HTTP.Method))
			httpPath = normalizeHTTPPath(rf.L7.HTTP.URL)
		}
		if rf.L7.DNS != nil {
			dnsQuery = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rf.L7.DNS.Query)), ".")
		}
	}

	return Flow{
		Time:             rf.Time,
		Verdict:          verdict,
		TrafficDirection: strings.ToUpper(strings.TrimSpace(rf.TrafficDirection)),
		Source:           src,
		Destination:      dst,
		Protocol:         proto,
		DestPort:         port,
		DestFQDNs:        fqdns,
		HTTPMethod:       httpMethod,
		HTTPPath:         httpPath,
		DNSQuery:         dnsQuery,
		DropReason:       rf.DropReasonDesc,
	}, true
}

func normalizeHTTPPath(rawURL string) string {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return ""
	}
	if u, err := url.Parse(s); err == nil && u.Path != "" {
		return u.Path
	}
	if idx := strings.IndexByte(s, '?'); idx >= 0 {
		s = s[:idx]
	}
	if !strings.HasPrefix(s, "/") {
		return "/" + s
	}
	return s
}

func normalizeEndpoint(re *rawEndpoint, ip string) Endpoint {
	ep := Endpoint{IP: ip}
	if re == nil {
		if ip != "" {
			ep.Reserved = "world"
		}
		return ep
	}

	ep.Namespace = strings.TrimSpace(re.Namespace)
	ep.PodName = strings.TrimSpace(re.PodName)

	labels := map[string]string{}
	for _, rawLbl := range re.Labels {
		lbl := strings.TrimSpace(rawLbl)
		if strings.HasPrefix(lbl, "reserved:") {
			res := strings.TrimPrefix(lbl, "reserved:")
			// Prioritize kube-apiserver / world / host over generic remote-node
			if ep.Reserved == "" || res == "kube-apiserver" || res == "world" {
				ep.Reserved = res
			}
			continue
		}
		lbl = strings.TrimPrefix(lbl, "k8s:")
		k, v, ok := strings.Cut(lbl, "=")
		if !ok {
			continue
		}
		if k == "io.kubernetes.pod.namespace" {
			if ep.Namespace == "" {
				ep.Namespace = v
			}
			continue
		}
		if strings.HasPrefix(k, "io.cilium.") || k == "pod-template-hash" || k == "controller-revision-hash" || k == "statefulset.kubernetes.io/pod-name" {
			continue
		}
		labels[k] = v
	}

	if ep.Reserved != "" && ep.Namespace == "" {
		return ep
	}
	// If it's a real pod with namespace, clear remote-node/cluster reserved tag
	if ep.Namespace != "" && (ep.Reserved == "cluster" || ep.Reserved == "remote-node") {
		ep.Reserved = ""
	}

	// Pick stable workload name & minimal selector
	if len(re.Workloads) > 0 && re.Workloads[0].Name != "" {
		ep.WorkloadName = re.Workloads[0].Name
	}
	selector := map[string]string{}
	for _, pref := range []string{"app.kubernetes.io/name", "app", "k8s-app"} {
		if v, ok := labels[pref]; ok && v != "" {
			selector[pref] = v
			if ep.WorkloadName == "" {
				ep.WorkloadName = v
			}
			break
		}
	}
	if len(selector) == 0 {
		for k, v := range labels {
			selector[k] = v
		}
	}
	if ep.WorkloadName == "" && ep.PodName != "" {
		ep.WorkloadName = stripPodSuffix(ep.PodName)
	}
	if len(selector) == 0 && ep.WorkloadName != "" {
		selector["app"] = ep.WorkloadName
	}
	ep.Selector = selector
	return ep
}

func stripPodSuffix(pod string) string {
	parts := strings.Split(pod, "-")
	if len(parts) >= 3 {
		return strings.Join(parts[:len(parts)-2], "-")
	}
	return pod
}

// DemoFlows returns a realistic multi-namespace Hubble flow capture demonstrating blast-radius drops,
// cloud IMDS access, raw-IP egress, cross-namespace cleartext DB traffic, and L7 HTTP flows.
func DemoFlows() []Flow {
	return []Flow{
		{
			Time:        "2026-12-12T10:00:01Z",
			Verdict:     "FORWARDED",
			Source:      Endpoint{Namespace: "payments", PodName: "checkout-api-6d9f-abc12", WorkloadName: "checkout-api", Selector: map[string]string{"app": "checkout-api"}},
			Destination: Endpoint{Namespace: "kube-system", PodName: "coredns-558bd4d5db-xyz9", WorkloadName: "kube-dns", Selector: map[string]string{"k8s-app": "kube-dns"}},
			Protocol:    "UDP",
			DestPort:    53,
			DNSQuery:    "api.stripe.com",
		},
		{
			Time:        "2026-12-12T10:00:02Z",
			Verdict:     "FORWARDED",
			Source:      Endpoint{Namespace: "payments", PodName: "checkout-api-6d9f-abc12", WorkloadName: "checkout-api", Selector: map[string]string{"app": "checkout-api"}},
			Destination: Endpoint{Namespace: "payments", PodName: "ledger-db-0", WorkloadName: "ledger-db", Selector: map[string]string{"app": "ledger-db"}},
			Protocol:    "TCP",
			DestPort:    5432,
		},
		{
			Time:        "2026-12-12T10:00:03Z",
			Verdict:     "FORWARDED",
			Source:      Endpoint{Namespace: "payments", PodName: "checkout-api-6d9f-abc12", WorkloadName: "checkout-api", Selector: map[string]string{"app": "checkout-api"}},
			Destination: Endpoint{Reserved: "world", IP: "54.187.205.235"},
			Protocol:    "TCP",
			DestPort:    443,
			DestFQDNs:   []string{"api.stripe.com"},
		},
		{
			Time:        "2026-12-12T10:00:04Z",
			Verdict:     "FORWARDED",
			Source:      Endpoint{Namespace: "payments", PodName: "checkout-api-6d9f-abc12", WorkloadName: "checkout-api", Selector: map[string]string{"app": "checkout-api"}},
			Destination: Endpoint{Reserved: "world", IP: "203.0.113.44"}, // Unresolved raw-IP egress risk
			Protocol:    "TCP",
			DestPort:    443,
		},
		{
			Time:        "2026-12-12T10:00:05Z",
			Verdict:     "FORWARDED",
			Source:      Endpoint{Namespace: "payments", PodName: "settlement-worker-8b2f-11aa", WorkloadName: "settlement-worker", Selector: map[string]string{"app": "settlement-worker"}},
			Destination: Endpoint{Namespace: "payments", PodName: "checkout-api-6d9f-abc12", WorkloadName: "checkout-api", Selector: map[string]string{"app": "checkout-api"}},
			Protocol:    "TCP",
			DestPort:    8080,
			HTTPMethod:  "POST",
			HTTPPath:    "/v1/reconcile",
		},
		{
			Time:        "2026-12-12T10:00:06Z",
			Verdict:     "FORWARDED",
			Source:      Endpoint{Namespace: "payments", PodName: "settlement-worker-8b2f-11aa", WorkloadName: "settlement-worker", Selector: map[string]string{"app": "settlement-worker"}},
			Destination: Endpoint{Reserved: "world", IP: "169.254.169.254"}, // Critical AWS/GCP IMDS metadata access
			Protocol:    "TCP",
			DestPort:    80,
		},
		{
			Time:        "2026-12-12T10:00:07Z",
			Verdict:     "FORWARDED",
			Source:      Endpoint{Namespace: "analytics", PodName: "etl-job-9c1a-44ef", WorkloadName: "etl-job", Selector: map[string]string{"app": "etl-job"}},
			Destination: Endpoint{Namespace: "payments", PodName: "redis-cache-0", WorkloadName: "redis-cache", Selector: map[string]string{"app": "redis-cache"}},
			Protocol:    "TCP",
			DestPort:    6379, // Cross-namespace plaintext Redis risk
		},
		{
			Time:        "2026-12-12T10:00:08Z",
			Verdict:     "FORWARDED",
			Source:      Endpoint{Namespace: "ai-agents", PodName: "mcp-runner-5f4b-77cc", WorkloadName: "mcp-runner", Selector: map[string]string{"app": "mcp-runner"}},
			Destination: Endpoint{Reserved: "kube-apiserver", IP: "10.96.0.1"},
			Protocol:    "TCP",
			DestPort:    6443,
		},
		{
			Time:        "2026-12-12T10:00:09Z",
			Verdict:     "FORWARDED",
			Source:      Endpoint{Namespace: "ai-agents", PodName: "mcp-runner-5f4b-77cc", WorkloadName: "mcp-runner", Selector: map[string]string{"app": "mcp-runner"}},
			Destination: Endpoint{Reserved: "world", IP: "160.79.104.10"},
			Protocol:    "TCP",
			DestPort:    443,
			DestFQDNs:   []string{"api.anthropic.com"},
		},
		{
			Time:        "2026-12-12T10:00:10Z",
			Verdict:     "DROPPED",
			DropReason:  "POLICY_DENIED",
			Source:      Endpoint{Namespace: "analytics", PodName: "etl-job-9c1a-44ef", WorkloadName: "etl-job", Selector: map[string]string{"app": "etl-job"}},
			Destination: Endpoint{Namespace: "payments", PodName: "ledger-db-0", WorkloadName: "ledger-db", Selector: map[string]string{"app": "ledger-db"}},
			Protocol:    "TCP",
			DestPort:    5432,
		},
	}
}
