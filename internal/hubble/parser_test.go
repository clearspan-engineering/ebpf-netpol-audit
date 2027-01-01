package hubble

import (
	"testing"
)

func TestParseFlowsCorrelatesDNSAndSkipsReplies(t *testing.T) {
	jsonl := `
{"flow":{"time":"2026-12-12T10:00:00Z","verdict":"FORWARDED","IP":{"source":"10.0.1.5","destination":"10.96.0.10"},"l4":{"UDP":{"source_port":45122,"destination_port":53}},"source":{"namespace":"payments","pod_name":"checkout-api-abc-123","labels":["k8s:app=checkout-api","k8s:io.kubernetes.pod.namespace=payments","k8s:pod-template-hash=abc"]},"destination":{"namespace":"kube-system","pod_name":"coredns-1","labels":["k8s:k8s-app=kube-dns","k8s:io.kubernetes.pod.namespace=kube-system"]},"l7":{"type":"RESPONSE","dns":{"query":"api.stripe.com.","ips":["54.187.205.235"]}}}}
{"flow":{"time":"2026-12-12T10:00:01Z","verdict":"FORWARDED","IP":{"source":"10.0.1.5","destination":"54.187.205.235"},"l4":{"TCP":{"source_port":49100,"destination_port":443}},"source":{"namespace":"payments","pod_name":"checkout-api-abc-123","labels":["k8s:app=checkout-api","k8s:io.kubernetes.pod.namespace=payments"]},"destination":{"labels":["reserved:world"]}}}
{"flow":{"time":"2026-12-12T10:00:02Z","verdict":"FORWARDED","is_reply":true,"IP":{"source":"54.187.205.235","destination":"10.0.1.5"},"l4":{"TCP":{"source_port":443,"destination_port":49100}},"source":{"labels":["reserved:world"]},"destination":{"namespace":"payments","pod_name":"checkout-api-abc-123"}}}
malformed line here
`
	pr, err := ParseFlows([]byte(jsonl))
	if err != nil {
		t.Fatalf("ParseFlows error: %v", err)
	}
	if len(pr.Warnings) != 1 {
		t.Fatalf("expected 1 malformed-line warning, got %d", len(pr.Warnings))
	}
	if len(pr.Flows) != 2 {
		t.Fatalf("expected 2 flows (reply skipped), got %d", len(pr.Flows))
	}
	egress := pr.Flows[1]
	if egress.Source.WorkloadName != "checkout-api" || egress.Source.Selector["app"] != "checkout-api" {
		t.Fatalf("unexpected source normalization: %+v", egress.Source)
	}
	if len(egress.DestFQDNs) != 1 || egress.DestFQDNs[0] != "api.stripe.com" {
		t.Fatalf("expected correlated FQDN api.stripe.com, got %v", egress.DestFQDNs)
	}
}
