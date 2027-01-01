package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/analyzer"
	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/hubble"
	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/policy"
	"github.com/clearspan-engineering/ebpf-netpol-audit/internal/report"
)

var version = "v0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ebpf-netpol-audit", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		demoMode           bool
		flowsPath          string
		existingPolicyPath string
		namespaceFilter    string
		excludeSystem      bool
		includeL7          bool
		auditModeHint      bool
		writePoliciesDir   string
		format             string
		outputPath         string
		noColor            bool
		failOnRisk         string
		failOnBlastRadius  bool
		showVersion        bool
	)

	fs.BoolVar(&demoMode, "demo", false, "Run built-in multi-namespace Cilium Hubble capture & blast-radius demo")
	fs.StringVar(&flowsPath, "flows", "", "Path to Hubble JSONL/JSON flow capture (`hubble observe -o json`), or '-' for stdin")
	fs.StringVar(&existingPolicyPath, "existing-policies", "", "Path to existing CiliumNetworkPolicy / NetworkPolicy YAML file or directory for blast-radius diffing")
	fs.StringVar(&namespaceFilter, "namespace", "", "Restrict audit and policy synthesis to a single Kubernetes namespace")
	fs.BoolVar(&excludeSystem, "exclude-system", true, "Exclude kube-system / cilium-system workloads from policy synthesis")
	fs.BoolVar(&includeL7, "include-l7", true, "Synthesize Cilium L7 HTTP method/path rules when present in Hubble flows")
	fs.BoolVar(&auditModeHint, "audit-mode-hint", true, "Include Cilium Policy Audit Mode rollout comments in synthesized YAML")
	fs.StringVar(&writePoliciesDir, "write-policies", "", "Directory to write per-workload least-privilege CiliumNetworkPolicy YAML files (0600 perms)")
	fs.StringVar(&format, "format", "terminal", "Output format: terminal | markdown | json | sarif | yaml")
	fs.StringVar(&outputPath, "output", "", "Write report to file path (0600 perms) instead of stdout")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI color output")
	fs.StringVar(&failOnRisk, "fail-on-risk", "", "Exit with code 2 if any finding meets/exceeds severity (critical|high|medium|low)")
	fs.BoolVar(&failOnBlastRadius, "fail-on-blast-radius", false, "Exit with code 2 if existing policies would drop live forwarded flows")
	fs.BoolVar(&showVersion, "version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	if showVersion {
		fmt.Fprintf(stdout, "ebpf-netpol-audit %s\n", version)
		return 0
	}

	var failSev analyzer.Severity
	if strings.TrimSpace(failOnRisk) != "" {
		sev, err := analyzer.ParseSeverity(failOnRisk)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		failSev = sev
	}

	var (
		flows    []hubble.Flow
		existing []policy.ExistingPolicy
		warnings []string
		source   string
		err      error
	)

	if demoMode {
		flows = hubble.DemoFlows()
		existing, warnings = policy.ParsePoliciesYAML(policy.DemoExistingPoliciesYAML(), "demo-existing-policies.yaml")
		source = "demo"
	} else {
		if strings.TrimSpace(flowsPath) == "" {
			fmt.Fprintln(stderr, "error: specify --demo or --flows <hubble-flows.jsonl|->")
			return 1
		}
		pr, loadErr := hubble.LoadFlowsFile(flowsPath, stdin)
		if loadErr != nil {
			fmt.Fprintf(stderr, "error: %v\n", loadErr)
			return 1
		}
		flows = pr.Flows
		warnings = append(warnings, pr.Warnings...)
		source = "hubble:" + flowsPath

		if strings.TrimSpace(existingPolicyPath) != "" {
			var pWarns []string
			existing, pWarns, err = policy.LoadExistingPolicies(existingPolicyPath)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			warnings = append(warnings, pWarns...)
		}
	}

	opts := policy.SynthesizeOptions{
		NamespaceFilter: strings.TrimSpace(namespaceFilter),
		ExcludeSystem:   excludeSystem,
		IncludeL7:       includeL7,
		AuditModeHint:   auditModeHint,
	}

	rep := analyzer.Analyze(flows, existing, warnings, opts, source, version)

	if strings.TrimSpace(writePoliciesDir) != "" {
		written, writeErr := policy.WritePoliciesDir(writePoliciesDir, rep.SynthesizedPolicies)
		if writeErr != nil {
			fmt.Fprintf(stderr, "error writing synthesized policies: %v\n", writeErr)
			return 1
		}
		if strings.ToLower(strings.TrimSpace(format)) == "terminal" && outputPath == "" {
			fmt.Fprintf(stderr, "Wrote %d CiliumNetworkPolicy file(s) to %s\n", len(written), writePoliciesDir)
		}
	}

	out := stdout
	var outFile *os.File
	if outputPath != "" {
		outFile, err = os.OpenFile(outputPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "error opening output %q: %v\n", outputPath, err)
			return 1
		}
		out = outFile
	}

	useColor := !noColor && outputPath == "" && os.Getenv("NO_COLOR") == "" && isTerminal(stdout)

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "terminal":
		report.RenderTerminal(out, rep, useColor)
	case "markdown", "md":
		report.RenderMarkdown(out, rep)
	case "yaml", "yml":
		report.RenderYAML(out, rep)
	case "json":
		if err := report.RenderJSON(out, rep); err != nil {
			fmt.Fprintf(stderr, "error rendering json: %v\n", err)
			if outFile != nil {
				_ = outFile.Close()
			}
			return 1
		}
	case "sarif":
		if err := report.RenderSARIF(out, rep); err != nil {
			fmt.Fprintf(stderr, "error rendering sarif: %v\n", err)
			if outFile != nil {
				_ = outFile.Close()
			}
			return 1
		}
	default:
		fmt.Fprintf(stderr, "error: unsupported --format %q (use terminal, markdown, json, sarif, or yaml)\n", format)
		if outFile != nil {
			_ = outFile.Close()
		}
		return 1
	}

	if outFile != nil {
		if err := outFile.Close(); err != nil {
			fmt.Fprintf(stderr, "error closing output %q: %v\n", outputPath, err)
			return 1
		}
	}

	if failOnBlastRadius && rep.Summary.BlastRadiusDropCount > 0 {
		return 2
	}
	if failSev != "" {
		threshold := analyzer.SeverityRank(failSev)
		for _, f := range rep.Findings {
			if analyzer.SeverityRank(f.Severity) <= threshold {
				return 2
			}
		}
	}
	return 0
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}
