package cli

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/guttenbergovitz/angry-turnip/internal/export"
	"github.com/guttenbergovitz/angry-turnip/internal/lockfile"
	"github.com/guttenbergovitz/angry-turnip/internal/policy"
	"github.com/guttenbergovitz/angry-turnip/internal/report"
	"github.com/guttenbergovitz/angry-turnip/internal/types"
)

func buildGateVerdict(result *types.ScanResult) *report.GateVerdict {
	eval := policy.Evaluate(result, policy.DefaultPolicy(), nil, time.Now().UTC())
	verdict := &report.GateVerdict{
		Decision: string(eval.OverallDecision),
	}
	if eval.ScanIncomplete || eval.EvidenceState == policy.EvidenceInvalid || eval.EvidenceState == policy.EvidenceUnverified {
		verdict.Reasons = append(verdict.Reasons, fmt.Sprintf("Evidence state is %s (%d failed, %d unsupported package(s))",
			eval.EvidenceState, eval.FailedPackages, eval.UnsupportedPackages))
	}
	if eval.BlockCount > 0 {
		verdict.Reasons = append(verdict.Reasons, fmt.Sprintf("%d finding(s) triggered policy BLOCK rules", eval.BlockCount))
	}
	if eval.ReviewCount > 0 {
		verdict.Reasons = append(verdict.Reasons, fmt.Sprintf("%d finding(s) require manual REVIEW under policy rules", eval.ReviewCount))
	}
	if len(verdict.Reasons) == 0 {
		verdict.Reasons = append(verdict.Reasons, fmt.Sprintf("All %d finding(s) pass default security policy (Evidence: %s)", len(eval.Decisions), eval.EvidenceState))
	}
	return verdict
}

func Report(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	format := fs.String("format", "table", "Output format (table, text, security, csv, markdown, json)")
	exportFile := fs.String("export", "", "Export to file")
	filterLevel := fs.String("filter", "", "Filter by severity level (low, medium, high, critical)")

	reordered := reorderFlagsFirst(args, map[string]bool{
		"format": true,
		"export": true,
		"filter": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}

	// Get project path (current directory by default, or first arg if provided)
	projectPath := "./"
	if fs.NArg() > 0 {
		projectPath = fs.Arg(0)
	}

	absPath, err := filepath.Abs(projectPath)
	if err != nil {
		return fmt.Errorf("resolve path: %w", err)
	}

	// Load cache (.atnp.cache with fallback to legacy .vigil.cache)
	cachePath := lockfile.ResolveCachePath(absPath)
	result, err := lockfile.LoadCache(cachePath)
	if err != nil {
		return fmt.Errorf("load cache: %w", err)
	}
	verdict := buildGateVerdict(result)

	// Filter results if requested
	if *filterLevel != "" {
		result = report.FilterByLevel(result, *filterLevel)
	}

	// Determine output destination
	var out *os.File = os.Stdout
	if *exportFile != "" {
		f, err := os.Create(*exportFile)
		if err != nil {
			return fmt.Errorf("create export file: %w", err)
		}
		defer f.Close()
		out = f
	}

	// Generate report in requested format
	switch *format {
	case "table":
		return report.TableWithVerdict(result, verdict, out)
	case "text":
		return report.Text(result, out)
	case "security":
		return report.SecurityWithVerdict(result, verdict, out)
	case "csv":
		return export.CSV(result, out)
	case "markdown":
		return export.Markdown(result, out)
	case "json":
		return export.JSON(result, out)
	case "cyclonedx":
		return export.CycloneDX(result, out)
	case "spdx":
		return export.SPDX(result, out)
	default:
		return fmt.Errorf("unknown format: %s (available: table, text, security, csv, markdown, json, cyclonedx, spdx)", *format)
	}
}
