//go:build linux

package report

import (
	"strings"
	"testing"

	"github.com/jdishongh3/agentcage/internal/selftest"
)

func TestRenderHTMLShortDigestAndFailureRendering(t *testing.T) {
	rep := &selftest.SuiteReport{
		KernelArch:       "x86_64",
		LandlockABI:      11,
		NamespacesActive: false,
		SeccompBPFSHA256: "short", // Must not panic on [:16] / [:20]
		SeccompInsns:     74,
		PassedCount:      7,
		TotalCount:       9,
		AllContained:     false,
		Probes: []selftest.ProbeResult{
			{
				ID:              "BRK-01",
				Name:            "XSS <script>alert(1)</script>",
				Boundary:        "Landlock",
				ExpectedOutcome: "BLOCKED:EACCES",
				ActualOutcome:   "ESCAPED:<b>bad</b>",
				Contained:       false,
				DurationMS:      1.23,
			},
		},
	}

	out := RenderHTML(rep)
	if !strings.Contains(out, "CONTAINMENT FAILURE: 7/9 probes passed") {
		t.Fatalf("expected failure banner in HTML report")
	}
	if strings.Contains(out, "9 / 9 LIVE KERNEL BREAKOUT PROBES CONTAINED") {
		t.Fatalf("SVG must not falsely claim 9/9 contained when AllContained=false")
	}
	if !strings.Contains(out, "CONTAINMENT FAILURE (7 / 9 PROBES CONTAINED)") {
		t.Fatalf("expected dynamic failure status inside SVG")
	}
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Fatalf("HTML report failed to escape probe output")
	}
}
