//go:build linux

package report

import (
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"

	"github.com/jdishongh3/agentcage/internal/selftest"
)

func esc(s string) string { return html.EscapeString(s) }

func shortHex(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func buildLayersSVG(rep *selftest.SuiteReport) string {
	nsLabel := "Active (CLONE_NEWUSER|NET|UTS|IPC)"
	nsColor := "#22c55e"
	if !rep.NamespacesActive {
		nsLabel = "Fallback (seccomp-BPF + Landlock Airgap)"
		nsColor = "#f59e0b"
	}
	statusText := fmt.Sprintf("%d / %d LIVE KERNEL BREAKOUT PROBES CONTAINED", rep.PassedCount, rep.TotalCount)
	statusColor := nsColor
	if !rep.AllContained {
		statusText = fmt.Sprintf("CONTAINMENT FAILURE (%d / %d PROBES CONTAINED)", rep.PassedCount, rep.TotalCount)
		statusColor = "#ef4444"
	}
	return fmt.Sprintf(`<svg viewBox="0 0 1040 270" role="img" aria-label="Five-Layer Linux Kernel Containment Stack" style="width:100%%;height:auto;background:#060a14;border:1px solid #1e293b;border-radius:12px;">
  <rect x="24" y="20" width="992" height="230" rx="12" fill="#09101f" stroke="#38bdf8" stroke-width="1.6"/>
  <text x="42" y="44" fill="#38bdf8" font-size="11.5" font-weight="700" font-family="monospace">LAYER 1 • LINUX NAMESPACES &amp; ENV SCRUBBER — %s</text>
  <rect x="46" y="58" width="948" height="174" rx="10" fill="#0c1528" stroke="#a78bfa" stroke-width="1.6"/>
  <text x="64" y="81" fill="#c4b5fd" font-size="11.5" font-weight="700" font-family="monospace">LAYER 2 • CAP DROP + PR_SET_NO_NEW_PRIVS=1 &amp; KERNEL RLIMITS (AS / CPU / NOFILE / FSIZE / NPROC)</text>
  <rect x="68" y="95" width="904" height="120" rx="9" fill="#0f1a31" stroke="#22c55e" stroke-width="1.6"/>
  <text x="86" y="118" fill="#86efac" font-size="11.5" font-weight="700" font-family="monospace">LAYER 3 • LINUX LANDLOCK LSM (ABI v%d) — EACCES ON ~/.ssh, ~/.aws, --ro WRITES + IPC/SIGNAL SCOPE</text>
  <rect x="90" y="132" width="860" height="66" rx="8" fill="#131f38" stroke="#ec4899" stroke-width="1.8"/>
  <text x="108" y="154" fill="#f9a8d4" font-size="11.5" font-weight="700" font-family="monospace">LAYER 4 • COMPILED seccomp-BPF (%s, %d insns, sha256=%s...) — EPERM ON NON-UNIX/clone(NEW*)/ptrace/io_uring</text>
  <rect x="112" y="164" width="816" height="24" rx="5" fill="#1e293b" stroke="%s" stroke-width="1.2"/>
  <text x="520" y="180" text-anchor="middle" fill="#f8fafc" font-size="10.5" font-weight="700" font-family="monospace">UNTRUSTED AI AGENT / MCP SERVER PROCESS (%s)</text>
</svg>`, esc(nsLabel), rep.LandlockABI, esc(rep.KernelArch), rep.SeccompInsns, esc(shortHex(rep.SeccompBPFSHA256, 16)), statusColor, esc(statusText))
}

// RenderHTML generates a zero-CDN interactive HTML/SVG kernel containment report.
func RenderHTML(rep *selftest.SuiteReport) string {
	var rows strings.Builder
	for _, p := range rep.Probes {
		badge := `<span class="tag-ok">CONTAINED</span>`
		if !p.Contained {
			badge = `<span class="tag-bad">ESCAPED</span>`
		}
		fmt.Fprintf(&rows,
			`<tr><td class="mono">%s</td><td>%s</td><td><strong>%s</strong><br/><span class="muted mono">%s</span></td><td class="mono">%s</td><td class="mono muted">%s</td><td class="mono">%.2f ms</td></tr>`,
			esc(p.ID), badge, esc(p.Name), esc(p.Boundary), esc(p.ExpectedOutcome), esc(p.ActualOutcome), p.DurationMS,
		)
	}

	bannerCls := "banner-ok"
	kpiColor := "var(--ok)"
	kpiLabel := "PASS"
	bannerTxt := fmt.Sprintf("ALL %d/%d LIVE LINUX KERNEL BREAKOUT PROBES CONTAINED • Landlock ABI v%d • seccomp-BPF %d insns (SHA-256: %s...)",
		rep.PassedCount, rep.TotalCount, rep.LandlockABI, rep.SeccompInsns, shortHex(rep.SeccompBPFSHA256, 20))
	if !rep.AllContained {
		bannerCls = "banner-bad"
		kpiColor = "var(--bad)"
		kpiLabel = "FAIL"
		bannerTxt = fmt.Sprintf("CONTAINMENT FAILURE: %d/%d probes passed", rep.PassedCount, rep.TotalCount)
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>agentcage Real Linux Kernel Breakout Verification Report</title>
  <style>
    :root {
      --bg:#050811; --panel:#0c1322; --border:#1e293b; --text:#e2e8f0;
      --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --bad:#ef4444;
      --mono:"JetBrains Mono",Consolas,monospace; --sans:"Inter",-apple-system,sans-serif;
    }
    * { box-sizing:border-box; }
    body { margin:0; background:var(--bg); color:var(--text); font-family:var(--sans); line-height:1.55; }
    .wrap { max-width:1180px; margin:0 auto; padding:2.2rem 1.25rem 4rem; }
    h1 { margin:0 0 0.35rem; font-size:1.8rem; }
    .sub { color:var(--muted); font-family:var(--mono); font-size:0.83rem; margin-bottom:1.35rem; }
    .banner { padding:0.85rem 1.1rem; border-radius:10px; font-family:var(--mono); font-size:0.82rem; margin-bottom:1.4rem; border:1px solid; }
    .banner-ok { background:rgba(34,197,94,0.12); border-color:rgba(34,197,94,0.45); color:#86efac; }
    .banner-bad { background:rgba(239,68,68,0.16); border-color:rgba(239,68,68,0.5); color:#fca5a5; }
    .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:0.85rem; margin-bottom:1.5rem; }
    .kpi { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:1rem; }
    .kpi .k { font-family:var(--mono); font-size:0.72rem; text-transform:uppercase; color:var(--muted); }
    .kpi .v { font-family:var(--mono); font-size:1.45rem; font-weight:700; margin-top:0.25rem; }
    h2 { font-size:1.15rem; margin:1.85rem 0 0.75rem; }
    table { width:100%%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:10px; overflow:hidden; font-size:0.84rem; }
    th, td { padding:0.65rem 0.75rem; text-align:left; border-bottom:1px solid #162033; vertical-align:top; }
    th { background:#09101d; color:var(--muted); font-family:var(--mono); font-size:0.73rem; text-transform:uppercase; }
    .mono { font-family:var(--mono); font-size:0.78rem; }
    .muted { color:var(--muted); }
    .tag-ok { display:inline-block; padding:0.16rem 0.5rem; border-radius:5px; font-family:var(--mono); font-size:0.72rem; font-weight:700; background:rgba(34,197,94,0.18); color:#86efac; }
    .tag-bad { display:inline-block; padding:0.16rem 0.5rem; border-radius:5px; font-family:var(--mono); font-size:0.72rem; font-weight:700; background:rgba(239,68,68,0.2); color:#fca5a5; }
    details { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:0.85rem 1rem; margin-top:1.25rem; }
    summary { cursor:pointer; font-family:var(--mono); font-size:0.84rem; color:var(--accent); font-weight:600; }
    pre { background:#04070e; border:1px solid var(--border); border-radius:8px; padding:1rem; overflow-x:auto; font-family:var(--mono); font-size:0.76rem; color:#cbd5e1; margin-top:0.75rem; }
    footer { margin-top:2.5rem; color:var(--muted); font-family:var(--mono); font-size:0.8rem; display:flex; justify-content:space-between; flex-wrap:wrap; gap:0.5rem; }
    a { color:var(--accent); text-decoration:none; }
  </style>
</head>
<body>
  <main class="wrap">
    <h1><code>agentcage</code> Real Linux Kernel Breakout Verification Report</h1>
    <div class="sub">Zero-Dependency Go Kernel Sandbox • Arch: %s • Landlock LSM ABI v%d • Compiled Classic seccomp-BPF</div>
    <div class="banner %s">%s</div>
    <div class="kpis">
      <div class="kpi"><div class="k">Breakout Probes</div><div class="v" style="color:%s">%d / %d %s</div></div>
      <div class="kpi"><div class="k">Landlock LSM ABI</div><div class="v" style="color:var(--accent)">v%d</div></div>
      <div class="kpi"><div class="k">BPF Instructions</div><div class="v">%d</div></div>
      <div class="kpi"><div class="k">Linux Namespaces</div><div class="v" style="color:var(--ok);font-size:1.1rem">%v</div></div>
    </div>
    <h2>Defense-in-Depth Kernel Containment Architecture</h2>
    %s
    <h2>%d Live OS / Kernel Breakout Probes (Executed Inside Real Caged Child Processes)</h2>
    <table>
      <thead>
        <tr><th>ID</th><th>Verdict</th><th>Attack Vector &amp; Kernel Boundary</th><th>Expected</th><th>Observed Kernel Response</th><th>Time</th></tr>
      </thead>
      <tbody>%s</tbody>
    </table>
    <details open>
      <summary>Compiled Classic seccomp-BPF Bytecode Disassembly (%d instructions, SHA-256: %s)</summary>
      <pre><code>%s</code></pre>
    </details>
    <footer>
      <span>Generated by <a href="https://github.com/jdishongh3/agentcage">jdishongh3/agentcage</a> • <a href="./bpf-explorer.html">Launch Interactive seccomp-BPF Bytecode Explorer &rarr;</a></span>
      <span>Author: Jacob William Dishongh (<a href="https://github.com/jdishongh3">@jdishongh3</a>)</span>
    </footer>
  </main>
</body>
</html>
`,
		esc(rep.KernelArch), rep.LandlockABI, bannerCls, esc(bannerTxt),
		kpiColor, rep.PassedCount, rep.TotalCount, kpiLabel, rep.LandlockABI, rep.SeccompInsns, rep.NamespacesActive,
		buildLayersSVG(rep), rep.TotalCount, rows.String(),
		rep.SeccompInsns, esc(rep.SeccompBPFSHA256), esc(rep.BPFDisassembly),
	)
}

// WriteHTML writes the interactive HTML/SVG report to `path` atomically (temp file + sync + rename).
func WriteHTML(rep *selftest.SuiteReport, path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data := []byte(RenderHTML(rep))
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		return os.WriteFile(path, data, 0o644)
	}
	tmp, err := os.CreateTemp(dir, ".agentcage-report-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
