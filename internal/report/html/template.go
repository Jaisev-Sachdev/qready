package html

// pageTemplate is the whole report. Inline CSS only; no scripts, no
// external resources. Colours come from CSS variables so dark/light and
// print are handled by media queries alone.
const pageTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="generator" content="qready">
<title>{{.Title}}</title>
<style>
:root{--bg:#fbfaf7;--fg:#1d1f21;--muted:#5d6166;--line:#dedad2;--card:#ffffff;--code:#f2efe8;
--good:#1f7a3f;--good-bg:#e5f3ea;--warn:#8a5a00;--warn-bg:#fbf0d6;--bad:#a8261b;--bad-bg:#fae3e0;
--neutral:#4b5563;--neutral-bg:#eceae5;--accent:#2b4c7e}
@media (prefers-color-scheme: dark){:root{--bg:#15171a;--fg:#e8e6e1;--muted:#a3a7ad;--line:#33373d;--card:#1d2024;--code:#262a2f;
--good:#7fd19b;--good-bg:#173323;--warn:#f0c46a;--warn-bg:#3a2e12;--bad:#f2968c;--bad-bg:#3d1c19;--neutral:#c2c6cc;--neutral-bg:#2a2d32;--accent:#9db8e6}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif}
main{max-width:1080px;margin:0 auto;padding:28px 24px 64px}
code,pre,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;font-size:.86em}
.meta{color:var(--muted);font-size:.85em;margin:0 0 18px}
.brand{font-weight:700;letter-spacing:.02em;color:var(--accent)}
h1.headline{font-size:1.65em;line-height:1.3;margin:0 0 22px;font-weight:650;max-width:62ch}
h2{font-size:1.15em;margin:40px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:1em;margin:22px 0 8px}
.tiles{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:14px}
.tiles.profile{grid-template-columns:repeat(2,1fr)}
.advisories{margin:0 0 14px;padding-left:20px;font-size:.9em}
.tile{border-radius:10px;padding:14px 16px;border:1px solid var(--line);background:var(--card);border-left-width:6px}
.tile .name{font-size:.78em;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
.tile .state{font-size:1.25em;font-weight:650;margin:2px 0}
.tile .why{font-size:.9em;color:var(--muted)}
.lvl-good{border-left-color:var(--good)}.lvl-good .state{color:var(--good)}
.lvl-warn{border-left-color:var(--warn)}.lvl-warn .state{color:var(--warn)}
.lvl-bad{border-left-color:var(--bad)}.lvl-bad .state{color:var(--bad)}
.lvl-neutral{border-left-color:var(--neutral)}.lvl-neutral .state{color:var(--neutral)}
.score{color:var(--muted);font-size:.9em;margin:0 0 20px}
.score b{color:var(--fg);font-size:1.1em}
.timeline{display:grid;grid-auto-flow:column;grid-auto-columns:minmax(0,1fr);gap:0;margin:8px 0 6px;border-top:3px solid var(--line);padding-top:0}
.tl{position:relative;padding:12px 10px 4px 0;font-size:.82em}
.tl::before{content:"";position:absolute;top:-8px;left:0;width:13px;height:13px;border-radius:50%;background:var(--card);border:3px solid var(--line)}
.tl .when{font-weight:700;display:block}
.tl .what{color:var(--muted)}
.tl.marked::before{background:var(--bad);border-color:var(--bad)}
.tl .mark{display:inline-block;margin-top:4px;padding:1px 7px;border-radius:9px;background:var(--bad-bg);color:var(--bad);font-weight:600;font-size:.92em}
sup{font-size:.7em;color:var(--accent)}
.worst{font-size:.9em;margin:6px 0 0}
.foot{font-size:.78em;color:var(--muted);margin:8px 0 0;padding-left:18px}
.foot li{margin:2px 0}
.blurb{color:var(--muted);font-size:.9em;margin:-2px 0 10px}
.count{font-weight:400;color:var(--muted);font-size:.85em}
.finding{border:1px solid var(--line);background:var(--card);border-radius:8px;padding:10px 14px;margin:8px 0;break-inside:avoid}
.finding .top{display:flex;flex-wrap:wrap;gap:6px 12px;align-items:baseline}
.finding .loc{font-weight:600}
.finding .title{flex:1 1 auto}
.pill{display:inline-block;padding:0 7px;border-radius:9px;font-size:.78em;background:var(--neutral-bg);color:var(--neutral);white-space:nowrap}
.pill.hndl{background:var(--bad-bg);color:var(--bad)}
.pill.forgery{background:var(--warn-bg);color:var(--warn)}
.pill.pos{background:var(--good-bg);color:var(--good)}
.snippet{display:block;margin:6px 0;padding:6px 9px;background:var(--code);border-radius:6px;white-space:pre-wrap;word-break:break-all}
.fix{font-size:.9em}
.refs{font-size:.78em;color:var(--muted);margin:4px 0 0;padding-left:16px}
.empty{color:var(--muted);font-style:italic}
.hidden-note{color:var(--muted);font-size:.88em;margin:10px 0 0}
table{border-collapse:collapse;width:100%;font-size:.88em;margin:6px 0 10px}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-weight:600;color:var(--muted);font-size:.85em;text-transform:uppercase;letter-spacing:.05em}
td.note{color:var(--muted);font-size:.85em;padding-top:0}
td.ok{color:var(--good);font-weight:600}td.no{color:var(--bad);font-weight:600}
.caveat{border-left:4px solid var(--warn);background:var(--warn-bg);padding:8px 12px;border-radius:4px;font-size:.9em;margin:8px 0}
.limits{border:1px dashed var(--line);border-radius:10px;padding:6px 18px 10px;background:var(--card)}
.limits ul{margin:6px 0;padding-left:18px}
.facts{display:flex;flex-wrap:wrap;gap:4px 22px;font-size:.85em;color:var(--muted);margin:0 0 6px}
.breakdown{font-size:.85em}
footer{margin-top:40px;color:var(--muted);font-size:.8em}
@media (max-width:760px){.tiles{grid-template-columns:1fr}.timeline{grid-auto-flow:row;grid-template-columns:repeat(2,1fr);border-top:none}.tiles.profile{grid-template-columns:1fr}.tl::before{display:none}}
@media print{:root{--bg:#fff;--card:#fff;--code:#f4f4f4}body{font-size:11pt}main{max-width:none;padding:0}
h2{break-after:avoid}.tile,.finding,tr{break-inside:avoid}.tiles{grid-template-columns:repeat(3,1fr)}}
</style>
</head>
<body>
<main>
<p class="meta"><span class="brand">qready</span> · {{.Meta}}</p>
<h1 class="headline">{{.Headline}}</h1>

<section class="tiles" aria-label="Verdicts">
{{- range .Tiles}}
<div class="tile lvl-{{.Level}}"><div class="name">{{.Name}}</div><div class="state">{{.State}}</div>{{if .Reason}}<div class="why">{{.Reason}}</div>{{end}}</div>
{{- end}}
</section>
<p class="score">Score <b>{{.Score}}/100</b> (scoring {{.ScoringVersion}}). The verdicts above are the primary output; the number is only comparable within one scoring version.</p>
{{- if .Facts}}
<div class="facts">{{range .Facts}}<span>{{.K}}: {{.V}}</span>{{end}}</div>
{{- end}}
{{- with .Profile}}

<section aria-label="Policy profile">
<h2>Profile: {{.Title}} <span class="count">({{.ID}}; score unchanged)</span></h2>
<div class="tiles profile">
{{- range .Tiles}}
<div class="tile lvl-{{.Level}}"><div class="name">{{.Name}}</div><div class="state">{{.State}}</div>{{if .Reason}}<div class="why">{{.Reason}}</div>{{end}}</div>
{{- end}}
</div>
{{- if .Advisories}}
<ul class="advisories">
{{- range .Advisories}}
<li><b>{{.Kind}} advisory:</b> {{.Message}} <span class="mono">({{.Location}})</span></li>
{{- end}}
</ul>
{{- end}}
</section>
{{- end}}

<section aria-label="Deadlines">
<h2>Deadlines</h2>
<div class="timeline">
{{- range .Timeline}}
<div class="tl{{if .Marked}} marked{{end}}"><span class="when">{{.When}}</span><span class="what">{{.Label}}{{range .Notes}}<sup>[{{.}}]</sup>{{end}}</span>{{if .Marked}}<br><span class="mark">{{.Mark}}</span>{{end}}</div>
{{- end}}
</div>
<p class="worst">{{.WorstNote}}</p>
<ol class="foot">
{{- range .Footnotes}}
<li value="{{.N}}">{{.Text}}</li>
{{- end}}
</ol>
</section>

<section aria-label="Findings">
{{- range .Groups}}
<h2 id="{{.ID}}">{{.Name}} <span class="count">({{len .Rows}})</span></h2>
<p class="blurb">{{.Blurb}}</p>
{{- if not .Rows}}
<p class="empty">Nothing in this group.</p>
{{- end}}
{{- range .Rows}}
<div class="finding">
<div class="top"><span class="loc mono">{{.Loc}}</span><span class="title">{{.Title}}</span><span class="pill mono">{{.RuleID}}</span>
<span class="pill{{if eq .Status "recorded-traffic risk"}} hndl{{else if eq .Status "forgery risk"}} forgery{{else if or (eq .Status "PQ") (eq .Status "hybrid PQ")}} pos{{end}}">{{.Status}}</span>
<span class="pill">{{.Algorithm}}</span>{{if .Avail}}<span class="pill">fix: {{.Avail}}</span>{{end}}<span class="pill">{{.Tier}} · {{.Confidence}}</span></div>
{{- if .Snippet}}
<code class="snippet">{{.Snippet}}</code>
{{- end}}
{{- if .Fix}}
<div class="fix"><b>Fix:</b> {{.Fix}}</div>
{{- end}}
{{- if .Refs}}
<ul class="refs">{{range .Refs}}<li>{{.}}</li>{{end}}</ul>
{{- end}}
</div>
{{- end}}
{{- end}}
{{- if .HiddenNote}}
<p class="hidden-note">{{.HiddenNote}}</p>
{{- end}}
</section>

{{- if or .Penalties .Credits}}
<section aria-label="Score breakdown" class="breakdown">
<h2>Score breakdown</h2>
<table>
<thead><tr><th>Class</th><th>Weight</th><th>Sites</th><th>Confidence ×</th><th>Penalty</th></tr></thead>
<tbody>
{{- range .Penalties}}
<tr><td class="mono">{{.Class}}</td><td>{{pen .Weight}}</td><td>{{.Sites}}</td><td>{{pen .Multiplier}}</td><td>−{{pen .Penalty}}</td></tr>
{{- if .Note}}
<tr><td colspan="5" class="note">{{.Note}}</td></tr>
{{- end}}
{{- end}}
{{- range .Credits}}
<tr><td colspan="4">Credit: {{.Reason}}</td><td>+{{pen .Points}}</td></tr>
{{- end}}
</tbody>
</table>
</section>
{{- end}}

<section aria-label="Dependencies">
<h2>Dependencies <span class="count">({{len .Deps}})</span></h2>
{{- if .Deps}}
<table>
<thead><tr><th>Ecosystem</th><th>Package</th><th>Version</th><th>Manifest</th><th>Kind</th><th>PQ status</th></tr></thead>
<tbody>
{{- range .Deps}}
<tr><td>{{.Ecosystem}}</td><td class="mono">{{.Name}}</td><td class="mono">{{.Version}}</td><td class="mono">{{.Manifest}}</td><td>{{.Kind}}</td><td>{{if .RuleID}}<span class="pill mono">{{.RuleID}}</span> {{.Status}}{{else}}not in the library database{{end}}</td></tr>
{{- end}}
</tbody>
</table>
{{- else}}
<p class="empty">No dependency manifests or lockfiles found.</p>
{{- end}}
</section>

{{- if .Probes}}
<section aria-label="TLS probes">
<h2>TLS probes</h2>
{{- range .Probes}}
<h3 class="mono">{{.Target}}{{if .Address}} <span class="count">({{.Address}})</span>{{end}}</h3>
{{- if .Caveat}}
<div class="caveat">{{.Caveat}}</div>
{{- end}}
<p class="facts"><span>Scope: {{.Scope}}</span><span>TLS 1.3: {{if .TLS13}}yes{{else}}no{{end}}</span><span>TLS 1.2: {{if .TLS12}}yes{{else}}no{{end}}</span><span>Hybrid PQ: {{if .HybridPQ}}yes{{else}}no{{end}}</span>{{if .Preferred}}<span>Server picks from default offer: {{.Preferred}}</span>{{end}}{{if .AcceptedPQ}}<span>Accepted PQ: {{.AcceptedPQ}}</span>{{end}}{{if .RejectedPQ}}<span>Rejected PQ: {{.RejectedPQ}}</span>{{end}}<span>Connections: {{.Connections}}</span></p>
<table>
<thead><tr><th>Handshake</th><th>Offered</th><th>Max</th><th>Result</th><th>Negotiated group</th><th>Cipher</th></tr></thead>
<tbody>
{{- range .Attempts}}
<tr><td class="mono">{{.Name}}</td><td class="mono">{{.Offered}}</td><td>{{.MaxVersion}}</td><td class="{{if .OK}}ok{{else}}no{{end}}">{{.Result}}{{if .Error}} <span class="count">({{.Error}})</span>{{end}}</td><td class="mono">{{.Group}}</td><td class="mono">{{.Cipher}}</td></tr>
{{- end}}
</tbody>
</table>
{{- if .Chain}}
<table>
<thead><tr><th>Cert</th><th>Subject</th><th>Issuer</th><th>Key</th><th>Signature</th><th>Valid until</th></tr></thead>
<tbody>
{{- range .Chain}}
<tr><td>{{.Pos}}{{if .CA}} (CA){{end}}</td><td class="mono">{{.Subject}}</td><td class="mono">{{.Issuer}}</td><td>{{.Key}}</td><td>{{.Sig}}</td><td>{{.Until}}</td></tr>
{{- end}}
</tbody>
</table>
{{- end}}
{{- if .Trust}}
<p class="count">{{.Trust}}. Classical certificates are informational: PQ certificates are not deployable on the public web yet.</p>
{{- end}}
{{- range .Notes}}
<p class="count">{{.}}</p>
{{- end}}
{{- end}}
</section>
{{- end}}

{{- if .SSHProbes}}
<section aria-label="SSH probes">
<h2>SSH probes</h2>
{{- range .SSHProbes}}
<h3 class="mono">{{.Target}}{{if .Address}} <span class="count">({{.Address}})</span>{{end}}</h3>
<p class="facts">{{if .Software}}<span>Software: {{.Software}}</span>{{end}}<span>Post-quantum key exchange: {{if .PQ}}{{.PQ}}{{else}}none offered{{end}}</span></p>
<table>
<thead><tr><th>Offered by the server</th><th>Methods, in the server's order</th></tr></thead>
<tbody>
<tr><td>Key exchange</td><td class="mono">{{.KEX}}</td></tr>
<tr><td>Host keys</td><td class="mono">{{.HostKeys}}</td></tr>
</tbody>
</table>
{{- if .Banner}}
<p class="count">Banner: <span class="mono">{{.Banner}}</span> (self-reported by the server)</p>
{{- end}}
{{- range .Notes}}
<p class="count">{{.}}</p>
{{- end}}
{{- end}}
</section>
{{- end}}

<section aria-label="Limitations">
<h2>What we could not see</h2>
<div class="limits"><ul>
{{- range .Limits}}
<li>{{.}}</li>
{{- end}}
</ul></div>
</section>

<footer>Generated by qready. Inventory, not vulnerabilities: a classical algorithm is a migration item, not an exploitable flaw. No data left this machine to produce this report.</footer>
</main>
</body>
</html>
`
