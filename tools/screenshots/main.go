// Command screenshots regenerates the README images in docs/assets from the
// bundled sample project: the terminal output, the HTML report (light and
// dark) and the GitHub social preview. It renders each as an HTML page and
// captures it with a headless Chromium-family browser (Chrome, Chromium or
// Edge), so the images always show real qready output.
//
//	go run ./tools/screenshots                 # finds a browser on PATH
//	go run ./tools/screenshots -browser /path/to/chrome
//
// Run it from the repository root after any change to the text or HTML
// report, and commit the PNGs.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"html"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Jaisev-Sachdev/qready/internal/model"
	htmlrep "github.com/Jaisev-Sachdev/qready/internal/report/html"
	"github.com/Jaisev-Sachdev/qready/internal/report/term"
	"github.com/Jaisev-Sachdev/qready/internal/scan"
)

const (
	sampleDir = "testdata/e2e/sample"
	termCols  = 132  // terminal width the output is wrapped at
	termWidth = 1160 // CSS px: 132 columns of 13.5px monospace plus padding
)

func main() {
	browser := flag.String("browser", os.Getenv("QREADY_BROWSER"), "Chromium-family browser binary (default: search PATH)")
	out := flag.String("out", "docs/assets", "output directory")
	version := flag.String("version", "v0.1.0", "tool version shown in the images")
	flag.Parse()
	if err := run(*browser, *out, *version); err != nil {
		fmt.Fprintln(os.Stderr, "screenshots:", err)
		os.Exit(1)
	}
}

func run(browser, out, version string) error {
	if browser == "" {
		browser = findBrowser()
	}
	if browser == "" {
		return errors.New("no Chrome, Chromium or Edge found; pass -browser")
	}
	if _, err := os.Stat(sampleDir); err != nil {
		return fmt.Errorf("run from the repository root: %w", err)
	}
	logo, err := os.ReadFile(filepath.Join(out, "logo.svg"))
	if err != nil {
		return err
	}
	res, err := scan.Run(context.Background(), scan.Options{
		Root:        sampleDir,
		Workers:     1,
		ToolVersion: version,
		Target:      model.Target{Name: "sample", Path: sampleDir},
	})
	if err != nil {
		return err
	}

	tmp, err := os.MkdirTemp("", "qready-shots-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	shoot := func(name, page string, w, h, scale int, dark bool) error {
		src := filepath.Join(tmp, name+".html")
		if err := os.WriteFile(src, []byte(page), 0o644); err != nil {
			return err
		}
		dst, err := filepath.Abs(filepath.Join(out, name+".png"))
		if err != nil {
			return err
		}
		return capture(browser, src, dst, w, h, scale, dark, tmp)
	}

	// Terminal output, as this command prints it in colour. The footer's
	// "report:" line comes from --format html --out-dir.
	const termCmd = "qready scan ./sample --format html --out-dir ."
	var ansi bytes.Buffer
	if err := term.Write(&ansi, res, term.Options{Color: true, ReportPath: "qready-report.html"}); err != nil {
		return err
	}
	lines := wrap(ansi.String(), termCols)
	termPage := terminalPage(termCmd, lines)
	// window chrome + body padding, then one 22px row per line plus the prompt
	termH := 38 + 36 + 60 + 22*(len(lines)+1)
	if err := shoot("terminal", termPage, termWidth, termH, 2, true); err != nil {
		return err
	}

	// The HTML report, top of the page, in both colour schemes, framed as a
	// browser window that fades out where the capture ends.
	var report bytes.Buffer
	if err := htmlrep.Write(&report, res); err != nil {
		return err
	}
	for _, dark := range []bool{false, true} {
		name := "report-light"
		if dark {
			name = "report-dark"
		}
		if err := shoot(name, browserPage(report.String(), dark), 1160, 900, 2, dark); err != nil {
			return err
		}
	}

	// Social preview for the repository settings (1280x640).
	return shoot("social-preview", socialPage(string(logo)), 1280, 640, 1, true)
}

// capture runs the browser headless and writes a PNG of the viewport. The
// page background stays transparent where the page does not paint it.
func capture(browser, src, dst string, w, h, scale int, dark bool, tmp string) error {
	scheme := "1" // light
	if dark {
		scheme = "0"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, browser,
		"--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
		"--disable-extensions", "--user-data-dir="+filepath.Join(tmp, "profile"),
		fmt.Sprintf("--window-size=%d,%d", w, h),
		fmt.Sprintf("--force-device-scale-factor=%d", scale),
		"--blink-settings=preferredColorScheme="+scheme,
		"--default-background-color=00000000",
		"--screenshot="+dst,
		fileURL(src))
	if outb, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v\n%s", filepath.Base(dst), err, outb)
	}
	fmt.Println("wrote", dst)
	return nil
}

func fileURL(p string) string {
	abs, _ := filepath.Abs(p)
	s := filepath.ToSlash(abs)
	if !strings.HasPrefix(s, "/") {
		s = "/" + s // C:/x -> /C:/x
	}
	return (&url.URL{Scheme: "file", Path: s}).String()
}

func findBrowser() string {
	for _, n := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "msedge", "microsoft-edge"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	var cands []string
	switch runtime.GOOS {
	case "windows":
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "LocalAppData"} {
			if d := os.Getenv(env); d != "" {
				cands = append(cands,
					filepath.Join(d, "Google", "Chrome", "Application", "chrome.exe"),
					filepath.Join(d, "Microsoft", "Edge", "Application", "msedge.exe"))
			}
		}
	case "darwin":
		cands = []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		}
	}
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

// span is a run of text in one SGR style.
type span struct {
	text      string
	bold, dim bool
	color     string // "", "red", "green", "yellow"
}

// wrap parses the painter's SGR sequences and hard-wraps at cols visible
// columns, as a terminal of that width would. It returns one slice of spans
// per screen line.
func wrap(ansi string, cols int) [][]span {
	var lines [][]span
	var cur []span
	var st span
	col := 0
	var buf strings.Builder
	flush := func() {
		if buf.Len() > 0 {
			s := st
			s.text = buf.String()
			cur = append(cur, s)
			buf.Reset()
		}
	}
	newline := func() {
		flush()
		lines = append(lines, cur)
		cur, col = nil, 0
	}
	for i := 0; i < len(ansi); {
		if ansi[i] == 0x1b && i+1 < len(ansi) && ansi[i+1] == '[' {
			j := strings.IndexByte(ansi[i:], 'm')
			if j < 0 {
				break
			}
			flush()
			for _, code := range strings.Split(ansi[i+2:i+j], ";") {
				switch code {
				case "0", "":
					st = span{}
				case "1":
					st.bold = true
				case "2":
					st.dim = true
				case "31":
					st.color = "red"
				case "32":
					st.color = "green"
				case "33":
					st.color = "yellow"
				}
			}
			i += j + 1
			continue
		}
		r, size := utf8.DecodeRuneInString(ansi[i:])
		i += size
		if r == '\n' {
			newline()
			continue
		}
		if col == cols {
			newline()
		}
		buf.WriteRune(r)
		col++
	}
	if buf.Len() > 0 || len(cur) > 0 {
		newline()
	}
	for len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	return lines
}

const terminalCSS = `
html,body{margin:0;background:transparent}
body{padding:24px 28px 36px}
.win{background:#0d1117;border:1px solid #30363d;border-radius:12px;overflow:hidden;
  box-shadow:0 18px 40px rgba(1,4,9,.35),0 2px 6px rgba(1,4,9,.25)}
.bar{height:38px;background:#161b22;border-bottom:1px solid #30363d;display:flex;align-items:center;padding:0 14px;gap:8px;position:relative}
.dot{width:12px;height:12px;border-radius:50%}
.title{position:absolute;left:0;right:0;text-align:center;color:#8b949e;font:13px -apple-system,"Segoe UI",sans-serif}
pre{margin:0;padding:16px 20px 20px;color:#e6edf3;font:13.5px/22px "Cascadia Mono","Cascadia Code","SF Mono",Menlo,Consolas,"DejaVu Sans Mono",monospace;white-space:pre}
.b{font-weight:700;color:#f0f6fc}.d{color:#8b949e}
.red{color:#ff7b72}.green{color:#3fb950}.yellow{color:#e3b341}
.p{color:#3fb950}
`

func terminalPage(title string, lines [][]span) string {
	var b strings.Builder
	b.WriteString("<!doctype html><html><head><meta charset=utf-8><style>" + terminalCSS + "</style></head><body><div class=win><div class=bar>")
	for _, c := range []string{"#ff5f57", "#febc2e", "#28c840"} {
		fmt.Fprintf(&b, "<span class=dot style=\"background:%s\"></span>", c)
	}
	fmt.Fprintf(&b, "<span class=title>%s</span></div><pre><span class=p>$</span> %s\n", html.EscapeString(title), html.EscapeString(title))
	for _, ln := range lines {
		for _, s := range ln {
			var cls []string
			if s.bold {
				cls = append(cls, "b")
			}
			if s.dim {
				cls = append(cls, "d")
			}
			if s.color != "" {
				cls = append(cls, s.color)
			}
			if len(cls) == 0 {
				b.WriteString(html.EscapeString(s.text))
				continue
			}
			fmt.Fprintf(&b, "<span class=\"%s\">%s</span>", strings.Join(cls, " "), html.EscapeString(s.text))
		}
		b.WriteString("\n")
	}
	b.WriteString("</pre></div></body></html>")
	return b.String()
}

// browserPage frames a self-contained HTML report in a minimal browser
// window. The report runs in a sandboxed iframe (srcdoc), so it follows the
// page's colour scheme; the bottom fades into the page background.
func browserPage(report string, dark bool) string {
	bar, border, url, text, fade := "#eceae6", "#d9d5cc", "#ffffff", "#5d6166", "251,250,247"
	if dark {
		bar, border, url, text, fade = "#202327", "#33373d", "#15171a", "#a3a7ad", "21,23,26"
	}
	return `<!doctype html><html><head><meta charset=utf-8><style>
html,body{margin:0;background:transparent;height:100%}
body{padding:24px 28px 36px;box-sizing:border-box}
.win{position:relative;height:100%;border:1px solid ` + border + `;border-radius:12px;overflow:hidden;
  box-shadow:0 18px 40px rgba(1,4,9,.22),0 2px 6px rgba(1,4,9,.14);display:flex;flex-direction:column}
.bar{height:40px;flex:none;background:` + bar + `;border-bottom:1px solid ` + border + `;display:flex;align-items:center;gap:8px;padding:0 14px}
.dot{width:12px;height:12px;border-radius:50%}
.url{margin-left:18px;flex:1;max-width:520px;height:24px;border-radius:6px;background:` + url + `;color:` + text + `;
  font:12.5px -apple-system,"Segoe UI",sans-serif;display:flex;align-items:center;padding:0 12px}
iframe{flex:1;border:0;width:100%;display:block}
.fade{position:absolute;left:0;right:0;bottom:0;height:110px;background:linear-gradient(rgba(` + fade + `,0),rgba(` + fade + `,1))}
</style></head><body><div class=win><div class=bar>
<span class=dot style="background:#ff5f57"></span><span class=dot style="background:#febc2e"></span><span class=dot style="background:#28c840"></span>
<span class=url>qready-report.html</span></div>
<iframe sandbox="allow-same-origin" scrolling=no srcdoc="` + html.EscapeString(report) + `"></iframe><div class=fade></div></div></body></html>`
}

func socialPage(logo string) string {
	return `<!doctype html><html><head><meta charset=utf-8><style>
html,body{margin:0;width:1280px;height:640px;overflow:hidden}
body{background:radial-gradient(ellipse at 20% 0%,#3b1d7a 0%,#1a1033 55%,#0d0a1a 100%);color:#f5f3ff;
  font-family:-apple-system,"Segoe UI",Inter,Roboto,Helvetica,Arial,sans-serif;position:relative}
.lat{position:absolute;inset:0;background-image:radial-gradient(rgba(255,255,255,.10) 1.6px,transparent 1.8px);
  background-size:32px 32px;transform:skewX(-18deg) scale(1.3);opacity:.7}
.wrap{position:absolute;left:96px;top:0;bottom:0;right:96px;display:flex;flex-direction:column;justify-content:center}
.head{display:flex;align-items:center;gap:32px}
.head svg{width:148px;height:148px;filter:drop-shadow(0 12px 28px rgba(0,0,0,.45))}
h1{margin:0;font-size:124px;font-weight:800;letter-spacing:-4px;line-height:1}
.tag{margin:40px 0 0;font-size:44px;font-weight:600;color:#ede9fe;letter-spacing:-.5px}
.sub{margin:18px 0 0;font-size:27px;color:#c4b5fd;line-height:1.45;max-width:1020px}
.pills{display:flex;gap:14px;margin-top:38px}
.pill{font-size:22px;padding:8px 18px;border-radius:999px;border:1.5px solid rgba(196,181,253,.45);color:#ddd6fe}
.pill b{color:#34d399}
</style></head><body><div class=lat></div><div class=wrap>
<div class=head>` + logo + `<h1>qready</h1></div>
<p class=tag>Post-quantum readiness scanner</p>
<p class=sub>Finds classical public-key crypto, puts recorded-traffic risk first, and knows when your runtime already upgrades you.</p>
<div class=pills><span class=pill><b>&#10003;</b> Go &middot; Python &middot; Java &middot; C/C++ &middot; JS/TS</span><span class=pill>SARIF &middot; CBOM &middot; HTML</span><span class=pill>GitHub Action</span></div>
</div></body></html>`
}
