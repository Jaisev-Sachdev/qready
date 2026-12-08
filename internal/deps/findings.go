package deps

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/Jaisev-Sachdev/qready/internal/model"
)

// Language of each ecosystem, so rule *_by_language overrides apply.
func langFor(eco string) string {
	switch eco {
	case EcoGo:
		return "go"
	case EcoNPM:
		return "javascript"
	case EcoPyPI:
		return "python"
	case EcoMaven:
		return "java"
	case EcoCargo:
		return "rust"
	}
	return ""
}

// recordsDirectness reports manifests that say whether a dep is direct.
func recordsDirectness(rel string) bool {
	switch base := path.Base(rel); {
	case base == "go.mod", base == "package.json", base == "package-lock.json", base == "pom.xml",
		strings.HasPrefix(base, "requirements"):
		return true
	}
	return false
}

func depRank(d model.Dependency) int {
	r := 0
	if IsLockfile(d.Manifest) && d.Version != "" {
		r += 8
	}
	if d.Direct {
		r += 4
	}
	if isExactFor(d.Ecosystem, d.Version) {
		r += 2
	}
	if d.Version != "" {
		r++
	}
	return r
}

// Findings maps dependencies to QR400-QR403 findings: one per known crypto
// library per (manifest directory, ecosystem, name). The lockfile's exact
// version is preferred over a manifest range. Only exact versions can
// prove "below the first PQ-capable release" with HIGH confidence.
func Findings(all []model.Dependency, db *DB) []model.Finding {
	if db == nil {
		db = DefaultDB()
	}
	type group struct {
		lib  *Lib
		deps []model.Dependency
	}
	groups := map[string]*group{}
	var keys []string
	for _, d := range all {
		lib := db.Lookup(d.Ecosystem, d.Name)
		if lib == nil {
			continue
		}
		k := path.Dir(d.Manifest) + "\x00" + d.Ecosystem + "\x00" + normName(d.Ecosystem, d.Name)
		g, ok := groups[k]
		if !ok {
			g = &group{lib: lib}
			groups[k] = g
			keys = append(keys, k)
		}
		g.deps = append(g.deps, d)
	}

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		best := g.deps[0]
		direct, allDev, directKnown := false, true, false
		for _, d := range g.deps {
			if betterDep(d, best) {
				best = d
			}
			direct = direct || d.Direct
			allDev = allDev && d.Dev
			directKnown = directKnown || recordsDirectness(d.Manifest)
		}
		out = append(out, finding(g.lib, best, direct, allDev, directKnown))
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Loc.File != b.Loc.File {
			return a.Loc.File < b.Loc.File
		}
		if a.Loc.StartLine != b.Loc.StartLine {
			return a.Loc.StartLine < b.Loc.StartLine
		}
		return a.Symbol < b.Symbol
	})
	return out
}

// betterDep reports whether a should represent its group instead of b: the
// higher depRank wins. On a tie (several copies of a library nested in one
// lockfile, two versions in a Cargo.lock) the lowest version wins, the
// conservative choice since it is installed too; then manifest and line, so
// the pick never depends on map order.
func betterDep(a, b model.Dependency) bool {
	if ra, rb := depRank(a), depRank(b); ra != rb {
		return ra > rb
	}
	if c := CompareFor(a.Ecosystem, a.Version, b.Version); c != 0 {
		return c < 0
	}
	if a.Version != b.Version {
		return a.Version < b.Version
	}
	if a.Manifest != b.Manifest {
		return a.Manifest < b.Manifest
	}
	return a.Line < b.Line
}

func finding(lib *Lib, d model.Dependency, direct, dev, directKnown bool) model.Finding {
	ver := d.Version
	exact := ver != "" && (isExactFor(d.Ecosystem, ver) || IsLockfile(d.Manifest))
	f := model.Finding{
		Symbol:   d.Ecosystem + ":" + d.Name,
		Params:   ver,
		Tier:     model.TierDependency,
		Language: langFor(d.Ecosystem),
		Loc:      model.Location{File: d.Manifest, StartLine: d.Line, EndLine: d.Line},
	}
	if d.Line > 0 {
		f.Loc.StartCol = 1
	}
	if dev {
		f.Context = model.CtxTest
	}
	conf := model.ConfMedium
	if exact {
		conf = model.ConfHigh
	}
	f.Confidence = conf

	classical := strings.Join(lib.Classical, "/")
	pqAlgs := strings.Join(lib.PQAlgorithms, "/")
	shown := d.Name
	if ver != "" {
		shown += " " + ver
	}
	suffix := ""
	if directKnown && !direct {
		suffix = " [transitive]"
	}

	switch lib.PQ {
	case PQLibrary:
		f.RuleID, f.Algorithm = "QR403", pqAlgs
		f.Message = fmt.Sprintf("depends on post-quantum library %s (%s)%s", shown, pqAlgs, suffix)
	case PQNone:
		f.RuleID, f.Algorithm = "QR400", classical
		f.Message = fmt.Sprintf("depends on %s (%s); no PQ-capable release known%s", shown, classical, suffix)
	default: // capable
		f.Algorithm = classical
		switch {
		case lib.PQSince == "":
			f.RuleID, f.Confidence = "QR402", model.ConfLow
			f.Algorithm = pqAlgs
			f.Message = fmt.Sprintf("depends on %s (%s); a PQ-capable release exists (%s) but the first such version is not verified%s",
				shown, classical, pqAlgs, suffix)
		case ver == "":
			f.RuleID, f.Confidence = "QR402", model.ConfLow
			f.Algorithm = pqAlgs
			f.Message = fmt.Sprintf("depends on %s (%s); version not resolved, %s available from %s%s",
				d.Name, classical, pqAlgs, lib.PQSince, suffix)
		case exact && CompareFor(d.Ecosystem, ver, lib.PQSince) < 0:
			f.RuleID = "QR401"
			f.Message = fmt.Sprintf("depends on %s (%s); %s available from %s%s", shown, classical, pqAlgs, lib.PQSince, suffix)
			f.Fix.Library = fmt.Sprintf("%s >= %s", d.Name, lib.PQSince)
		case exact:
			f.RuleID, f.Algorithm = "QR402", pqAlgs
			f.Message = fmt.Sprintf("depends on %s: %s available in this version (since %s)%s", shown, pqAlgs, lib.PQSince, suffix)
		default: // a range: compare the lowest version it can resolve to
			floor, kind := rangeFloor(d.Ecosystem, ver)
			switch {
			case kind == rangeUnknown: // a dist-tag, URL or alias: as good as no version
				f.RuleID, f.Confidence = "QR402", model.ConfLow
				f.Algorithm = pqAlgs
				f.Message = fmt.Sprintf("depends on %s (%s); declared version %q is not a range qready can resolve, %s available from %s%s",
					d.Name, classical, ver, pqAlgs, lib.PQSince, suffix)
			case kind == rangeUnbounded:
				// "<49" or "*": the range may resolve below the first
				// PQ-capable release, but a resolver picks the newest allowed
				// version, which usually is not. LOW, not MEDIUM.
				f.RuleID, f.Confidence = "QR401", model.ConfLow
				f.Message = fmt.Sprintf("depends on %s (%s): declared range has no lower bound and may resolve below %s, the first release with %s%s",
					shown, classical, lib.PQSince, pqAlgs, suffix)
				f.Fix.Library = fmt.Sprintf("%s >= %s", d.Name, lib.PQSince)
			case CompareFor(d.Ecosystem, floor, lib.PQSince) >= 0:
				f.RuleID, f.Algorithm = "QR402", pqAlgs
				f.Message = fmt.Sprintf("depends on %s: declared range allows only PQ-capable releases (%s since %s)%s",
					shown, pqAlgs, lib.PQSince, suffix)
			default:
				f.RuleID = "QR401"
				f.Message = fmt.Sprintf("depends on %s (%s): declared range is not locked and may resolve below %s, the first release with %s%s",
					shown, classical, lib.PQSince, pqAlgs, suffix)
				f.Fix.Library = fmt.Sprintf("%s >= %s", d.Name, lib.PQSince)
			}
		}
	}
	if lib.PQNote != "" {
		f.Fix.Note = lib.PQNote
	}
	return f
}

// ApplyImportScope rewrites findings for libraries whose PQ support is
// confined to packages the project never imports: golang.org/x/crypto adds
// PQ only through x/crypto/ssh, so a project that uses its curve25519
// package gains nothing from it. QR401 ("upgrade for PQ") and QR402 ("at a
// PQ-capable version") both become informational QR400 findings.
// goImports holds the import paths of the repository's production Go files,
// pooled across all its modules; when it is empty (no Go source analysed)
// findings are left unchanged. A scope path counts
// only when imported exactly: x/crypto/ssh/terminal or ssh/agent run no key
// exchange.
func ApplyImportScope(fs []model.Finding, db *DB, goImports map[string]bool) {
	if db == nil {
		db = DefaultDB()
	}
	if len(goImports) == 0 {
		return
	}
	for i := range fs {
		f := &fs[i]
		if f.RuleID != "QR401" && f.RuleID != "QR402" {
			continue
		}
		eco, name, ok := strings.Cut(f.Symbol, ":")
		if !ok || eco != EcoGo {
			continue
		}
		lib := db.Lookup(eco, name)
		if lib == nil || len(lib.PQScope) == 0 || importsAny(goImports, lib.PQScope) {
			continue
		}
		shown := name
		if f.Params != "" {
			shown += " " + f.Params
		}
		scope := strings.Join(lib.PQScope, ", ")
		upgrade := f.RuleID == "QR401"
		f.RuleID = "QR400"
		f.Algorithm = strings.Join(lib.Classical, "/")
		f.Fix.Library = ""
		f.Fix.Availability = model.AvailNoneYet
		if upgrade {
			f.Fix.Target = fmt.Sprintf("Nothing to upgrade for PQ: %s's PQ support is in %s, which this repository does not import. Revisit if it starts to.",
				name, scope)
			f.Message = fmt.Sprintf("depends on %s (%s); its PQ support (%s) is not imported here, so upgrading adds no PQ",
				shown, f.Algorithm, scope)
			continue
		}
		f.Fix.Target = fmt.Sprintf("Nothing to enable for PQ: %s's PQ support is in %s, which this repository does not import. Revisit if it starts to.",
			name, scope)
		f.Message = fmt.Sprintf("depends on %s (%s); its PQ support (%s) is not imported here, so this dependency adds no PQ",
			shown, f.Algorithm, scope)
	}
}

// importsAny reports whether one of paths is imported exactly. A
// subpackage does not count: the PQ code lives in the listed package.
func importsAny(imports map[string]bool, paths []string) bool {
	for _, p := range paths {
		if imports[p] {
			return true
		}
	}
	return false
}
