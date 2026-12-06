// Package cbom renders a scan result as a CycloneDX cryptography bill of
// materials (CBOM), spec version 1.6 (default) or 1.7.
//
// Mapping:
//   - one cryptographic-asset (assetType algorithm) per distinct
//     (algorithm, params) among non-suppressed code/posture findings, with
//     evidence.occurrences for every file:line;
//   - code-level X.509 findings (QR203) become certificate assets;
//   - algorithm identifiers (QR800-QR807: JOSE and COSE algorithms, SSH
//     key-exchange names, XML Signature and Encryption URIs, JCA names)
//     join the asset of the algorithm they name, as occurrences, and list
//     themselves in a qready:identifiers property;
//   - dependencies become library components with a purl, and a
//     dependencies entry that "provides" the algorithms their QR40x
//     findings name;
//   - each TLS probe adds a protocol asset, certificate assets for the
//     presented chain, and the related key/signature algorithms;
//   - metadata.properties describe the scan itself: verdicts, files seen,
//     analysed per tier and language, uncovered and skipped, data dates,
//     and the scanner build;
//   - 1.7 only: citations record which detection method (AST, lexical,
//     posture, dependency database, live probe) produced each component.
//
// Output is deterministic: assets are sorted, the serial number is a UUID
// derived from the content, and the only timestamp is r.ScanTime (which
// the CLI takes from SOURCE_DATE_EPOCH when set).
package cbom

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	qdeps "github.com/Jaisev-Sachdev/qready/internal/deps"
	"github.com/Jaisev-Sachdev/qready/internal/model"
	"github.com/Jaisev-Sachdev/qready/internal/ruleset"
)

// Supported spec versions.
const (
	Spec16 = "1.6"
	Spec17 = "1.7"
)

// loadRules returns the rule set whose algorithm registry drives primitive,
// family and security levels. Tests may replace it.
var loadRules = ruleset.Default

// ---- CycloneDX document types (only the fields qready emits) ----

type bom struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber,omitempty"`
	Version      int          `json:"version"`
	Metadata     metadata     `json:"metadata"`
	Components   []component  `json:"components,omitempty"`
	Dependencies []dependency `json:"dependencies,omitempty"`
	Citations    []citation   `json:"citations,omitempty"` // 1.7 only
}

// citation (CycloneDX 1.7) attributes BOM fields to the process that
// produced them.
type citation struct {
	Pointers     []string `json:"pointers"`
	Timestamp    string   `json:"timestamp"`
	AttributedTo string   `json:"attributedTo"`
	Note         string   `json:"note,omitempty"`
}

type externalReference struct {
	URL  string `json:"url"`
	Type string `json:"type"`
}

type metadata struct {
	Timestamp  string     `json:"timestamp,omitempty"`
	Tools      *tools     `json:"tools,omitempty"`
	Component  *component `json:"component,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type tools struct {
	Components []component `json:"components"`
}

type component struct {
	Type               string              `json:"type"`
	BOMRef             string              `json:"bom-ref,omitempty"`
	Group              string              `json:"group,omitempty"`
	Name               string              `json:"name"`
	Version            string              `json:"version,omitempty"`
	Description        string              `json:"description,omitempty"`
	Scope              string              `json:"scope,omitempty"`
	Purl               string              `json:"purl,omitempty"`
	CryptoProperties   *cryptoProperties   `json:"cryptoProperties,omitempty"`
	Evidence           *evidence           `json:"evidence,omitempty"`
	ExternalReferences []externalReference `json:"externalReferences,omitempty"`
	Properties         []property          `json:"properties,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type evidence struct {
	Occurrences []occurrence `json:"occurrences,omitempty"`
}

type occurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	Symbol            string `json:"symbol,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

type cryptoProperties struct {
	AssetType                       string                 `json:"assetType"`
	AlgorithmProperties             *algorithmProperties   `json:"algorithmProperties,omitempty"`
	CertificateProperties           *certificateProperties `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProperties *relatedMaterial       `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties              *protocolProperties    `json:"protocolProperties,omitempty"`
}

type algorithmProperties struct {
	Primitive                string   `json:"primitive,omitempty"`
	AlgorithmFamily          string   `json:"algorithmFamily,omitempty"` // 1.7 only
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	Curve                    string   `json:"curve,omitempty"`         // 1.6 only (deprecated in 1.7)
	EllipticCurve            string   `json:"ellipticCurve,omitempty"` // 1.7 only
	Padding                  string   `json:"padding,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel   *int     `json:"classicalSecurityLevel,omitempty"`
	NISTQuantumSecurityLevel *int     `json:"nistQuantumSecurityLevel,omitempty"`
}

type relatedAsset struct {
	Type string `json:"type"`
	Ref  string `json:"ref"`
}

type certificateProperties struct {
	SubjectName                string         `json:"subjectName,omitempty"`
	IssuerName                 string         `json:"issuerName,omitempty"`
	NotValidBefore             string         `json:"notValidBefore,omitempty"`
	NotValidAfter              string         `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef      string         `json:"signatureAlgorithmRef,omitempty"` // 1.6
	SubjectPublicKeyRef        string         `json:"subjectPublicKeyRef,omitempty"`   // 1.6
	CertificateFormat          string         `json:"certificateFormat,omitempty"`
	RelatedCryptographicAssets []relatedAsset `json:"relatedCryptographicAssets,omitempty"` // 1.7
}

type relatedMaterial struct {
	Type                       string         `json:"type"`
	AlgorithmRef               string         `json:"algorithmRef,omitempty"` // 1.6
	Size                       int            `json:"size,omitempty"`
	Format                     string         `json:"format,omitempty"`
	RelatedCryptographicAssets []relatedAsset `json:"relatedCryptographicAssets,omitempty"` // 1.7
}

type protocolProperties struct {
	Type                       string         `json:"type"`
	Version                    string         `json:"version,omitempty"`
	CipherSuites               []cipherSuite  `json:"cipherSuites,omitempty"`
	CryptoRefArray             []string       `json:"cryptoRefArray,omitempty"`             // 1.6
	RelatedCryptographicAssets []relatedAsset `json:"relatedCryptographicAssets,omitempty"` // 1.7
}

type cipherSuite struct {
	Name      string   `json:"name,omitempty"`
	TLSGroups []string `json:"tlsGroups,omitempty"` // 1.7 only
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
	Provides  []string `json:"provides,omitempty"`
}

// ---- builder ----

type algAsset struct {
	alg, params string
	roles       map[model.Role]bool
	rules       map[string]bool
	contexts    map[string]bool
	symbols     map[string]bool
	identifiers map[string]bool // namespace:value of identifier findings
	statuses    map[model.Status]bool
	tiers       map[model.Tier]bool   // detection methods that reported it
	occ         map[string]occurrence // key file\x1fline\x1fsymbol
	cert        bool                  // render as certificate asset (code-level X.509)
	ref         string
}

type builder struct {
	ver    string
	rs     *ruleset.Set
	assets map[string]*algAsset // key alg\x1fparams
	refs   map[string]bool
}

func key(alg, params string) string { return alg + "\x1f" + params }

func (b *builder) asset(alg, params string) *algAsset {
	k := key(alg, params)
	a := b.assets[k]
	if a == nil {
		a = &algAsset{
			alg: alg, params: params,
			roles: map[model.Role]bool{}, rules: map[string]bool{}, contexts: map[string]bool{},
			symbols: map[string]bool{}, identifiers: map[string]bool{}, statuses: map[model.Status]bool{}, tiers: map[model.Tier]bool{},
			occ: map[string]occurrence{},
		}
		b.assets[k] = a
	}
	return a
}

func (a *algAsset) addOcc(o occurrence) {
	k := o.Location + "\x1f" + strconv.Itoa(o.Line) + "\x1f" + o.Symbol
	if prev, ok := a.occ[k]; ok && prev.AdditionalContext != "" {
		return
	}
	a.occ[k] = o
}

// Write renders the CBOM. specVersion "" defaults to 1.6.
func Write(w io.Writer, r *model.Result, specVersion string) error {
	data, err := Marshal(r, specVersion)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// Marshal returns the CBOM JSON (indented, trailing newline).
func Marshal(r *model.Result, specVersion string) ([]byte, error) {
	if specVersion == "" {
		specVersion = Spec16
	}
	if specVersion != Spec16 && specVersion != Spec17 {
		return nil, fmt.Errorf("cbom: unsupported CycloneDX version %q (want 1.6 or 1.7)", specVersion)
	}
	if r == nil {
		return nil, fmt.Errorf("cbom: nil result")
	}
	b := &builder{ver: specVersion, rs: loadRules(), assets: map[string]*algAsset{}, refs: map[string]bool{}}

	// 1. Code, posture and lexical findings -> algorithm / certificate assets.
	for _, f := range r.Findings {
		if f.Suppressed || f.Tier == model.TierDependency || f.Tier == model.TierProbe || f.Tier == model.TierMaterial {
			continue
		}
		if f.Algorithm == "" {
			continue
		}
		params := f.Params
		if f.Tier == model.TierPosture {
			// Posture params describe the context ("go 1.24"), not the
			// algorithm's parameter set.
			params = ""
		}
		a := b.asset(f.Algorithm, params)
		if f.RuleID == "QR203" || f.Algorithm == "X.509" {
			a.cert = true
		}
		a.roles[f.Role] = true
		a.rules[f.RuleID] = true
		a.contexts[string(f.Context)] = true
		a.statuses[f.Status] = true
		a.tiers[f.Tier] = true
		switch {
		case f.Identifier != nil:
			// a name, not a call: it says nothing of the crypto functions
			a.identifiers[f.Identifier.Namespace+":"+f.Identifier.Value] = true
		case f.Symbol != "":
			a.symbols[f.Symbol] = true
		}
		lines := f.Lines
		if len(lines) == 0 {
			lines = []int{f.Loc.StartLine}
		}
		for _, ln := range lines {
			o := occurrence{Location: f.Loc.File, Line: ln, Symbol: f.Symbol}
			if ln == f.Loc.StartLine {
				o.AdditionalContext = f.Loc.Snippet
			}
			a.addOcc(o)
		}
	}

	// 2. Dependency findings: remember which algorithms each library exposes.
	// Findings are per manifest directory: x/crypto v0.20.0 in svc-a (QR401,
	// classical) must not inherit svc-b's v0.40.0 (QR402, ML-KEM).
	provides := map[string][]string{} // depProvidesKey(dir, ecosystem:name) -> algorithm names
	for _, f := range r.Findings {
		if f.Suppressed || f.Tier != model.TierDependency || f.Symbol == "" {
			continue
		}
		k := depProvidesKey(f.Loc.File, f.Symbol)
		provides[k] = append(provides[k], splitAlgs(f.Algorithm)...)
	}
	// A library provides the algorithm in general, not a specific key or
	// parameter set seen in code: point at the bare per-algorithm asset.
	for _, algs := range provides {
		for _, alg := range algs {
			a := b.asset(alg, "")
			a.tiers[model.TierDependency] = true
			if len(a.roles) == 0 {
				a.roles[roleForAlg(b.rs, alg)] = true
			}
		}
	}

	// 3. Probes add groups, certificate key/sig algorithms.
	probeAlgs := make([][]probeRefs, len(r.Probes))
	for i, p := range r.Probes {
		probeAlgs[i] = b.preparePlaceholders(p)
	}
	// 3b. Keys, certificates and keystores parsed from repository files.
	mats := b.prepareMaterial(r.Findings)

	// Assign stable refs to algorithm assets.
	keys := make([]string, 0, len(b.assets))
	for k := range b.assets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := b.assets[k]
		prefix := "crypto/algorithm/"
		if a.cert {
			prefix = "crypto/certificate/"
		}
		a.ref = b.uniqueRef(prefix + slug(assetName(a.alg, a.params)))
	}

	// sources[i] lists the detection methods behind components[i] (citations).
	components := make([]component, 0, len(keys)+len(r.Dependencies)+4)
	var sources [][]model.Tier
	for _, k := range keys {
		components = append(components, b.renderAsset(b.assets[k]))
		sources = append(sources, tierList(b.assets[k].tiers))
	}
	for i, p := range r.Probes {
		pc := b.renderProbe(p, probeAlgs[i])
		components = append(components, pc...)
		for range pc {
			sources = append(sources, []model.Tier{model.TierProbe})
		}
	}
	for _, m := range mats {
		mc := b.renderMaterial(m)
		components = append(components, mc...)
		for range mc {
			sources = append(sources, []model.Tier{model.TierMaterial})
		}
	}

	// 4. Libraries.
	libs, libDeps := b.libraries(r.Dependencies, provides)
	components = append(components, libs...)
	for range libs {
		sources = append(sources, []model.Tier{model.TierDependency})
	}

	appRef := "app/" + slug(targetName(r))
	doc := bom{
		BOMFormat:   "CycloneDX",
		SpecVersion: specVersion,
		Version:     1,
		Metadata: metadata{
			Tools:     &tools{Components: []component{toolComponent(r)}},
			Component: &component{Type: "application", BOMRef: appRef, Name: targetName(r), Version: r.Target.GitSHA},
		},
		Components: components,
	}
	if !r.ScanTime.IsZero() {
		doc.Metadata.Timestamp = r.ScanTime.UTC().Format(time.RFC3339)
	}
	var mprops []property
	if r.ScoringVersion != "" {
		mprops = append(mprops, property{Name: "qready:scoring_version", Value: r.ScoringVersion})
		mprops = append(mprops, property{Name: "qready:score", Value: strconv.Itoa(r.Score.Score)})
	}
	if r.RulesAsOf != "" {
		mprops = append(mprops, property{Name: "qready:rules_as_of", Value: r.RulesAsOf})
	}
	if r.LibsAsOf != "" {
		mprops = append(mprops, property{Name: "qready:libs_as_of", Value: r.LibsAsOf})
	}
	mprops = append(mprops, coverageProps(r)...)
	doc.Metadata.Properties = mprops
	if u := vcsURL(r.Target.GitURL); u != "" {
		doc.Metadata.Component.ExternalReferences = []externalReference{{URL: u, Type: "vcs"}}
	}

	// dependencies: app depends on every library; libraries provide algorithms.
	if len(libDeps) > 0 {
		root := dependency{Ref: appRef}
		for _, d := range libDeps {
			root.DependsOn = append(root.DependsOn, d.Ref)
		}
		doc.Dependencies = append(doc.Dependencies, root)
		for _, d := range libDeps {
			if len(d.Provides) > 0 {
				doc.Dependencies = append(doc.Dependencies, d)
			}
		}
	}

	if specVersion == Spec17 && !r.ScanTime.IsZero() {
		doc.Citations = citations(r, sources, len(doc.Dependencies) > 0, len(mprops) > 0)
	}

	// Deterministic serial number: hash of the document without serial.
	tmp, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	doc.SerialNumber = uuidFromHash(tmp)

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// toolRef is the bom-ref of the qready tool component; citations point at it.
const toolRef = "tool/qready"

func toolComponent(r *model.Result) component {
	c := component{
		Type:    "application",
		BOMRef:  toolRef,
		Name:    nonEmpty(r.Tool.Name, "qready"),
		Version: r.Tool.Version,
	}
	if r.Tool.Commit != "" {
		c.Properties = []property{{Name: "qready:commit", Value: r.Tool.Commit}}
	}
	return c
}

// coverageProps describe what the scan could and could not see, so the CBOM
// can be judged on its own: verdicts, files per tier and language, source
// files no detector covers, and files skipped (binary, too large, ...).
func coverageProps(r *model.Result) []property {
	var out []property
	add := func(name, value string) { out = append(out, property{Name: "qready:" + name, Value: value}) }
	sc := r.Score
	if sc.KEX.State != "" {
		add("verdict:kex", sc.KEX.State)
	}
	if sc.SIG.State != "" {
		add("verdict:signatures", sc.SIG.State)
	}
	if sc.Visibility.State != "" {
		add("verdict:visibility", sc.Visibility.State)
		if sc.Visibility.Reason != "" {
			add("verdict:visibility_reason", sc.Visibility.Reason)
		}
	}
	st := r.Stats
	if st.FilesSeen > 0 || st.FilesAnalysed > 0 {
		add("files_seen", strconv.Itoa(st.FilesSeen))
		add("files_analysed", strconv.Itoa(st.FilesAnalysed))
	}
	counts := func(prefix string, m map[string]int) {
		for _, k := range sortedIntKeys(m) {
			add(prefix+k, strconv.Itoa(m[k]))
		}
	}
	counts("files_by_tier:", st.TierFiles)
	counts("files_by_language:", st.ByLanguage)
	langs := make([]string, 0, len(st.LanguageTier))
	for k := range st.LanguageTier {
		langs = append(langs, k)
	}
	sort.Strings(langs)
	for _, k := range langs {
		add("language_tier:"+k, st.LanguageTier[k])
	}
	counts("files_uncovered:", st.Uncovered)
	counts("files_skipped:", st.Skipped)
	if st.Suppressed > 0 {
		add("findings_suppressed", strconv.Itoa(st.Suppressed))
	}
	if pr := r.Profile; pr != nil {
		add("profile", pr.ID)
		add("profile:as_of", pr.AsOf)
		for _, s := range []struct {
			name string
			v    model.ProfileVerdict
		}{{"kex", pr.KEX}, {"signatures", pr.SIG}} {
			add("profile:"+s.name, s.v.State)
			if s.v.Due != "" {
				add("profile:"+s.name+"_due", s.v.Due)
			}
		}
		add("profile:advisories", strconv.Itoa(len(pr.Advisories)))
	}
	return out
}

func sortedIntKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// vcsURL returns the target repository URL in a form valid as a CycloneDX
// externalReference (scp-style git@host:path becomes ssh://git@host/path).
func vcsURL(u string) string {
	if u == "" || strings.Contains(u, "://") {
		return u
	}
	at, colon := strings.IndexByte(u, '@'), strings.IndexByte(u, ':')
	if at > 0 && colon > at {
		return "ssh://" + u[:colon] + "/" + strings.TrimPrefix(u[colon+1:], "/")
	}
	return ""
}

// Citation order and wording, one per detection method.
var tierOrder = []model.Tier{model.TierAST, model.TierLexical, model.TierPosture, model.TierMaterial, model.TierIdentifier, model.TierDependency, model.TierProbe}

func tierNote(t model.Tier, libsAsOf string) string {
	switch t {
	case model.TierAST:
		return "Found by syntax-tree (AST) analysis of the source code."
	case model.TierLexical:
		return "Found by lexical matching of the source code with comments, strings and disabled preprocessor branches removed; less precise than AST analysis."
	case model.TierPosture:
		return "Inferred from build and runtime configuration (go.mod, Dockerfile, Cargo.lock) against the qready posture tables."
	case model.TierDependency:
		n := "Dependency manifests and lockfiles matched against the qready library database"
		if libsAsOf != "" {
			n += " (as of " + libsAsOf + ")"
		}
		return n + "."
	case model.TierProbe:
		return "Observed in a live TLS handshake with the endpoint."
	case model.TierIdentifier:
		return "Found as an algorithm identifier written in the repository in a crypto context (a JOSE or COSE algorithm, an SSH key-exchange name, an XML Signature or Encryption URI, a JCA standard name); inventory, not scored."
	case model.TierMaterial:
		return "Parsed from a key, certificate or keystore file (or a PEM block or SSH key in source) in the repository; password-protected keystores are not opened and key material is never copied."
	}
	return "Reported by qready."
}

func tierList(m map[model.Tier]bool) []model.Tier {
	var out []model.Tier
	for _, t := range tierOrder {
		if m[t] {
			out = append(out, t)
		}
	}
	return out
}

// citations attributes every component, the dependency graph and the scan
// metadata to qready, grouped by the detection method that produced them.
func citations(r *model.Result, sources [][]model.Tier, deps, meta bool) []citation {
	ts := r.ScanTime.UTC().Format(time.RFC3339)
	ptrs := map[model.Tier][]string{}
	for i, src := range sources {
		for _, t := range src {
			ptrs[t] = append(ptrs[t], "/components/"+strconv.Itoa(i))
		}
	}
	if deps {
		ptrs[model.TierDependency] = append(ptrs[model.TierDependency], "/dependencies")
	}
	var out []citation
	if meta {
		out = append(out, citation{Pointers: []string{"/metadata/properties"}, Timestamp: ts, AttributedTo: toolRef,
			Note: "Scan coverage, verdicts and data dates reported by qready."})
	}
	for _, t := range tierOrder {
		if len(ptrs[t]) > 0 {
			out = append(out, citation{Pointers: ptrs[t], Timestamp: ts, AttributedTo: toolRef, Note: tierNote(t, r.LibsAsOf)})
		}
	}
	return out
}

func (b *builder) uniqueRef(ref string) string {
	out := ref
	for i := 2; b.refs[out]; i++ {
		out = ref + "-" + strconv.Itoa(i)
	}
	b.refs[out] = true
	return out
}

func (b *builder) renderAsset(a *algAsset) component {
	c := component{
		Type:   "cryptographic-asset",
		BOMRef: a.ref,
		Name:   assetName(a.alg, a.params),
	}
	if a.cert {
		c.CryptoProperties = &cryptoProperties{
			AssetType:             "certificate",
			CertificateProperties: &certificateProperties{CertificateFormat: "X.509"},
		}
	} else {
		c.CryptoProperties = &cryptoProperties{AssetType: "algorithm", AlgorithmProperties: b.algProps(a)}
	}
	if len(a.occ) > 0 {
		occ := make([]occurrence, 0, len(a.occ))
		for _, o := range a.occ {
			occ = append(occ, o)
		}
		sort.Slice(occ, func(i, j int) bool {
			if occ[i].Location != occ[j].Location {
				return occ[i].Location < occ[j].Location
			}
			if occ[i].Line != occ[j].Line {
				return occ[i].Line < occ[j].Line
			}
			return occ[i].Symbol < occ[j].Symbol
		})
		c.Evidence = &evidence{Occurrences: occ}
	}
	var props []property
	if len(a.rules) > 0 {
		props = append(props, property{Name: "qready:rules", Value: joinSet(a.rules)})
	}
	if q := b.quantum(a); q != "" {
		props = append(props, property{Name: "qready:quantum", Value: q})
	}
	if len(a.contexts) > 0 {
		props = append(props, property{Name: "qready:contexts", Value: joinSet(a.contexts)})
	}
	if len(a.identifiers) > 0 {
		props = append(props, property{Name: "qready:identifiers", Value: joinSet(a.identifiers)})
	}
	c.Properties = props
	return c
}

// quantum summarises the quantum posture of an asset for the properties.
func (b *builder) quantum(a *algAsset) string {
	switch {
	case a.statuses[model.StatusHybrid]:
		return "hybrid"
	case a.statuses[model.StatusPQReady]:
		return "pq"
	case a.statuses[model.StatusPrestandard]:
		return "prestandard"
	}
	if reg, ok := lookupAlg(b.rs, a.alg); ok && reg.Quantum != "" {
		return reg.Quantum
	}
	if len(a.statuses) > 0 {
		return "vulnerable"
	}
	return ""
}

// lookupAlg finds the registry entry for an algorithm name, falling back to
// name heuristics for names reported by x509/tls (e.g. "SHA256-RSA",
// "ECDSA-SHA256", "CurveP256").
func lookupAlg(rs *ruleset.Set, name string) (ruleset.Algorithm, bool) {
	if a, ok := rs.Algorithms[name]; ok {
		return a, true
	}
	u := strings.ToUpper(name)
	var base string
	switch {
	case strings.Contains(u, "MLKEM") || strings.Contains(u, "ML-KEM"):
		base = "ML-KEM"
	case strings.Contains(u, "ML-DSA") || strings.Contains(u, "MLDSA"):
		base = "ML-DSA"
	case strings.Contains(u, "SLH-DSA"):
		base = "SLH-DSA"
	case strings.Contains(u, "ECDSA"):
		base = "ECDSA"
	case strings.Contains(u, "ED25519"):
		base = "Ed25519"
	case strings.Contains(u, "ED448"):
		base = "Ed448"
	case strings.HasPrefix(u, "CURVEP") || strings.HasPrefix(u, "SECP"):
		base = "ECDH"
	case strings.Contains(u, "RSA"):
		base = "RSA"
	case strings.Contains(u, "DSA"):
		base = "DSA"
	}
	if base == "" {
		return ruleset.Algorithm{}, false
	}
	a, ok := rs.Algorithms[base]
	return a, ok
}

func (b *builder) algProps(a *algAsset) *algorithmProperties {
	reg, known := lookupAlg(b.rs, a.alg)
	p := &algorithmProperties{Primitive: primitiveFor(reg, known, a)}
	p.ParameterSetIdentifier = paramSet(a.alg, a.params)
	curve := curveFor(reg.Curve, a.params)
	if curve == "" {
		curve = curveFromName(a.alg)
	}
	if b.ver == Spec16 {
		p.Curve = curve
	} else {
		if ec := curve; ec != "" && allowedCurves17[ec] {
			p.EllipticCurve = ec
		}
		p.AlgorithmFamily = family17(reg, a)
	}
	if strings.Contains(strings.ToUpper(a.params), "OAEP") {
		p.Padding = "oaep"
	} else if strings.Contains(strings.ToUpper(a.params), "PKCS1V15") {
		p.Padding = "pkcs1v15"
	}
	p.CryptoFunctions = cryptoFunctions(a, p.Primitive)
	cl, ql := levels(reg, known, a)
	if cl > 0 {
		p.ClassicalSecurityLevel = intPtr(cl)
	}
	if known || ql >= 0 {
		if ql < 0 {
			ql = 0
		}
		p.NISTQuantumSecurityLevel = intPtr(ql)
	}
	return p
}

func intPtr(v int) *int { return &v }

func primitiveFor(reg ruleset.Algorithm, known bool, a *algAsset) string {
	prim := ""
	if known {
		prim = reg.Primitive
	}
	sigOnly := len(a.roles) > 0
	for r := range a.roles {
		if r != model.RoleSIG && r != model.RoleCert {
			sigOnly = false
		}
	}
	if prim == "pke" && sigOnly {
		return "signature"
	}
	if prim != "" && prim != "other" {
		return prim
	}
	if prim == "other" && !sigOnly {
		// e.g. generic EC key pair: keep "other" unless the role resolves it
		if a.roles[model.RoleKEX] {
			return "key-agree"
		}
		return "other"
	}
	switch {
	case sigOnly:
		return "signature"
	case a.roles[model.RoleKEX]:
		if a.statuses[model.StatusPQReady] || a.statuses[model.StatusHybrid] {
			return "kem"
		}
		return "key-agree"
	case a.roles[model.RoleENC]:
		return "pke"
	}
	return "unknown"
}

var digits = regexp.MustCompile(`^\d+$`)

// paramSet returns the parameter-set identifier (key size or PQ level).
func paramSet(alg, params string) string {
	if digits.MatchString(params) {
		return params
	}
	for _, pre := range []string{alg + "-", "ML-KEM-", "ML-DSA-", "SLH-DSA-", "Kyber", "Dilithium"} {
		if strings.HasPrefix(params, pre) {
			rest := strings.TrimPrefix(params, pre)
			if digits.MatchString(rest) {
				return rest
			}
		}
	}
	return ""
}

var curveMap = map[string]string{
	"P-224": "nist/P-224", "P-256": "nist/P-256", "P-384": "nist/P-384", "P-521": "nist/P-521",
	"secp256r1": "secg/secp256r1", "prime256v1": "secg/secp256r1", "secp384r1": "secg/secp384r1",
	"secp521r1": "secg/secp521r1", "secp256k1": "secg/secp256k1",
	"Curve25519": "other/Curve25519", "Curve448": "other/Curve448",
	"Edwards25519": "other/Ed25519", "Edwards448": "other/Ed448",
}

// Curve names accepted by the 1.7 ellipticCurvesEnum that curveMap emits.
var allowedCurves17 = map[string]bool{
	"nist/P-224": true, "nist/P-256": true, "nist/P-384": true, "nist/P-521": true,
	"secg/secp256r1": true, "secg/secp384r1": true, "secg/secp521r1": true, "secg/secp256k1": true,
	"other/Curve25519": true, "other/Curve448": true, "other/Ed25519": true, "other/Ed448": true,
}

// curveFromName extracts a curve from a TLS group name like "CurveP256".
func curveFromName(name string) string {
	switch strings.ToUpper(name) {
	case "CURVEP256", "SECP256R1":
		return "nist/P-256"
	case "CURVEP384", "SECP384R1":
		return "nist/P-384"
	case "CURVEP521", "SECP521R1":
		return "nist/P-521"
	}
	return ""
}

func curveFor(regCurve, params string) string {
	if c, ok := curveMap[params]; ok {
		return c
	}
	if c, ok := curveMap[regCurve]; ok {
		return c
	}
	return ""
}

// family17 maps to the CycloneDX 1.7 algorithmFamiliesEnum (subset).
func family17(reg ruleset.Algorithm, a *algAsset) string {
	up := strings.ToUpper(a.params)
	switch reg.Family {
	case "RSA":
		switch {
		case strings.HasPrefix(up, "PS") || strings.Contains(up, "PSS") || strings.Contains(strings.ToUpper(a.alg), "PSS"):
			return "RSASSA-PSS"
		case strings.Contains(up, "OAEP"):
			return "RSAES-OAEP"
		case strings.Contains(up, "PKCS1V15") && (a.roles[model.RoleENC] || a.roles[model.RoleKEX]):
			return "RSAES-PKCS1"
		case strings.HasPrefix(up, "RS"):
			return "RSASSA-PKCS1"
		}
		if onlyRoles(a, model.RoleSIG, model.RoleCert) {
			return "RSASSA-PKCS1"
		}
		if onlyRoles(a, model.RoleENC) {
			return "RSAES-OAEP"
		}
		return "" // bare RSA key pair: no generic RSA family in the enum
	case "ECDSA":
		return "ECDSA"
	case "ECDH", "X25519", "X448":
		return "ECDH"
	case "FFDH":
		return "FFDH"
	case "DSA":
		return "DSA"
	case "EdDSA":
		return "EdDSA"
	case "ML-KEM":
		return "ML-KEM"
	case "ML-DSA":
		return "ML-DSA"
	case "SLH-DSA":
		return "SLH-DSA"
	case "FN-DSA":
		return "Falcon" // the 1.7 enum still uses the submission name
	case "FrodoKEM", "HQC", "Classic-McEliece":
		return reg.Family
	}
	return ""
}

func onlyRoles(a *algAsset, roles ...model.Role) bool {
	if len(a.roles) == 0 {
		return false
	}
	allowed := map[model.Role]bool{}
	for _, r := range roles {
		allowed[r] = true
	}
	for r := range a.roles {
		if !allowed[r] {
			return false
		}
	}
	return true
}

var fnOrder = []string{"keygen", "sign", "verify", "encrypt", "decrypt", "encapsulate", "decapsulate", "keyderive", "other"}

func cryptoFunctions(a *algAsset, primitive string) []string {
	set := map[string]bool{}
	for s := range a.symbols {
		l := strings.ToLower(s)
		switch {
		case strings.Contains(l, "verify"):
			set["verify"] = true
		case strings.Contains(l, "encapsulat"):
			set["encapsulate"] = true
		case strings.Contains(l, "decapsulat"):
			set["decapsulate"] = true
		case strings.Contains(l, "decrypt"):
			set["decrypt"] = true
		case strings.Contains(l, "encrypt") || strings.HasSuffix(l, ".seal"):
			set["encrypt"] = true
		case strings.Contains(l, "generate") || strings.Contains(l, "keygen") || strings.Contains(l, "newkey") || strings.Contains(l, "keypair"):
			set["keygen"] = true
		case strings.Contains(l, "sign"):
			set["sign"] = true
		}
	}
	if len(set) == 0 {
		switch primitive {
		case "signature":
			set["sign"], set["verify"] = true, true
		case "kem":
			set["encapsulate"], set["decapsulate"] = true, true
		case "key-agree":
			set["keyderive"] = true
		case "pke":
			set["encrypt"], set["decrypt"] = true, true
		default:
			if a.roles[model.RoleIdentity] {
				set["keygen"] = true
			}
		}
	}
	var out []string
	for _, f := range fnOrder {
		if set[f] {
			out = append(out, f)
		}
	}
	return out
}

// levels returns (classical bits, NIST PQ category); -1 for unknown PQ level.
func levels(reg ruleset.Algorithm, known bool, a *algAsset) (int, int) {
	cl, ql := 0, -1
	if known {
		cl, ql = reg.ClassicalLevel, reg.NISTQuantumLevel
	}
	ps := paramSet(a.alg, a.params)
	switch {
	case reg.Family == "RSA" || reg.Family == "FFDH" || reg.Family == "DSA":
		if n, err := strconv.Atoi(ps); err == nil {
			cl = ffcLevel(n)
		}
	case strings.HasPrefix(a.params, "P-") || strings.HasPrefix(a.params, "secp"):
		switch {
		case strings.Contains(a.params, "521"):
			cl = 256
		case strings.Contains(a.params, "384"):
			cl = 192
		case strings.Contains(a.params, "256"):
			cl = 128
		case strings.Contains(a.params, "224"):
			cl = 112
		}
	case strings.HasPrefix(a.params, "ML-KEM-") || (reg.Family == "ML-KEM" && ps != ""):
		switch ps {
		case "512":
			cl, ql = 128, 1
		case "768":
			cl, ql = 192, 3
		case "1024":
			cl, ql = 256, 5
		}
	case strings.HasPrefix(a.params, "ML-DSA-") || (reg.Family == "ML-DSA" && ps != ""):
		switch ps {
		case "44":
			cl, ql = 128, 2
		case "65":
			cl, ql = 192, 3
		case "87":
			cl, ql = 256, 5
		}
	}
	return cl, ql
}

// ffcLevel follows NIST SP 800-57 Part 1 Table 2 (conservative for
// in-between sizes: the largest listed size not above n).
func ffcLevel(n int) int {
	switch {
	case n >= 15360:
		return 256
	case n >= 7680:
		return 192
	case n >= 3072:
		return 128
	case n >= 2048:
		return 112
	case n >= 1024:
		return 80
	}
	return 0
}

func roleForAlg(rs *ruleset.Set, alg string) model.Role {
	reg, ok := rs.Algorithms[alg]
	if !ok {
		return model.RoleIdentity
	}
	switch reg.Primitive {
	case "signature":
		return model.RoleSIG
	case "key-agree", "kem":
		return model.RoleKEX
	case "pke":
		return model.RoleENC
	}
	return model.RoleIdentity
}

// ---- probes ----

type probeRefs struct {
	keyAlg, sigAlg *algAsset
	keySize        int
}

// preparePlaceholders registers algorithm assets the probe will reference
// so refs are assigned in the same sorted pass as code assets.
func (b *builder) preparePlaceholders(p model.ProbeResult) []probeRefs {
	loc := "tls://" + p.Target
	for _, at := range p.Attempts {
		if at.OK && at.Group != "" {
			a := b.asset(at.Group, "")
			a.tiers[model.TierProbe] = true
			a.roles[model.RoleKEX] = true
			if isPQGroup(at.Group) {
				a.statuses[model.StatusHybrid] = true
			}
			a.addOcc(occurrence{Location: loc, Symbol: "negotiated group"})
		}
	}
	refs := make([]probeRefs, len(p.Chain))
	for i, c := range p.Chain {
		if c.KeyAlgorithm != "" {
			ka := b.asset(c.KeyAlgorithm, c.KeyParams)
			ka.tiers[model.TierProbe] = true
			ka.roles[model.RoleCert] = true
			ka.addOcc(occurrence{Location: loc, Symbol: "certificate public key"})
			refs[i].keyAlg = ka
			if n, err := strconv.Atoi(c.KeyParams); err == nil {
				refs[i].keySize = n
			}
		}
		if c.SigAlgorithm != "" {
			sa := b.asset(c.SigAlgorithm, "")
			sa.tiers[model.TierProbe] = true
			sa.roles[model.RoleSIG] = true
			sa.addOcc(occurrence{Location: loc, Symbol: "certificate signature"})
			refs[i].sigAlg = sa
		}
	}
	return refs
}

func isPQGroup(g string) bool {
	l := strings.ToLower(g)
	return strings.Contains(l, "mlkem") || strings.Contains(l, "ml-kem")
}

var versionNum = regexp.MustCompile(`\d+(\.\d+)?`)

func (b *builder) renderProbe(p model.ProbeResult, refs []probeRefs) []component {
	var out []component
	loc := "tls://" + p.Target
	slugT := slug(p.Target)

	// protocol asset
	version := ""
	ciphers := map[string]map[string]bool{}
	var groupRefs []string
	seenGroup := map[string]bool{}
	for _, at := range p.Attempts {
		if !at.OK {
			continue
		}
		if v := versionNum.FindString(at.Version); v != "" && v > version {
			version = v
		}
		if at.Cipher != "" {
			if ciphers[at.Cipher] == nil {
				ciphers[at.Cipher] = map[string]bool{}
			}
			if at.Group != "" {
				ciphers[at.Cipher][at.Group] = true
			}
		}
		if at.Group != "" && !seenGroup[at.Group] {
			seenGroup[at.Group] = true
			if a := b.assets[key(at.Group, "")]; a != nil {
				groupRefs = append(groupRefs, a.ref)
			}
		}
	}
	sort.Strings(groupRefs)
	pp := &protocolProperties{Type: "tls", Version: version}
	cnames := make([]string, 0, len(ciphers))
	for c := range ciphers {
		cnames = append(cnames, c)
	}
	sort.Strings(cnames)
	for _, c := range cnames {
		cs := cipherSuite{Name: c}
		if b.ver == Spec17 {
			cs.TLSGroups = sortedKeys(ciphers[c])
		}
		pp.CipherSuites = append(pp.CipherSuites, cs)
	}
	if b.ver == Spec16 {
		pp.CryptoRefArray = groupRefs
	} else {
		for _, g := range groupRefs {
			pp.RelatedCryptographicAssets = append(pp.RelatedCryptographicAssets, relatedAsset{Type: "algorithm", Ref: g})
		}
	}
	name := "TLS"
	if version != "" {
		name += " " + version
	}
	proto := component{
		Type:             "cryptographic-asset",
		BOMRef:           b.uniqueRef("crypto/protocol/tls/" + slugT),
		Name:             name + " (" + p.Target + ")",
		CryptoProperties: &cryptoProperties{AssetType: "protocol", ProtocolProperties: pp},
		Evidence:         &evidence{Occurrences: []occurrence{{Location: loc}}},
	}
	var props []property
	props = append(props, property{Name: "qready:hybrid_pq", Value: strconv.FormatBool(p.HybridPQ)})
	if p.Scope != "" {
		props = append(props, property{Name: "qready:scope", Value: p.Scope})
	}
	if p.CDN != "" {
		props = append(props, property{Name: "qready:cdn", Value: p.CDN})
	}
	proto.Properties = props
	out = append(out, proto)

	// certificate chain
	for i, c := range p.Chain {
		cp := &certificateProperties{
			SubjectName:       c.Subject,
			IssuerName:        c.Issuer,
			CertificateFormat: "X.509",
		}
		if !c.NotBefore.IsZero() {
			cp.NotValidBefore = c.NotBefore.UTC().Format(time.RFC3339)
		}
		if !c.NotAfter.IsZero() {
			cp.NotValidAfter = c.NotAfter.UTC().Format(time.RFC3339)
		}
		certRef := b.uniqueRef(fmt.Sprintf("crypto/certificate/%s/%d", slugT, i))
		var pkRef string
		var pkComp *component
		if i < len(refs) && refs[i].keyAlg != nil {
			pkRef = b.uniqueRef(fmt.Sprintf("crypto/key/%s/%d", slugT, i))
			rm := &relatedMaterial{Type: "public-key", Size: refs[i].keySize}
			if b.ver == Spec16 {
				rm.AlgorithmRef = refs[i].keyAlg.ref
			} else {
				rm.RelatedCryptographicAssets = []relatedAsset{{Type: "algorithm", Ref: refs[i].keyAlg.ref}}
			}
			pkComp = &component{
				Type:             "cryptographic-asset",
				BOMRef:           pkRef,
				Name:             "public key: " + assetName(c.KeyAlgorithm, c.KeyParams) + " (" + firstNonEmpty(c.Subject, p.Target) + ")",
				CryptoProperties: &cryptoProperties{AssetType: "related-crypto-material", RelatedCryptoMaterialProperties: rm},
				Evidence:         &evidence{Occurrences: []occurrence{{Location: loc}}},
			}
		}
		var sigRef string
		if i < len(refs) && refs[i].sigAlg != nil {
			sigRef = refs[i].sigAlg.ref
		}
		if b.ver == Spec16 {
			cp.SignatureAlgorithmRef, cp.SubjectPublicKeyRef = sigRef, pkRef
		} else {
			if sigRef != "" {
				cp.RelatedCryptographicAssets = append(cp.RelatedCryptographicAssets, relatedAsset{Type: "algorithm", Ref: sigRef})
			}
			if pkRef != "" {
				cp.RelatedCryptographicAssets = append(cp.RelatedCryptographicAssets, relatedAsset{Type: "publicKey", Ref: pkRef})
			}
		}
		cert := component{
			Type:             "cryptographic-asset",
			BOMRef:           certRef,
			Name:             firstNonEmpty(c.Subject, fmt.Sprintf("certificate %d", i)),
			CryptoProperties: &cryptoProperties{AssetType: "certificate", CertificateProperties: cp},
			Evidence:         &evidence{Occurrences: []occurrence{{Location: loc}}},
			Properties: []property{
				{Name: "qready:chain_position", Value: strconv.Itoa(i)},
				{Name: "qready:is_ca", Value: strconv.FormatBool(c.IsCA)},
			},
		}
		out = append(out, cert)
		if pkComp != nil {
			out = append(out, *pkComp)
		}
	}
	return out
}

// ---- keys, certificates and keystores in the repository ----

type materialRefs struct {
	f              model.Finding
	keyAlg, sigAlg *algAsset
	size           int
}

// materialLines lists every line a (possibly merged) material finding covers.
func materialLines(f model.Finding) []int {
	if len(f.Lines) > 0 {
		return f.Lines
	}
	return []int{f.Loc.StartLine}
}

// materialKeySymbol names a key's role in its algorithm asset's evidence.
func materialKeySymbol(kind string) string {
	switch kind {
	case "certificate":
		return "certificate public key"
	case "csr":
		return "certificate request public key"
	}
	return strings.ReplaceAll(kind, "-", " ")
}

// prepareMaterial registers the algorithm assets that certificates and keys
// reference, so refs are assigned in the same sorted pass as code assets.
func (b *builder) prepareMaterial(fs []model.Finding) []materialRefs {
	var out []materialRefs
	for _, f := range fs {
		if f.Suppressed || f.Tier != model.TierMaterial || f.Material == nil {
			continue
		}
		m := materialRefs{f: f}
		mi := f.Material
		// An algorithm qready could not name ("unknown", "unknown (<oid>)")
		// gets no algorithm asset; the component keeps the name.
		if f.Algorithm != "" && !strings.HasPrefix(f.Algorithm, "unknown") {
			ka := b.asset(f.Algorithm, f.Params)
			ka.tiers[model.TierMaterial] = true
			role := f.Role
			if mi.Kind == "certificate" || mi.Kind == "csr" {
				role = model.RoleCert
			}
			ka.roles[role] = true
			ka.rules[f.RuleID] = true
			ka.contexts[string(f.Context)] = true
			if mi.PQ {
				ka.statuses[model.StatusPQReady] = true
			}
			for _, ln := range materialLines(f) {
				ka.addOcc(occurrence{Location: f.Loc.File, Line: ln, Symbol: materialKeySymbol(mi.Kind)})
			}
			m.keyAlg = ka
			if n, err := strconv.Atoi(f.Params); err == nil {
				m.size = n
			}
		}
		if mi.SigAlg != "" && !strings.HasPrefix(mi.SigAlg, "unknown") {
			sa := b.asset(mi.SigAlg, "")
			sa.tiers[model.TierMaterial] = true
			sa.roles[model.RoleSIG] = true
			sa.rules[f.RuleID] = true
			sa.contexts[string(f.Context)] = true
			for _, ln := range materialLines(f) {
				sa.addOcc(occurrence{Location: f.Loc.File, Line: ln, Symbol: "certificate signature"})
			}
			m.sigAlg = sa
		}
		out = append(out, m)
	}
	return out
}

// renderMaterial renders one parsed item: a certificate (with its public
// key), a public or private key, or an unopened keystore. Names, subjects
// and dates only: key bytes never reach the CBOM.
func (b *builder) renderMaterial(m materialRefs) []component {
	f, mi := m.f, m.f.Material
	where := f.Loc.File
	slugW := slug(where)
	if f.Loc.StartLine > 0 {
		slugW += "/" + strconv.Itoa(f.Loc.StartLine)
	}
	// Identical items in one file (three Ed25519 keys in authorized_keys)
	// were merged by deduplication: one component, one occurrence each.
	ev := &evidence{}
	for _, ln := range materialLines(f) {
		o := occurrence{Location: f.Loc.File, Line: ln}
		if ln == f.Loc.StartLine {
			o.AdditionalContext = f.Loc.Snippet
		}
		ev.Occurrences = append(ev.Occurrences, o)
	}
	props := []property{{Name: "qready:rules", Value: f.RuleID}}
	if m.keyAlg != nil {
		if q := b.quantum(m.keyAlg); q != "" {
			props = append(props, property{Name: "qready:quantum", Value: q})
		}
	}
	if f.Context != "" {
		props = append(props, property{Name: "qready:contexts", Value: string(f.Context)})
	}
	keyName := firstNonEmpty(f.Algorithm, "unknown")
	if m.keyAlg != nil {
		keyName = assetName(f.Algorithm, f.Params)
	}
	keyMaterial := func(typ, format string) *relatedMaterial {
		rm := &relatedMaterial{Type: typ, Size: m.size, Format: format}
		if m.keyAlg != nil {
			if b.ver == Spec16 {
				rm.AlgorithmRef = m.keyAlg.ref
			} else {
				rm.RelatedCryptographicAssets = []relatedAsset{{Type: "algorithm", Ref: m.keyAlg.ref}}
			}
		}
		return rm
	}

	// subjectKey is the public key inside a certificate or request.
	subjectKey := func() (string, component) {
		pkRef := b.uniqueRef("crypto/key/" + slugW)
		return pkRef, component{
			Type:             "cryptographic-asset",
			BOMRef:           pkRef,
			Name:             "public key: " + keyName + " (" + firstNonEmpty(mi.Subject, where) + ")",
			CryptoProperties: &cryptoProperties{AssetType: "related-crypto-material", RelatedCryptoMaterialProperties: keyMaterial("public-key", "")},
			Evidence:         ev,
			Properties:       props,
		}
	}
	var sigRef string
	if m.sigAlg != nil {
		sigRef = m.sigAlg.ref
	}

	switch mi.Kind {
	case "csr":
		// A request is not a certificate: no issuer, no validity. It is
		// signed material that carries a public key.
		reqRef := b.uniqueRef("crypto/csr/" + slugW)
		pkRef, pk := subjectKey()
		rm := &relatedMaterial{Type: "other", Format: "PKCS#10"}
		if b.ver == Spec16 {
			rm.AlgorithmRef = sigRef
		} else {
			if sigRef != "" {
				rm.RelatedCryptographicAssets = append(rm.RelatedCryptographicAssets, relatedAsset{Type: "algorithm", Ref: sigRef})
			}
			rm.RelatedCryptographicAssets = append(rm.RelatedCryptographicAssets, relatedAsset{Type: "publicKey", Ref: pkRef})
		}
		req := component{
			Type:             "cryptographic-asset",
			BOMRef:           reqRef,
			Name:             "certificate request: " + firstNonEmpty(mi.Subject, where),
			CryptoProperties: &cryptoProperties{AssetType: "related-crypto-material", RelatedCryptoMaterialProperties: rm},
			Evidence:         ev,
			Properties:       append(append([]property{}, props...), property{Name: "qready:encoding", Value: mi.Format}),
		}
		return []component{req, pk}
	case "certificate":
		cp := &certificateProperties{
			SubjectName:       mi.Subject,
			IssuerName:        mi.Issuer,
			NotValidBefore:    mi.NotBefore,
			NotValidAfter:     mi.NotAfter,
			CertificateFormat: "X.509",
		}
		if mi.Format == "OpenSSH" {
			cp.CertificateFormat = "OpenSSH"
		}
		name := firstNonEmpty(mi.Subject, "certificate in "+where)
		certRef := b.uniqueRef("crypto/certificate/" + slugW)
		pkRef, pk := subjectKey()
		if b.ver == Spec16 {
			cp.SignatureAlgorithmRef, cp.SubjectPublicKeyRef = sigRef, pkRef
		} else {
			if sigRef != "" {
				cp.RelatedCryptographicAssets = append(cp.RelatedCryptographicAssets, relatedAsset{Type: "algorithm", Ref: sigRef})
			}
			cp.RelatedCryptographicAssets = append(cp.RelatedCryptographicAssets, relatedAsset{Type: "publicKey", Ref: pkRef})
		}
		cprops := append(append([]property{}, props...),
			property{Name: "qready:is_ca", Value: strconv.FormatBool(mi.IsCA)},
			property{Name: "qready:self_signed", Value: strconv.FormatBool(mi.SelfSigned)},
			property{Name: "qready:encoding", Value: mi.Format})
		cert := component{
			Type:             "cryptographic-asset",
			BOMRef:           certRef,
			Name:             name,
			CryptoProperties: &cryptoProperties{AssetType: "certificate", CertificateProperties: cp},
			Evidence:         ev,
			Properties:       cprops,
		}
		return []component{cert, pk}
	case "keystore":
		rm := &relatedMaterial{Type: "other", Format: mi.Format}
		return []component{{
			Type:             "cryptographic-asset",
			BOMRef:           b.uniqueRef("crypto/keystore/" + slugW),
			Name:             "keystore: " + mi.Format + " (" + where + ")",
			CryptoProperties: &cryptoProperties{AssetType: "related-crypto-material", RelatedCryptoMaterialProperties: rm},
			Evidence:         ev,
			Properties:       append(props, property{Name: "qready:inspected", Value: "false"}),
		}}
	}
	// public-key, private-key
	label := strings.ReplaceAll(mi.Kind, "-", " ")
	c := component{
		Type:             "cryptographic-asset",
		BOMRef:           b.uniqueRef("crypto/key/" + slugW),
		Name:             label + ": " + keyName + " (" + where + ")",
		CryptoProperties: &cryptoProperties{AssetType: "related-crypto-material", RelatedCryptoMaterialProperties: keyMaterial(mi.Kind, mi.Format)},
		Evidence:         ev,
		Properties:       props,
	}
	if mi.Kind == "private-key" && mi.Format != "PGP" { // PGP protection is not checked
		c.Properties = append(c.Properties, property{Name: "qready:passphrase_protected", Value: strconv.FormatBool(mi.Encrypted)})
	}
	return []component{c}
}

// ---- libraries ----

func (b *builder) libraries(deps []model.Dependency, provides map[string][]string) ([]component, []dependency) {
	type lib struct {
		d         model.Dependency
		manifests map[string]bool
		dev       bool
		direct    bool
	}
	byPurl := map[string]*lib{}
	for _, d := range deps {
		p := purl(d)
		l := byPurl[p]
		if l == nil {
			l = &lib{d: d, manifests: map[string]bool{}, dev: true}
			byPurl[p] = l
		}
		l.manifests[d.Manifest] = true
		if !d.Dev {
			l.dev = false
		}
		if d.Direct {
			l.direct = true
		}
	}
	purls := make([]string, 0, len(byPurl))
	for p := range byPurl {
		purls = append(purls, p)
	}
	sort.Strings(purls)
	var comps []component
	var depEntries []dependency
	for _, p := range purls {
		l := byPurl[p]
		group, name := splitGroup(l.d)
		c := component{
			Type:    "library",
			BOMRef:  b.uniqueRef(p),
			Group:   group,
			Name:    name,
			Version: l.d.Version,
			Purl:    p,
			Properties: []property{
				{Name: "qready:ecosystem", Value: l.d.Ecosystem},
				{Name: "qready:manifest", Value: joinSet(l.manifests)},
				{Name: "qready:direct", Value: strconv.FormatBool(l.direct)},
			},
		}
		if l.dev {
			c.Scope = "optional"
		}
		comps = append(comps, c)
		de := dependency{Ref: c.BOMRef}
		set := map[string]bool{}
		for m := range l.manifests {
			for _, alg := range provides[depProvidesKey(m, l.d.Ecosystem+":"+l.d.Name)] {
				if a := b.assets[key(alg, "")]; a != nil {
					set[a.ref] = true
				}
			}
		}
		de.Provides = sortedKeys(set)
		depEntries = append(depEntries, de)
	}
	return comps, depEntries
}

// depProvidesKey identifies a dependency finding: one per library per
// manifest directory, with the name normalised as deps groups it.
func depProvidesKey(manifest, symbol string) string {
	dir := "."
	if i := strings.LastIndexByte(manifest, '/'); i >= 0 {
		dir = manifest[:i]
	}
	return dir + "\x00" + qdeps.SymbolKey(symbol)
}

func splitGroup(d model.Dependency) (string, string) {
	if d.Ecosystem == "maven" {
		if g, a, ok := strings.Cut(d.Name, ":"); ok {
			return g, a
		}
		if i := strings.LastIndex(d.Name, "/"); i > 0 {
			return d.Name[:i], d.Name[i+1:]
		}
	}
	return "", d.Name
}

// purl builds a package URL (https://github.com/package-url/purl-spec).
func purl(d model.Dependency) string {
	var typ, ns, name string
	switch strings.ToLower(d.Ecosystem) {
	case "go", "golang":
		typ = "golang"
		if i := strings.LastIndex(d.Name, "/"); i > 0 {
			ns, name = d.Name[:i], d.Name[i+1:]
		} else {
			name = d.Name
		}
	case "pypi", "python":
		typ = "pypi"
		name = strings.ReplaceAll(strings.ToLower(d.Name), "_", "-")
	case "maven":
		typ = "maven"
		g, a := splitGroup(d)
		ns, name = g, a
	case "npm":
		typ = "npm"
		if strings.HasPrefix(d.Name, "@") {
			if i := strings.Index(d.Name, "/"); i > 0 {
				ns, name = d.Name[:i], d.Name[i+1:]
			} else {
				name = d.Name
			}
		} else {
			name = d.Name
		}
	case "cargo", "crates", "rust":
		typ = "cargo"
		name = d.Name
	default:
		typ = "generic"
		name = d.Name
	}
	var sb strings.Builder
	sb.WriteString("pkg:")
	sb.WriteString(typ)
	sb.WriteString("/")
	if ns != "" {
		segs := strings.Split(ns, "/")
		for i, s := range segs {
			if i > 0 {
				sb.WriteString("/")
			}
			sb.WriteString(pctEncode(s))
		}
		sb.WriteString("/")
	}
	sb.WriteString(pctEncode(name))
	if d.Version != "" {
		sb.WriteString("@")
		sb.WriteString(pctEncode(d.Version))
	}
	return sb.String()
}

func pctEncode(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == '~' {
			sb.WriteByte(c)
		} else {
			fmt.Fprintf(&sb, "%%%02X", c)
		}
	}
	return sb.String()
}

// ---- helpers ----

func splitAlgs(s string) []string {
	f := strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == ',' || r == ';' })
	var out []string
	for _, x := range f {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// assetName gives a human name: "RSA-2048", "ECDSA (P-256)", "ML-KEM-768".
func assetName(alg, params string) string {
	switch {
	case params == "":
		return alg
	case strings.HasPrefix(params, alg):
		return params
	case digits.MatchString(params):
		return alg + "-" + params
	}
	return alg + " (" + params + ")"
}

var nonSlug = regexp.MustCompile(`[^a-z0-9.]+`)

func slug(s string) string {
	s = nonSlug.ReplaceAllString(strings.ToLower(s), "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "x"
	}
	return s
}

func targetName(r *model.Result) string {
	return nonEmpty(r.Target.Name, nonEmpty(r.Target.Path, "scan"))
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func joinSet(m map[string]bool) string { return strings.Join(sortedKeys(m), ",") }

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// uuidFromHash formats the first 16 bytes of SHA-256(data) as an RFC 4122
// name-based UUID (version 5 layout, variant 10).
func uuidFromHash(data []byte) string {
	h := sha256.Sum256(data)
	u := h[:16]
	u[6] = (u[6] & 0x0f) | 0x50
	u[8] = (u[8] & 0x3f) | 0x80
	x := hex.EncodeToString(u)
	return "urn:uuid:" + x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}
