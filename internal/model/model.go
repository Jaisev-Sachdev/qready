// Package model holds the types shared by every qready package: findings,
// rules, dependency records, probe results and the scan result itself.
//
// Contract for detectors: a detector fills RuleID, Algorithm, Params, Symbol,
// Loc, Language, Tier and Confidence. The scan pipeline then copies Role,
// Exposure, Status, Class and Fix from the rule definition (rules/rules.yaml)
// unless the detector already set them, tags Context from the path, applies
// suppressions, dedupes and computes the Fingerprint.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// Role is what the public-key operation is used for.
type Role string

const (
	RoleKEX      Role = "KEX"      // key exchange / key agreement / KEM
	RoleSIG      Role = "SIG"      // signing or verification
	RoleENC      Role = "ENC"      // public-key encryption / key transport
	RoleIdentity Role = "IDENTITY" // key pair whose use is not resolved
	RoleCert     Role = "CERT"     // X.509 certificates
)

// Exposure says which quantum threat applies.
type Exposure string

const (
	ExposureHNDL    Exposure = "HNDL"    // harvest now, decrypt later
	ExposureForgery Exposure = "FORGERY" // signature forgery once a CRQC exists
	ExposureNone    Exposure = "NONE"
)

// Status is the quantum posture of the finding.
type Status string

const (
	StatusVulnerable  Status = "VULNERABLE"
	StatusPQReady     Status = "PQ_READY"
	StatusHybrid      Status = "HYBRID"
	StatusPrestandard Status = "PRESTANDARD"
	StatusInfo        Status = "INFO"
)

// Confidence of a finding. AST findings with a resolved import are HIGH,
// lexical (import-gated symbol match) findings are MEDIUM.
type Confidence string

const (
	ConfHigh   Confidence = "HIGH"
	ConfMedium Confidence = "MEDIUM"
	ConfLow    Confidence = "LOW"
)

// Rank orders confidences so --min-confidence can filter.
func (c Confidence) Rank() int {
	switch c {
	case ConfHigh:
		return 3
	case ConfMedium:
		return 2
	case ConfLow:
		return 1
	}
	return 0
}

// Multiplier is the scoring weight for a confidence tier (scoring v1).
func (c Confidence) Multiplier() float64 {
	switch c {
	case ConfHigh:
		return 1.0
	case ConfMedium:
		return 0.5
	}
	return 0.25
}

// ParseConfidence accepts high|medium|low in any case.
func ParseConfidence(s string) (Confidence, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "HIGH":
		return ConfHigh, true
	case "MEDIUM":
		return ConfMedium, true
	case "LOW":
		return ConfLow, true
	}
	return "", false
}

// Availability says whether a fix can be applied today.
type Availability string

const (
	AvailNow            Availability = "now"
	AvailLibraryUpgrade Availability = "library-upgrade"
	AvailNoneYet        Availability = "none-yet"
)

// Context is where in the repository a finding lives.
type Context string

const (
	CtxProd      Context = "prod"
	CtxTest      Context = "test"
	CtxVendor    Context = "vendor"
	CtxGenerated Context = "generated"
	CtxDocs      Context = "docs"
)

// Tier is the detection method.
type Tier string

const (
	TierAST        Tier = "ast"
	TierLexical    Tier = "lexical"
	TierDependency Tier = "dependency"
	TierPosture    Tier = "posture"
	TierProbe      Tier = "probe"
	// TierMaterial is a key, certificate or keystore parsed from a file in
	// the repository (or a PEM block or SSH key inside a source file).
	TierMaterial Tier = "material"
	// TierIdentifier is an algorithm identifier written in the repository
	// (an SSH key-exchange name, a JOSE or COSE algorithm, an XML Signature
	// or Encryption URI, a JCA name in a table) in a crypto context, where
	// no crypto call reveals the algorithm.
	TierIdentifier Tier = "identifier"
)

// Penalty classes (scoring v1). Empty class means "never penalised".
const (
	ClassKEXClassical      = "kex-classical"
	ClassTLSEndpointNoPQ   = "tls-endpoint-no-pq"
	ClassSSHEndpointNoPQ   = "ssh-endpoint-no-pq"
	ClassTLSConfigDisables = "tls-config-disables-pq"
	ClassSIGLongLived      = "sig-longlived"
	ClassSIGShortLived     = "sig-shortlived"
	ClassDependencyClassic = "dependency-classical"
	ClassPrestandard       = "pre-standard"
)

// FixInfo describes the remediation.
type FixInfo struct {
	Availability Availability `json:"availability"`
	Target       string       `json:"target,omitempty"`  // e.g. "ML-KEM-768 hybrid (X25519MLKEM768)"
	Library      string       `json:"library,omitempty"` // e.g. "Go >= 1.24 crypto/tls"
	Note         string       `json:"note,omitempty"`
}

// Location of a finding. File is slash-separated and relative to the scan
// root (or a host:port for probe findings).
type Location struct {
	File      string `json:"file"`
	StartLine int    `json:"start_line,omitempty"`
	StartCol  int    `json:"start_col,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	Snippet   string `json:"snippet,omitempty"`
}

// Finding is one normalised detection.
type Finding struct {
	RuleID      string     `json:"rule_id"`
	Title       string     `json:"title"`
	Message     string     `json:"message"`
	Algorithm   string     `json:"algorithm"`
	Params      string     `json:"params,omitempty"`
	Symbol      string     `json:"symbol,omitempty"`
	Role        Role       `json:"role"`
	Exposure    Exposure   `json:"exposure"`
	Status      Status     `json:"status"`
	Confidence  Confidence `json:"confidence"`
	Tier        Tier       `json:"tier"`
	Class       string     `json:"class,omitempty"`
	Fix         FixInfo    `json:"fix"`
	Loc         Location   `json:"location"`
	Lines       []int      `json:"lines,omitempty"` // every line this deduped finding occurs on
	Context     Context    `json:"context"`
	Language    string     `json:"language,omitempty"`
	Fingerprint string     `json:"fingerprint"`

	// Overridden marks a positive posture finding whose effect is cancelled
	// elsewhere (e.g. Go hybrid default overridden by CurvePreferences).
	Overridden bool `json:"overridden,omitempty"`

	// ScopedPin marks a classical TLS pin (QR301/QR304) that sits next to a
	// default-groups configuration in the same function, e.g. a ClientHello
	// size comparison. It is still reported but does not override the
	// module's posture. Detector-to-posture signal only; not serialised.
	ScopedPin bool `json:"-"`

	Suppressed     bool   `json:"suppressed,omitempty"`
	SuppressReason string `json:"suppress_reason,omitempty"`

	// Hidden is set by the pipeline when the finding is outside the default
	// view (non-prod context without --include-tests, or below
	// --min-confidence). Hidden findings are kept in JSON for counting.
	Hidden       bool   `json:"hidden,omitempty"`
	HiddenReason string `json:"hidden_reason,omitempty"`

	// Baseline is "new" or "existing" when --baseline is used.
	Baseline string `json:"baseline,omitempty"`

	// Material describes the key, certificate or keystore behind a
	// TierMaterial finding. It never holds key bytes.
	Material *MaterialInfo `json:"material,omitempty"`

	// Identifier describes the algorithm identifier behind a TierIdentifier
	// finding.
	Identifier *IdentifierInfo `json:"identifier,omitempty"`
}

// IdentifierInfo is an algorithm identifier and how qready knew it was
// one: an identifier is only reported in a crypto context.
type IdentifierInfo struct {
	Namespace string `json:"namespace"` // ssh-kex | jose | cose | xmldsig | xmlenc | jca
	Value     string `json:"value"`     // as registered: "RS256", "-7", a URI, "diffie-hellman-group14-sha256"
	Name      string `json:"name"`      // registry name: "ES256" for COSE -7, the URI's fragment
	// Evidence says what made the context a crypto one: registry (a
	// constant named after its value), typed (a JOSE algorithm type),
	// constant (a library's algorithm constant), key (an alg/algorithm
	// key or call), list (next to other identifiers of its kind), import
	// (a JOSE library in the file), literal (an identifier that cannot be
	// anything else) or attribute (an XML Algorithm attribute).
	Evidence string `json:"evidence"`
	PQ       bool   `json:"pq,omitempty"`
}

// Display is the identifier as reports show it: a COSE integer with its
// name ("-7 (ES256)"), an XML URI from its last path segment
// ("xmldsig-more#rsa-sha256"), anything else as registered.
func (i IdentifierInfo) Display() string {
	switch i.Namespace {
	case "cose":
		return i.Value + " (" + i.Name + ")"
	case "xmldsig", "xmlenc":
		if k := strings.LastIndexByte(i.Value, '/'); k >= 0 {
			return i.Value[k+1:]
		}
	}
	return i.Value
}

// MaterialInfo is what qready could read about a piece of key material
// without its password: never the key itself.
type MaterialInfo struct {
	Kind       string `json:"kind"`             // certificate | csr | public-key | private-key | keystore
	Format     string `json:"format,omitempty"` // PEM, DER, OpenSSH, JKS, JCEKS, PKCS12
	SigAlg     string `json:"signature_algorithm,omitempty"`
	Subject    string `json:"subject,omitempty"`
	Issuer     string `json:"issuer,omitempty"`
	NotBefore  string `json:"not_before,omitempty"` // RFC 3339, UTC
	NotAfter   string `json:"not_after,omitempty"`  // RFC 3339, UTC
	IsCA       bool   `json:"is_ca,omitempty"`
	SelfSigned bool   `json:"self_signed,omitempty"`
	Encrypted  bool   `json:"encrypted,omitempty"` // passphrase-protected key or keystore
	PQ         bool   `json:"pq,omitempty"`        // ML-DSA, SLH-DSA or ML-KEM key
}

// ComputeFingerprint returns a stable hash that survives line moves: it is
// based on the dedupe key, not on the line number.
//
// For dependency and posture findings Params is a version (the resolved
// library version, the go directive, the base image's OpenSSL), so it is
// left out: a Dependabot bump from x/crypto v0.20.0 to v0.21.0 that stays
// QR401 is the same finding, not a fixed one plus a new one. A bump that
// changes the verdict still changes the fingerprint through RuleID or
// Algorithm. Code findings keep Params (e.g. the RSA key size), which
// tells two calls in one file apart.
func (f *Finding) ComputeFingerprint() string {
	params := f.Params
	if f.Tier == TierDependency || f.Tier == TierPosture {
		params = ""
	}
	h := sha256.Sum256([]byte(strings.Join([]string{
		f.RuleID, f.Loc.File, string(f.Role), f.Algorithm, f.Symbol, params,
	}, "\x1f")))
	return hex.EncodeToString(h[:12])
}

// DedupeKey is (file, rule, role, algorithm, symbol, params).
func (f *Finding) DedupeKey() string {
	return strings.Join([]string{f.Loc.File, f.RuleID, string(f.Role), f.Algorithm, f.Symbol, f.Params}, "\x1f")
}

// Penalisable reports whether the finding can contribute to the score.
func (f *Finding) Penalisable() bool {
	if f.Class == "" || f.Fix.Availability == AvailNoneYet {
		return false
	}
	return f.Status == StatusVulnerable || f.Status == StatusPrestandard
}

// IsPositive reports a PQ or hybrid adoption finding.
func (f *Finding) IsPositive() bool {
	return f.Status == StatusPQReady || f.Status == StatusHybrid
}

// Rule is one entry of rules/rules.yaml.
type Rule struct {
	ID                     string                  `yaml:"id" json:"id"`
	Name                   string                  `yaml:"name" json:"name"`
	Title                  string                  `yaml:"title" json:"title"`
	Role                   Role                    `yaml:"role" json:"role"`
	Exposure               Exposure                `yaml:"exposure" json:"exposure"`
	Status                 Status                  `yaml:"status" json:"status"`
	Class                  string                  `yaml:"class" json:"class,omitempty"`
	Availability           Availability            `yaml:"availability" json:"availability"`
	AvailabilityByLanguage map[string]Availability `yaml:"availability_by_language" json:"availability_by_language,omitempty"`
	Fix                    string                  `yaml:"fix" json:"fix"`
	FixByLanguage          map[string]string       `yaml:"fix_by_language" json:"fix_by_language,omitempty"`
	Help                   string                  `yaml:"help" json:"help"`
	References             []string                `yaml:"references" json:"references,omitempty"`
	Tags                   []string                `yaml:"tags" json:"tags,omitempty"`
}

// Dependency is one resolved package from a manifest or lockfile.
type Dependency struct {
	Ecosystem string `json:"ecosystem"` // go | pypi | maven | npm | cargo
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Manifest  string `json:"manifest"` // relative path
	Line      int    `json:"line,omitempty"`
	Direct    bool   `json:"direct"`
	Dev       bool   `json:"dev,omitempty"`
}

// ProbeAttempt is one handshake of the TLS probe.
type ProbeAttempt struct {
	Name       string   `json:"name"`        // e.g. "x25519mlkem768-only"
	Offered    []string `json:"offered"`     // groups offered
	MaxVersion string   `json:"max_version"` // "TLS1.3" / "TLS1.2"
	OK         bool     `json:"ok"`          // handshake succeeded
	Version    string   `json:"version,omitempty"`
	Group      string   `json:"group,omitempty"` // negotiated group
	Cipher     string   `json:"cipher,omitempty"`
	Error      string   `json:"error,omitempty"`
	Millis     int64    `json:"millis"`
}

// ProbeCert summarises one certificate of the presented chain.
type ProbeCert struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	KeyAlgorithm string    `json:"key_algorithm"` // RSA / ECDSA / Ed25519 / ML-DSA
	KeyParams    string    `json:"key_params"`    // 2048 / P-256
	SigAlgorithm string    `json:"signature_algorithm"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	IsCA         bool      `json:"is_ca"`
}

// ProbeResult is the full output of `qready tls host`.
type ProbeResult struct {
	Target       string         `json:"target"` // host:port
	ServerName   string         `json:"server_name"`
	Address      string         `json:"address,omitempty"`
	Attempts     []ProbeAttempt `json:"attempts"`
	TLS13        bool           `json:"tls13"`
	TLS12        bool           `json:"tls12"`
	HybridPQ     bool           `json:"hybrid_pq"`             // accepts at least one hybrid ML-KEM group
	AcceptedPQ   []string       `json:"accepted_pq,omitempty"` // PQ groups accepted when offered alone
	RejectedPQ   []string       `json:"rejected_pq,omitempty"` // PQ groups rejected when offered alone
	Preferred    string         `json:"preferred,omitempty"`   // group chosen from Go's default offer
	Chain        []ProbeCert    `json:"chain,omitempty"`
	ChainTrusted bool           `json:"chain_trusted"`
	TrustError   string         `json:"trust_error,omitempty"`
	CDN          string         `json:"cdn,omitempty"` // heuristic name, e.g. "Cloudflare"
	CDNEvidence  string         `json:"cdn_evidence,omitempty"`
	Scope        string         `json:"scope"` // "edge" | "origin unknown" | "direct"
	Connections  int            `json:"connections"`
	Notes        []string       `json:"notes,omitempty"`
}

// SSHProbeResult is one SSH key-exchange probe (qready ssh, --ssh-target):
// the server's identification and the methods its KEXINIT offers.
type SSHProbeResult struct {
	Target   string   `json:"target"` // host:port
	Address  string   `json:"address,omitempty"`
	Banner   string   `json:"banner,omitempty"`   // identification line, printable ASCII only
	Software string   `json:"software,omitempty"` // e.g. "OpenSSH 9.6p1"
	KEX      []string `json:"kex,omitempty"`      // kex_algorithms, in the server's order
	HostKeys []string `json:"host_key_algorithms,omitempty"`
	PQKEX    []string `json:"pq_kex,omitempty"` // the post-quantum methods among KEX
	Millis   int64    `json:"millis"`
	Notes    []string `json:"notes,omitempty"`
}

// Verdict is one of the three sub-verdicts.
type Verdict struct {
	State  string `json:"state"`  // e.g. "protected", "at risk", "plan", "ok"
	Reason string `json:"reason"` // one line of why
	Level  string `json:"level"`  // good | warn | bad | neutral (drives colour)
}

// PenaltyLine explains one class's contribution to the score.
type PenaltyLine struct {
	Class      string  `json:"class"`
	Weight     float64 `json:"weight"`
	Sites      int     `json:"sites"`
	Multiplier float64 `json:"confidence_multiplier"`
	Penalty    float64 `json:"penalty"`
	Note       string  `json:"note,omitempty"`
}

// CreditLine explains one credit.
type CreditLine struct {
	Reason string  `json:"reason"`
	Points float64 `json:"points"`
}

// ScoreResult is the scoring v1 output.
type ScoreResult struct {
	Version    string        `json:"version"`
	Score      int           `json:"score"`
	KEX        Verdict       `json:"kex"`
	SIG        Verdict       `json:"signatures"`
	Visibility Verdict       `json:"visibility"`
	Headline   string        `json:"headline"`
	Penalties  []PenaltyLine `json:"penalties"`
	Credits    []CreditLine  `json:"credits"`
}

// ProfileResult is the scan judged against a named policy profile
// (--profile). It never changes the score: scoring v1 is profile-neutral.
type ProfileResult struct {
	ID         string             `json:"id"`
	Title      string             `json:"title"`
	AsOf       string             `json:"as_of"`
	KEX        ProfileVerdict     `json:"kex"`
	SIG        ProfileVerdict     `json:"signatures"`
	Advisories []ProfileAdvisory  `json:"advisories,omitempty"`
	Milestones []ProfileMilestone `json:"milestones"`
	Sources    []ProfileSource    `json:"sources"`
}

// ProfileVerdict is one side (key exchange or signatures) under a profile.
type ProfileVerdict struct {
	State  string `json:"state"`         // migrate | review | meets | not observed
	Due    string `json:"due,omitempty"` // the profile's deadline for this side
	Reason string `json:"reason"`
	Level  string `json:"level"` // good | warn | bad | neutral
}

// ProfileAdvisory flags a PQ or hybrid finding that falls short of what the
// profile specifies (non-NIST algorithm, signature family the profile does
// not allow, parameter set, classical curve, or a hybrid where the profile
// advises against one).
type ProfileAdvisory struct {
	Kind     string `json:"kind"` // non-nist | family | parameter-set | classical-curve | hybrid
	RuleID   string `json:"rule_id"`
	Location string `json:"location"`
	Message  string `json:"message"`
}

// ProfileMilestone is one dated step on the profile's timeline.
type ProfileMilestone struct {
	When    string   `json:"when"`
	Label   string   `json:"label"`
	Applies []string `json:"applies,omitempty"` // kex | sig
	Sources []int    `json:"sources,omitempty"` // 1-based indexes into Sources
}

// ProfileSource is a document a profile's dates come from.
type ProfileSource struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Primary bool   `json:"primary"`
}

// Stats summarises what was scanned.
type Stats struct {
	FilesSeen       int               `json:"files_seen"`
	FilesAnalysed   int               `json:"files_analysed"`
	ByLanguage      map[string]int    `json:"by_language"`             // analysed files per language
	TierFiles       map[string]int    `json:"tier_files"`              // analysed files per tier (ast/lexical)
	LanguageTier    map[string]string `json:"language_tier,omitempty"` // tier used for each analysed language
	Uncovered       map[string]int    `json:"uncovered"`               // source files in languages without a source tier
	Omitted         map[string]int    `json:"omitted"`                 // findings hidden by context (test/vendor/...)
	Suppressed      int               `json:"suppressed"`
	BelowConfidence int               `json:"below_confidence"`
	Skipped         map[string]int    `json:"skipped"` // reason -> count (binary, too-large, symlink...)
}

// Target describes what was scanned.
type Target struct {
	Path   string `json:"path"`
	Name   string `json:"name"`
	GitURL string `json:"git_url,omitempty"`
	GitSHA string `json:"git_sha,omitempty"`
}

// ToolInfo identifies the scanner build.
type ToolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Commit  string `json:"commit,omitempty"` // VCS revision the binary was built from, when known
}

// SchemaVersion of the JSON output.
const SchemaVersion = "1"

// Result is the full output of a scan.
type Result struct {
	SchemaVersion  string           `json:"schema_version"`
	Tool           ToolInfo         `json:"tool"`
	ScoringVersion string           `json:"scoring_version"`
	RulesAsOf      string           `json:"rules_as_of"`
	LibsAsOf       string           `json:"libs_as_of"`
	ScanTime       time.Time        `json:"scan_time"`
	Target         Target           `json:"target"`
	Score          ScoreResult      `json:"score"`
	Findings       []Finding        `json:"findings"`
	Dependencies   []Dependency     `json:"dependencies"`
	Probes         []ProbeResult    `json:"probes,omitempty"`
	SSHProbes      []SSHProbeResult `json:"ssh_probes,omitempty"`
	Profile        *ProfileResult   `json:"profile,omitempty"`
	Stats          Stats            `json:"stats"`
	Notices        []string         `json:"notices,omitempty"`
}

// Visible returns the findings in the default view: not hidden, not suppressed.
func (r *Result) Visible() []Finding {
	out := make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if f.Suppressed || f.Hidden {
			continue
		}
		out = append(out, f)
	}
	return out
}
