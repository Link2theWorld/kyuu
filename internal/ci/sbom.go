package ci

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// CycloneDXFormat is the canonical CycloneDX BOM format string.
	CycloneDXFormat = "CycloneDX"
	// CycloneDXSpecVersion15 is the CycloneDX 1.5 specification version.
	CycloneDXSpecVersion15 = "1.5"
	// DefaultGitHubOIDCIssuer is Sigstore's OIDC issuer URI for GitHub Actions keyless signing.
	DefaultGitHubOIDCIssuer = "https://token.actions.githubusercontent.com"
)

// SBOMOptions configures deterministic CycloneDX 1.5 JSON SBOM generation from go.mod.
type SBOMOptions struct {
	GoModPath    string
	GoModContent string
	ModuleName   string
	Version      string // Project release, when known.
	ToolVersion  string // KYUU generator version, independent of the project.
	LicenseSPDX  string
	GeneratedAt  time.Time // When zero, omitted from metadata so output bytes are 100% reproducible across runs
}

// CycloneDXBOM models a CycloneDX 1.5 JSON Software Bill of Materials.
type CycloneDXBOM struct {
	BOMFormat    string                `json:"bomFormat"`
	SpecVersion  string                `json:"specVersion"`
	SerialNumber string                `json:"serialNumber"`
	Version      int                   `json:"version"`
	Metadata     CycloneDXMetadata     `json:"metadata"`
	Components   []CycloneDXComponent  `json:"components"`
	Dependencies []CycloneDXDependency `json:"dependencies"`
}

// CycloneDXMetadata holds root application and tool metadata.
type CycloneDXMetadata struct {
	Timestamp string             `json:"timestamp,omitempty"`
	Tools     *CycloneDXTools    `json:"tools,omitempty"`
	Component CycloneDXComponent `json:"component"`
}

// CycloneDXTools records KYUU as the SBOM generator in CycloneDX 1.5 format.
type CycloneDXTools struct {
	Components []CycloneDXToolComponent `json:"components"`
}

// CycloneDXToolComponent identifies a CycloneDX 1.5 tool component.
type CycloneDXToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// CycloneDXLicenseEntry wraps an SPDX license identifier.
type CycloneDXLicenseEntry struct {
	License CycloneDXLicenseID `json:"license"`
}

// CycloneDXLicenseID holds an SPDX license ID (e.g. "AGPL-3.0-only").
type CycloneDXLicenseID struct {
	ID string `json:"id"`
}

// CycloneDXProperty holds a key-value metadata property on a component.
type CycloneDXProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CycloneDXComponent describes a Go module dependency or the root application.
type CycloneDXComponent struct {
	BOMRef     string                  `json:"bom-ref"`
	Type       string                  `json:"type"`
	Name       string                  `json:"name"`
	Version    string                  `json:"version,omitempty"`
	Scope      string                  `json:"scope,omitempty"`
	PURL       string                  `json:"purl"`
	Licenses   []CycloneDXLicenseEntry `json:"licenses,omitempty"`
	Properties []CycloneDXProperty     `json:"properties,omitempty"`
}

// CycloneDXDependency maps a component bom-ref to its direct/transitive dependency bom-refs.
type CycloneDXDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type parsedGoModule struct {
	Path     string
	Version  string
	Indirect bool
}

// GenerateCycloneDXSBOM parses go.mod and returns a deterministic CycloneDX 1.5 BOM.
func GenerateCycloneDXSBOM(opts SBOMOptions) (*CycloneDXBOM, []byte, error) {
	content := opts.GoModContent
	if strings.TrimSpace(content) == "" {
		modPath := strings.TrimSpace(opts.GoModPath)
		if modPath == "" {
			modPath = "go.mod"
		}
		raw, err := os.ReadFile(modPath)
		if err != nil {
			return nil, nil, fmt.Errorf("ci(sbom): read %s: %w", modPath, err)
		}
		content = string(raw)
	}

	modName, goVersion, modules := parseGoModDetailed(content)
	if strings.TrimSpace(opts.ModuleName) != "" {
		modName = strings.TrimSpace(opts.ModuleName)
	}
	if modName == "" {
		return nil, nil, errors.New("ci(sbom): missing module name in go.mod")
	}
	relVer := strings.TrimSpace(opts.Version)
	rootPURL := formatGolangPURL(modName, relVer)
	var rootProps []CycloneDXProperty
	if goVersion != "" {
		rootProps = append(rootProps, CycloneDXProperty{Name: "kyuu:go:toolchain", Value: goVersion})
	}
	rootComp := CycloneDXComponent{
		BOMRef:     rootPURL,
		Type:       "application",
		Name:       modName,
		Version:    relVer,
		PURL:       rootPURL,
		Properties: rootProps,
	}
	if spdx := strings.TrimSpace(opts.LicenseSPDX); spdx != "" {
		rootComp.Licenses = []CycloneDXLicenseEntry{{License: CycloneDXLicenseID{ID: spdx}}}
	}

	components := make([]CycloneDXComponent, 0, len(modules))
	depRefs := make([]string, 0, len(modules))
	for _, m := range modules {
		purl := formatGolangPURL(m.Path, m.Version)
		indirectVal := "false"
		if m.Indirect {
			indirectVal = "true"
		}
		components = append(components, CycloneDXComponent{
			BOMRef:  purl,
			Type:    "library",
			Name:    m.Path,
			Version: m.Version,
			Scope:   "required",
			PURL:    purl,
			Properties: []CycloneDXProperty{
				{Name: "kyuu:go:indirect", Value: indirectVal},
			},
		})
		depRefs = append(depRefs, purl)
	}

	sort.Slice(components, func(i, j int) bool {
		return components[i].PURL < components[j].PURL
	})
	sort.Strings(depRefs)

	serial := deterministicBOMSerialUUID(rootPURL, depRefs)
	meta := CycloneDXMetadata{
		Tools: &CycloneDXTools{
			Components: []CycloneDXToolComponent{
				{Type: "application", Name: "kyuu", Version: strings.TrimSpace(opts.ToolVersion)},
			},
		},
		Component: rootComp,
	}
	if !opts.GeneratedAt.IsZero() {
		meta.Timestamp = opts.GeneratedAt.UTC().Format(time.RFC3339)
	}

	bom := &CycloneDXBOM{
		BOMFormat:    CycloneDXFormat,
		SpecVersion:  CycloneDXSpecVersion15,
		SerialNumber: serial,
		Version:      1,
		Metadata:     meta,
		Components:   components,
		Dependencies: []CycloneDXDependency{
			{
				Ref:       rootPURL,
				DependsOn: depRefs,
			},
		},
	}
	for _, c := range components {
		bom.Dependencies = append(bom.Dependencies, CycloneDXDependency{
			Ref:       c.BOMRef,
			DependsOn: []string{},
		})
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(bom); err != nil {
		return nil, nil, fmt.Errorf("ci(sbom): encode json: %w", err)
	}
	return bom, buf.Bytes(), nil
}

// WriteCycloneDXSBOMFile generates and writes a CycloneDX 1.5 JSON SBOM to outputPath.
func WriteCycloneDXSBOMFile(outputPath string, opts SBOMOptions) (*CycloneDXBOM, error) {
	out := strings.TrimSpace(outputPath)
	if out == "" {
		return nil, errors.New("ci(sbom): output path is required")
	}
	bom, raw, err := GenerateCycloneDXSBOM(opts)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(out, raw, 0o644); err != nil {
		return nil, err
	}
	return bom, nil
}

// ComputeFileSHA256 returns the lowercase 64-character SHA-256 hex digest of the file at path.
func ComputeFileSHA256(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// GenerateChecksumsManifest builds a deterministic sha256sum-compatible manifest ("<sha256>  <basename>\n")
// sorted lexicographically by artifact basename.
func GenerateChecksumsManifest(artifactPaths []string) (string, error) {
	if len(artifactPaths) == 0 {
		return "", errors.New("ci(sbom): at least one artifact path is required")
	}
	type entry struct {
		name string
		hash string
	}
	seen := make(map[string]bool, len(artifactPaths))
	entries := make([]entry, 0, len(artifactPaths))

	for _, p := range artifactPaths {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		base := filepath.Base(trimmed)
		if seen[base] {
			return "", fmt.Errorf("ci(sbom): duplicate artifact filename %q in checksum manifest", base)
		}
		seen[base] = true
		digest, err := ComputeFileSHA256(trimmed)
		if err != nil {
			return "", fmt.Errorf("ci(sbom): hash %s: %w", trimmed, err)
		}
		entries = append(entries, entry{name: base, hash: digest})
	}
	if len(entries) == 0 {
		return "", errors.New("ci(sbom): no valid artifact paths provided")
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].name < entries[j].name
	})

	var b strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&b, "%s  %s\n", e.hash, e.name)
	}
	return b.String(), nil
}

// CosignSignOptions configures cosign sign-blob invocation (keyless OIDC or private key).
type CosignSignOptions struct {
	CosignBinary      string // Defaults to "cosign"
	BlobPath          string
	KeyRef            string // Empty uses Sigstore keyless OIDC; non-empty passes --key <KeyRef>
	OutputSignature   string // Defaults to BlobPath + ".sig"
	OutputCertificate string // Defaults to BlobPath + ".pem" (keyless mode only)
	OutputBundle      string // Defaults to BlobPath + ".sigstore.json"
}

// BuildCosignSignBlobCommand returns deterministic, shell-free argv tokens for `cosign sign-blob`.
func BuildCosignSignBlobCommand(opts CosignSignOptions) ([]string, error) {
	blob, err := cleanCLIArg("blob_path", opts.BlobPath)
	if err != nil {
		return nil, err
	}
	bin := strings.TrimSpace(opts.CosignBinary)
	if bin == "" {
		bin = "cosign"
	}
	if _, err := cleanCLIArg("cosign_binary", bin); err != nil {
		return nil, err
	}

	sigOut := strings.TrimSpace(opts.OutputSignature)
	if sigOut == "" {
		sigOut = blob + ".sig"
	}
	if _, err := cleanCLIArg("output_signature", sigOut); err != nil {
		return nil, err
	}

	bundleOut := strings.TrimSpace(opts.OutputBundle)
	if bundleOut == "" {
		bundleOut = blob + ".sigstore.json"
	}
	if _, err := cleanCLIArg("output_bundle", bundleOut); err != nil {
		return nil, err
	}

	args := []string{bin, "sign-blob", "--yes"}
	if strings.TrimSpace(opts.KeyRef) != "" {
		keyRef, err := cleanCLIArg("key_ref", opts.KeyRef)
		if err != nil {
			return nil, err
		}
		args = append(args, "--key", keyRef)
	} else {
		certOut := strings.TrimSpace(opts.OutputCertificate)
		if certOut == "" {
			certOut = blob + ".pem"
		}
		if _, err := cleanCLIArg("output_certificate", certOut); err != nil {
			return nil, err
		}
		args = append(args, "--output-certificate", certOut)
	}
	args = append(args,
		"--output-signature", sigOut,
		"--bundle", bundleOut,
		blob,
	)
	return args, nil
}

// CosignVerifyOptions configures cosign verify-blob invocation (keyless OIDC or public key).
type CosignVerifyOptions struct {
	CosignBinary              string // Defaults to "cosign"
	BlobPath                  string
	KeyRef                    string // Public key path/URI for key-based verification; empty uses keyless OIDC
	SignaturePath             string // Defaults to BlobPath + ".sig"
	CertificatePath           string // Defaults to BlobPath + ".pem" (keyless mode)
	BundlePath                string // Optional .sigstore.json bundle
	CertificateIdentityRegexp string // Required in keyless mode when CertificateIdentity is empty
	CertificateIdentity       string
	CertificateOIDCIssuer     string // Defaults to DefaultGitHubOIDCIssuer in keyless mode
}

// BuildCosignVerifyBlobCommand returns deterministic, shell-free argv tokens for `cosign verify-blob`.
func BuildCosignVerifyBlobCommand(opts CosignVerifyOptions) ([]string, error) {
	blob, err := cleanCLIArg("blob_path", opts.BlobPath)
	if err != nil {
		return nil, err
	}
	bin := strings.TrimSpace(opts.CosignBinary)
	if bin == "" {
		bin = "cosign"
	}
	if _, err := cleanCLIArg("cosign_binary", bin); err != nil {
		return nil, err
	}

	sigPath := strings.TrimSpace(opts.SignaturePath)
	if sigPath == "" {
		sigPath = blob + ".sig"
	}
	if _, err := cleanCLIArg("signature_path", sigPath); err != nil {
		return nil, err
	}

	args := []string{bin, "verify-blob", "--signature", sigPath}
	if strings.TrimSpace(opts.BundlePath) != "" {
		bundle, err := cleanCLIArg("bundle_path", opts.BundlePath)
		if err != nil {
			return nil, err
		}
		args = append(args, "--bundle", bundle)
	}

	if strings.TrimSpace(opts.KeyRef) != "" {
		keyRef, err := cleanCLIArg("key_ref", opts.KeyRef)
		if err != nil {
			return nil, err
		}
		args = append(args, "--key", keyRef)
	} else {
		certPath := strings.TrimSpace(opts.CertificatePath)
		if certPath == "" {
			certPath = blob + ".pem"
		}
		if _, err := cleanCLIArg("certificate_path", certPath); err != nil {
			return nil, err
		}
		issuer := strings.TrimSpace(opts.CertificateOIDCIssuer)
		if issuer == "" {
			issuer = DefaultGitHubOIDCIssuer
		}
		if _, err := cleanCLIArg("certificate_oidc_issuer", issuer); err != nil {
			return nil, err
		}
		args = append(args, "--certificate", certPath, "--certificate-oidc-issuer", issuer)

		switch {
		case strings.TrimSpace(opts.CertificateIdentity) != "":
			id, err := cleanCLIArg("certificate_identity", opts.CertificateIdentity)
			if err != nil {
				return nil, err
			}
			args = append(args, "--certificate-identity", id)
		case strings.TrimSpace(opts.CertificateIdentityRegexp) != "":
			reArg, err := cleanCLIArg("certificate_identity_regexp", opts.CertificateIdentityRegexp)
			if err != nil {
				return nil, err
			}
			args = append(args, "--certificate-identity-regexp", reArg)
		default:
			return nil, errors.New("ci(cosign): keyless verify-blob requires certificate_identity or certificate_identity_regexp")
		}
	}

	args = append(args, blob)
	return args, nil
}

func cleanCLIArg(field, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("ci(cosign): %s is required", field)
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", fmt.Errorf("ci(cosign): %s contains prohibited control characters", field)
	}
	return trimmed, nil
}

func formatGolangPURL(modPath, ver string) string {
	cleanMod := strings.TrimSpace(modPath)
	cleanVer := strings.TrimSpace(ver)
	if cleanVer == "" {
		return "pkg:golang/" + cleanMod
	}
	return fmt.Sprintf("pkg:golang/%s@%s", cleanMod, cleanVer)
}

func deterministicBOMSerialUUID(rootPURL string, depRefs []string) string {
	h := sha256.New()
	h.Write([]byte("kyuu-cyclonedx-1.5:"))
	h.Write([]byte(rootPURL))
	for _, r := range depRefs {
		h.Write([]byte{0})
		h.Write([]byte(r))
	}
	sum := h.Sum(nil)
	var b [16]byte
	copy(b[:], sum[:16])
	// Set RFC 4122 version 5 (0101) and variant (10xx) bits.
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func parseGoModDetailed(content string) (moduleName, goVersion string, deps []parsedGoModule) {
	type reqInfo struct {
		ver      string
		indirect bool
	}
	requires := make(map[string]reqInfo)
	replaces := make(map[string][2]string)

	inRequire := false
	inReplace := false

	for _, rawLine := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		comment := ""
		code := rawLine
		if idx := strings.Index(rawLine, "//"); idx >= 0 {
			code = rawLine[:idx]
			comment = strings.TrimSpace(rawLine[idx+2:])
		}
		line := strings.TrimSpace(code)
		if line == "" {
			continue
		}
		if line == ")" {
			inRequire = false
			inReplace = false
			continue
		}
		if strings.HasPrefix(line, "module ") {
			fields := strings.Fields(strings.TrimPrefix(line, "module "))
			if len(fields) > 0 {
				moduleName = strings.Trim(fields[0], `"`)
			}
			continue
		}
		if strings.HasPrefix(line, "go ") {
			fields := strings.Fields(strings.TrimPrefix(line, "go "))
			if len(fields) > 0 {
				goVersion = fields[0]
			}
			continue
		}
		if strings.HasPrefix(line, "require (") || line == "require(" {
			inRequire = true
			continue
		}
		if strings.HasPrefix(line, "replace (") || line == "replace(" {
			inReplace = true
			continue
		}

		indirect := strings.Contains(strings.ToLower(comment), "indirect")
		if strings.HasPrefix(line, "require ") {
			fields := strings.Fields(strings.TrimPrefix(line, "require "))
			if len(fields) >= 2 {
				requires[fields[0]] = reqInfo{ver: fields[1], indirect: indirect}
			}
			continue
		}
		if strings.HasPrefix(line, "replace ") {
			recordReplaceDirective(strings.TrimPrefix(line, "replace "), replaces)
			continue
		}
		if inRequire {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				requires[fields[0]] = reqInfo{ver: fields[1], indirect: indirect}
			}
		} else if inReplace {
			recordReplaceDirective(line, replaces)
		}
	}

	keys := make([]string, 0, len(requires))
	for k := range requires {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		info := requires[k]
		mod := k
		ver := info.ver
		if rep, ok := replaces[k]; ok {
			if rep[1] == "" {
				continue // Local path replacement
			}
			mod = rep[0]
			ver = rep[1]
		}
		deps = append(deps, parsedGoModule{
			Path:     mod,
			Version:  ver,
			Indirect: info.indirect,
		})
	}
	return moduleName, goVersion, deps
}

func recordReplaceDirective(line string, replaces map[string][2]string) {
	lhs, rhs, ok := strings.Cut(line, "=>")
	if !ok {
		return
	}
	lf := strings.Fields(lhs)
	rf := strings.Fields(rhs)
	if len(lf) == 0 || len(rf) == 0 {
		return
	}
	if len(rf) >= 2 {
		replaces[lf[0]] = [2]string{rf[0], rf[1]}
	} else {
		replaces[lf[0]] = [2]string{rf[0], ""}
	}
}
