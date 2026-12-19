package exporters

import (
	"net/url"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func TestSARIFArtifactURIRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		path string
		uri  string
	}{
		{"docs/report.md", "docs/report.md"},
		{"docs/note:appendix.md", "docs/note%3Aappendix.md"},
		{"note:appendix.md", "note%3Aappendix.md"},
		{"docs:v2/part:1.md", "docs%3Av2/part%3A1.md"},
		{"docs/release notes#v2.md", "docs/release%20notes%23v2.md"},
		{"docs/progress%20?.md", "docs/progress%2520%3F.md"},
		{"docs/日本語.md", "docs/%E6%97%A5%E6%9C%AC%E8%AA%9E.md"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			finding := core.Finding{Asset: core.Asset{
				Scope:    core.AssetScopeRepo,
				Location: "/checkout/" + tc.path,
			}}
			log := BuildSARIF([]core.Finding{finding}, WithSARIFRepoRoot("/checkout"))
			uri := log.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
			if uri != tc.uri {
				t.Fatalf("artifact URI = %q; want %q", uri, tc.uri)
			}
			u, err := url.Parse(uri)
			if err != nil {
				t.Fatal(err)
			}
			if u.Path != tc.path || u.IsAbs() || u.RawQuery != "" || u.Fragment != "" {
				t.Fatalf("artifact URI %q did not resolve to the relative path %q", uri, tc.path)
			}
		})
	}
}

func TestSARIFColonLocationSources(t *testing.T) {
	for _, tc := range []struct {
		name     string
		location string
		evidence map[string]any
		id       string
		uri      string
		line     int
	}{
		{"line suffix", "docs/a:b.md:27", nil, "", "docs/a%3Ab.md", 27},
		{"evidence", "", map[string]any{"path": "docs/a:b.md", "line": 9}, "", "docs/a%3Ab.md", 9},
		{"asset ID disambiguator", "", nil, "host:repo:/checkout/app/package.json:semver", "app/package.json", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := core.Finding{Asset: core.Asset{Scope: core.AssetScopeRepo, Location: tc.location, ID: tc.id}, Evidence: tc.evidence}
			doc := BuildSARIF([]core.Finding{f}, WithSARIFRepoRoot("/checkout"))
			loc := doc.Runs[0].Results[0].Locations[0].PhysicalLocation
			if loc.ArtifactLocation.URI != tc.uri || loc.Region.StartLine != tc.line {
				t.Fatalf("got %q line %d, want %q line %d", loc.ArtifactLocation.URI, loc.Region.StartLine, tc.uri, tc.line)
			}
		})
	}
}
