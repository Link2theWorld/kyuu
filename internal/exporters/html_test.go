package exporters

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

func testHTMLReport() *core.AuditReport {
	generated := time.Date(2026, 12, 13, 10, 30, 0, 0, time.UTC)
	firstSeen := generated.Add(-72 * time.Hour)
	return &core.AuditReport{
		ID:             "audit-html-test",
		GeneratedAt:    generated,
		TargetsScanned: 2,
		ZeroTrust: core.CalculateZeroTrustScore([]core.ZeroTrustLawAssessment{
			{ID: core.LawZT01, Status: core.ZTPartial, Summary: "one privileged account still uses a static key"},
			{ID: core.LawZT02, Status: core.ZTFail, Summary: "Redis is publicly reachable"},
		}),
		ActiveIntrusions: []core.IntrusionAlert{{
			Title:     "Decoy credential used",
			CreatedAt: generated.Add(-time.Hour),
			Trap:      core.IssuedTrap{ID: "trap-01"},
			Event:     core.TrapTriggerEvent{SourceIP: "198.51.100.44"},
		}},
		FailedSources: []core.SourceFailure{
			core.NewSourceFailure(core.SourceKindTarget, "host-02", "ssh", errTestHTMLSource),
		},
		Findings: []core.Finding{{
			ID:          "0123456789abcdef",
			Fingerprint: "0123456789abcdef",
			RuleID:      "services.redis_public",
			Module:      "module-1-exposure",
			Title:       `<img src=x onerror=alert(1)> Redis 6379 open to the internet`,
			Severity:    core.RiskCritical,
			Asset: core.Asset{
				ID:    "host-01:redis",
				Name:  "redis",
				Host:  "host-01",
				Scope: core.AssetScopeHost,
			},
			Reachability: core.Reachability{Level: core.ReachPublicVerified, Verified: true},
			Evidence: map[string]any{
				"password": "super-secret-password-123",
				"note":     "aws key AKIAIOSFODNN7EXAMPLE in evidence",
				"port":     6379,
			},
			AttackPath: []string{"internet", "host-01:6379", "redis data"},
			Remediation: core.RemediationPlan{
				TemplateID: "redis.bind-private",
				Commands:   []string{"sudo ufw deny 6379/tcp"},
				Notes:      "Bind Redis to a private interface.",
			},
			Explanation: "A public unauthenticated Redis service exposes data and can be used for lateral movement.",
			Status:      core.StatusNew,
			FirstSeenAt: firstSeen,
			LastSeenAt:  generated,
		}},
		RemainingCount: 0,
	}
}

var errTestHTMLSource = errors.New("dial tcp: connection refused")

func TestWriteAuditHTMLSanitizesEscapesAndSummarizes(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteAuditHTML(&buf, testHTMLReport(), WithHTMLToolVersion("0.5.2-test")); err != nil {
		t.Fatalf("WriteAuditHTML: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"KYUU continuous threat exposure management",
		"Audit report",
		"0.5.2-test",
		"Redis 6379 open to the internet",
		"25/100 · 2/6",
		"2/6 assessed",
		"Decoy credential used",
		"Incomplete collection",
		"sudo ufw deny 6379/tcp",
		"[REDACTED:sha256:",
		"Content-Security-Policy",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML report missing %q", want)
		}
	}
	for _, forbidden := range []string{
		"<script",
		"<img src=x onerror=alert(1)>",
		"super-secret-password-123",
		"AKIAIOSFODNN7EXAMPLE",
	} {
		if strings.Contains(out, forbidden) {
			t.Errorf("HTML report contains unsafe or unsanitized text %q", forbidden)
		}
	}
	if !strings.Contains(out, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Errorf("finding title was not HTML-escaped")
	}
}

func TestWriteAuditHTMLDeterministicAndEmptyReport(t *testing.T) {
	report := testHTMLReport()
	var a, b bytes.Buffer
	if err := WriteAuditHTML(&a, report); err != nil {
		t.Fatalf("first WriteAuditHTML: %v", err)
	}
	if err := WriteAuditHTML(&b, report); err != nil {
		t.Fatalf("second WriteAuditHTML: %v", err)
	}
	if a.String() != b.String() {
		t.Fatal("HTML output is not deterministic for the same audit report")
	}

	empty := &core.AuditReport{GeneratedAt: report.GeneratedAt}
	var emptyOut bytes.Buffer
	if err := WriteAuditHTML(&emptyOut, empty); err != nil {
		t.Fatalf("WriteAuditHTML empty report: %v", err)
	}
	if !strings.Contains(emptyOut.String(), "No findings were recorded") {
		t.Errorf("empty report missing empty-state copy")
	}
}

func TestValidateAuditHTMLPath(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	sep := string(os.PathSeparator)
	for name, target := range map[string]string{
		"existing directory":          dir,
		"missing trailing-slash path": missing + sep,
		"dot path":                    missing + sep + ".",
		"parent path":                 missing + sep + "..",
	} {
		if err := ValidateAuditHTMLPath(target); err == nil {
			t.Errorf("ValidateAuditHTMLPath accepted %s target %q", name, target)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
		t.Fatalf("ValidateAuditHTMLPath created a directory-valued target, stat err=%v", err)
	}

	nested := filepath.Join(dir, "nested", "audit.html")
	if err := ValidateAuditHTMLPath(nested); err != nil {
		t.Fatalf("ValidateAuditHTMLPath: %v", err)
	}
	if _, err := os.Stat(nested); !os.IsNotExist(err) {
		t.Fatalf("ValidateAuditHTMLPath should not create the target file, stat err=%v", err)
	}
	if entries, err := os.ReadDir(filepath.Dir(nested)); err != nil || len(entries) != 0 {
		t.Fatalf("ValidateAuditHTMLPath left probe artifacts: entries=%v err=%v", entries, err)
	}
}

func TestExportAuditHTMLFileAtomicPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reports", "audit.html")
	if err := ExportAuditHTMLFile(path, testHTMLReport(), WithHTMLToolVersion("0.5.2-test")); err != nil {
		t.Fatalf("ExportAuditHTMLFile: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read exported HTML: %v", err)
	}
	if !strings.Contains(string(raw), "Audit report") {
		t.Errorf("exported file does not contain report HTML")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat exported HTML: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("exported HTML mode = %o, want 600", got)
	}
	if err := ExportAuditHTMLFile(" ", testHTMLReport()); err == nil {
		t.Fatal("blank output path unexpectedly succeeded")
	}
}

func TestWriteAuditHTMLRejectsNilInputs(t *testing.T) {
	if err := WriteAuditHTML(nil, testHTMLReport()); err == nil {
		t.Fatal("nil writer unexpectedly succeeded")
	}
	if err := WriteAuditHTML(&bytes.Buffer{}, nil); err == nil {
		t.Fatal("nil report unexpectedly succeeded")
	}
}

func TestHTMLReportEmptyLawStatusRendersDashNotZero(t *testing.T) {
	rep := testHTMLReport()
	rep.ZeroTrust.Laws = []core.ZeroTrustLawAssessment{
		{ID: core.LawZT01, Name: "Static passwords and long-lived keys", Status: "", Summary: "Not assessed"},
	}
	view, err := buildHTMLReportView(rep, htmlConfig{})
	if err != nil {
		t.Fatalf("buildHTMLReportView: %v", err)
	}
	if len(view.Laws) != 1 || view.Laws[0].Score != "—" || view.Laws[0].StatusClass != "zt-not-assessed" {
		t.Fatalf("empty law status rendered %+v, want score '—' and class zt-not-assessed", view.Laws)
	}
}
