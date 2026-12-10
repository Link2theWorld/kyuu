package traps

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// pinnedArchiveKeySHA256 is the SHA-256 of the archive key for testValuesHMAC, testExternalToken,
// and 203.0.113.0/24. pinnedDecoyDumpSHA256 is the SHA-256 of the dump that holds it. Both hold
// decoy values, so only their hashes are kept.
const (
	pinnedArchiveKeySHA256 = "0a44f2d1493d4f1b32a293f19329cb9b6fb2a8ec6ab943a1a5931a299de0deb3"
	pinnedDecoyDumpSHA256  = "4d0ba277f6d4f2a332bcb6bb2413a5cadd8a7c7fbb160a05a43e17e89c1a7be8"
)

func TestDecoyDepth_ArchiveKeyDeterministicAndOutsideInternalRange(t *testing.T) {
	salt := perSourceSalt(testValuesHMAC, testExternalToken)
	const network = "203.0.113.0/24"
	key, password := externalValue(salt, valueKindArchiveKey, network)
	if again, _ := externalValue(salt, valueKindArchiveKey, network); again != key || password != "" {
		t.Fatalf("archive key is not deterministic: %q %q", key, again)
	}
	if other, _ := externalValue(salt, valueKindArchiveKey, "198.51.100.0/24"); other == key {
		t.Fatal("archive key shared across networks")
	}
	for _, kind := range []string{ValueKindOpenAI, ValueKindLLMGateway, valueKindBackup} {
		if v, _ := externalValue(salt, kind, network); v == key {
			t.Fatalf("archive key equals the %s value", kind)
		}
	}
	kind, tag, ok := splitDecoyValue(key)
	if !ok || kind != valueKindArchiveKey || !tagIsExternal(tag) || !strings.HasPrefix(key, archiveKeyPrefix) {
		t.Fatalf("splitDecoyValue(%q) = %q %q %v", key, kind, tag, ok)
	}
	if prefixKind, prefixTag, ok := splitDecoyValue(key[:16]); !ok || prefixKind != kind || !strings.HasPrefix(tag, prefixTag) {
		t.Fatalf("forwarded prefix does not parse: %q %q %v", prefixKind, prefixTag, ok)
	}
	if tokenIDExtractRe.MatchString(key) {
		t.Fatalf("archive key looks like a trap token ID")
	}
	if got := sha256HexString(key); got != pinnedArchiveKeySHA256 {
		t.Fatalf("archive key derivation changed: sha256 %s", got)
	}

	// Golden dump: fixed key, base URL, and day.
	day := backupDay(time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC))
	apiBase := testCallbackBase + "/canary/external/" + testExternalToken
	dump := renderDecoyDump(key, apiBase, day)
	for _, want := range []string{
		"-- PostgreSQL database dump\n",
		"COPY public.service_tokens (id, name, token, base_url, scope, created_at) FROM stdin;\n",
		"1\tops-admin\t" + key + "\t" + apiBase + "/admin/api\tadmin\t2026-11-08 08:00:00+00\n",
		"\\.\n",
	} {
		if !strings.Contains(dump, want) {
			t.Errorf("dump missing %q:\n%s", want, dump)
		}
	}
	if got := sha256HexString(dump); got != pinnedDecoyDumpSHA256 {
		t.Errorf("decoy dump changed: sha256 %s", got)
	}
	archive := renderDecoyArchive(key, apiBase, day)
	if !bytes.Equal(archive, renderDecoyArchive(key, apiBase, day)) {
		t.Fatal("archive bytes are not deterministic")
	}
	zr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatalf("archive is not gzip: %v", err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil || string(plain) != dump || zr.Name != "db-full.sql" || !zr.ModTime.Equal(day) {
		t.Fatalf("archive content = %q %v name=%q mtime=%s", plain, err, zr.Name, zr.ModTime)
	}
}

func TestDecoyDepth_RequiresPerSourceValues(t *testing.T) {
	if _, err := (DecoyDefaults{DecoyDepth: true}).SpecParams(); err == nil || !strings.Contains(err.Error(), paramPerSourceValues) {
		t.Fatalf("decoy_depth without per_source_values: %v", err)
	}
	params, err := DecoyDefaults{PerSourceValues: true, DecoyDepth: true}.SpecParams()
	if err != nil || params[PluginIDProxyRoute][paramDecoyDepth] != "true" {
		t.Fatalf("SpecParams = %v %v", params, err)
	}
	if params[PluginIDFakeEnv][paramDecoyDepth] != "" {
		t.Error("decoy_depth reached an internal decoy")
	}

	spec := core.TrapSpec{PluginID: PluginIDProxyRoute, Host: "edge-01", CallbackURL: testCallbackBase, Params: map[string]string{paramDecoyDepth: "true"}}
	if _, _, err := (ProxyRoutePlugin{}).Issue(spec); err == nil {
		t.Fatal("Issue accepted decoy_depth without per_source_values")
	}
	spec.Params[paramPerSourceValues] = "true"
	issued, _, err := ProxyRoutePlugin{}.Issue(spec)
	if err != nil || issued.Metadata[paramDecoyDepth] != "true" {
		t.Fatalf("Issue = %v %v", issued.Metadata, err)
	}
	delete(spec.Params, paramDecoyDepth)
	if issued, _, _ := (ProxyRoutePlugin{}).Issue(spec); issued.Metadata[paramDecoyDepth] != "" {
		t.Error("decoy depth must be off by default")
	}
}

func TestDecoyDepth_BackupLinkServesArchiveAndArchiveKeyUseNamesIndexReader(t *testing.T) {
	ctx := context.Background()
	f := newPerSourceFixtureWith(t, DecoyDefaults{PerSourceValues: true, DecoyDepth: true})
	const readerIP, readerNetwork = "203.0.113.7", "203.0.113.0/24"

	code, index := f.read("/backup/", readerIP, f.routeKey)
	if code != http.StatusOK {
		t.Fatalf("index read = %d", code)
	}
	readAt := f.clock.Now()
	m := regexp.MustCompile(`href="([^"]*db-full\.sql\.gz[^"]*)">db-full\.sql\.gz</a>\s+\S+ \S+\s+(\d+)\n`).FindStringSubmatch(index)
	if m == nil {
		t.Fatalf("no backup link in index: %q", index)
	}
	link, listedSize := html.UnescapeString(m[1]), m[2]

	// The backup link is fetched from a second network and answers with the archive.
	f.clock.Advance(40 * time.Second)
	req, _ := http.NewRequest(http.MethodGet, link, nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.20")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	archive, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/gzip" {
		t.Fatalf("backup link = %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if strconv.Itoa(len(archive)) != listedSize {
		t.Errorf("index lists %s bytes, archive has %d", listedSize, len(archive))
	}
	zr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	dump, _ := io.ReadAll(zr)
	wantKey, _ := externalValue(f.salt, valueKindArchiveKey, readerNetwork)
	if !strings.Contains(string(dump), "\t"+wantKey+"\t"+f.trap.CallbackURL+"/admin/api\t") {
		t.Fatalf("archive does not hold the index reader's key:\n%s", dump)
	}

	// The archive key is used from a third network through the admin URL in the dump.
	f.clock.Advance(3 * time.Minute)
	use, _ := http.NewRequest(http.MethodGet, f.trap.CallbackURL+"/admin/api/users", nil)
	use.Header.Set("Authorization", "Bearer "+wantKey)
	use.Header.Set("X-Forwarded-For", "192.0.2.61")
	if code, body := f.do(use); code != http.StatusUnauthorized || !strings.Contains(body, "invalid_token") {
		t.Fatalf("archive key use = %d %q", code, body)
	}
	// A key derived for a network that never read the index does not match.
	unserved, _ := externalValue(f.salt, valueKindArchiveKey, "192.0.2.0/24")
	use.Header.Set("Authorization", "Bearer "+unserved)
	if code, _ := f.do(use); code != http.StatusNotFound {
		t.Errorf("unserved archive key use = %d, want 404", code)
	}

	uses := f.events(core.TrapEventExternalValueUsed)
	if len(uses) != 2 {
		t.Fatalf("external_value_used events = %d, want 2", len(uses))
	}
	for _, ev := range uses {
		if ev.Headers[intelReadNetwork] != readerNetwork || ev.RoutePath != "/backup/" {
			t.Errorf("use event = %+v", ev)
		}
		raw, _ := json.Marshal(ev)
		if strings.Contains(string(raw), wantKey) {
			t.Error("archive key stored in full")
		}
	}
	if n := len(f.notif.list()); n != 0 || len(f.rec.ActiveIntrusions()) != 0 {
		t.Fatalf("decoy depth raised %d notifications", n)
	}
	// The archive download is not a per-source read: it adds no reader network.
	if networks := f.rec.readerNetworks(ctx, f.trap, f.clock.Now()); len(networks) != 1 || networks[0].Network != readerNetwork {
		t.Errorf("reader networks = %+v", networks)
	}

	digest, err := BuildReconDigest(ctx, f.st, f.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(digest.ValueUses) != 2 {
		t.Fatalf("digest value uses = %+v", digest.ValueUses)
	}
	key, link1 := digest.ValueUses[0], digest.ValueUses[1]
	if key.ValueKind != valueKindArchiveKey || key.Depth != 2 || key.UseNetwork != "192.0.2.0/24" || key.ReadNetwork != readerNetwork || key.UsedAt.Sub(readAt) != 220*time.Second {
		t.Errorf("archive key use = %+v", key)
	}
	if link1.ValueKind != valueKindBackup || link1.Depth != 1 || link1.UseNetwork != "198.51.100.0/24" || link1.ReadNetwork != readerNetwork {
		t.Errorf("backup link use = %+v", link1)
	}
}

func TestValueDepth(t *testing.T) {
	for kind, want := range map[string]int{
		ValueKindOpenAI: 0, ValueKindLLMGateway: 0, ValueKindPostgres: 0, ValueKindSMTP: 0,
		valueKindBackup: 1, valueKindArchiveKey: 2, "unknown": 0,
	} {
		if got := valueDepth(kind); got != want {
			t.Errorf("valueDepth(%s) = %d, want %d", kind, got, want)
		}
	}
}
