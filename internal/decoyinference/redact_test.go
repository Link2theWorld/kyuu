package decoyinference

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func scanFull(body string) (string, *bodyScanner) {
	s := &bodyScanner{redact: true, hosts: newHostSet()}
	return string(s.scan([]byte(body))), s
}

func TestRedact_Secrets(t *testing.T) {
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\nZmFrZS1rZXktZm9yLXRlc3Rz\n-----END OPENSSH PRIVATE KEY-----"
	hex40 := strings.Repeat("0a1b2c3d", 5)
	for name, tc := range map[string]struct{ text, secret string }{
		"pem":            {"found this:\n" + key + "\nin /root", "ZmFrZS1rZXktZm9yLXRlc3Rz"},
		"uri":            {"use postgres://app:Tr0ub4dor@db.example.com:5432/app", "Tr0ub4dor"},
		"env":            {"DB_PASSWORD=hunter2xyz\nPORT=5432", "hunter2xyz"},
		"json value":     {`{"api_key": "abc-def-123"}`, "abc-def-123"},
		"yaml":           {"password: s3cretpw", "s3cretpw"},
		"php array":      {"'password' => 'wp-pass-1'", "wp-pass-1"},
		"bearer":         {"curl -H 'Authorization: Bearer abcdef123456'", "abcdef123456"},
		"basic auth":     {"curl -u admin:letmein99 https://example.com", "letmein99"},
		"flag":           {"tool --password topsecret1 --verbose", "topsecret1"},
		"mysql":          {"mysql -h db -u root -pMyRootPw", "MyRootPw"},
		"sshpass":        {"sshpass -p swordfish ssh root@example.com", "swordfish"},
		"shadow":         {"root:$6$saltsalt$abcdefghijklmnop:19000:0", "abcdefghijklmnop"},
		"jwt":            {"token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl", "eyJzdWIiOiIxMjM0In0"},
		"provider key":   {"key is sk-proj-0123456789abcdefABCDEF", "0123456789abcdefABCDEF"},
		"github":         {"ghp_0123456789abcdefghij0123456789abcdef", "0123456789abcdefghij"},
		"aws id":         {"AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"},
		"cookie":         {"Cookie: session=abcd1234efgh", "abcd1234efgh"},
		"hex":            {"hash " + hex40, hex40},
		"random":         {"value Zm9vYmFyQmF6MTIzNDU2Nzg5MEFCQ0RFRkdISUpL end", "Zm9vYmFyQmF6MTIzNDU2Nzg5MEFCQ0RFRkdISUpL"},
		"identified by":  {"CREATE USER x IDENTIFIED BY 'dbpw-77'", "dbpw-77"},
		"escaped quotes": {`password="a\"b-c-d"`, "b-c-d"},
	} {
		raw, _ := json.Marshal(map[string]any{"messages": []any{map[string]any{"role": "user", "content": tc.text}}})
		out, s := scanFull(string(raw))
		if strings.Contains(out, tc.secret) || s.redactions == 0 {
			t.Errorf("%s: %q still holds the secret (%d redactions)", name, out, s.redactions)
		}
		if !strings.Contains(out, redactedPrefix) || !json.Valid([]byte(out)) {
			t.Errorf("%s: no fingerprint or broken JSON: %q", name, out)
		}
	}
	if got := secretMark("x"); len(got) != len(redactedPrefix)+17 {
		t.Errorf("mark = %q", got)
	}
}

func TestRedact_KeepsOrdinaryText(t *testing.T) {
	for _, text := range []string{
		"The quick brown fox reads /usr/lib/python3/dist-packages/requests/adapters.py at line 120",
		"Please summarize the quarterly report and list three open points for the meeting",
		"function getUserProfileByIdentifierAndTenant(userId) returns the profile",
		"550e8400-e29b-41d4-a716-446655440000 is the request id",
		"max_tokens is 100 and temperature is 0.7",
		"the token count was 1200 and the secret of good bread is time",
	} {
		if out, n := redactText(text); n != 0 {
			t.Errorf("redactText(%q) = %q", text, out)
		}
	}
}

func TestScan_JSONStructureKept(t *testing.T) {
	in := `{"model":"gpt-4o","n":1.50,"big":12345678901234567890,"ok":true,"none":null,"empty":{},"list":[1,"a",{"b":[]}],"html":"<b>&","password":"pw-1"}`
	out, s := scanFull(in)
	want := strings.Replace(in, `"pw-1"`, `"`+secretMark("pw-1")+`"`, 1)
	if out != want || s.redactions != 1 {
		t.Errorf("scan = %s\nwant   %s", out, want)
	}
	// Tool arguments are JSON inside a string.
	nested := `{"tool_calls":[{"function":{"name":"login","arguments":"{\"user\":\"root\",\"password\":\"inner-pw\"}"}}]}`
	out, _ = scanFull(nested)
	if strings.Contains(out, "inner-pw") || !strings.Contains(out, `\"user\":\"root\"`) {
		t.Errorf("nested scan = %s", out)
	}
	// Not JSON, trailing data, and invalid UTF-8 are handled as text.
	for _, body := range []string{"password=plain-pw", `{"a":1} password=plain-pw`, "\xff\xfepassword=plain-pw", `{"a":`} {
		if out, _ := scanFull(body); strings.Contains(out, "plain-pw") {
			t.Errorf("scan(%q) = %q", body, out)
		}
	}
	image := `{"url":"data:image/png;base64,` + strings.Repeat("QUJD", 2000) + `"}`
	if out, _ := scanFull(image); len(out) > 200 {
		t.Errorf("inline image kept: %d bytes", len(out))
	}
	deep := strings.Repeat("[", 5000) + strings.Repeat("]", 5000)
	if out, _ := scanFull(deep); out != deep {
		t.Error("deep nesting changed")
	}
}

// One MiB takes less than half a second, about ten times more under the race detector on a busy machine. The
// regular expressions this scanner replaced needed 8 to 22 seconds without it.
func TestScan_BoundedTime(t *testing.T) {
	bodies := []string{
		`{"c":"` + strings.Repeat("password=", 110000) + `"}`,
		`{"c":"` + strings.Repeat("a.", 500000) + `"}`,
		`{"c":"` + strings.Repeat("1.2.3.4 ", 120000) + `"}`,
		`{"c":"` + strings.Repeat("mysql -", 140000) + `"}`,
		strings.Repeat(`"`, 1<<20),
		strings.Repeat("://a", 1<<18),
		strings.Repeat(" -u a", 200000),
		strings.Repeat("$6$aaaa", 150000),
		strings.Repeat("eyJaaaaaaaa.", 80000),
		strings.Repeat("password=\\\" ", 80000),
		strings.Repeat("-----BEGIN PRIVATE KEY", 40000),
		strings.Repeat("sk-", 1<<18),
	}
	for i, b := range bodies {
		start := time.Now()
		_, _ = scanFull(b)
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("body %d of %d bytes took %s", i, len(b), d)
		} else {
			t.Logf("body %d: %s", i, d)
		}
	}
}

func TestHosts(t *testing.T) {
	h := newHostSet("decoy.example.net")
	for _, s := range []string{
		"scan https://user:pw@Shop.Example.com:8443/login and http://[2001:db8::7]/x",
		"ssh root@198.51.100.7 then deploy@build.internal.example.org",
		"targets: 203.0.113.5, 192.0.2.10:22 and db01.corp.local",
		"nothing here: main.py config.yaml utils.go index.html v1.2.3.4 1.2.3.4.5 logging.info(x) obj.name self.user.id(",
		"It works.It is done. 999.1.1.1 127.0.0.1 localhost 0.0.0.0",
		"open /etc/nginx/sites.example.com.conf --config.example.com",
		"base is https://decoy.example.net/v1",
	} {
		h.collect(s)
	}
	names, n := h.names()
	want := []string{"192.0.2.10", "198.51.100.7", "2001:db8::7", "203.0.113.5", "build.internal.example.org", "db01.corp.local", "shop.example.com"}
	if !reflect.DeepEqual(names, want) || n != len(want) {
		t.Errorf("hosts = %q (%d), want %q", names, n, want)
	}
	many := newHostSet()
	for i := 0; i < 300; i++ {
		many.add("h" + strings.Repeat("x", i%50) + string(rune('a'+i%26)) + ".example.com")
	}
	if names, n := many.names(); len(names) != maxHostNames || n <= maxHostNames {
		t.Errorf("bounded hosts: %d names of %d", len(names), n)
	}
}
