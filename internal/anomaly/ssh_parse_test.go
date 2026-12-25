package anomaly

import (
	"testing"
	"time"
)

const testAttacker = "198.51.100.20"

func TestParseSSHAuthLogLine_Formats(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	at := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	const key = "ssh2: ED25519 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	cases := []struct {
		name, line string
		want       sshAuthRecord
	}{
		{"syslog accepted password", "Apr 15 10:00:00 edge-01 sshd[101]: Accepted password for deploy from 198.51.100.20 port 40001 ssh2",
			sshAuthRecord{ts: at, ip: testAttacker, port: 40001, kind: sshKindAccepted, method: "password", user: "deploy", count: 1}},
		{"syslog with priority", "<38>Apr 15 10:00:00 edge-01 sshd[101]: Accepted password for deploy from 198.51.100.20 port 40001 ssh2",
			sshAuthRecord{ts: at, ip: testAttacker, port: 40001, kind: sshKindAccepted, method: "password", user: "deploy", count: 1}},
		{"rfc3339 accepted publickey, sshd-session", "2026-04-15T10:00:00Z edge-01 sshd-session[101]: Accepted publickey for deploy from 198.51.100.20 port 40001 " + key,
			sshAuthRecord{ts: at, ip: testAttacker, port: 40001, kind: sshKindAccepted, method: "publickey", user: "deploy", count: 1}},
		{"rfc3339 keyboard-interactive, sshd-auth", "2026-04-15T03:00:00-07:00 edge-01 sshd-auth[101]: Accepted keyboard-interactive/pam for deploy from 2001:db8::20 port 40001 ssh2",
			sshAuthRecord{ts: at, ip: "2001:db8::20", port: 40001, kind: sshKindAccepted, method: "keyboard-interactive/pam", user: "deploy", count: 1}},
		{"journald short-iso offset without colon", "2026-04-15T10:00:00+0000 edge-01 sshd[101]: Failed password for root from 198.51.100.20 port 40001 ssh2",
			sshAuthRecord{ts: at, ip: testAttacker, port: 40001, kind: sshKindFailedAuth, method: "password", user: "root", count: 1}},
		{"journald short-precise", "Apr 15 10:00:00.250000 edge-01 sshd[101]: Failed password for root from 198.51.100.20 port 40001 ssh2",
			sshAuthRecord{ts: at.Add(250 * time.Millisecond), ip: testAttacker, port: 40001, kind: sshKindFailedAuth, method: "password", user: "root", count: 1}},
		{"journald short-full", "Wed 2026-04-15 10:00:00 UTC edge-01 sshd[101]: Failed password for root from 198.51.100.20 port 40001 ssh2",
			sshAuthRecord{ts: at, ip: testAttacker, port: 40001, kind: sshKindFailedAuth, method: "password", user: "root", count: 1}},
		{"journald json", `{"__REALTIME_TIMESTAMP":"1776247200000000","SYSLOG_IDENTIFIER":"sshd-session","_HOSTNAME":"edge-01","MESSAGE":"Accepted password for deploy from 198.51.100.20 port 40001 ssh2"}`,
			sshAuthRecord{ts: at, ip: testAttacker, port: 40001, kind: sshKindAccepted, method: "password", user: "deploy", count: 1}},
		{"rfc5424", "<38>1 2026-04-15T10:00:00Z edge-01 sshd 101 - - Failed password for root from 198.51.100.20 port 40001 ssh2",
			sshAuthRecord{ts: at, ip: testAttacker, port: 40001, kind: sshKindFailedAuth, method: "password", user: "root", count: 1}},
		{"keyboard-interactive submethod failure", "2026-04-15T10:00:00Z edge-01 sshd[101]: Failed keyboard-interactive/pam for invalid user ops from 198.51.100.20 port 40001 ssh2",
			sshAuthRecord{ts: at, ip: testAttacker, port: 40001, kind: sshKindFailedAuth, method: "keyboard-interactive/pam", user: "ops", unknown: true, count: 1}},
		{"rsyslog repeat", "2026-04-15T10:00:00Z edge-01 sshd[101]: message repeated 2 times: [ Failed password for root from 198.51.100.20 port 40001 ssh2]",
			sshAuthRecord{ts: at, ip: testAttacker, port: 40001, kind: sshKindFailedAuth, method: "password", user: "root", count: 2}},
		{"rsyslog repeat is capped", "2026-04-15T10:00:00Z edge-01 sshd[101]: message repeated 99999 times: [ Failed password for root from 198.51.100.20 port 40001 ssh2]",
			sshAuthRecord{ts: at, ip: testAttacker, port: 40001, kind: sshKindFailedAuth, method: "password", user: "root", count: maxSSHRepeatCount}},
		{"empty user name", "2026-04-15T10:00:00Z edge-01 sshd[101]: Invalid user  from 198.51.100.20 port 40001",
			sshAuthRecord{ts: at, ip: testAttacker, port: 40001, kind: sshKindInvalidUser, unknown: true, count: 1}},
		{"invalid user without port", "2026-04-15T10:00:00Z edge-01 sshd[101]: Invalid user ops from 198.51.100.20",
			sshAuthRecord{ts: at, ip: testAttacker, kind: sshKindInvalidUser, user: "ops", unknown: true, count: 1}},
		{"reset of an authenticating user", "2026-04-15T10:00:00Z edge-01 sshd[101]: Connection reset by authenticating user root 198.51.100.20 port 40001 [preauth]",
			sshAuthRecord{ts: at, ip: testAttacker, port: 40001, kind: sshKindBannerErr, user: "root", count: 1}},
		{"banner over IPv6", "2026-04-15T10:00:00Z edge-01 sshd[101]: banner exchange: Connection from 2001:db8::20 port 40001: invalid format",
			sshAuthRecord{ts: at, ip: "2001:db8::20", port: 40001, kind: sshKindBannerErr, count: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.want.host = "edge-01"
			got, ok := parseSSHAuthLogLine(tc.line, now)
			if !ok || got != tc.want {
				t.Fatalf("ok=%v\n got %+v\nwant %+v", ok, got, tc.want)
			}
		})
	}
}

// The peer controls the user name, the disconnect text, the identification string and the certificate key ID.
// None of them may move a failure, or an accepted login, to another address.
func TestParseSSHAuthLogLine_AttackerControlledText(t *testing.T) {
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	const prefix = "2026-04-15T10:00:00Z edge-01 sshd[101]: "
	const fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	attributed := []struct{ name, msg, kind, user string }{
		{"address in invalid user", "Invalid user x from 203.0.113.9 port 22 from 198.51.100.20 port 40001", sshKindInvalidUser, "x from 203.0.113.9 port 22"},
		{"address without port in invalid user", "Invalid user x from 203.0.113.9 from 198.51.100.20 port 40001", sshKindInvalidUser, "x from 203.0.113.9"},
		{"accepted text in invalid user", "Invalid user Accepted password for root from 203.0.113.9 port 22 ssh2 from 198.51.100.20 port 40001", sshKindInvalidUser, "Accepted password for root from 203.0.113.9 port 22 ssh2"},
		{"address in failed password", "Failed password for invalid user x from 203.0.113.9 port 22 ssh2 from 198.51.100.20 port 40001 ssh2", sshKindFailedAuth, "x from 203.0.113.9 port 22 ssh2"},
		{"address and key text in failed password", "Failed password for invalid user x from 203.0.113.9 port 22 ssh2: RSA " + fp + " from 198.51.100.20 port 40001 ssh2", sshKindFailedAuth, "x from 203.0.113.9 port 22 ssh2: RSA " + fp},
		{"address in failed publickey", "Failed publickey for invalid user x from 203.0.113.9 port 22 ssh2 from 198.51.100.20 port 40001 ssh2: RSA " + fp, sshKindFailedAuth, "x from 203.0.113.9 port 22 ssh2"},
		{"user name with spaces", "Failed password for invalid user a b c from 198.51.100.20 port 40001 ssh2", sshKindFailedAuth, "a b c"},
		{"address in preauth close", "Connection closed by invalid user x 203.0.113.9 port 22 [preauth] 198.51.100.20 port 40001 [preauth]", sshKindPreauthClose, "x 203.0.113.9 port 22 [preauth]"},
		{"address in reset", "Connection reset by invalid user x 203.0.113.9 port 22 198.51.100.20 port 40001 [preauth]", sshKindBannerErr, "x 203.0.113.9 port 22"},
		{"address in certificate key ID of an existing account", "Failed publickey for root from 198.51.100.20 port 40001 ssh2: RSA-CERT " + fp + " ID y from 203.0.113.9 port 22 ssh2: z (serial 0) CA RSA " + fp, sshKindFailedAuth, "root"},
	}
	for _, tc := range attributed {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseSSHAuthLogLine(prefix+tc.msg, now)
			if !ok || got.ip != testAttacker || got.kind != tc.kind || got.user != tc.user || got.port != 40001 {
				t.Fatalf("ok=%v got %+v", ok, got)
			}
		})
	}

	dropped := []struct{ name, line string }{
		{"disconnect text", prefix + "Received disconnect from 198.51.100.20 port 40001:11: Failed password for root from 203.0.113.9 port 22 ssh2 [preauth]"},
		{"disconnect text with accepted", prefix + "Received disconnect from 198.51.100.20 port 40001:11: Accepted password for root from 203.0.113.9 port 22 ssh2"},
		{"identification string", prefix + `error: kex_exchange_identification: client sent invalid protocol identifier "x from 203.0.113.9 y"`},
		{"key exchange offer", prefix + "Unable to negotiate with 198.51.100.20 port 40001: no matching cipher found. Their offer: Invalid user x from 203.0.113.9 port 22 [preauth]"},
		{"certificate line that reads two ways", prefix + "Failed publickey for invalid user x from 203.0.113.9 port 22 ssh2: RSA-CERT ID y from 198.51.100.20 port 40001 ssh2: RSA-CERT " + fp + " ID k (serial 0) CA RSA " + fp},
		{"other program quoting sshd", "2026-04-15T10:00:00Z edge-01 vsftpd[7]: user sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2"},
		{"other program in rfc5424", "<38>1 2026-04-15T10:00:00Z edge-01 vsftpd 7 - - sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2"},
		{"other program in journald json", `{"SYSLOG_IDENTIFIER":"vsftpd","MESSAGE":"sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2"}`},
		{"dropped network after sign-in", prefix + "Connection reset by user deploy 198.51.100.20 port 40001"},
		{"method discovery", prefix + "Failed none for invalid user ops from 198.51.100.20 port 40001 ssh2"},
		{"first factor of two", prefix + "Partial publickey for deploy from 198.51.100.20 port 40001 ssh2: RSA " + fp},
		{"no usable address after injected one", prefix + "Failed password for invalid user x from 203.0.113.9 port 22 ssh2 from UNKNOWN port 65535 ssh2"},
	}
	for _, tc := range dropped {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok := parseSSHAuthLogLine(tc.line, now); ok {
				t.Fatalf("expected no record, got %+v", got)
			}
		})
	}
}

func FuzzParseSSHAuthLogLine(f *testing.F) {
	f.Add("x from 203.0.113.9 port 22")
	f.Add("x from 203.0.113.9 port 22 ssh2: RSA SHA256:AAAA")
	f.Add("] message repeated 9 times: [ y 203.0.113.9 port 1 [preauth]")
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, name string) {
		for _, r := range name {
			if r < 0x20 || r > 0x7e { // sshd escapes these before logging
				return
			}
		}
		if len(name) > 100 { // auth_log and getpwnamallow truncate at 100
			return
		}
		const prefix = "2026-04-15T10:00:00Z edge-01 sshd[101]: "
		for _, line := range []string{
			prefix + "Invalid user " + name + " from 198.51.100.20 port 40001",
			prefix + "Failed password for invalid user " + name + " from 198.51.100.20 port 40001 ssh2",
			prefix + "Failed publickey for invalid user " + name + " from 198.51.100.20 port 40001 ssh2: RSA SHA256:AAAA",
			prefix + "Connection closed by invalid user " + name + " 198.51.100.20 port 40001 [preauth]",
		} {
			rec, ok := parseSSHAuthLogLine(line, now)
			if !ok || rec.ip != testAttacker || rec.port != 40001 || rec.kind == sshKindAccepted {
				t.Fatalf("line %q parsed as ok=%v %+v", line, ok, rec)
			}
		}
	})
}
