package core

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"slices"
	"strings"
	"time"
)

// AbuseStatus says how far an abuse report has got.
type AbuseStatus string

const (
	AbuseReady   AbuseStatus = "ready"   // waits for a person to send it
	AbuseSending AbuseStatus = "sending" // on its way. If it stays so, nobody knows whether it arrived
	AbuseSent    AbuseStatus = "sent"    // a mail server took it
	AbuseRefused AbuseStatus = "refused" // the mail server of the network did not
	AbuseByHand  AbuseStatus = "by_hand" // a person reported it in another way
)

// Reported says that the network was told, or may have been.
func (s AbuseStatus) Reported() bool { return s == AbuseSent || s == AbuseSending || s == AbuseByHand }

// What an attacker did, as far as the logs show.
const (
	AttackSSHLogin  = "ssh_login"  // guessed logins of SSH
	AttackSiteLogin = "site_login" // guessed logins of a website
	AttackSecrets   = "secrets"    // looked for files with passwords and keys
	AttackExploit   = "exploit"    // sent requests that use known weaknesses
	AttackScan      = "scan"       // looked for programs with known weaknesses
	AttackTool      = "tool"       // a program that looks for ways into a server
)

// AbuseSource is an address that a report is about.
type AbuseSource struct {
	Address string    `json:"address"` // of IPv6 the /64 network
	Attacks []string  `json:"attacks"`
	Count   int       `json:"count"` // of lines in the logs
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	// Reported is when a report about it last went out. It has come back since.
	Reported time.Time `json:"reported,omitzero"`
}

// AbuseReport is a letter to the network that some attackers came from. The letter is a file, so that a person can change it
// before it leaves.
type AbuseReport struct {
	ID        int64         `json:"id"`
	Status    AbuseStatus   `json:"status"`
	Network   string        `json:"network"`
	To        []string      `json:"to,omitempty"`
	Form      string        `json:"form,omitempty"` // where the network takes reports instead of by mail
	Sources   []AbuseSource `json:"sources"`
	Letter    string        `json:"letter"`   // path of the letter
	Evidence  string        `json:"evidence"` // path of the log lines
	CreatedAt time.Time     `json:"created_at"`
	SentAt    time.Time     `json:"sent_at,omitzero"`
	Answer    string        `json:"answer,omitempty"` // of the mail server, or why the letter did not leave
}

// How the letters leave.
const (
	AbuseBySMTP   = "smtp"   // through the mail provider of the user
	AbuseByDirect = "direct" // from this server to that of the network, on port 25
)

const (
	defaultAbuseLetters = 20
	maxAbuseLetters     = 200
)

// AbuseConfig says who reports attackers and how the letters leave. There is no setting that sends them without a person.
type AbuseConfig struct {
	Name       string `json:"name,omitempty" yaml:"name,omitempty"` // who signs
	From       string `json:"from,omitempty" yaml:"from,omitempty"` // where the answers go
	Method     string `json:"method,omitempty" yaml:"method,omitempty"`
	Daily      bool   `json:"daily,omitempty" yaml:"daily,omitempty"` // kyuu serve prepares the letters once a day
	MaxLetters int    `json:"max_letters,omitempty" yaml:"max_letters,omitempty"`

	// Of smtp.
	SMTP             string `json:"smtp,omitempty" yaml:"smtp,omitempty"` // host:port
	User             string `json:"user,omitempty" yaml:"user,omitempty"` // From if empty
	PasswordVaultRef string `json:"password_vault_ref,omitempty" yaml:"password_vault_ref,omitempty"`

	// Of direct.
	Helo            string `json:"helo,omitempty" yaml:"helo,omitempty"` // the name of this server
	DKIMSelector    string `json:"dkim_selector,omitempty" yaml:"dkim_selector,omitempty"`
	DKIMKeyVaultRef string `json:"dkim_key_vault_ref,omitempty" yaml:"dkim_key_vault_ref,omitempty"`
}

// EffectiveMethod returns how the letters leave.
func (a AbuseConfig) EffectiveMethod() string {
	return cmp.Or(strings.ToLower(strings.TrimSpace(a.Method)), AbuseBySMTP)
}

// EffectiveMaxLetters returns how many letters are prepared at once.
func (a AbuseConfig) EffectiveMaxLetters() int {
	return min(cmp.Or(a.MaxLetters, defaultAbuseLetters), maxAbuseLetters)
}

// Missing names the settings without which no letter can leave.
func (a AbuseConfig) Missing() []string {
	var missing []string
	need := func(name, value string) {
		if strings.TrimSpace(value) == "" {
			missing = append(missing, "abuse."+name)
		}
	}
	need("name", a.Name)
	need("from", a.From)
	if a.EffectiveMethod() == AbuseByDirect {
		need("helo", a.Helo)
	} else {
		need("smtp", a.SMTP)
		need("password_vault_ref", a.PasswordVaultRef)
	}
	return missing
}

// Validate checks the settings that are there.
func (a AbuseConfig) Validate() error {
	if m := a.EffectiveMethod(); m != AbuseBySMTP && m != AbuseByDirect {
		return fmt.Errorf("core: abuse.method must be %s or %s, got %q", AbuseBySMTP, AbuseByDirect, a.Method)
	}
	if a.MaxLetters < 0 || a.MaxLetters > maxAbuseLetters {
		return fmt.Errorf("core: abuse.max_letters must be between 1 and %d, got %d", maxAbuseLetters, a.MaxLetters)
	}
	if a.From != "" && !ValidMailbox(a.From) {
		return fmt.Errorf("core: abuse.from must be an e-mail address, got %q", a.From)
	}
	if a.SMTP != "" {
		if host, port, err := net.SplitHostPort(a.SMTP); err != nil || host == "" || port == "" {
			return fmt.Errorf("core: abuse.smtp must be host:port, got %q", a.SMTP)
		}
	}
	for _, name := range []string{a.Helo, a.DKIMSelector} {
		if name != "" && !validHostname(name) {
			return fmt.Errorf("core: abuse: %q is not a host name", name)
		}
	}
	if strings.ContainsFunc(a.Name, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return errors.New("core: abuse.name must be one line")
	}
	if slices.ContainsFunc([]string{a.PasswordVaultRef, a.DKIMKeyVaultRef}, looksLikeInlineSecret) {
		return errors.New("core: abuse.password_vault_ref and abuse.dkim_key_vault_ref must be vault key names, not secrets")
	}
	return nil
}

// ValidMailbox reports whether s is a plain e-mail address in ASCII, without a name.
func ValidMailbox(s string) bool {
	if len(s) > 254 || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r >= 0x7f || strings.ContainsRune(`<>()[],;:\"`, r) }) {
		return false
	}
	parsed, err := mail.ParseAddress(s)
	_, domain, _ := strings.Cut(s, "@")
	return err == nil && parsed.Address == s && strings.Contains(domain, ".") && validHostname(domain)
}

func validHostname(s string) bool {
	if len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.ContainsFunc(label, func(r rune) bool {
				return r != '-' && r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
			}) {
			return false
		}
	}
	return true
}
