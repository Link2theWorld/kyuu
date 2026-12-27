package abuse

import (
	"context"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
)

const srvLookupWait = 5 * time.Second

// Provider is how KYUU reaches the mail server of an e-mail address.
type Provider struct {
	SMTP           string `json:"smtp,omitempty"`
	AppPasswordURL string `json:"app_password_url,omitempty"`
	// Unsupported is true when the provider no longer accepts a password over SMTP (Outlook/Hotmail).
	Unsupported bool `json:"unsupported,omitempty"`
	// Elsewhere is true when only the DNS names SMTP and it lies outside the domain of the address: a person has to say
	// that it is right before a password goes there (RFC 6186, section 6).
	Elsewhere bool `json:"-"`
}

// knownProviders holds the usual mail providers and links to app password pages we are sure about.
var knownProviders = map[string]Provider{
	"gmail.com":      {SMTP: "smtp.gmail.com:587", AppPasswordURL: "https://myaccount.google.com/apppasswords"},
	"googlemail.com": {SMTP: "smtp.gmail.com:587", AppPasswordURL: "https://myaccount.google.com/apppasswords"},
	"qq.com":         {SMTP: "smtp.qq.com:465"},
	"foxmail.com":    {SMTP: "smtp.qq.com:465"},
	"163.com":        {SMTP: "smtp.163.com:465"},
	"126.com":        {SMTP: "smtp.126.com:465"},
	"yeah.net":       {SMTP: "smtp.yeah.net:465"},
	"sina.com":       {SMTP: "smtp.sina.com:465"},
	"sina.cn":        {SMTP: "smtp.sina.cn:465"},
	"icloud.com":     {SMTP: "smtp.mail.me.com:587", AppPasswordURL: "https://account.apple.com"},
	"me.com":         {SMTP: "smtp.mail.me.com:587", AppPasswordURL: "https://account.apple.com"},
	"mac.com":        {SMTP: "smtp.mail.me.com:587", AppPasswordURL: "https://account.apple.com"},
	"yahoo.com":      {SMTP: "smtp.mail.yahoo.com:465", AppPasswordURL: "https://login.yahoo.com/myaccount/security"},
	"ymail.com":      {SMTP: "smtp.mail.yahoo.com:465", AppPasswordURL: "https://login.yahoo.com/myaccount/security"},
	"yahoo.co.uk":    {SMTP: "smtp.mail.yahoo.com:465", AppPasswordURL: "https://login.yahoo.com/myaccount/security"},
	"yahoo.co.jp":    {SMTP: "smtp.mail.yahoo.co.jp:465"},
	"fastmail.com":   {SMTP: "smtp.fastmail.com:465", AppPasswordURL: "https://app.fastmail.com/settings/security/apps"},
	"fastmail.fm":    {SMTP: "smtp.fastmail.com:465", AppPasswordURL: "https://app.fastmail.com/settings/security/apps"},
	"zoho.com":       {SMTP: "smtp.zoho.com:465", AppPasswordURL: "https://accounts.zoho.com/home#security/security_pwd"},
	"zohomail.com":   {SMTP: "smtp.zoho.com:465", AppPasswordURL: "https://accounts.zoho.com/home#security/security_pwd"},
	"zoho.eu":        {SMTP: "smtp.zoho.eu:465", AppPasswordURL: "https://accounts.zoho.eu/home#security/security_pwd"},
	"zoho.in":        {SMTP: "smtp.zoho.in:465", AppPasswordURL: "https://accounts.zoho.in/home#security/security_pwd"},
	"zoho.com.cn":    {SMTP: "smtp.zoho.com.cn:465"},
	"naver.com":      {SMTP: "smtp.naver.com:587"},
	"daum.net":       {SMTP: "smtp.daum.net:465"},
	"hanmail.net":    {SMTP: "smtp.daum.net:465"},
}

// KnownProviders returns a copy of the built-in mail provider settings, keyed by e-mail domain.
func KnownProviders() map[string]Provider {
	out := make(map[string]Provider, len(knownProviders))
	for k, v := range knownProviders {
		out[k] = v
	}
	return out
}

// KnownProvider returns the settings for usual providers without touching DNS.
func KnownProvider(address string) (Provider, bool) {
	address = strings.TrimSpace(address)
	if !core.ValidMailbox(address) {
		return Provider{}, false
	}
	_, domain, _ := strings.Cut(strings.ToLower(address), "@")
	if isUnsupportedProvider(domain) {
		return Provider{Unsupported: true}, true
	}
	p, ok := knownProviders[domain]
	return p, ok
}

func isUnsupportedProvider(domain string) bool {
	return domain == "msn.com" ||
		strings.HasPrefix(domain, "outlook.") ||
		strings.HasPrefix(domain, "hotmail.") ||
		strings.HasPrefix(domain, "live.")
}

// LookupSRV matches net.Resolver.LookupSRV so tests can supply a fake.
type LookupSRV func(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)

// LookupProvider resolves the SMTP server for address from known providers, or via DNS SRV records
// _submissions._tcp and _submission._tcp (RFC 6186 / RFC 8314).
func LookupProvider(ctx context.Context, address string, srv LookupSRV) Provider {
	address = strings.TrimSpace(address)
	if !core.ValidMailbox(address) {
		return Provider{}
	}
	if p, ok := KnownProvider(address); ok {
		return p
	}
	_, domain, _ := strings.Cut(strings.ToLower(address), "@")
	if srv == nil {
		srv = net.DefaultResolver.LookupSRV
	}
	lookupCtx, cancel := context.WithTimeout(ctx, srvLookupWait)
	defer cancel()
	for _, service := range []string{"submissions", "submission"} {
		_, records, err := srv(lookupCtx, service, "tcp", domain)
		if err != nil {
			continue
		}
		for _, rec := range records {
			target := strings.TrimSuffix(strings.TrimSpace(rec.Target), ".")
			if target == "" || rec.Port == 0 || !strings.Contains(target, ".") || !validSMTPTarget(target) {
				continue
			}
			host := strings.ToLower(target)
			return Provider{SMTP: net.JoinHostPort(host, strconv.Itoa(int(rec.Port))), Elsewhere: host != domain && !strings.HasSuffix(host, "."+domain)}
		}
	}
	return Provider{}
}

func validSMTPTarget(host string) bool {
	if len(host) > 253 || strings.EqualFold(host, "localhost") {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.ContainsFunc(label, func(r rune) bool {
				return r != '-' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
			}) {
			return false
		}
	}
	return true
}
