package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Link2theWorld/kyuu/internal/abuse"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const abuseVaultEntry = "mail_password"

func mailBad(why string) error {
	return &dashboard.CodedError{Code: dashboard.CodeMailBad, Err: errors.New("app: " + why)}
}

func defaultAbuseHelo() string {
	host, err := os.Hostname()
	if err != nil || !strings.Contains(host, ".") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".lan") { // no name on the internet
		return ""
	}
	return host
}

// readAbuseMail turns what the page sent into settings. The mail server is empty when KYUU knows none for the address, or
// only one that the person has to look at first; the provider then names it.
func readAbuseMail(ctx context.Context, req dashboard.AbuseMailRequest, saved core.AbuseConfig, srv abuse.LookupSRV) (core.AbuseConfig, abuse.Provider, error) {
	next := core.AbuseConfig{
		Name: strings.TrimSpace(req.Name), From: strings.TrimSpace(req.From), Method: req.Method, Daily: saved.Daily, MaxLetters: saved.MaxLetters,
	}
	next.Method = next.EffectiveMethod()
	var provider abuse.Provider
	if next.Name == "" || !core.ValidMailbox(next.From) {
		return next, provider, mailBad("a name and an e-mail address are needed")
	}
	if next.Method == core.AbuseByDirect {
		next.Helo = cmp.Or(strings.TrimSpace(req.Helo), defaultAbuseHelo())
		next.DKIMSelector = cmp.Or(strings.TrimSpace(req.DKIMSelector), abuseSelector)
		next.DKIMKeyVaultRef = cmp.Or(saved.DKIMKeyVaultRef, abuseKeyName)
		if next.Helo == "" {
			return next, provider, mailBad("the host name of this computer is needed")
		}
	} else {
		next.SMTP, next.User = strings.TrimSpace(req.SMTP), strings.TrimSpace(req.User)
		next.PasswordVaultRef = cmp.Or(saved.PasswordVaultRef, abuseVaultEntry)
		provider, _ = abuse.KnownProvider(next.From)
		if provider.Unsupported {
			return next, provider, &dashboard.CodedError{Code: dashboard.CodeMailUnsupported, Err: errors.New("app: Outlook and Hotmail take no password for sending any more")}
		}
		if next.SMTP == "" {
			provider = abuse.LookupProvider(ctx, next.From, srv)
			if !provider.Elsewhere {
				next.SMTP = provider.SMTP
			}
		}
	}
	if err := next.Validate(); err != nil {
		return next, provider, &dashboard.CodedError{Code: dashboard.CodeMailBad, Err: err}
	}
	return next, provider, nil
}

// signsInAs is whom a password belongs to: it must not go to another server.
func signsInAs(c core.AbuseConfig) [2]string { return [2]string{c.SMTP, cmp.Or(c.User, c.From)} }

// mailSecret returns the password that was typed, or the one in the vault when it is for the same mailbox.
func mailSecret(key *vaultKey, cfg *core.Config, req dashboard.AbuseMailRequest, next core.AbuseConfig) (string, error) {
	if req.Password != "" {
		return req.Password, nil
	}
	if cfg.Abuse.PasswordVaultRef == "" || signsInAs(next) != signsInAs(cfg.Abuse) {
		return "", mailBad("the password is needed")
	}
	vault, err := key.open(cfg, req.Passphrase, false)
	if err != nil {
		return "", err
	}
	password := ""
	if vault != nil {
		password, _ = vault.Get(cfg.Abuse.PasswordVaultRef)
	}
	if password == "" {
		return "", mailBad("the password is needed")
	}
	return password, nil
}

// mailKey returns the key that signs letters, and makes one if the vault has none.
func mailKey(key *vaultKey, cfg *core.Config, passphrase, ref string) (string, error) {
	vault, err := key.open(cfg, passphrase, true)
	if err != nil {
		return "", err
	}
	if pem, err := vault.Get(ref); err == nil && pem != "" {
		return pem, nil
	} else if err != nil && !errors.Is(err, security.ErrSecretNotFound) {
		return "", err
	}
	pem, err := abuse.NewKey()
	if err != nil {
		return "", err
	}
	return pem, vault.Set(ref, pem)
}

// testAbuseMail signs in to the mail server, or looks whether this computer can send by itself. It sends nothing.
func testAbuseMail(ctx context.Context, key *vaultKey, cfg *core.Config, req dashboard.AbuseMailRequest, opts AbuseOptions) (dashboard.AbuseMailTestResult, error) {
	next, provider, err := readAbuseMail(ctx, req, cfg.Abuse, opts.LookupSRV)
	res := dashboard.AbuseMailTestResult{SMTP: cmp.Or(next.SMTP, provider.SMTP), AppPasswordURL: provider.AppPasswordURL, Unsupported: provider.Unsupported}
	if err != nil {
		return res, err
	}
	m := &abuse.Mailer{From: mail.Address{Name: next.Name, Address: next.From}}
	if next.Method == core.AbuseByDirect {
		pem, err := mailKey(key, cfg, req.Passphrase, next.DKIMKeyVaultRef)
		if err != nil {
			return res, err
		}
		sign, err := abuse.ParseKey(pem)
		if err != nil {
			return res, err
		}
		_, domain, _ := strings.Cut(next.From, "@")
		m.Helo, m.Sign = next.Helo, &abuse.Signer{Domain: domain, Selector: next.DKIMSelector, Key: sign}
	} else {
		if next.SMTP == "" {
			res.NeedSMTP = true
			return res, nil
		}
		if m.Password, err = mailSecret(key, cfg, req, next); err != nil {
			return res, err
		}
		m.Server, m.User = next.SMTP, next.User
	}
	if opts.Mailer != nil {
		opts.Mailer(m)
	}
	checks := m.Check(ctx)
	res.Ready = abuse.Ready(checks)
	res.Port25Blocked = slices.ContainsFunc(checks, func(c abuse.Check) bool { return c.Part == abuse.PartPort25 && !c.OK })
	for _, c := range checks {
		out := dashboard.AbuseMailCheck{Part: c.Part, OK: c.OK, Detail: core.SanitizeUntrustedText(c.Detail, 240)}
		if c.Record[0] != "" {
			out.Record = [2]string{core.SanitizeUntrustedText(c.Record[0], 255), core.SanitizeUntrustedText(c.Record[1], 1024)}
		}
		res.Checks = append(res.Checks, out)
	}
	return res, nil
}

const testLetterTimeout = 90 * time.Second

// sendTestAbuseLetter sends one fixed letter to next.From only, and stores neither the settings nor the password.
func sendTestAbuseLetter(ctx context.Context, key *vaultKey, cfg *core.Config, req dashboard.AbuseMailRequest, opts AbuseOptions) error {
	next, _, err := readAbuseMail(ctx, req, cfg.Abuse, opts.LookupSRV)
	if err != nil {
		return err
	}
	m := &abuse.Mailer{From: mail.Address{Name: next.Name, Address: next.From}}
	if next.Method == core.AbuseByDirect {
		pem, err := mailKey(key, cfg, req.Passphrase, next.DKIMKeyVaultRef)
		if err != nil {
			return err
		}
		sign, err := abuse.ParseKey(pem)
		if err != nil {
			return err
		}
		_, domain, _ := strings.Cut(next.From, "@")
		m.Helo, m.Sign = next.Helo, &abuse.Signer{Domain: domain, Selector: next.DKIMSelector, Key: sign}
	} else {
		if next.SMTP == "" {
			return &dashboard.CodedError{Code: dashboard.CodeNeedSMTP, Err: errors.New("app: the mail server is needed")}
		}
		if m.Password, err = mailSecret(key, cfg, req, next); err != nil {
			return err
		}
		m.Server, m.User = next.SMTP, next.User
	}
	if opts.Mailer != nil {
		opts.Mailer(m)
	}

	subject, text := testLetterWords(req.Lang, cfg.Dashboard.Locale)
	sendCtx, cancel := context.WithTimeout(ctx, testLetterTimeout)
	defer cancel()
	_, err = m.Send(sendCtx, abuse.Mail{To: []string{next.From}, Subject: subject, Text: text})
	return err
}

func testLetterWords(lang, fallback string) (string, string) {
	if strings.TrimSpace(lang) == "" {
		lang = fallback
	}
	base, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(lang)), "-")
	switch base {
	case "zh":
		return "KYUU 测试信", "这封信来自 KYUU。\n举报信也会这样寄出。\n"
	case "ko":
		return "KYUU 테스트 메일", "KYUU에서 온 테스트 메일입니다.\n신고 메일도 같은 방식으로 나갑니다.\n"
	case "ja":
		return "KYUU テストメール", "KYUUからのテストメールです。\n通報メールもこの方法で送られます。\n"
	default:
		return "KYUU test letter", "This letter is from KYUU.\nAbuse reports will be sent this way.\n"
	}
}

// saveAbuseMail writes the abuse section of kyuu.yaml, and the password or the key into the vault.
func saveAbuseMail(ctx context.Context, key *vaultKey, cfg *core.Config, req dashboard.AbuseMailRequest, opts AbuseOptions) error {
	next, _, err := readAbuseMail(ctx, req, cfg.Abuse, opts.LookupSRV)
	if err != nil {
		return err
	}
	if next.Method == core.AbuseByDirect {
		if _, err := mailKey(key, cfg, req.Passphrase, next.DKIMKeyVaultRef); err != nil {
			return err
		}
	} else {
		if next.SMTP == "" {
			return &dashboard.CodedError{Code: dashboard.CodeNeedSMTP, Err: errors.New("app: the mail server is needed")}
		}
		password, err := mailSecret(key, cfg, req, next)
		if err != nil {
			return err
		}
		if req.Password != "" {
			vault, err := key.open(cfg, req.Passphrase, true)
			if err != nil {
				return err
			}
			if err := vault.Set(next.PasswordVaultRef, password); err != nil {
				return err
			}
		}
	}

	file := key.g.configFile()
	disk, err := core.LoadConfig(file)
	if errors.Is(err, os.ErrNotExist) {
		fresh := core.DefaultConfig()
		fresh.Storage = cfg.Storage
		disk, err = &fresh, nil
	}
	if err != nil {
		return err
	}
	disk.Abuse = next
	if err := core.SaveConfig(file, disk); err != nil {
		return fmt.Errorf("app: %s was not changed: %w", file, err)
	}
	return nil
}
