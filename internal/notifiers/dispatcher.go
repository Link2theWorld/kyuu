package notifiers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/Link2theWorld/kyuu/internal/abuse"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

const defaultHTTPTimeout = 15 * time.Second

// SecretGetter abstracts encrypted credential retrieval and is directly implemented by *security.Vault.
type SecretGetter interface {
	Get(key string) (string, error)
}

var _ SecretGetter = (*security.Vault)(nil)

// ResolveVaultSecret fetches a secret credential by reference key from Vault.
func ResolveVaultSecret(vault SecretGetter, ref string) (string, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return "", errors.New("notifiers: secret_vault_ref is required")
	}
	if vault == nil {
		return "", fmt.Errorf("notifiers: vault required to resolve secret_vault_ref %q", trimmed)
	}
	val, err := vault.Get(trimmed)
	if err != nil {
		return "", fmt.Errorf("notifiers: resolve vault secret %q: %w", trimmed, err)
	}
	if strings.TrimSpace(val) == "" {
		return "", fmt.Errorf("notifiers: vault secret %q is empty", trimmed)
	}
	return strings.TrimSpace(val), nil
}

// ResolveWebhookURL resolves a webhook URL from Vault (never keeping webhook secrets in plaintext config).
func ResolveWebhookURL(endpoint, secretRef string, vault SecretGetter) (string, error) {
	ep := strings.TrimSpace(endpoint)
	ref := strings.TrimSpace(secretRef)
	if ref != "" {
		secret, err := ResolveVaultSecret(vault, ref)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(secret, "http://") || strings.HasPrefix(secret, "https://") {
			return secret, nil
		}
		if ep == "" {
			return "", fmt.Errorf("notifiers: vault secret %q is not an HTTP(S) URL and endpoint is empty", ref)
		}
		return strings.TrimRight(ep, "/") + "/" + strings.TrimLeft(secret, "/"), nil
	}
	if ep != "" {
		return ep, nil
	}
	return "", errors.New("notifiers: missing secret_vault_ref for webhook URL")
}

// httpClientOrDefault returns a client that follows no redirect: whoever gets the messages must not choose whom KYUU calls
// next, such as its own console, which takes the request for one of the owner.
func httpClientOrDefault(c *http.Client) *http.Client {
	stays := &http.Client{Timeout: defaultHTTPTimeout}
	if c != nil {
		*stays = *c
	}
	stays.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return stays
}

func postJSON(ctx context.Context, client *http.Client, channel, targetURL string, headers map[string]string, payload any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return fmt.Errorf("notifiers(%s): encode json: %w", channel, err)
	}
	body := bytes.TrimRight(buf.Bytes(), "\n")
	hdrs := make(map[string]string, len(headers)+1)
	hdrs["Content-Type"] = "application/json"
	for k, v := range headers {
		hdrs[k] = v
	}
	return postRaw(ctx, client, channel, targetURL, hdrs, body)
}

// statusError is an answer that does not say that the message was taken.
type statusError struct {
	channel, body string
	code          int
}

func (e *statusError) Error() string {
	return fmt.Sprintf("notifiers(%s): upstream status %d: %s", e.channel, e.code, e.body)
}

// unlessTaken drops the error of an address that only says where its answer is: a script that has taken the message, such as
// one of Google, does that. Nobody needs the answer.
func unlessTaken(err error) error {
	var other *statusError
	if errors.As(err, &other) && (other.code == http.StatusFound || other.code == http.StatusSeeOther) {
		return nil
	}
	return err
}

func postRaw(ctx context.Context, client *http.Client, channel, targetURL string, headers map[string]string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("notifiers(%s): build request: %w", channel, err)
	}
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	var sent atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(w httptrace.WroteRequestInfo) {
		sent.Store(w.Err == nil)
	}}))
	resp, err := httpClientOrDefault(client).Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) && uerr.Err != nil {
			err = fmt.Errorf("notifiers(%s): send request: %w", channel, uerr.Err)
			if sent.Load() { // and nobody answered
				err = fmt.Errorf("%w (%w)", err, abuse.ErrUnsure)
			}
			return err
		}
		return fmt.Errorf("notifiers(%s): send request failed", channel)
	}
	defer resp.Body.Close()
	respSnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &statusError{channel, core.SanitizeUntrustedText(strings.TrimSpace(string(respSnippet)), 160), resp.StatusCode}
	}
	return nil
}

func sanitizeMailHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func buildRFC5322Message(from string, to []string, subject, body string) []byte {
	cleanFrom := sanitizeMailHeader(from)
	cleanTo := make([]string, 0, len(to))
	for _, rcpt := range to {
		if c := sanitizeMailHeader(rcpt); c != "" {
			cleanTo = append(cleanTo, c)
		}
	}
	// Plain ASCII stays as it is. A long header goes over several lines.
	cleanSubj := strings.ReplaceAll(mime.BEncoding.Encode("UTF-8", sanitizeMailHeader(subject)), "?= =?", "?=\r\n =?")
	normalizedBody := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	if !strings.HasSuffix(normalizedBody, "\r\n") {
		normalizedBody += "\r\n"
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "From: %s\r\n", cleanFrom)
	fmt.Fprintf(&buf, "To: %s\r\n", strings.Join(cleanTo, ", "))
	fmt.Fprintf(&buf, "Subject: %s\r\n", cleanSubj)
	buf.WriteString("MIME-Version: 1.0\r\n")
	buf.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	if strings.ContainsFunc(normalizedBody, func(r rune) bool { return r > unicode.MaxASCII }) {
		buf.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		for enc := base64.StdEncoding.EncodeToString([]byte(normalizedBody)); enc != ""; {
			line := enc[:min(len(enc), 76)]
			enc = enc[len(line):]
			buf.WriteString(line + "\r\n")
		}
		return buf.Bytes()
	}
	buf.WriteString("\r\n" + normalizedBody)
	return buf.Bytes()
}

func splitRecipients(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// SupportedChannelTypes lists every notifier channel type accepted by BuildChannelNotifier:
// the 5 P0 channels plus the v0.2 webhook, Microsoft Teams, and PagerDuty (intrusion-only) channels.
var SupportedChannelTypes = []string{"telegram", "ntfy", "email", "discord", "slack", "webhook", "teams", "pagerduty"}

// BuildChannelNotifier constructs one of the 8 Notifier plugins from a NotifierChannelConfig.
func BuildChannelNotifier(ch core.NotifierChannelConfig, globalMinimal bool, vault SecretGetter, client *http.Client) (core.Notifier, error) {
	switch strings.ToLower(strings.TrimSpace(ch.Type)) {
	case "webhook":
		return NewWebhookNotifier(ch, globalMinimal, vault, client), nil
	case "teams", "msteams", "microsoft_teams":
		return NewTeamsNotifier(ch, globalMinimal, vault, client), nil
	case "pagerduty":
		return NewPagerDutyNotifier(ch, globalMinimal, vault, client), nil
	case "telegram":
		return NewTelegramNotifier(ch, globalMinimal, vault, client), nil
	case "ntfy":
		return NewNtfyNotifier(ch, globalMinimal, vault, client), nil
	case "email":
		return NewEmailNotifier(ch, globalMinimal, vault, client), nil
	case "discord":
		return NewDiscordNotifier(ch, globalMinimal, vault, client)
	case "slack":
		return NewSlackNotifier(ch, globalMinimal, vault, client), nil
	default:
		return nil, fmt.Errorf("notifiers: unsupported channel type %q", ch.Type)
	}
}

// Narrow returns what a channel with only says about ev, and false when that is nothing.
func Narrow(only *core.NotifyOnly, ev core.NotificationEvent) (core.NotificationEvent, bool) {
	if only == nil {
		return ev, true
	}
	wanted := func(f core.Finding) bool {
		return only.Urgent && f.Severity.Urgent() || only.Intrusions && f.Severity == core.RiskIntrusion
	}
	switch EffectiveKind(ev) {
	case core.NotifyIntrusionAlert:
		return ev, only.Intrusions
	case core.NotifyEnforcement:
		return ev, only.Approvals && ev.Enforcement != nil && ev.Enforcement.Event == core.NoticePending
	case core.NotifyLiveFinding:
		return ev, ev.Finding != nil && wanted(*ev.Finding)
	case core.NotifyAuditSummary:
		if ev.Report == nil {
			return ev, false
		}
		// Each audit names all intrusions again, which had a message of their own.
		report := *ev.Report
		other := func(f core.Finding) bool { return !wanted(f) }
		report.PushFindings = slices.DeleteFunc(slices.Clone(report.PushFindings), other)
		ev.Rest = slices.DeleteFunc(slices.Clone(ev.Rest), other)
		report.Findings, report.ActiveIntrusions, report.RemainingCount = report.PushFindings, nil, len(ev.Rest)
		ev.Report = &report
		return ev, len(report.PushFindings) > 0
	case core.NotifyDigest: // which has a switch of its own
		return ev, true
	default:
		return ev, false
	}
}

// configured is a channel that says everything in one language, and only what it is for.
type configured struct {
	core.Notifier
	language string
	only     *core.NotifyOnly
}

// Narrow is for core.Says.
func (n configured) Narrow(ev core.NotificationEvent) (core.NotificationEvent, bool) {
	ev, wanted := Narrow(n.only, ev)
	if !wanted {
		return ev, false
	}
	return core.Says(n.Notifier, ev)
}

func (n configured) Notify(ctx context.Context, ev core.NotificationEvent) error {
	ev, wanted := n.Narrow(ev)
	if !wanted {
		return nil
	}
	ev.Language = n.language
	return n.Notifier.Notify(ctx, ev)
}

func buildConfigured(ch core.NotifierChannelConfig, cfg core.NotifiersConfig, vault SecretGetter, client *http.Client) (core.Notifier, error) {
	n, err := BuildChannelNotifier(ch, cfg.MinimalDetail, vault, client)
	if err != nil {
		return nil, err
	}
	return configured{n, cfg.Language, ch.Only}, nil
}

// RegisterConfigured instantiates and registers all enabled notification channels into reg.
func RegisterConfigured(reg *core.Registry, cfg core.NotifiersConfig, vault SecretGetter, client *http.Client) error {
	if reg == nil {
		return errors.New("notifiers: nil registry")
	}
	for _, ch := range cfg.Channels {
		if !ch.Enabled {
			continue
		}
		n, err := buildConfigured(ch, cfg, vault, client)
		if err != nil {
			return err
		}
		if err := reg.RegisterNotifier(n); err != nil {
			return err
		}
	}
	return nil
}

// Dispatcher fans out NotificationEvents across multiple core.Notifier plugins.
type Dispatcher struct {
	MinimalDetail bool
	Notifiers     []core.Notifier
}

// NewDispatcher builds a Dispatcher from NotifiersConfig and encrypted Vault credentials.
func NewDispatcher(cfg core.NotifiersConfig, vault SecretGetter, client *http.Client) (*Dispatcher, error) {
	d := &Dispatcher{MinimalDetail: cfg.MinimalDetail}
	for _, ch := range cfg.Channels {
		if !ch.Enabled {
			continue
		}
		n, err := buildConfigured(ch, cfg, vault, client)
		if err != nil {
			return nil, err
		}
		d.Notifiers = append(d.Notifiers, n)
	}
	return d, nil
}

// Dispatch delivers event to every configured Notifier, enforcing global MinimalDetail when enabled.
func (d *Dispatcher) Dispatch(ctx context.Context, ev core.NotificationEvent) error {
	_, err := d.Deliver(ctx, ev)
	return err
}

// deliverWithin limits how long one that does not answer holds up whoever tells them. A mail server may look through a letter
// before it says that it has it: abuse.Mailer gives it 90 seconds, and 10 for the connection.
var deliverWithin = 100 * time.Second

// Deliver is Dispatch, and returns what got through, one event for each Notifier that said something. An error is about
// the others. None waits for another one.
func (d *Dispatcher) Deliver(ctx context.Context, ev core.NotificationEvent) (sent []core.NotificationEvent, _ error) {
	if d == nil {
		return nil, nil
	}
	if d.MinimalDetail {
		ev.MinimalDetail = true
	}
	ctx, cancel := context.WithTimeout(ctx, deliverWithin)
	defer cancel()
	said, errs := make([]*core.NotificationEvent, len(d.Notifiers)), make([]error, len(d.Notifiers))
	var wg sync.WaitGroup
	for i, n := range d.Notifiers {
		some, wanted := core.Says(n, ev)
		if !wanted {
			continue
		}
		wg.Go(func() {
			if err := n.Notify(ctx, ev); err != nil {
				errs[i] = fmt.Errorf("%s: %w", n.ID(), err)
				return
			}
			said[i] = &some
		})
	}
	wg.Wait()
	for _, some := range said {
		if some != nil {
			sent = append(sent, *some)
		}
	}
	return sent, errors.Join(errs...)
}
