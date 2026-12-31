package app

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/abuse"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/notifiers"
	"github.com/Link2theWorld/kyuu/internal/upkeep"
)

const (
	ownChannelID   = "console" // in kyuu.yaml
	ownChannelRef  = "notifier_console"
	tryChannelFor  = 45 * time.Second
	sameIntrusion  = time.Hour // one message about an address on a server
	forgetToldFrom = 1000
)

var (
	ntfyTopic     = regexp.MustCompile(`^[-_A-Za-z0-9]{1,64}$`)
	telegramToken = regexp.MustCompile(`^[0-9]{5,20}:[-_A-Za-z0-9]{20,100}$`)
	telegramChat  = regexp.MustCompile(`^(-?[0-9]{3,20}|@[A-Za-z0-9_]{3,64})$`)
)

// ownChannel is the notification channel that the owner sets on the page, and that can change while serve runs. Those that
// kyuu init or a person wrote to kyuu.yaml are not its business.
type ownChannel struct {
	now    func() time.Time
	client *http.Client

	mu     sync.Mutex
	kind   string
	only   core.NotifyOnly
	to     core.Notifier // nil without a channel
	sent   time.Time
	failed bool
	told   map[string]time.Time // intrusions

	chosen   bool                       // on the page, since serve began
	saved    core.NotifierChannelConfig // as in kyuu.yaml
	language string                     // of its messages
}

type oneSecret string

func (s oneSecret) Get(string) (string, error) { return string(s), nil }

func isOwnChannel(ch core.NotifierChannelConfig) bool { return ch.ID == ownChannelID }

// withoutOwnChannel returns cfg with only the channels that stay the same while serve runs.
func withoutOwnChannel(cfg *core.Config) *core.Config {
	out := *cfg
	out.Notifiers.Channels = slices.DeleteFunc(slices.Clone(cfg.Notifiers.Channels), isOwnChannel)
	return &out
}

// newOwnChannel starts with what kyuu.yaml has.
func newOwnChannel(g GlobalOptions, cfg *core.Config, vault notifiers.SecretGetter) *ownChannel {
	c := &ownChannel{now: g.nowUTC, client: g.HTTPClient, told: make(map[string]time.Time)}
	if i := slices.IndexFunc(cfg.Notifiers.Channels, isOwnChannel); i >= 0 && cfg.Notifiers.Channels[i].Enabled {
		ch := cfg.Notifiers.Channels[i]
		if secret, err := notifiers.ResolveVaultSecret(vault, ch.SecretVaultRef); err == nil {
			_ = c.set(ch, secret, cfg.Notifiers)
		}
	}
	c.chosen = false
	return c
}

// keep writes what the page chose into cfg, with which serve can begin again. A channel from before would get messages that
// the owner ended or sent elsewhere.
func (c *ownChannel) keep(cfg *core.Config) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.chosen {
		return // cfg may also have one whose secret is missing
	}
	cfg.Notifiers.Channels = slices.DeleteFunc(slices.Clone(cfg.Notifiers.Channels), isOwnChannel)
	if c.to != nil {
		cfg.Notifiers.Channels, cfg.Notifiers.Language = append(cfg.Notifiers.Channels, c.saved), c.language
	}
}

func (c *ownChannel) build(ch core.NotifierChannelConfig, secret string, all core.NotifiersConfig) (core.Notifier, error) {
	d, err := notifiers.NewDispatcher(core.NotifiersConfig{MinimalDetail: all.MinimalDetail, Language: all.Language, Channels: []core.NotifierChannelConfig{ch}}, oneSecret(secret), c.client)
	if err != nil {
		return nil, err
	}
	return d.Notifiers[0], nil
}

func (c *ownChannel) set(ch core.NotifierChannelConfig, secret string, all core.NotifiersConfig) error {
	only, saved := ownKinds(ch), ch
	ch.Only = nil // Notify looks at that itself
	to, err := c.build(ch, secret, all)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.kind, c.only, c.to = ch.Type, only, to
	c.chosen, c.saved, c.language = true, saved, all.Language
	c.sent, c.failed = time.Time{}, false
	return nil
}

func (c *ownChannel) choose(only core.NotifyOnly) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.only = only
	c.chosen, c.saved.Only = c.chosen || c.to != nil, &only
}

func (c *ownChannel) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.kind, c.to, c.chosen = "", nil, true
	c.sent, c.failed = time.Time{}, false
}

func (c *ownChannel) on() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.to != nil
}

// with adds the channel to others, once there is one.
func (c *ownChannel) with(others []core.Notifier) []core.Notifier {
	if !c.on() {
		return others
	}
	return append(slices.Clip(others), c)
}

// register is extra and the channel, for the registry of one audit.
func (c *ownChannel) register(extra func(*core.Registry) error) func(*core.Registry) error {
	return func(reg *core.Registry) error {
		if extra != nil {
			if err := extra(reg); err != nil {
				return err
			}
		}
		if !c.on() {
			return nil
		}
		return reg.RegisterNotifier(c)
	}
}

func (c *ownChannel) ID() string { return ownChannelID }

// Narrow is for core.Says.
func (c *ownChannel) Narrow(ev core.NotificationEvent) (core.NotificationEvent, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ev, wanted := notifiers.Narrow(&c.only, ev)
	return ev, wanted && c.to != nil
}

func (c *ownChannel) Notify(ctx context.Context, ev core.NotificationEvent) error {
	c.mu.Lock()
	to, now := c.to, c.now()
	ev, wanted := notifiers.Narrow(&c.only, ev)
	same := ""
	if ev.Kind == core.NotifyIntrusionAlert && ev.Intrusion != nil {
		// Whoever tries a stolen key a hundred times is one intrusion, as on the page.
		if _, _, id, ok := dashboard.DecoyUse(ev.Intrusion.Event, ev.Intrusion.Trap); ok {
			same = id
			wanted = wanted && now.Sub(c.told[id]) >= sameIntrusion
		}
	}
	if to == nil || !wanted {
		c.mu.Unlock()
		return nil
	}
	if same != "" { // before the message is out, as another decoy can have an alert about it at the same time
		if len(c.told) >= forgetToldFrom {
			clear(c.told)
		}
		c.told[same] = now
	}
	c.mu.Unlock()
	err := to.Notify(ctx, ev)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil && same != "" {
		delete(c.told, same)
	}
	if c.to != to {
		return err
	}
	if c.failed = err != nil; err != nil {
		return err
	}
	c.sent = now
	return nil
}

func (c *ownChannel) state() dashboard.HomeNotify {
	c.mu.Lock()
	defer c.mu.Unlock()
	return dashboard.HomeNotify{Kind: c.kind, NotifyOnly: c.only, At: timeText(c.sent), Failed: c.failed}
}

// ownKinds returns what the channel tells. A new one tells all three.
func ownKinds(ch core.NotifierChannelConfig) core.NotifyOnly {
	if ch.Only == nil {
		return core.NotifyOnly{Intrusions: true, Urgent: true, Approvals: true}
	}
	return *ch.Only
}

// readOwnChannel turns what was typed into a channel and the secret that belongs into the vault.
func readOwnChannel(ctx context.Context, req dashboard.NotifyRequest, srv abuse.LookupSRV) (ch core.NotifierChannelConfig, secret string, err error) {
	bad := func(why string) error { // which must not repeat what was typed
		return &dashboard.CodedError{Code: dashboard.CodeNotifyBad, Err: errors.New("app: " + why)}
	}
	ch = core.NotifierChannelConfig{ID: ownChannelID, Type: req.Kind, Enabled: true, SecretVaultRef: ownChannelRef}
	secret, to := strings.TrimSpace(req.Secret), strings.TrimSpace(req.To)
	switch req.Kind {
	case "ntfy", "discord", "slack", "teams":
		if req.Kind == "ntfy" && ntfyTopic.MatchString(secret) {
			secret = "https://ntfy.sh/" + secret
		}
		if secret, err = upkeep.CheckPingURL(secret); err != nil {
			return ch, "", bad("this is not the address of a channel")
		}
		if u, err := url.Parse(secret); err != nil || strings.Trim(u.Path, "/") == "" {
			return ch, "", bad("the address names no channel")
		}
	case "telegram":
		if !telegramToken.MatchString(secret) || !telegramChat.MatchString(to) {
			return ch, "", bad("the token of a bot and the number of a chat are needed")
		}
		ch.Options = map[string]string{"chat_id": to}
	case "email":
		mail, _, err := readAbuseMail(ctx, dashboard.AbuseMailRequest{Name: "KYUU", From: to, SMTP: req.Server}, core.AbuseConfig{}, srv)
		if err != nil {
			return ch, "", err
		}
		if mail.SMTP == "" {
			return ch, "", &dashboard.CodedError{Code: dashboard.CodeNeedSMTP, Err: errors.New("app: the mail server is needed")}
		}
		if secret == "" {
			return ch, "", bad("the password is needed")
		}
		ch.Endpoint = mail.SMTP
		ch.Options = map[string]string{"provider": "smtp", "from": mail.From, "to": mail.From, "smtp_user": mail.From}
	default:
		return ch, "", bad("unknown kind of channel")
	}
	return ch, secret, nil
}

// SetNotify implements dashboard.UpkeepDesk.
func (u *upkeeper) SetNotify(ctx context.Context, req dashboard.NotifyRequest) error {
	if req.Kind == "" {
		return u.endNotify()
	}
	ch, secret, err := readOwnChannel(ctx, req, nil)
	if err != nil {
		return err
	}
	language := core.MessageLanguage(req.Lang)
	trial, err := u.own.build(ch, secret, core.NotifiersConfig{Language: language})
	if err == nil {
		tryCtx, cancel := context.WithTimeout(ctx, tryChannelFor)
		defer cancel()
		err = trial.Notify(tryCtx, core.NotificationEvent{Kind: core.NotifyUpkeep, Upkeep: &core.UpkeepNotice{Test: true}})
	}
	if err != nil {
		return &dashboard.CodedError{Code: dashboard.CodeNotifyFailed, Err: err}
	}
	var all core.NotifiersConfig
	if err := u.change(func(cfg *core.Config) error {
		vault, err := u.desk.key.open(cfg, req.Passphrase, true)
		if err != nil {
			return err
		}
		if err := vault.Set(ownChannelRef, secret); err != nil {
			return err
		}
		if i := slices.IndexFunc(cfg.Notifiers.Channels, isOwnChannel); i >= 0 {
			ch.Only = cfg.Notifiers.Channels[i].Only
		}
		ch.Only = new(ownKinds(ch))
		setChannel(cfg, ch)
		if language != "" && len(cfg.Notifiers.Channels) == 1 {
			cfg.Notifiers.Language = language
		}
		cfg.Upkeep.NoMessages = false
		all = cfg.Notifiers
		return nil
	}); err != nil {
		return err
	}
	all.MinimalDetail = u.cfg.Notifiers.MinimalDetail // as for the other channels, until serve starts again
	if err := u.own.set(ch, secret, all); err != nil {
		return err
	}
	u.st.AlertsGetThrough(true) // as the trial did: the alerts that wait for a channel go to this one soon
	return nil
}

// endNotify stops the messages at once, whatever happens to the file.
func (u *upkeeper) endNotify() error {
	u.own.clear()
	u.dropUnsent()
	return u.change(func(cfg *core.Config) error {
		cfg.Notifiers.Channels = slices.DeleteFunc(cfg.Notifiers.Channels, isOwnChannel)
		cfg.Upkeep.NoMessages = true
		// As with the address of a monitoring service, a locked vault keeps what nobody uses any more.
		if u.desk.key.asks(cfg.Storage.VaultPath) == "" {
			if vault, err := u.desk.key.open(cfg, "", false); err == nil && vault != nil {
				_ = vault.Delete(ownChannelRef)
			}
		}
		return nil
	})
}

// ChooseNotify implements dashboard.UpkeepDesk.
func (u *upkeeper) ChooseNotify(only core.NotifyOnly) error {
	if err := u.change(func(cfg *core.Config) error {
		i := slices.IndexFunc(cfg.Notifiers.Channels, isOwnChannel)
		if i < 0 {
			return errors.New("app: the page has set no notification channel")
		}
		cfg.Notifiers.Channels[i].Only = &only
		return nil
	}); err != nil {
		return err
	}
	u.own.choose(only)
	if !only.Intrusions {
		u.dropUnsent()
	}
	return nil
}

// dropUnsent forgets the alerts that wait for another try, unless a channel from kyuu.yaml is about intrusions. The next
// channel would get all of them, days later.
func (u *upkeeper) dropUnsent() {
	if slices.ContainsFunc(u.cfg.Notifiers.Channels, func(ch core.NotifierChannelConfig) bool {
		return ch.Enabled && !isOwnChannel(ch) && ownKinds(ch).Intrusions
	}) {
		return
	}
	if err := u.st.DropAlerts(context.Background()); err != nil {
		u.say(" KYUU serve · " + core.SanitizeUntrustedText(err.Error(), 240))
	}
}

// notifyState returns what the page says about notifications. The caller holds mu.
func (u *upkeeper) notifyState() dashboard.HomeNotify {
	out := u.own.state()
	out.Others, out.Minimal = []string{}, u.cfg.Notifiers.MinimalDetail
	for _, ch := range u.cfg.Notifiers.Channels {
		if ch.Enabled && !isOwnChannel(ch) {
			out.Others = append(out.Others, strings.ToLower(strings.TrimSpace(ch.Type)))
		}
	}
	out.Ask = out.Kind == "" && len(out.Others) == 0 && !u.choice.NoMessages
	return out
}

// audit returns what the next audit runs with: what the owner chose since serve began.
func (u *upkeeper) audit(g GlobalOptions, cfg *core.Config) (GlobalOptions, *core.Config) {
	if u == nil {
		return g, cfg
	}
	now := withoutOwnChannel(cfg)
	u.mu.Lock()
	now.Upkeep = u.choice
	u.mu.Unlock()
	g.ExtraPlugins = u.own.register(g.ExtraPlugins)
	if u.desk != nil { // the vault may be new
		g.Passphrase = firstNonEmpty(u.desk.key.known(), g.Passphrase)
	}
	return g, now
}
