package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/chatops"
	"github.com/Link2theWorld/kyuu/internal/cloudflare"
	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/exporters"
	"github.com/Link2theWorld/kyuu/internal/security"
	"github.com/Link2theWorld/kyuu/internal/store"
	"github.com/Link2theWorld/kyuu/internal/ticketing"
	"github.com/Link2theWorld/kyuu/internal/ztv2"
)

// ChatOpsOptions configures `kyuu chatops`.
type ChatOpsOptions struct {
	ListenAddr     string
	SlackSocket    bool
	DiscordGateway bool
	ReadyCh        chan<- string
}

// chatopsRuntime holds configured Slack App and Discord Bot instances backed by Store, Vault, and Ledger.
type chatopsRuntime struct {
	slack   *chatops.SlackApp
	discord *chatops.DiscordBot
	handler http.Handler
}

func buildChatOpsRuntime(g GlobalOptions, cfg *core.Config, st *store.Store, vault *security.Vault, ledger *security.Ledger) (*chatopsRuntime, error) {
	if st == nil {
		return nil, errors.New("app: store is required for chatops")
	}
	if ledger == nil {
		return nil, chatops.ErrAuditLedgerRequired
	}
	approvers := append([]string(nil), cfg.ChatOps.AllowedApprovers...)
	if len(approvers) == 0 && len(cfg.Cloudflare.WAF.AllowedApprovers) > 0 {
		approvers = append(approvers, cfg.Cloudflare.WAF.AllowedApprovers...)
	}
	authorizer := chatops.NewAuthorizer(approvers, ledger)
	secrets := envFallbackSecretGetter{vault: vault}

	slackApp := &chatops.SlackApp{
		APIBaseURL:            cfg.ChatOps.Slack.APIBaseURL,
		AppTokenVaultRef:      firstNonEmpty(cfg.ChatOps.Slack.AppTokenVaultRef, "slack_app_token"),
		SigningSecretVaultRef: firstNonEmpty(cfg.ChatOps.Slack.SigningSecretVaultRef, "slack_signing_secret"),
		Vault:                 secrets,
		Authorizer:            authorizer,
		MinimalDetail:         cfg.Notifiers.MinimalDetail,
		Language:              cfg.Notifiers.Language,
		NowFunc:               g.Now,
		HTTPClient:            g.HTTPClient,
		Callbacks: chatops.ActionCallbacks{
			CreateIssue: func(ctx context.Context, req chatops.IssueActionRequest) (chatops.IssueActionResult, error) {
				f, err := st.GetFinding(ctx, req.FindingID)
				if err != nil {
					return chatops.IssueActionResult{}, err
				}
				provider := strings.ToLower(strings.TrimSpace(req.Provider))
				if provider == "" {
					if strings.TrimSpace(cfg.Ticketing.Linear.TeamID) != "" && strings.TrimSpace(cfg.ChatOps.GitHubRepo) == "" {
						provider = "linear"
					} else {
						provider = "github"
					}
				}
				if name := ticketOf(f.TicketURL, provider); name != "" {
					return chatops.IssueActionResult{Identifier: name, URL: f.TicketURL}, nil
				}
				switch provider {
				case "linear":
					if strings.TrimSpace(cfg.Ticketing.Linear.TeamID) == "" {
						return chatops.IssueActionResult{}, errors.New("app: ticketing.linear.team_id is required for Linear issue creation")
					}
					lc := ticketing.NewLinearClient(
						cfg.Ticketing.Linear.TeamID,
						firstNonEmpty(cfg.Ticketing.Linear.APIKeyVaultRef, defaultLinearKeyRef),
						secrets,
						g.HTTPClient,
					)
					if ep := strings.TrimSpace(cfg.Ticketing.Linear.Endpoint); ep != "" {
						lc.Endpoint = ep
					}
					if ds := strings.TrimSpace(cfg.Ticketing.Linear.DoneStateID); ds != "" {
						lc.DoneStateID = ds
					}
					fc := *f
					iss, err := lc.CreateIssueAndAttach(ctx, &fc)
					if err != nil {
						return chatops.IssueActionResult{}, err
					}
					if _, err := ledger.Append("finding.ticketed", req.Platform+":"+req.ApproverID, f.ShortID(), map[string]string{
						"fingerprint": f.Fingerprint,
						"system":      "linear",
						"identifier":  iss.Identifier,
						"ticket_url":  iss.URL,
					}); err != nil {
						return chatops.IssueActionResult{}, err
					}
					if err := st.MarkFindingTicketed(ctx, f.Fingerprint, iss.URL); err != nil {
						return chatops.IssueActionResult{}, err
					}
					return chatops.IssueActionResult{Identifier: iss.Identifier, URL: iss.URL}, nil

				default:
					if strings.TrimSpace(cfg.ChatOps.GitHubRepo) == "" {
						return chatops.IssueActionResult{}, errors.New("app: chatops.github_repo is required for GitHub issue creation")
					}
					gh, err := exporters.NewGitHubIssuesClientFromSlug(cfg.ChatOps.GitHubRepo, "github_token", secrets, g.HTTPClient)
					if err != nil {
						return chatops.IssueActionResult{}, err
					}
					if strings.TrimSpace(g.GitHubAPIBaseURL) != "" {
						gh.BaseURL = strings.TrimSpace(g.GitHubAPIBaseURL)
					}
					created, err := gh.CreateFindingIssue(ctx, *f)
					if err != nil {
						return chatops.IssueActionResult{}, err
					}
					if _, err := ledger.Append("finding.ticketed", req.Platform+":"+req.ApproverID, f.ShortID(), map[string]string{
						"fingerprint": f.Fingerprint,
						"system":      "github",
						"repo":        strings.TrimSpace(cfg.ChatOps.GitHubRepo),
						"ticket_url":  created.HTMLURL,
					}); err != nil {
						return chatops.IssueActionResult{}, err
					}
					if err := st.MarkFindingTicketed(ctx, f.Fingerprint, created.HTMLURL); err != nil {
						return chatops.IssueActionResult{}, err
					}
					return chatops.IssueActionResult{Identifier: fmt.Sprintf("#%d", created.Number), URL: created.HTMLURL}, nil
				}
			},
			ApproveCloudflareBlock: func(ctx context.Context, req chatops.CloudflareBlockRequest) (chatops.CloudflareBlockResult, error) {
				gateCfg := *cfg
				if len(gateCfg.Cloudflare.WAF.AllowedApprovers) == 0 && len(approvers) > 0 {
					gateCfg.Cloudflare.WAF.AllowedApprovers = approvers
				}
				approverID := resolveWAFApproverID(gateCfg.Cloudflare.WAF.AllowedApprovers, req.Platform, req.ApproverID)
				gate, err := newWAFGate(g, &gateCfg, vault, ledger)
				if err != nil {
					return chatops.CloudflareBlockResult{}, err
				}
				now := g.nowUTC()
				ttl := req.TTL
				if ttl <= 0 || ttl > maxWAFTTL {
					ttl = maxWAFTTL
				}
				action := cloudflare.WAFAction(strings.ToLower(strings.TrimSpace(req.Mode)))
				if action == "" {
					action = cloudflare.WAFActionManagedChallenge
				}
				wafReq, err := gate.CreateRequest(cloudflare.WAFMitigationRequest{
					SourceIP:    req.SourceIP,
					Action:      action,
					Reason:      req.Platform + "-approved canary mitigation",
					TrapEventID: req.AlertID,
					RequestedBy: approverID,
					RequestedAt: now,
					ExpiresAt:   now.Add(ttl),
				})
				if err != nil {
					return chatops.CloudflareBlockResult{}, err
				}
				applied, err := gate.ApproveAndExecute(ctx, wafReq, cloudflare.HumanApproval{
					RequestID:  wafReq.RequestID,
					ApproverID: approverID,
					ApprovedAt: now,
					Channel:    req.Platform,
				})
				if err != nil {
					return chatops.CloudflareBlockResult{}, err
				}
				// The rule is in place, and its description ends it at the expiry even without a record.
				_ = appendWAFRuleRecord(cfg, applied)
				return chatops.CloudflareBlockResult{
					RuleID:    applied.RuleID,
					Mode:      string(applied.Action),
					ExpiresAt: applied.ExpiresAt,
				}, nil
			},
			AllowlistFinding: func(ctx context.Context, req chatops.AllowlistActionRequest) (chatops.AllowlistActionResult, error) {
				f, err := st.GetFinding(ctx, req.FindingID)
				if err != nil {
					return chatops.AllowlistActionResult{}, err
				}
				exp := req.ExpiresAt
				if exp.IsZero() {
					ttl := req.TTL
					if ttl <= 0 {
						ttl = chatops.DefaultAllowlistTTL
					}
					exp = g.nowUTC().Add(ttl)
				}
				expUTC := exp.UTC()
				if err := st.AllowlistFinding(ctx, f.Fingerprint, &expUTC); err != nil {
					return chatops.AllowlistActionResult{}, err
				}
				return chatops.AllowlistActionResult{FindingID: f.ShortID(), ExpiresAt: expUTC}, nil
			},
		},
	}

	// The callbacks of the two are the same, and each request names its platform.
	discordBot := &chatops.DiscordBot{
		Callbacks:         slackApp.Callbacks,
		NowFunc:           g.Now,
		APIBaseURL:        cfg.ChatOps.Discord.APIBaseURL,
		BotTokenVaultRef:  firstNonEmpty(cfg.ChatOps.Discord.BotTokenVaultRef, "discord_bot_token"),
		PublicKeyHex:      cfg.ChatOps.Discord.PublicKeyHex,
		PublicKeyVaultRef: cfg.ChatOps.Discord.PublicKeyVaultRef,
		Vault:             secrets,
		Authorizer:        authorizer,
		MinimalDetail:     cfg.Notifiers.MinimalDetail,
		Language:          cfg.Notifiers.Language,
		HTTPClient:        g.HTTPClient,
		Status: chatops.StatusProviderFunc(func(ctx context.Context) (*core.AuditReport, error) {
			return buildStoredStatusReport(ctx, st, cfg, g.nowUTC())
		}),
		Traps: chatops.TrapProviderFunc(func(ctx context.Context) ([]core.IssuedTrap, error) {
			return st.ListTraps(ctx, "", true)
		}),
	}

	mux := http.NewServeMux()
	mux.Handle("/slack/interactions", slackApp)
	mux.Handle("/slack", slackApp)
	mux.Handle("/discord/interactions", discordBot)
	mux.Handle("/discord", discordBot)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	return &chatopsRuntime{
		slack:   slackApp,
		discord: discordBot,
		handler: mux,
	}, nil
}

var ticketURLs = map[string]*regexp.Regexp{
	"linear": regexp.MustCompile(`^https://linear\.app/[^/]+/issue/([A-Za-z0-9]+-[0-9]+)`),
	"github": regexp.MustCompile(`^https?://[^/]+/[^/]+/[^/]+/issues/([0-9]+)$`),
}

// ticketOf names the issue that a finding has with the provider already, so that a second click opens no second one.
func ticketOf(ticketURL, provider string) string {
	m := ticketURLs[provider].FindStringSubmatch(ticketURL)
	switch {
	case m == nil:
		return ""
	case provider == "github":
		return "#" + m[1]
	}
	return m[1]
}

// resolveWAFApproverID matches either bare userID or "<platform>:<userID>" when present in allowed.
func resolveWAFApproverID(allowed []string, platform, userID string) string {
	scoped := platform + ":" + strings.TrimSpace(userID)
	for _, entry := range allowed {
		if strings.TrimSpace(entry) == scoped {
			return scoped
		}
	}
	return strings.TrimSpace(userID)
}

func buildStoredStatusReport(ctx context.Context, st *store.Store, cfg *core.Config, now time.Time) (*core.AuditReport, error) {
	facts, err := st.ListFacts(ctx, "", "")
	if err != nil {
		return nil, err
	}
	cov, err := resultStore{st, cfg}.Coverage(ctx)
	if err != nil {
		return nil, err
	}
	findings, err := st.ListFindings(ctx, store.FindingFilter{})
	if err != nil {
		return nil, err
	}
	readFacts, readFindings := cov.Read(facts, findings)
	zt := ztv2.EvaluateAllLaws(ctx, core.NewEvalContext(readFacts, cfg, now), readFindings)
	intrusions, _ := loadStoredActiveIntrusions(ctx, st)
	push := core.SelectTopPushFindings(findings)
	actionable := countActionableFindings(findings)
	rem := 0
	if actionable > len(push) {
		rem = actionable - len(push)
	}
	return &core.AuditReport{
		ID:               "status",
		GeneratedAt:      now,
		TargetsScanned:   core.HostsRead(readFacts),
		ZeroTrust:        zt,
		Findings:         findings,
		PushFindings:     push,
		RemainingCount:   rem,
		ActiveIntrusions: intrusions,
		FailedSources:    cov.FailedSources,
		Unread:           cov.Unread,
	}, nil
}

// RunChatOps runs the interactive Slack App (Socket Mode and/or signed HTTP webhook) and Discord Bot
// (outbound Gateway and/or Ed25519-verified HTTP webhook) until ctx is canceled.
func RunChatOps(ctx context.Context, g GlobalOptions, opts ChatOpsOptions) error {
	cfg, err := LoadEffectiveConfig(g)
	if err != nil {
		return err
	}
	listenAddr := firstNonEmpty(opts.ListenAddr, cfg.ChatOps.ListenAddr)
	runSlackSocket := opts.SlackSocket || cfg.ChatOps.Slack.Enabled
	runDiscordGW := opts.DiscordGateway || cfg.ChatOps.Discord.Enabled
	if listenAddr == "" && !runSlackSocket && !runDiscordGW {
		return errors.New("app: specify at least one transport (--listen <addr>, --slack-socket, or --discord-gateway)")
	}

	vault, err := OpenVaultIfNeeded(g, cfg, false)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.Storage.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ledger, err := security.OpenLedger(cfg.Storage.LedgerPath)
	if err != nil {
		return err
	}

	rt, err := buildChatOpsRuntime(g, cfg, st, vault, ledger)
	if err != nil {
		return err
	}
	attachEnforcementCallbacks(rt, g, cfg, vault, ledger, nil)
	rt.discord.Lost = func(err error) {
		_, _ = fmt.Fprintln(g.stdout(), lostChat("Discord", err))
	}
	rt.slack.Lost = func(err error) {
		_, _ = fmt.Fprintln(g.stdout(), lostChat("Slack", err))
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 3)
	var wg sync.WaitGroup
	var httpSrv *http.Server

	if listenAddr != "" {
		ln, err := net.Listen("tcp", listenAddr)
		if err != nil {
			return fmt.Errorf("app: chatops listen on %s: %w", listenAddr, err)
		}
		bound := ln.Addr().String()
		if opts.ReadyCh != nil {
			select {
			case opts.ReadyCh <- bound:
			default:
			}
		}
		_, _ = fmt.Fprintf(g.stdout(), " KYUU chatops · listening on %s\n", bound)
		httpSrv = &http.Server{
			Handler:           rt.handler,
			ReadHeaderTimeout: 10 * time.Second,
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if sErr := httpSrv.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
				errCh <- sErr
			}
		}()
	}

	if runSlackSocket {
		_, _ = fmt.Fprintln(g.stdout(), " KYUU chatops · Slack Socket Mode outbound session active")
		wg.Add(1)
		go func() {
			defer wg.Done()
			if sErr := rt.slack.RunSocketMode(runCtx); sErr != nil && !errors.Is(sErr, context.Canceled) {
				errCh <- sErr
			}
		}()
	}

	if runDiscordGW {
		_, _ = fmt.Fprintln(g.stdout(), " KYUU chatops · Discord Gateway outbound session active")
		wg.Add(1)
		go func() {
			defer wg.Done()
			if dErr := rt.discord.RunGateway(runCtx); dErr != nil && !errors.Is(dErr, context.Canceled) {
				errCh <- dErr
			}
		}()
	}

	var retErr error
	select {
	case <-runCtx.Done():
	case err := <-errCh:
		retErr = err
		cancel()
	}

	if httpSrv != nil {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = httpSrv.Shutdown(shutCtx)
		shutCancel()
	}
	rt.discord.Close()
	wg.Wait()
	return retErr
}

func lostChat(service string, err error) string {
	return " KYUU chatops · no connection to " + service + ", trying again · " + core.SanitizeUntrustedText(err.Error(), 200)
}
