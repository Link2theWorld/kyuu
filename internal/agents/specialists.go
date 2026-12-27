package agents

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/security"
)

var reEnvSlugClean = regexp.MustCompile(`[^A-Z0-9]+`)

// NewCommanderAgentSpec constructs the Phase-aware CommanderAgent (MaxSteps=6) responsible for
// initial single-target DAG decomposition (Phase 1) and mid-mission dynamic re-planning (Phase 2).
func NewCommanderAgentSpec(phase int) AgentSpec {
	if phase <= 0 {
		phase = 1
	}
	var committedMu sync.Mutex
	committed := false

	markCommitted := func() {
		committedMu.Lock()
		committed = true
		committedMu.Unlock()
	}
	isCommitted := func() bool {
		committedMu.Lock()
		defer committedMu.Unlock()
		return committed
	}

	buildTools := func(bb *Blackboard) *ToolRegistry {
		reg := NewToolRegistry()
		reg.MustRegister(ToolSpec{
			Name:        "inspect_mission_state",
			Description: "Read target capabilities, L0/L1 collection flags, L2 topology counts, finding severities, and active compromise signals.",
			ArgsSchema:  "{}",
			Handler: func(_ context.Context, _ map[string]any) (any, error) {
				return summarizeMissionStateForPlanner(bb, phase), nil
			},
		})
		reg.MustRegister(ToolSpec{
			Name:        "commit_execution_plan",
			Description: "Commit a staged specialist ExecutionDAG for the current mission phase.",
			ArgsSchema:  `{"recommended_mode":"posture_defense|intrusion_hunt|emergency_ir","reason":"string","stages":[{"stage_id":"string","parallel":true,"agents":["surface","identity"]}]}`,
			Handler: func(_ context.Context, args map[string]any) (any, error) {
				dag, err := parseOrBuildCommanderDAG(bb, phase, args)
				if err != nil {
					return nil, err
				}
				_ = bb.ConsumeNewL2NodeCount()
				bb.RecordDAG(dag, phase > 1)
				markCommitted()
				return map[string]any{
					"committed":        true,
					"phase":            dag.Phase,
					"recommended_mode": string(dag.RecommendedMode),
					"stages_count":     len(dag.Stages),
				}, nil
			},
		})
		return reg
	}

	playbook := func(ctx context.Context, tools *ToolRegistry, bb *Blackboard) (string, error) {
		if isCommitted() {
			dag, _ := bb.LatestDAG()
			return formatDAGSummary(dag), nil
		}
		_, _ = tools.Execute(ctx, "inspect_mission_state", nil)
		dag := buildDeterministicCommanderDAG(bb, phase)
		stagePayload := make([]any, 0, len(dag.Stages))
		for _, st := range dag.Stages {
			agentsList := make([]string, 0, len(st.Tasks))
			for _, t := range st.Tasks {
				agentsList = append(agentsList, string(t.Agent))
			}
			stagePayload = append(stagePayload, map[string]any{
				"stage_id": st.StageID,
				"parallel": st.Parallel,
				"agents":   agentsList,
			})
		}
		_, err := tools.Execute(ctx, "commit_execution_plan", map[string]any{
			"recommended_mode": string(dag.RecommendedMode),
			"reason":           dag.Reason,
			"stages":           stagePayload,
		})
		if err != nil {
			return "", err
		}
		return formatDAGSummary(dag), nil
	}

	return AgentSpec{
		Role:     RoleCommander,
		MaxSteps: DefaultCommanderMaxSteps,
		Instructions: fmt.Sprintf(
			"Plan Phase %d blue-team specialist execution over the blackboard. First inspect mission state, then commit an ExecutionDAG assigning independent specialists concurrently (surface and identity in parallel, deception after stack discovery, forensics whenever active compromise or emergency_ir/intrusion_hunt is indicated, and response as the final hardening/containment stage).",
			phase,
		),
		BuildTools:       buildTools,
		FallbackPlaybook: playbook,
		EnsureInvariants: playbook,
	}
}

// NewSurfaceAgentSpec constructs SurfaceAgent (MaxSteps=4) for L0 external recon, reverse-proxy/tunnel/CDN
// correlation, L2 topology auto-discovery, and reachable N-day KEV/EPSS multi-hop verification.
func NewSurfaceAgentSpec(providers Providers, clock func() time.Time) AgentSpec {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	var stateMu sync.Mutex
	var topologyDone, auditDone bool

	buildTools := func(bb *Blackboard) *ToolRegistry {
		reg := NewToolRegistry()
		reg.MustRegister(ToolSpec{
			Name:        "collect_l0_surface",
			Description: "Run passive L0 external reconnaissance (DNS, TLS, CDN/edge classification, high-risk port banners) for the target.",
			ArgsSchema:  `{"refresh":false}`,
			Handler: func(ctx context.Context, args map[string]any) (any, error) {
				refresh, _ := args["refresh"].(bool)
				added := 0
				if providers.Target != nil && (!bb.L0Collected() || refresh) {
					facts, err := providers.Target.CollectL0(ctx, bb.Target())
					if err != nil {
						bb.RecordSourceFailure(core.NewSourceFailure(core.SourceKindTarget, bb.Target().Raw, CollectorOutside, err))
						return nil, err
					}
					bb.recordUnseen(bb.Target(), facts)
					added = bb.AddFacts(RoleSurface, facts)
					bb.MarkL0Collected()
				}
				return map[string]any{
					"l0_collected": bb.L0Collected(),
					"facts_added":  added,
					"facts_total":  bb.FactsCount(),
				}, nil
			},
		})

		reg.MustRegister(ToolSpec{
			Name:        "discover_l2_topology",
			Description: "Correlate proxy routes, listening sockets, TLS SANs, and container links to expand the L2 AssetGraph.",
			ArgsSchema:  "{}",
			Handler: func(ctx context.Context, _ map[string]any) (any, error) {
				target := bb.Target()
				facts := bb.Facts()
				var discovered AssetGraph
				if providers.Target != nil {
					g, err := providers.Target.DiscoverTopology(ctx, target, facts)
					if err != nil {
						return nil, err
					}
					discovered = g
				}
				// Merge heuristic topology inferred directly from proxy/socket/SAN facts as well.
				inferred := inferTopologyFromFacts(target, facts)
				newNodes := bb.MergeAssetGraph(discovered)
				moreNodes := bb.MergeAssetGraph(inferred)
				newNodes = append(newNodes, moreNodes...)

				stateMu.Lock()
				topologyDone = true
				stateMu.Unlock()

				fullGraph := bb.AssetGraph()
				return map[string]any{
					"new_nodes_discovered": len(newNodes),
					"total_nodes":          len(fullGraph.Nodes),
					"total_edges":          len(fullGraph.Edges),
				}, nil
			},
		})

		reg.MustRegister(ToolSpec{
			Name:        "audit_surface_exposure",
			Description: "Evaluate N-day KEV/EPSS, egress, cloud/k8s, and Zero Trust public surface rules with multi-hop reachability correlation.",
			ArgsSchema:  "{}",
			Handler: func(ctx context.Context, _ map[string]any) (any, error) {
				target := bb.Target()
				facts := bb.Facts()
				var addedFindings int
				var publicKEVs []string

				if providers.Rules != nil {
					res, err := providers.Rules.EvaluateFacts(ctx, RuleAuditRequest{
						Target:  target,
						Facts:   facts,
						Modules: []string{"nday", "egress", "cloud", "k8s", "zerotrust"},
						Now:     clock().UTC(),
					})
					if err != nil {
						return nil, err
					}
					for _, f := range res.FailedSources {
						bb.RecordSourceFailure(f)
					}
					enriched := enrichSurfaceMultiHopPaths(res.Findings, facts, bb.AssetGraph())
					addedFindings = bb.AddFindings(RoleSurface, enriched)
					bb.SetZeroTrust(RoleSurface, res.ZeroTrust)

					for _, f := range enriched {
						if f.IsPublicKEV() {
							cve := f.RuleID
							if f.Vuln != nil && f.Vuln.CVE != "" {
								cve = f.Vuln.CVE
							}
							publicKEVs = append(publicKEVs, f.ShortID()+":"+cve)
						}
					}
				}

				if len(publicKEVs) > 0 {
					bb.UpsertHypothesis(RoleSurface, Hypothesis{
						ID:                   "HYP-SURFACE-KEV",
						Author:               RoleSurface,
						Claim:                fmt.Sprintf("Publicly reachable CISA KEV exposure verified across %d surface service(s)", len(publicKEVs)),
						Status:               HypothesisConfirmed,
						SupportingFindingIDs: publicKEVs,
						MITRETechniques:      []string{"T1190"},
					})
				}

				stateMu.Lock()
				auditDone = true
				stateMu.Unlock()

				return map[string]any{
					"findings_added":    addedFindings,
					"public_kev_count":  len(publicKEVs),
					"zero_trust_status": bb.ZeroTrust().Summary(),
				}, nil
			},
		})
		return reg
	}

	playbook := func(ctx context.Context, tools *ToolRegistry, bb *Blackboard) (string, error) {
		if !bb.L0Collected() && providers.Target != nil {
			if _, err := tools.Execute(ctx, "collect_l0_surface", nil); err != nil {
				return "", err
			}
		}
		stateMu.Lock()
		needTopo := !topologyDone
		stateMu.Unlock()
		if needTopo {
			if _, err := tools.Execute(ctx, "discover_l2_topology", nil); err != nil {
				return "", err
			}
		}
		stateMu.Lock()
		needAudit := !auditDone
		stateMu.Unlock()
		if needAudit {
			if _, err := tools.Execute(ctx, "audit_surface_exposure", nil); err != nil {
				return "", err
			}
		}
		g := bb.AssetGraph()
		return fmt.Sprintf("Surface inspection correlated %d facts across %d topology nodes and %d edges.", bb.FactsCount(), len(g.Nodes), len(g.Edges)), nil
	}

	return AgentSpec{
		Role:             RoleSurface,
		MaxSteps:         DefaultSpecialistMaxSteps,
		Instructions:     "Drive external L0 recon, expand L2 reverse-proxy/tunnel/container topology, and run deterministic N-day KEV/EPSS, egress, cloud/k8s, and Zero Trust surface exposure verification.",
		BuildTools:       buildTools,
		FallbackPlaybook: playbook,
		EnsureInvariants: playbook,
	}
}

// NewIdentityAgentSpec constructs IdentityAgent (MaxSteps=4) for L1 host collection, SSH keys, shadow/stale accounts,
// sudoers/docker-group privilege escalation pivots, and static secret blast-radius analysis.
func NewIdentityAgentSpec(providers Providers, clock func() time.Time) AgentSpec {
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	var stateMu sync.Mutex
	var auditDone, pivotDone bool

	buildTools := func(bb *Blackboard) *ToolRegistry {
		reg := NewToolRegistry()
		reg.MustRegister(ToolSpec{
			Name:        "collect_l1_host",
			Description: "Collect read-only L1 host/SSH/fixture telemetry (accounts, SSH keys, sudoers, docker group, processes, env metadata).",
			ArgsSchema:  "{}",
			Handler: func(ctx context.Context, _ map[string]any) (any, error) {
				target := bb.Target()
				added := 0
				if providers.Target != nil && target.SupportsL1() && !bb.L1Collected() {
					facts, err := providers.Target.CollectL1(ctx, target)
					if err != nil {
						bb.RecordSourceFailure(core.NewSourceFailure(core.SourceKindTarget, target.Raw, CollectorHost, err))
						return nil, err
					}
					bb.recordUnseen(target, facts)
					added = bb.AddFacts(RoleIdentity, facts)
					bb.MarkL1Collected()
				}
				return map[string]any{
					"supports_l1":  target.SupportsL1(),
					"l1_collected": bb.L1Collected(),
					"facts_added":  added,
				}, nil
			},
		})

		reg.MustRegister(ToolSpec{
			Name:        "audit_identity_and_secrets",
			Description: "Evaluate deterministic identity, SSH, sudoers, docker-group, static secrets, and Zero Trust rules.",
			ArgsSchema:  "{}",
			Handler: func(ctx context.Context, _ map[string]any) (any, error) {
				added := 0
				if providers.Rules != nil {
					res, err := providers.Rules.EvaluateFacts(ctx, RuleAuditRequest{
						Target:  bb.Target(),
						Facts:   bb.Facts(),
						Modules: []string{"identity", "secrets", "zerotrust"},
						Now:     clock().UTC(),
					})
					if err != nil {
						return nil, err
					}
					added = bb.AddFindings(RoleIdentity, res.Findings)
					bb.SetZeroTrust(RoleIdentity, res.ZeroTrust)
				}
				stateMu.Lock()
				auditDone = true
				stateMu.Unlock()
				return map[string]any{
					"findings_added": added,
					"findings_total": len(bb.Findings()),
				}, nil
			},
		})

		reg.MustRegister(ToolSpec{
			Name:        "correlate_privilege_pivots",
			Description: "Correlate SSH keys, NOPASSWD sudoers, docker-group root equivalence, and static secret blast radius across L2 assets.",
			ArgsSchema:  "{}",
			Handler: func(_ context.Context, _ map[string]any) (any, error) {
				pivots, updatedFindings, supportingIDs := correlateIdentityAndSecretPivots(bb.Facts(), bb.Findings(), bb.AssetGraph())
				if len(updatedFindings) > 0 {
					bb.AddFindings(RoleIdentity, updatedFindings)
				}
				if len(pivots) > 0 {
					bb.UpsertHypothesis(RoleIdentity, Hypothesis{
						ID:                   "HYP-IDENTITY-PIVOT",
						Author:               RoleIdentity,
						Claim:                fmt.Sprintf("Identified %d privilege or secret blast-radius pivot path(s) toward root or internal datastores", len(pivots)),
						Status:               HypothesisConfirmed,
						SupportingFindingIDs: supportingIDs,
						MITRETechniques:      []string{"T1078", "T1548.003", "T1552.001"},
					})
				}
				stateMu.Lock()
				pivotDone = true
				stateMu.Unlock()
				return map[string]any{
					"pivot_paths_count": len(pivots),
					"pivot_paths":       pivots,
				}, nil
			},
		})
		return reg
	}

	playbook := func(ctx context.Context, tools *ToolRegistry, bb *Blackboard) (string, error) {
		if bb.Target().SupportsL1() && !bb.L1Collected() && providers.Target != nil {
			if _, err := tools.Execute(ctx, "collect_l1_host", nil); err != nil {
				return "", err
			}
		}
		stateMu.Lock()
		needAudit := !auditDone
		stateMu.Unlock()
		if needAudit {
			if _, err := tools.Execute(ctx, "audit_identity_and_secrets", nil); err != nil {
				return "", err
			}
		}
		stateMu.Lock()
		needPivot := !pivotDone
		stateMu.Unlock()
		if needPivot {
			if _, err := tools.Execute(ctx, "correlate_privilege_pivots", nil); err != nil {
				return "", err
			}
		}
		return fmt.Sprintf("Identity and secret posture evaluated across %d facts.", bb.FactsCount()), nil
	}

	return AgentSpec{
		Role:             RoleIdentity,
		MaxSteps:         DefaultSpecialistMaxSteps,
		Instructions:     "Collect L1 host identity telemetry when supported, run deterministic identity and secret audits, and correlate SSH key, sudoers/docker-group root equivalence, and static secret lateral blast radius.",
		BuildTools:       buildTools,
		FallbackPlaybook: playbook,
		EnsureInvariants: playbook,
	}
}

// NewDeceptionAgentSpec constructs DeceptionAgent (MaxSteps=4) to inspect discovered stack fingerprints
// (frameworks, proxy prefixes, compose dirs, databases) and propose stack-matched canary decoys and tarpit lures.
func NewDeceptionAgentSpec(providers Providers) AgentSpec {
	var stateMu sync.Mutex
	var fingerprinted, proposed bool

	buildTools := func(bb *Blackboard) *ToolRegistry {
		reg := NewToolRegistry()
		reg.MustRegister(ToolSpec{
			Name:        "fingerprint_target_stack",
			Description: "Extract web frameworks, reverse proxies, route prefixes, compose directories, and databases from blackboard facts and topology.",
			ArgsSchema:  "{}",
			Handler: func(_ context.Context, _ map[string]any) (any, error) {
				derived := deriveStackFromBlackboard(bb)
				merged := bb.MergeStack(derived)
				stateMu.Lock()
				fingerprinted = true
				stateMu.Unlock()
				return merged, nil
			},
		})

		reg.MustRegister(ToolSpec{
			Name:        "propose_contextual_decoys",
			Description: "Generate stack-matched Tier-1 internal canaries (realistic env vars, runbooks) and Tier-2 proxy-aligned external decoy routes and tarpit lures.",
			ArgsSchema:  "{}",
			Handler: func(ctx context.Context, _ map[string]any) (any, error) {
				stack := bb.MergeStack(deriveStackFromBlackboard(bb))
				target := bb.Target()
				findings := bb.Findings()
				callbackURL := bb.CallbackURL()

				proposals, lures := buildStackMatchedDecoys(target, stack, findings, callbackURL)

				var bundle *core.TrapBundle
				if providers.Deception != nil {
					planRes, err := providers.Deception.PlanDeception(ctx, DeceptionPlanRequest{
						Target:      target,
						Stack:       stack,
						Facts:       bb.Facts(),
						Findings:    findings,
						Proposals:   proposals,
						CallbackURL: callbackURL,
					})
					if err != nil {
						return nil, err
					}
					// The provider decides where decoys go on the target host.
					proposals = planRes.Proposals
					bundle = planRes.Bundle
					if len(planRes.TarpitLures) > 0 {
						lures = append(lures, planRes.TarpitLures...)
					}
					if planRes.PlanError != "" {
						bb.SetTrapBundleError(planRes.PlanError)
					}
				}
				added := bb.AddDecoyProposals(proposals)
				bb.SetDeceptionPlan(bundle, lures)

				stateMu.Lock()
				proposed = true
				stateMu.Unlock()
				return map[string]any{
					"proposals_added": added,
					"proposals_total": len(bb.DecoyProposals()),
					"tarpit_lures":    len(lures),
					"bundle_issued":   bundle != nil,
				}, nil
			},
		})
		return reg
	}

	playbook := func(ctx context.Context, tools *ToolRegistry, bb *Blackboard) (string, error) {
		stateMu.Lock()
		needFP := !fingerprinted
		stateMu.Unlock()
		if needFP {
			if _, err := tools.Execute(ctx, "fingerprint_target_stack", nil); err != nil {
				return "", err
			}
		}
		stateMu.Lock()
		needProp := !proposed
		stateMu.Unlock()
		if needProp {
			if _, err := tools.Execute(ctx, "propose_contextual_decoys", nil); err != nil {
				return "", err
			}
		}
		return fmt.Sprintf("Prepared %d canary decoy proposals and %d tarpit lure recommendations.", len(bb.DecoyProposals()), len(bb.TarpitLures())), nil
	}

	return AgentSpec{
		Role:             RoleDeception,
		MaxSteps:         DefaultSpecialistMaxSteps,
		Instructions:     "Fingerprint the target's frameworks, reverse-proxy prefixes, compose directories, and datastores on the blackboard, then propose realistic stack-matched Tier-1 internal canaries and Tier-2 recon decoys.",
		BuildTools:       buildTools,
		FallbackPlaybook: playbook,
		EnsureInvariants: playbook,
	}
}

// NewForensicsAgentSpec constructs ForensicsAgent (MaxSteps=4) for hypothesis-driven DFIR triage:
// read-only snapshot capture, socket -> PID -> persistence -> login correlation, MITRE ATT&CK timeline
// synthesis, and Ed25519 + Merkle-root cryptographic evidence bundle sealing.
func NewForensicsAgentSpec(providers Providers) AgentSpec {
	var stateMu sync.Mutex
	var captured, correlated bool

	buildTools := func(bb *Blackboard) *ToolRegistry {
		reg := NewToolRegistry()
		reg.MustRegister(ToolSpec{
			Name:        "capture_forensic_snapshot",
			Hidden:      providers.Forensics == nil, // without a server of its own to read
			Description: "Capture a read-only DFIR volatile snapshot (processes, sockets, kernel/eBPF, persistence, container diffs, auth timeline).",
			ArgsSchema:  "{}",
			Handler: func(ctx context.Context, _ map[string]any) (any, error) {
				var snap ForensicSnapshotSummary
				if existing, ok := bb.ForensicSnapshot(); ok && existing != nil {
					snap = *existing
				} else if providers.Forensics != nil {
					s, err := providers.Forensics.CaptureSnapshot(ctx, bb.Target())
					if err != nil {
						return nil, err
					}
					bb.SetForensicSnapshot(RoleForensics, s)
					snap = s
				} else {
					snap = synthesizeSnapshotFromFacts(bb.Target(), bb.Facts())
					bb.SetForensicSnapshot(RoleForensics, snap)
				}
				stateMu.Lock()
				captured = true
				stateMu.Unlock()
				return map[string]any{
					"snapshot_id":     snap.SnapshotID,
					"processes":       len(snap.Processes),
					"sockets":         len(snap.Sockets),
					"persistence":     len(snap.Persistence),
					"container_diffs": len(snap.ContainerDiffs),
					"auth_events":     len(snap.AuthEvents),
					"unread":          snap.Unread,
				}, nil
			},
		})

		reg.MustRegister(ToolSpec{
			Name:        "correlate_intrusion_artifacts",
			Hidden:      providers.Forensics == nil,
			Description: "Correlate suspicious sockets -> owning PIDs -> binary paths -> persistence hooks -> login events into a MITRE ATT&CK timeline.",
			ArgsSchema:  "{}",
			Handler: func(ctx context.Context, _ map[string]any) (any, error) {
				snapPtr, ok := bb.ForensicSnapshot()
				var snap ForensicSnapshotSummary
				switch {
				case ok && snapPtr != nil:
					snap = *snapPtr
				case providers.Forensics == nil:
					snap = synthesizeSnapshotFromFacts(bb.Target(), bb.Facts())
					bb.SetForensicSnapshot(RoleForensics, snap)
				default: // the facts of the last audit are no evidence, so they do not stand in for a snapshot that can be sealed
					var err error
					if snap, err = providers.Forensics.CaptureSnapshot(ctx, bb.Target()); err != nil {
						snap = synthesizeSnapshotFromFacts(bb.Target(), bb.Facts())
						break
					}
					bb.SetForensicSnapshot(RoleForensics, snap)
				}

				var analysis ForensicAnalysis
				if providers.Forensics != nil {
					a, err := providers.Forensics.AnalyzeSnapshot(ctx, snap, bb.Findings(), bb.TrapEvents())
					if err != nil {
						return nil, err
					}
					analysis = a
				}
				correlatedAnalysis, chainSummary := correlateSocketPIDPersistenceAuth(snap, analysis, bb.Findings(), bb.IntrusionAlerts())
				bb.SetForensicAnalysis(RoleForensics, correlatedAnalysis)
				if chainSummary != "" && bb.ForensicNarrative() == "" {
					bb.SetForensicNarrative(chainSummary)
				}

				if correlatedAnalysis.ActiveCompromise || len(correlatedAnalysis.Findings) > 0 {
					fIDs := make([]string, 0, len(correlatedAnalysis.Findings))
					for _, f := range correlatedAnalysis.Findings {
						fIDs = append(fIDs, f.ShortID())
					}
					status := HypothesisOpen
					if correlatedAnalysis.ActiveCompromise {
						status = HypothesisConfirmed
					}
					bb.UpsertHypothesis(RoleForensics, Hypothesis{
						ID:                   "HYP-DFIR-INTRUSION",
						Author:               RoleForensics,
						Claim:                firstNonEmpty(chainSummary, "Correlated volatile process, socket, persistence, and auth artifacts indicate host intrusion"),
						Status:               status,
						SupportingFindingIDs: fIDs,
						MITRETechniques:      correlatedAnalysis.MITRETechniques,
					})
				}

				stateMu.Lock()
				correlated = true
				stateMu.Unlock()
				return map[string]any{
					"active_compromise": correlatedAnalysis.ActiveCompromise,
					"dfir_findings":     len(correlatedAnalysis.Findings),
					"timeline_events":   len(correlatedAnalysis.Timeline),
					"mitre_techniques":  correlatedAnalysis.MITRETechniques,
				}, nil
			},
		})

		reg.MustRegister(ToolSpec{
			Name:        "seal_evidence_bundle",
			Hidden:      providers.Forensics == nil,
			Description: "Seal an immutable Ed25519-signed, SHA-256 Merkle-root cryptographic forensic evidence bag.",
			ArgsSchema:  `{"reason":"optional string"}`,
			Handler: func(ctx context.Context, args map[string]any) (any, error) {
				if existing, ok := bb.ForensicBundle(); ok && existing != nil && existing.BundleID != "" {
					return existing, nil
				}
				if providers.Forensics == nil {
					return map[string]any{"sealed": false, "reason": "no_forensics_provider_configured"}, nil
				}
				snapPtr, ok := bb.ForensicSnapshot()
				var snap ForensicSnapshotSummary
				if ok && snapPtr != nil {
					snap = *snapPtr
				} else {
					s, err := providers.Forensics.CaptureSnapshot(ctx, bb.Target())
					if err != nil {
						return nil, err
					}
					bb.SetForensicSnapshot(RoleForensics, s)
					snap = s
				}
				analysisPtr, ok := bb.ForensicAnalysis()
				var analysis ForensicAnalysis
				if ok && analysisPtr != nil {
					analysis = *analysisPtr
				} else {
					a, err := providers.Forensics.AnalyzeSnapshot(ctx, snap, bb.Findings(), bb.TrapEvents())
					if err != nil {
						return nil, err
					}
					analysis, _ = correlateSocketPIDPersistenceAuth(snap, a, bb.Findings(), bb.IntrusionAlerts())
					bb.SetForensicAnalysis(RoleForensics, analysis)
				}

				reason, _ := args["reason"].(string)
				if strings.TrimSpace(reason) == "" {
					reason = fmt.Sprintf("DFIR evidence preservation in mode %s", bb.Mode())
				}
				bundle, err := providers.Forensics.SealEvidenceBundle(ctx, SealBundleRequest{
					Target:   bb.Target(),
					Snapshot: snap,
					Analysis: analysis,
					Encrypt:  bb.EncryptForensicBundle(),
					Reason:   reason,
				})
				if err != nil {
					return nil, err
				}
				if len(bundle.Timeline) == 0 && len(analysis.Timeline) > 0 {
					bundle.Timeline = analysis.Timeline
				}
				if len(bundle.Findings) == 0 && len(analysis.Findings) > 0 {
					bundle.Findings = analysis.Findings
				}
				bb.SetForensicBundle(RoleForensics, bundle)
				return bundle, nil
			},
		})
		return reg
	}

	playbook := func(ctx context.Context, tools *ToolRegistry, bb *Blackboard) (string, error) {
		stateMu.Lock()
		needCap := !captured
		stateMu.Unlock()
		if needCap {
			if _, err := tools.Execute(ctx, "capture_forensic_snapshot", nil); err != nil {
				return "", err
			}
		}
		stateMu.Lock()
		needCorr := !correlated
		stateMu.Unlock()
		if needCorr {
			if _, err := tools.Execute(ctx, "correlate_intrusion_artifacts", nil); err != nil {
				return "", err
			}
		}
		shouldSeal := bb.HasActiveCompromise() || bb.Mode() == ModeEmergencyIR || bb.Mode() == ModeIntrusionHunt
		if _, alreadySealed := bb.ForensicBundle(); !alreadySealed && shouldSeal && providers.Forensics != nil {
			if _, err := tools.Execute(ctx, "seal_evidence_bundle", map[string]any{
				"reason": "mandatory DFIR evidence preservation on active compromise or hunt mode",
			}); err != nil {
				return "", err
			}
		}

		narrative := bb.ForensicNarrative()
		if fb, ok := bb.ForensicBundle(); ok && fb != nil {
			msg := fmt.Sprintf("DFIR triage sealed evidence bundle %s (merkle=%s) with %d timeline events.", fb.BundleID, shortHex(fb.MerkleRoot, 16), len(fb.Timeline))
			if narrative == "" {
				bb.SetForensicNarrative(msg)
			}
			return firstNonEmpty(narrative, msg), nil
		}
		return firstNonEmpty(narrative, "DFIR snapshot triage completed with zero active compromise artifacts requiring bundle sealing."), nil
	}

	return AgentSpec{
		Role:             RoleForensics,
		MaxSteps:         DefaultSpecialistMaxSteps,
		Instructions:     "Conduct hypothesis-driven DFIR triage: capture a read-only volatile snapshot, correlate suspicious sockets to PIDs, persistence hooks, and login events mapped to MITRE ATT&CK, and seal an Ed25519 cryptographic evidence bundle when compromise or emergency IR is present.",
		BuildTools:       buildTools,
		FallbackPlaybook: playbook,
		EnsureInvariants: playbook,
	}
}

// NewResponseAgentSpec constructs ResponseAgent (MaxSteps=4) to synthesize conflict-free Top-5 + KEV+Public
// hardening steps (verifying egress rules never block canary callbacks), execute policy-gated emergency containment
// with forensic-freeze-first enforcement, and anchor the mission summary into *security.Ledger.
func NewResponseAgentSpec(providers Providers, ledger *security.Ledger, ledgerHook func(security.LedgerEntry)) AgentSpec {
	var stateMu sync.Mutex
	var hardened, contained, ledgerWritten bool

	appendLedgerOnce := func(bb *Blackboard) {
		stateMu.Lock()
		if ledgerWritten || ledger == nil {
			stateMu.Unlock()
			return
		}
		ledgerWritten = true
		stateMu.Unlock()

		entry, err := AppendMissionLedgerEntry(ledger, bb)
		if err == nil && ledgerHook != nil {
			ledgerHook(entry)
		}
	}

	buildTools := func(bb *Blackboard) *ToolRegistry {
		reg := NewToolRegistry()
		reg.MustRegister(ToolSpec{
			Name:        "synthesize_hardening_plan",
			Description: "Rank Top-5 + uncapped KEV+Public remediation steps and verify egress rules do not block canary callbacks or management access.",
			ArgsSchema:  "{}",
			Handler: func(_ context.Context, _ map[string]any) (any, error) {
				plan := buildConflictCheckedHardeningPlan(bb)
				bb.SetHardeningPlan(plan)
				stateMu.Lock()
				hardened = true
				stateMu.Unlock()
				return map[string]any{
					"top_push_count":        len(plan.TopPushFindings),
					"steps_count":           len(plan.Steps),
					"allowed_canary_egress": plan.AllowedCanaryEgress,
					"conflicts_resolved":    plan.ConflictsResolved,
				}, nil
			},
		})

		reg.MustRegister(ToolSpec{
			Name:        "trigger_emergency_containment",
			Description: "Evaluate and execute policy-gated emergency stop-bleeding containment after guaranteeing pre-containment forensic evidence freeze.",
			ArgsSchema:  "{}",
			Handler: func(ctx context.Context, _ map[string]any) (any, error) {
				if !bb.HasActiveCompromise() {
					return map[string]any{
						"triggered": false,
						"reason":    "no_deterministic_active_compromise",
					}, nil
				}
				if providers.Containment == nil {
					return map[string]any{
						"triggered": false,
						"reason":    "no_containment_provider_configured",
					}, nil
				}

				// Forensic-Freeze-First Invariant: guarantee volatile DFIR bundle is sealed before any containment call.
				bundlePtr, hasBundle := bb.ForensicBundle()
				if (!hasBundle || bundlePtr == nil) && providers.Forensics != nil {
					snap, err := providers.Forensics.CaptureSnapshot(ctx, bb.Target())
					if err != nil {
						return nil, fmt.Errorf("pre-containment forensic snapshot failed: %w", err)
					}
					bb.SetForensicSnapshot(RoleResponse, snap)
					analysis, err := providers.Forensics.AnalyzeSnapshot(ctx, snap, bb.Findings(), bb.TrapEvents())
					if err != nil {
						return nil, fmt.Errorf("pre-containment forensic analysis failed: %w", err)
					}
					analysis, _ = correlateSocketPIDPersistenceAuth(snap, analysis, bb.Findings(), bb.IntrusionAlerts())
					bb.SetForensicAnalysis(RoleResponse, analysis)
					sealed, err := providers.Forensics.SealEvidenceBundle(ctx, SealBundleRequest{
						Target:   bb.Target(),
						Snapshot: snap,
						Analysis: analysis,
						Encrypt:  bb.EncryptForensicBundle(),
						Reason:   "mandatory pre-containment forensic freeze",
					})
					if err != nil {
						return nil, fmt.Errorf("pre-containment forensic bundle seal failed: %w", err)
					}
					bb.SetForensicBundle(RoleResponse, sealed)
					bundlePtr = &sealed
				}

				summary, err := providers.Containment.EvaluateAndContain(ctx, ContainmentRequest{
					Target:                bb.Target(),
					Findings:              bb.Findings(),
					Alerts:                bb.IntrusionAlerts(),
					ForensicBundle:        bundlePtr,
					RequireForensicFreeze: true,
					RequestedMode:         bb.ContainmentMode(),
				})
				if err != nil {
					return nil, err
				}
				if bundlePtr != nil {
					if summary.ForensicBundleID == "" {
						summary.ForensicBundleID = bundlePtr.BundleID
					}
					if summary.ForensicMerkleRoot == "" {
						summary.ForensicMerkleRoot = bundlePtr.MerkleRoot
					}
					if summary.ForensicBundlePath == "" {
						summary.ForensicBundlePath = bundlePtr.BundlePath
					}
					summary.ForensicFrozen = true
				}
				bb.SetContainmentSummary(summary)
				stateMu.Lock()
				contained = true
				stateMu.Unlock()
				return summary, nil
			},
		})

		if shouldExposeAutoDefenseTools(bb, providers) {
			registerAutoDefenseTools(reg, bb, providers)
		}
		return reg
	}

	playbook := func(ctx context.Context, tools *ToolRegistry, bb *Blackboard) (string, error) {
		if bb.HasActiveAnomaly() && (providers.WAF != nil || providers.Firewall != nil) {
			if err := runDeterministicAnomalyMitigation(ctx, tools, bb, providers); err != nil {
				return "", err
			}
		}

		stateMu.Lock()
		needHarden := !hardened
		stateMu.Unlock()
		if needHarden {
			if _, err := tools.Execute(ctx, "synthesize_hardening_plan", nil); err != nil {
				return "", err
			}
		}
		stateMu.Lock()
		needContain := !contained
		stateMu.Unlock()
		if needContain && bb.HasActiveCompromise() && providers.Containment != nil {
			if _, err := tools.Execute(ctx, "trigger_emergency_containment", nil); err != nil {
				return "", err
			}
		}

		appendLedgerOnce(bb)

		hp := bb.HardeningPlan()
		wafCount := len(bb.WAFActions())
		fwCount := len(bb.FirewallActions())
		if wafCount > 0 || fwCount > 0 {
			return fmt.Sprintf("Executed autonomous defense (%d WAF action(s), %d firewall hot-deploy action(s)) and synthesized %d hardening steps.", wafCount, fwCount, len(hp.Steps)), nil
		}
		if cs, ok := bb.ContainmentSummary(); ok && cs != nil && cs.Triggered {
			return fmt.Sprintf("Synthesized %d conflict-checked hardening steps and executed emergency containment (%s) linked to forensic bundle %s.", len(hp.Steps), cs.Mode, cs.ForensicBundleID), nil
		}
		return fmt.Sprintf("Synthesized %d conflict-checked hardening steps across %d prioritized findings.", len(hp.Steps), len(hp.TopPushFindings)), nil
	}

	instructions := "Synthesize conflict-free Top-5 + KEV+Public hardening steps (ensuring egress restrictions exempt canary callback endpoints), invoke policy-gated emergency containment when active compromise is present, and finalize response."
	if providers.WAF != nil || providers.Firewall != nil {
		instructions = "Synthesize conflict-free Top-5 + KEV+Public hardening steps (ensuring egress restrictions exempt canary callback endpoints), invoke policy-gated emergency containment when active compromise is present, and when active anomaly evidence and auto_defense_policy permit, inspect live WAF and firewall state, preview structured WAF predicates, update TTL-bounded WAF rules, and hot-apply anti-lockout-verified firewall rules."
	}

	return AgentSpec{
		Role:             RoleResponse,
		MaxSteps:         DefaultSpecialistMaxSteps,
		Instructions:     instructions,
		BuildTools:       buildTools,
		FallbackPlaybook: playbook,
		EnsureInvariants: playbook,
	}
}

// AppendMissionLedgerEntry anchors a tamper-evident SHA-256 hash-chain record summarizing the multi-agent mission into *security.Ledger.
func AppendMissionLedgerEntry(ledger *security.Ledger, bb *Blackboard) (security.LedgerEntry, error) {
	if ledger == nil {
		return security.LedgerEntry{}, nil
	}
	details := map[string]string{
		"mission_id":         bb.MissionID(),
		"initial_mode":       string(bb.InitialMode()),
		"final_mode":         string(bb.Mode()),
		"facts_count":        strconv.Itoa(bb.FactsCount()),
		"findings_count":     strconv.Itoa(len(bb.Findings())),
		"zero_trust":         bb.ZeroTrust().Summary(),
		"decoy_proposals":    strconv.Itoa(len(bb.DecoyProposals())),
		"hardening_steps":    strconv.Itoa(len(bb.HardeningPlan().Steps)),
		"anomalies_count":    strconv.Itoa(len(bb.Anomalies())),
		"waf_actions":        strconv.Itoa(len(bb.WAFActions())),
		"firewall_actions":   strconv.Itoa(len(bb.FirewallActions())),
		"llm_calls":          strconv.Itoa(bb.TokenUsage().LLMCalls),
		"total_tokens":       strconv.Itoa(bb.TokenUsage().TotalTokens),
		"fallback_triggered": strconv.FormatBool(bb.TokenUsage().FallbackTriggered),
	}
	if fb, ok := bb.ForensicBundle(); ok && fb != nil {
		details["forensic_bundle_id"] = fb.BundleID
		details["forensic_merkle_root"] = fb.MerkleRoot
	}
	if cs, ok := bb.ContainmentSummary(); ok && cs != nil {
		details["containment_mode"] = cs.Mode
		details["containment_triggered"] = strconv.FormatBool(cs.Triggered)
		details["containment_actions"] = strconv.Itoa(len(cs.Actions))
	}
	targetRef := firstNonEmpty(bb.Target().TargetID, bb.Target().Host, bb.Target().Raw, "target")
	return ledger.Append("agents.mission_completed", "agents.response", targetRef, details)
}

func summarizeMissionStateForPlanner(bb *Blackboard, phase int) map[string]any {
	target := bb.Target()
	graph := bb.AssetGraph()
	findings := bb.Findings()
	sevCounts := make(map[string]int)
	publicKEV := 0
	for _, f := range findings {
		sevCounts[string(f.Severity)]++
		if f.IsPublicKEV() {
			publicKEV++
		}
	}
	return map[string]any{
		"phase":               phase,
		"mission_mode":        string(bb.Mode()),
		"active_compromise":   bb.HasActiveCompromise(),
		"target_kind":         string(target.Kind),
		"supports_l1":         target.SupportsL1(),
		"l0_collected":        bb.L0Collected(),
		"l1_collected":        bb.L1Collected(),
		"facts_count":         bb.FactsCount(),
		"topology_nodes":      len(graph.Nodes),
		"topology_edges":      len(graph.Edges),
		"new_l2_nodes":        bb.NewL2NodeCount(),
		"findings_count":      len(findings),
		"severity_counts":     sevCounts,
		"public_kev_findings": publicKEV,
		"anomalies_count":     len(bb.Anomalies()),
		"fast_triage":         bb.FastTriage(),
		"completed_agents":    completedAgentNames(bb),
	}
}

func buildDeterministicCommanderDAG(bb *Blackboard, phase int) ExecutionDAG {
	mode := bb.Mode()
	activeComp := bb.HasActiveCompromise()
	if activeComp && mode.Rank() < ModeEmergencyIR.Rank() {
		mode = ModeEmergencyIR
	}

	if phase >= 2 {
		var preResponseTasks []SpecialistTask
		reasons := []string{}

		if (activeComp || mode != ModePostureDefense) && !bb.IsAgentCompleted(RoleForensics) {
			preResponseTasks = append(preResponseTasks, SpecialistTask{
				Agent:     RoleForensics,
				Objective: "Execute emergency DFIR snapshot capture, socket-to-PID-to-persistence correlation, and Ed25519 evidence bag sealing",
				DependsOn: []AgentRole{RoleSurface, RoleIdentity},
			})
			reasons = append(reasons, "active compromise escalation requires DFIR evidence freeze")
		}
		if bb.NewL2NodeCount() > 0 {
			preResponseTasks = append(preResponseTasks, SpecialistTask{
				Agent:     RoleDeception,
				Objective: "Refresh stack-matched canary decoys across newly discovered L2 topology nodes",
				DependsOn: []AgentRole{RoleSurface},
			})
			reasons = append(reasons, fmt.Sprintf("%d new L2 topology nodes discovered", bb.NewL2NodeCount()))
		}

		var stages []DAGStage
		if len(preResponseTasks) > 0 {
			stages = append(stages, DAGStage{
				StageID:  "p2-escalation-triage",
				Parallel: len(preResponseTasks) > 1,
				Tasks:    preResponseTasks,
			})
		}
		stages = append(stages, DAGStage{
			StageID:  "p2-response",
			Parallel: false,
			Tasks: []SpecialistTask{
				{
					Agent:     RoleResponse,
					Objective: "Synthesize conflict-checked hardening plan and execute forensic-frozen emergency containment",
					DependsOn: []AgentRole{RoleForensics, RoleDeception},
				},
			},
		})
		reason := strings.Join(reasons, "; ")
		if reason == "" {
			reason = "Phase 2 dynamic re-plan finalizing response"
		}
		return ExecutionDAG{
			Phase:           phase,
			RecommendedMode: mode,
			Reason:          reason,
			Stages:          stages,
		}
	}

	// Phase 1 fast-triage anomaly decomposition: skip slow full-surface recon and move directly
	// to DFIR (only when host compromise + L1 host access) and ResponseAgent WAF/firewall defense.
	if bb.FastTriage() && bb.HasActiveAnomaly() {
		var stages []DAGStage
		if (activeComp || bb.HasHostCompromiseAnomaly()) && bb.Target().SupportsL1() {
			stages = append(stages, DAGStage{
				StageID:  "p1-anomaly-dfir",
				Parallel: false,
				Tasks: []SpecialistTask{
					{
						Agent:     RoleForensics,
						Objective: "Capture rapid DFIR volatile snapshot and seal Ed25519 evidence bundle for host compromise anomaly",
					},
				},
			})
		}
		stages = append(stages, DAGStage{
			StageID:  "p1-anomaly-response",
			Parallel: false,
			Tasks: []SpecialistTask{
				{
					Agent:     RoleResponse,
					Objective: "Mitigate active anomaly via policy-gated WAF rule modification and firewall hot-deployment",
				},
			},
		})
		return ExecutionDAG{
			Phase:           1,
			RecommendedMode: mode,
			Reason:          "Fast-triage autonomous defense decomposition for active anomaly wakeup",
			Stages:          stages,
		}
	}

	// Phase 1 initial decomposition
	stages := []DAGStage{
		{
			StageID:  "p1-recon-audit",
			Parallel: true,
			Tasks: []SpecialistTask{
				{
					Agent:     RoleSurface,
					Objective: "Run external L0 recon, L2 proxy/socket topology discovery, and reachable N-day KEV/EPSS verification",
				},
				{
					Agent:     RoleIdentity,
					Objective: "Run L1 host collection, SSH/sudoers/docker privilege pivot audit, and static secret blast-radius correlation",
				},
			},
		},
	}

	if activeComp || mode != ModePostureDefense {
		stages = append(stages, DAGStage{
			StageID:  "p1-dfir-deception",
			Parallel: true,
			Tasks: []SpecialistTask{
				{
					Agent:     RoleForensics,
					Objective: "Capture DFIR volatile snapshot, build MITRE ATT&CK timeline, and seal Ed25519 evidence bundle",
					DependsOn: []AgentRole{RoleSurface, RoleIdentity},
				},
				{
					Agent:     RoleDeception,
					Objective: "Fingerprint target stack and propose contextual canary decoys and tarpit lures",
					DependsOn: []AgentRole{RoleSurface, RoleIdentity},
				},
			},
		})
	} else {
		stages = append(stages, DAGStage{
			StageID:  "p1-deception",
			Parallel: false,
			Tasks: []SpecialistTask{
				{
					Agent:     RoleDeception,
					Objective: "Fingerprint target stack and propose contextual canary decoys and tarpit lures",
					DependsOn: []AgentRole{RoleSurface, RoleIdentity},
				},
			},
		})
	}

	stages = append(stages, DAGStage{
		StageID:  "p1-response",
		Parallel: false,
		Tasks: []SpecialistTask{
			{
				Agent:     RoleResponse,
				Objective: "Synthesize conflict-checked Top-5 + KEV+Public hardening plan and evaluate containment policy",
				DependsOn: []AgentRole{RoleSurface, RoleIdentity, RoleDeception},
			},
		},
	})

	reason := "Initial single-target multi-agent defense decomposition"
	if activeComp {
		reason = "Initial emergency IR decomposition due to active intrusion indicators"
	}
	return ExecutionDAG{
		Phase:           1,
		RecommendedMode: mode,
		Reason:          reason,
		Stages:          stages,
	}
}

func parseOrBuildCommanderDAG(bb *Blackboard, phase int, args map[string]any) (ExecutionDAG, error) {
	fallback := buildDeterministicCommanderDAG(bb, phase)
	if len(args) == 0 {
		return fallback, nil
	}

	mode := fallback.RecommendedMode
	if rawMode, ok := args["recommended_mode"].(string); ok && MissionMode(strings.TrimSpace(rawMode)).Valid() {
		candidate := MissionMode(strings.TrimSpace(rawMode))
		if candidate.Rank() >= mode.Rank() {
			mode = candidate
		}
	}
	reason, _ := args["reason"].(string)
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = fallback.Reason
	}

	rawStages, ok := args["stages"].([]any)
	if !ok || len(rawStages) == 0 {
		fallback.RecommendedMode = mode
		fallback.Reason = reason
		return fallback, nil
	}

	var parsedStages []DAGStage
	hasResponse := false
	for idx, item := range rawStages {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		stageID, _ := m["stage_id"].(string)
		stageID = strings.TrimSpace(stageID)
		if stageID == "" {
			stageID = fmt.Sprintf("p%d-stage-%d", phase, idx+1)
		}
		roles := extractSpecialistRoles(m)
		if len(roles) == 0 {
			continue
		}
		parallel, ok := m["parallel"].(bool)
		if !ok {
			parallel = len(roles) > 1
		}
		tasks := make([]SpecialistTask, 0, len(roles))
		for _, r := range roles {
			if r == RoleResponse {
				hasResponse = true
			}
			tasks = append(tasks, SpecialistTask{
				Agent:     r,
				Objective: fmt.Sprintf("Execute %s specialist tasks for phase %d", r, phase),
			})
		}
		parsedStages = append(parsedStages, DAGStage{
			StageID:  stageID,
			Parallel: parallel && len(tasks) > 1,
			Tasks:    tasks,
		})
	}

	if len(parsedStages) == 0 {
		return fallback, nil
	}
	// Guarantee ForensicsAgent is included in Phase 2 when active compromise requires DFIR freeze.
	if phase >= 2 && (bb.HasActiveCompromise() || mode != ModePostureDefense) && !bb.IsAgentCompleted(RoleForensics) && !dagContainsRole(parsedStages, RoleForensics) {
		dfirStage := DAGStage{
			StageID:  "p2-forensics-freeze",
			Parallel: false,
			Tasks: []SpecialistTask{
				{
					Agent:     RoleForensics,
					Objective: "Execute mandatory DFIR snapshot capture and Ed25519 evidence bag sealing",
				},
			},
		}
		parsedStages = append([]DAGStage{dfirStage}, parsedStages...)
	}
	// Guarantee ResponseAgent always concludes the DAG.
	if !hasResponse {
		parsedStages = append(parsedStages, DAGStage{
			StageID:  fmt.Sprintf("p%d-response", phase),
			Parallel: false,
			Tasks: []SpecialistTask{
				{
					Agent:     RoleResponse,
					Objective: "Synthesize conflict-checked hardening steps and evaluate emergency containment",
				},
			},
		})
	}

	return ExecutionDAG{
		Phase:           phase,
		RecommendedMode: mode,
		Reason:          reason,
		Stages:          parsedStages,
	}, nil
}

func extractSpecialistRoles(stageMap map[string]any) []AgentRole {
	var out []AgentRole
	seen := make(map[AgentRole]bool)
	addRole := func(raw string) {
		r := AgentRole(strings.ToLower(strings.TrimSpace(raw)))
		if r.IsSpecialist() && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}

	switch agentsField := stageMap["agents"].(type) {
	case []string:
		for _, s := range agentsField {
			addRole(s)
		}
	case []any:
		for _, item := range agentsField {
			if s, ok := item.(string); ok {
				addRole(s)
			}
		}
	}
	if tasksField, ok := stageMap["tasks"].([]any); ok {
		for _, item := range tasksField {
			if tm, ok := item.(map[string]any); ok {
				if s, ok := tm["agent"].(string); ok {
					addRole(s)
				}
			}
		}
	}
	return out
}

func dagContainsRole(stages []DAGStage, target AgentRole) bool {
	for _, st := range stages {
		for _, t := range st.Tasks {
			if t.Agent == target {
				return true
			}
		}
	}
	return false
}

func formatDAGSummary(dag ExecutionDAG) string {
	parts := make([]string, 0, len(dag.Stages))
	for _, st := range dag.Stages {
		names := make([]string, 0, len(st.Tasks))
		for _, t := range st.Tasks {
			names = append(names, string(t.Agent))
		}
		parts = append(parts, fmt.Sprintf("%s(%s)", st.StageID, strings.Join(names, "+")))
	}
	return fmt.Sprintf("Phase %d execution plan committed in mode %s: %s.", dag.Phase, dag.RecommendedMode, strings.Join(parts, " -> "))
}

func inferTopologyFromFacts(root TargetSpec, facts []core.Fact) AssetGraph {
	rootID := firstNonEmpty(root.TargetID, root.Host, root.Raw, "root")
	g := AssetGraph{RootTargetID: rootID}

	for _, f := range facts {
		kind := strings.ToLower(strings.TrimSpace(f.Kind))
		switch kind {
		case "proxy_route", "proxy.route", "reverse_proxy", "upstream":
			upstream := strFromMap(f.Data, "upstream", "backend", "target", "upstream_host")
			prefix := strFromMap(f.Data, "route", "prefix", "route_prefix", "location")
			if upstream != "" {
				nodeID := "upstream:" + upstream
				g.Nodes = append(g.Nodes, AssetNode{
					ID:        nodeID,
					Kind:      "upstream",
					Host:      upstream,
					Role:      "proxy_backend",
					Internal:  true,
					Reachable: true,
				})
				g.Edges = append(g.Edges, AssetEdge{
					FromID:   rootID,
					ToID:     nodeID,
					Relation: "proxies_to",
					Detail:   prefix,
				})
			}
		case "container", "docker_container", "docker.container", "compose_service", "compose.service":
			name := firstNonEmpty(strFromMap(f.Data, "name", "service", "container_name"), f.Key)
			if name != "" {
				nodeID := "container:" + name
				g.Nodes = append(g.Nodes, AssetNode{
					ID:        nodeID,
					Kind:      "container",
					Host:      name,
					Role:      strFromMap(f.Data, "image", "role"),
					Internal:  true,
					Reachable: false,
				})
				g.Edges = append(g.Edges, AssetEdge{
					FromID:   rootID,
					ToID:     nodeID,
					Relation: "hosts_container",
				})
			}
		case "tls_cert", "tls.certificate", "ct_subdomain", "tls.ct_subdomains":
			for _, san := range sliceFromMap(f.Data, "sans", "subdomains") {
				if san != "" && san != root.Host {
					nodeID := "san:" + san
					g.Nodes = append(g.Nodes, AssetNode{
						ID:        nodeID,
						Kind:      "subdomain",
						Host:      san,
						Role:      "tls_san",
						Internal:  false,
						Reachable: true,
					})
					g.Edges = append(g.Edges, AssetEdge{
						FromID:   rootID,
						ToID:     nodeID,
						Relation: "san_subdomain",
					})
				}
			}
		}
	}
	return g
}

func enrichSurfaceMultiHopPaths(findings []core.Finding, facts []core.Fact, graph AssetGraph) []core.Finding {
	if len(findings) == 0 {
		return nil
	}
	var edgeLayer string
	for _, f := range facts {
		lk := strings.ToLower(f.Kind)
		if lk == "cdn_edge" || lk == "external.cdn_exposure" || lk == "external_exposure" || lk == "external.exposure" || lk == "service_banner" || lk == "service.banner" {
			if cdn := strFromMap(f.Data, "cdn", "cdn_provider", "edge_provider", "server"); cdn != "" {
				edgeLayer = cdn
				break
			}
		}
	}

	out := make([]core.Finding, len(findings))
	for i, f := range findings {
		cp := cloneFinding(f)
		if len(cp.AttackPath) == 0 && cp.Reachability.IsPublic() {
			var hops []string
			if edgeLayer != "" {
				hops = append(hops, "internet -> edge/"+edgeLayer)
			} else {
				hops = append(hops, "internet")
			}
			if len(graph.Edges) > 0 {
				hops = append(hops, fmt.Sprintf("%s (%d L2 edges)", firstNonEmpty(cp.Asset.Host, graph.RootTargetID, "target"), len(graph.Edges)))
			}
			targetLabel := firstNonEmpty(cp.Asset.Location, cp.Asset.Name, cp.RuleID)
			if cp.Vuln != nil && cp.Vuln.CVE != "" {
				targetLabel += " [" + cp.Vuln.CVE + "]"
			}
			hops = append(hops, targetLabel)
			cp.AttackPath = hops
		}
		out[i] = cp
	}
	return out
}

func correlateIdentityAndSecretPivots(facts []core.Fact, findings []core.Finding, graph AssetGraph) ([]string, []core.Finding, []string) {
	var dockerUsers, sudoNopasswdUsers []string
	var secretLocations []string

	for _, f := range facts {
		lk := strings.ToLower(strings.TrimSpace(f.Kind))
		switch {
		case strings.Contains(lk, "docker") || lk == "group_membership":
			grp := strings.ToLower(strFromMap(f.Data, "group", "group_name"))
			if grp == "docker" || strings.Contains(strings.ToLower(f.Key), "docker") {
				for _, u := range sliceFromMap(f.Data, "members", "users") {
					dockerUsers = mergeUniqueStrings(dockerUsers, []string{u})
				}
				if u := strFromMap(f.Data, "user", "username"); u != "" {
					dockerUsers = mergeUniqueStrings(dockerUsers, []string{u})
				}
			}
		case lk == "host.user": // a rule of host.sudoer may cover a few commands only
			if np, ok := f.Data["nopasswd"].(bool); ok && np {
				if u := strFromMap(f.Data, "username"); u != "" {
					sudoNopasswdUsers = mergeUniqueStrings(sudoNopasswdUsers, []string{u})
				}
			}
		case strings.Contains(lk, "secret") || strings.Contains(lk, "env"):
			if loc := firstNonEmpty(strFromMap(f.Data, "path", "file", "location"), f.Key); loc != "" {
				secretLocations = mergeUniqueStrings(secretLocations, []string{loc})
			}
		}
	}

	var dbNodes []string
	for _, n := range graph.Nodes {
		lk := strings.ToLower(n.Kind + " " + n.Role + " " + n.Host)
		if strings.Contains(lk, "db") || strings.Contains(lk, "postgres") || strings.Contains(lk, "redis") || strings.Contains(lk, "mysql") || n.Internal {
			if n.Role != "root_target" {
				dbNodes = mergeUniqueStrings(dbNodes, []string{firstNonEmpty(n.Host, n.ID)})
			}
		}
	}

	var pivots []string
	var updated []core.Finding
	var supportingIDs []string

	for _, f := range findings {
		mod := strings.ToLower(f.Module)
		rule := strings.ToLower(f.RuleID)
		if mod != "identity" && mod != "secrets" && !strings.Contains(rule, "ssh") && !strings.Contains(rule, "sudo") && !strings.Contains(rule, "docker") && !strings.Contains(rule, "secret") {
			continue
		}
		supportingIDs = mergeUniqueStrings(supportingIDs, []string{f.ShortID()})
		cp := cloneFinding(f)

		switch {
		case strings.Contains(rule, "docker") || len(dockerUsers) > 0 && strings.Contains(rule, "ssh"):
			hop := "ssh/account access -> docker group socket -> host root equivalence"
			if len(secretLocations) > 0 {
				hop += " -> static secrets (" + strconv.Itoa(len(secretLocations)) + " files)"
			}
			pivots = mergeUniqueStrings(pivots, []string{hop})
			if len(cp.AttackPath) == 0 {
				cp.AttackPath = strings.Split(hop, " -> ")
				updated = append(updated, cp)
			}
		case strings.Contains(rule, "sudo"):
			hop := "account compromise -> NOPASSWD sudoers -> root privilege escalation"
			pivots = mergeUniqueStrings(pivots, []string{hop})
			if len(cp.AttackPath) == 0 {
				cp.AttackPath = strings.Split(hop, " -> ")
				updated = append(updated, cp)
			}
		case mod == "secrets" || strings.Contains(rule, "secret"):
			hop := fmt.Sprintf("static credential exposure (%s) -> lateral pivot", firstNonEmpty(cp.Asset.Location, cp.RuleID))
			if len(dbNodes) > 0 {
				hop += fmt.Sprintf(" -> %d internal L2 service(s)", len(dbNodes))
			}
			pivots = mergeUniqueStrings(pivots, []string{hop})
			if len(cp.AttackPath) == 0 {
				cp.AttackPath = strings.Split(hop, " -> ")
				updated = append(updated, cp)
			}
		}
	}

	if len(pivots) == 0 {
		if len(dockerUsers) > 0 {
			pivots = append(pivots, fmt.Sprintf("docker-group membership (%d user(s)) grants host-root equivalence", len(dockerUsers)))
		}
		if len(sudoNopasswdUsers) > 0 {
			pivots = append(pivots, fmt.Sprintf("NOPASSWD sudoers (%d user(s)) enables passwordless root pivot", len(sudoNopasswdUsers)))
		}
	}
	return pivots, updated, supportingIDs
}

func deriveStackFromBlackboard(bb *Blackboard) StackFingerprint {
	cur := bb.Stack()
	graph := bb.AssetGraph()
	for _, n := range graph.Nodes {
		label := strings.ToLower(n.Kind + " " + n.Role + " " + n.Host)
		if strings.Contains(label, "postgres") {
			cur.Databases = mergeUniqueStrings(cur.Databases, []string{"postgresql"})
		}
		if strings.Contains(label, "redis") {
			cur.Databases = mergeUniqueStrings(cur.Databases, []string{"redis"})
		}
		if strings.Contains(label, "mysql") {
			cur.Databases = mergeUniqueStrings(cur.Databases, []string{"mysql"})
		}
		if strings.Contains(label, "nginx") {
			cur.ReverseProxies = mergeUniqueStrings(cur.ReverseProxies, []string{"nginx"})
		}
		if strings.Contains(label, "caddy") {
			cur.ReverseProxies = mergeUniqueStrings(cur.ReverseProxies, []string{"caddy"})
		}
		if strings.Contains(label, "traefik") {
			cur.ReverseProxies = mergeUniqueStrings(cur.ReverseProxies, []string{"traefik"})
		}
	}
	for _, f := range bb.Findings() {
		loc := strings.TrimSpace(f.Asset.Location)
		if strings.Contains(loc, "compose.y") || strings.Contains(loc, "docker-compose") {
			if idx := strings.LastIndex(loc, "/"); idx > 0 {
				cur.ComposeDirs = mergeUniqueStrings(cur.ComposeDirs, []string{loc[:idx]})
			}
		}
	}
	return cur
}

func buildStackMatchedDecoys(
	target TargetSpec,
	stack StackFingerprint,
	findings []core.Finding,
	callbackURL string,
) ([]DecoyProposal, []TarpitLureRecommendation) {
	targetID := firstNonEmpty(target.TargetID, target.Host, "target")
	host := firstNonEmpty(target.Host, target.TargetID)
	cbHost := extractCallbackHost(callbackURL)

	// Paths come from the target's facts; target.LocalPath is where KYUU read them, not a path on the target.
	composeDir := "/srv/app"
	if len(stack.ComposeDirs) > 0 {
		composeDir = stack.ComposeDirs[0]
	} else if len(stack.AppPaths) > 0 {
		composeDir = stack.AppPaths[0]
	}

	framework := "service"
	if len(stack.Frameworks) > 0 {
		framework = stack.Frameworks[0]
	}
	proxy := "reverse-proxy"
	if len(stack.ReverseProxies) > 0 {
		proxy = stack.ReverseProxies[0]
	}
	db := "postgresql"
	if len(stack.Databases) > 0 {
		db = stack.Databases[0]
	}

	prefix := "/api/v1"
	if len(stack.ProxyPrefixes) > 0 {
		prefix = strings.TrimRight(stack.ProxyPrefixes[0], "/")
		if prefix == "" {
			prefix = "/api"
		}
	}

	appSlug := deriveEnvSlug(composeDir, framework)
	envVarName, envFile := stackMatchedEnvCanary(framework, db, appSlug, composeDir)

	var relatedIDs []string
	for i, f := range findings {
		if i >= 3 {
			break
		}
		relatedIDs = append(relatedIDs, f.ShortID())
	}

	runbookPath := composeDir + "/ops-" + strings.ToLower(framework) + "-failover-runbook.md"
	internalRoute := prefix + "/_internal/" + strings.ToLower(framework) + "-diagnostics-session"

	proposals := []DecoyProposal{
		{
			PluginID:        "trap.fake_env",
			Tier:            core.TrapTierInternal,
			TargetID:        targetID,
			Host:            host,
			Location:        envFile,
			EnvVarName:      envVarName,
			StackContext:    fmt.Sprintf("framework=%s datastore=%s dir=%s", framework, db, composeDir),
			Reason:          fmt.Sprintf("Tier-1 internal env credential canary matched to %s + %s deployment directory", framework, db),
			RelatedFindings: relatedIDs,
			CallbackHost:    cbHost,
			Priority:        1,
		},
		{
			PluginID:        "trap.fake_ops_doc",
			Tier:            core.TrapTierInternal,
			TargetID:        targetID,
			Host:            host,
			Location:        runbookPath,
			RunbookPath:     runbookPath,
			StackContext:    fmt.Sprintf("proxy=%s framework=%s datastore=%s", proxy, framework, db),
			Reason:          fmt.Sprintf("Tier-1 internal failover runbook lure placed inside %s operations path", composeDir),
			RelatedFindings: relatedIDs,
			CallbackHost:    cbHost,
			Priority:        2,
		},
		{
			PluginID:        "trap.proxy_route",
			Tier:            core.TrapTierExternal,
			TargetID:        targetID,
			Host:            host,
			Location:        internalRoute,
			DecoyRoute:      internalRoute,
			StackContext:    fmt.Sprintf("proxy=%s prefix=%s framework=%s", proxy, prefix, framework),
			Reason:          fmt.Sprintf("Tier-2 external recon route aligned with %s upstream prefix %s", proxy, prefix),
			RelatedFindings: relatedIDs,
			CallbackHost:    cbHost,
			Priority:        3,
		},
	}

	lures := []TarpitLureRecommendation{
		{
			RoutePrefix:   internalRoute,
			TemplateID:    "mfa_step_up_loop",
			StackMatch:    fmt.Sprintf("%s+%s", proxy, framework),
			IsolationNote: "Deploy strictly inside isolated zero-egress container network",
			Reason:        fmt.Sprintf("Diverts automated scanners probing %s admin/debug routes into deterministic MFA drift loop", prefix),
		},
	}
	return proposals, lures
}

func deriveEnvSlug(composeDir, framework string) string {
	base := composeDir
	if idx := strings.LastIndex(base, "/"); idx >= 0 && idx+1 < len(base) {
		base = base[idx+1:]
	}
	slug := strings.Trim(reEnvSlugClean.ReplaceAllString(strings.ToUpper(base), "_"), "_")
	if slug == "" || slug == "APP" || slug == "SRV" || slug == "OPT" {
		slug = strings.Trim(reEnvSlugClean.ReplaceAllString(strings.ToUpper(framework), "_"), "_")
	}
	if slug == "" {
		slug = "CORE"
	}
	return slug
}

func stackMatchedEnvCanary(framework, db, appSlug, composeDir string) (envVar, envFile string) {
	dbUpper := strings.Trim(reEnvSlugClean.ReplaceAllString(strings.ToUpper(db), "_"), "_")
	if dbUpper == "" {
		dbUpper = "DB"
	}
	switch strings.ToLower(framework) {
	case "nextjs":
		return appSlug + "_NEXTAUTH_INTERNAL_WEBHOOK_URL", composeDir + "/.env.production"
	case "django":
		return appSlug + "_DJANGO_" + dbUpper + "_REPLICA_URI", composeDir + "/.env"
	case "fastapi":
		return appSlug + "_FASTAPI_INTERNAL_SIGNING_ENDPOINT", composeDir + "/.env"
	case "express":
		return appSlug + "_EXPRESS_" + dbUpper + "_FAILOVER_URL", composeDir + "/.env"
	case "laravel":
		return appSlug + "_LARAVEL_HORIZON_SYNC_ENDPOINT", composeDir + "/.env"
	case "spring":
		return appSlug + "_SPRING_ACTUATOR_VAULT_CALLBACK_URI", composeDir + "/application-prod.env"
	case "go-gin":
		return appSlug + "_GIN_INTERNAL_" + dbUpper + "_GATEWAY_URL", composeDir + "/.env"
	default:
		return appSlug + "_" + dbUpper + "_READREPLICA_CALLBACK_URL", composeDir + "/.env"
	}
}

func extractCallbackHost(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	if u, err := url.Parse(trimmed); err == nil && u.Host != "" {
		return u.Host
	}
	return trimmed
}

func synthesizeSnapshotFromFacts(target TargetSpec, facts []core.Fact) ForensicSnapshotSummary {
	snap := ForensicSnapshotSummary{
		SnapshotID: "snap-" + firstNonEmpty(target.TargetID, "local"),
		TargetID:   target.TargetID,
		Hostname:   target.Host,
		CapturedAt: time.Now().UTC(),
	}
	for _, f := range facts {
		lk := strings.ToLower(strings.TrimSpace(f.Kind))
		switch {
		case lk == "forensic_process" || lk == "process":
			pid, _ := intFromMap(f.Data, "pid")
			ppid, _ := intFromMap(f.Data, "ppid")
			exe := strFromMap(f.Data, "exe", "exe_path")
			del, _ := f.Data["deleted"].(bool)
			delMem, _ := f.Data["deleted_or_memfd"].(bool)
			if strings.Contains(strings.ToLower(exe), "(deleted)") || strings.HasPrefix(strings.ToLower(exe), "memfd:") {
				delMem = true
			}
			snap.Processes = append(snap.Processes, ForensicProcessSummary{
				PID:            pid,
				PPID:           ppid,
				User:           strFromMap(f.Data, "user", "username"),
				Command:        firstNonEmpty(strFromMap(f.Data, "comm", "command"), f.Key),
				Args:           strFromMap(f.Data, "args"),
				ExePath:        exe,
				DeletedOrMemfd: del || delMem,
				SuspiciousPath: strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/dev/shm/") || strings.HasPrefix(exe, "/var/tmp/"),
			})
		case lk == "network_socket" || lk == "suspicious_socket" || lk == "active_socket":
			pid, _ := intFromMap(f.Data, "pid")
			snap.Sockets = append(snap.Sockets, ForensicSocketLink{
				Protocol:   firstNonEmpty(strFromMap(f.Data, "proto", "protocol"), "tcp"),
				LocalAddr:  strFromMap(f.Data, "local_addr", "local"),
				RemoteAddr: firstNonEmpty(strFromMap(f.Data, "remote_addr", "peer_addr", "remote"), f.Key),
				State:      strFromMap(f.Data, "state"),
				PID:        pid,
				Process:    strFromMap(f.Data, "prog", "process", "comm"),
				ExePath:    strFromMap(f.Data, "exe", "exe_path"),
			})
		case lk == "persistence" || lk == "ld_so_preload" || lk == "cron_entry":
			susp, _ := f.Data["suspicious"].(bool)
			if lk == "ld_so_preload" {
				susp = true
			}
			snap.Persistence = append(snap.Persistence, ForensicPersistenceClue{
				Kind:       lk,
				Location:   firstNonEmpty(strFromMap(f.Data, "path", "location"), f.Key),
				Summary:    firstNonEmpty(strFromMap(f.Data, "summary", "entry"), lk),
				Suspicious: susp,
				MITRE:      strFromMap(f.Data, "mitre"),
			})
		}
	}
	return snap
}

func correlateSocketPIDPersistenceAuth(
	snap ForensicSnapshotSummary,
	base ForensicAnalysis,
	existingFindings []core.Finding,
	alerts []core.IntrusionAlert,
) (ForensicAnalysis, string) {
	out := base
	mitreSet := append([]string(nil), base.MITRETechniques...)
	timeline := append([]TimelineEvent(nil), base.Timeline...)

	procByPID := make(map[int]ForensicProcessSummary, len(snap.Processes))
	for _, p := range snap.Processes {
		if p.PID > 0 {
			procByPID[p.PID] = p
		}
		if p.DeletedOrMemfd {
			out.ActiveCompromise = true
			mitreSet = mergeUniqueStrings(mitreSet, []string{"T1620", "T1055"})
		}
	}

	var chainParts []string

	// Link 1: Auth / Initial Access clues
	for _, ae := range snap.AuthEvents {
		mitreSet = mergeUniqueStrings(mitreSet, []string{"T1078"})
		timeline = append(timeline, TimelineEvent{
			Timestamp:       nonZeroTime(ae.Timestamp, snap.CapturedAt),
			Source:          "forensics.auth",
			Category:        ae.Kind,
			Severity:        core.RiskHigh,
			MITRETechniques: []string{"T1078"},
			ActorOrUser:     ae.User,
			Host:            snap.Hostname,
			Summary:         fmt.Sprintf("Auth event (%s) for %s from %s: %s", ae.Kind, firstNonEmpty(ae.User, "account"), firstNonEmpty(ae.SourceIP, "peer"), ae.Detail),
		})
		if len(chainParts) == 0 {
			chainParts = append(chainParts, fmt.Sprintf("login event (%s user=%s src=%s)", ae.Kind, firstNonEmpty(ae.User, "n/a"), firstNonEmpty(ae.SourceIP, "n/a")))
		}
	}

	// Link 2: Sockets -> PID -> Process Binary
	for _, sock := range snap.Sockets {
		if sock.RemoteAddr == "" || sock.RemoteAddr == "0.0.0.0:0" || sock.RemoteAddr == "*:*" {
			continue
		}
		proc, hasProc := procByPID[sock.PID]
		suspiciousProc := hasProc && (proc.DeletedOrMemfd || proc.SuspiciousPath)
		if suspiciousProc || sock.PID > 0 {
			sev := core.RiskHigh
			techs := []string{"T1071"}
			if suspiciousProc {
				sev = core.RiskCritical
				out.ActiveCompromise = true
				techs = append(techs, "T1059.004", "T1620")
			}
			mitreSet = mergeUniqueStrings(mitreSet, techs)
			procName := firstNonEmpty(proc.Command, sock.Process, "process")
			exePath := firstNonEmpty(proc.ExePath, sock.ExePath)
			timeline = append(timeline, TimelineEvent{
				Timestamp:       nonZeroTime(snap.CapturedAt, time.Now().UTC()),
				Source:          "forensics.socket_pid",
				Category:        "c2_socket_process_correlation",
				Severity:        sev,
				MITRETechniques: techs,
				ActorOrUser:     proc.User,
				Host:            snap.Hostname,
				ProcessOrPID:    fmt.Sprintf("%s(pid=%d)", procName, sock.PID),
				Summary:         fmt.Sprintf("Outbound socket %s -> %s owned by %s (pid=%d, exe=%s)", sock.LocalAddr, sock.RemoteAddr, procName, sock.PID, firstNonEmpty(exePath, "unknown")),
			})
			chainParts = append(chainParts, fmt.Sprintf("socket %s -> pid %d (%s %s)", sock.RemoteAddr, sock.PID, procName, exePath))
		}
	}

	// Link 3: Persistence & Container Diffs
	for _, per := range snap.Persistence {
		if !per.Suspicious {
			continue
		}
		out.ActiveCompromise = true
		tech := firstNonEmpty(per.MITRE, "T1053.003")
		mitreSet = mergeUniqueStrings(mitreSet, []string{tech})
		timeline = append(timeline, TimelineEvent{
			Timestamp:       nonZeroTime(snap.CapturedAt, time.Now().UTC()),
			Source:          "forensics.persistence",
			Category:        per.Kind,
			Severity:        core.RiskCritical,
			MITRETechniques: []string{tech},
			Host:            snap.Hostname,
			Summary:         fmt.Sprintf("Suspicious persistence (%s) at %s: %s", per.Kind, per.Location, per.Summary),
		})
		chainParts = append(chainParts, fmt.Sprintf("persistence %s at %s (%s)", per.Kind, per.Location, tech))
	}
	for _, cd := range snap.ContainerDiffs {
		if !cd.Suspicious {
			continue
		}
		out.ActiveCompromise = true
		tech := firstNonEmpty(cd.MITRE, "T1505.003")
		mitreSet = mergeUniqueStrings(mitreSet, []string{tech})
		timeline = append(timeline, TimelineEvent{
			Timestamp:       nonZeroTime(snap.CapturedAt, time.Now().UTC()),
			Source:          "forensics.container_diff",
			Category:        "container_upperdir_tamper",
			Severity:        core.RiskCritical,
			MITRETechniques: []string{tech},
			Host:            snap.Hostname,
			Summary:         fmt.Sprintf("Suspicious container %s upperdir %s: %s", cd.ContainerID, cd.ChangeKind, cd.Path),
		})
		chainParts = append(chainParts, fmt.Sprintf("container %s %s %s (%s)", cd.ContainerID, cd.ChangeKind, cd.Path, tech))
	}

	for _, al := range alerts {
		if !al.Event.SelfTest && !al.Event.PublicScanner && al.Severity == core.RiskIntrusion {
			out.ActiveCompromise = true
			mitreSet = mergeUniqueStrings(mitreSet, []string{"T1552.001"})
			timeline = append(timeline, TimelineEvent{
				Timestamp:       nonZeroTime(al.Event.TriggeredAt, snap.CapturedAt),
				Source:          "deception.canary",
				Category:        "internal_canary_trigger",
				Severity:        core.RiskIntrusion,
				MITRETechniques: []string{"T1552.001"},
				Host:            firstNonEmpty(al.Event.Host, al.Trap.Host, snap.Hostname),
				Summary:         fmt.Sprintf("Internal canary %s triggered from %s at %s", al.Trap.PluginID, al.Event.SourceIP, al.Trap.Location),
			})
			chainParts = append(chainParts, fmt.Sprintf("canary %s triggered by %s", al.Trap.PluginID, al.Event.SourceIP))
		}
	}

	for _, f := range existingFindings {
		if m, _ := detectFindingCompromiseMode(f); m == ModeEmergencyIR {
			out.ActiveCompromise = true
		}
	}

	sort.SliceStable(timeline, func(i, j int) bool {
		return timeline[i].Timestamp.Before(timeline[j].Timestamp)
	})
	out.Timeline = deduplicateTimeline(timeline)
	out.MITRETechniques = mitreSet

	var narrative string
	if len(chainParts) > 0 {
		narrative = fmt.Sprintf("MITRE ATT&CK chain (%s): %s.", strings.Join(out.MITRETechniques, ", "), strings.Join(chainParts, " -> "))
	}
	return out, narrative
}

func deduplicateTimeline(in []TimelineEvent) []TimelineEvent {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]bool, len(in))
	out := make([]TimelineEvent, 0, len(in))
	for _, ev := range in {
		key := ev.Source + "\x00" + ev.Category + "\x00" + ev.Summary
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ev)
	}
	return out
}

func buildConflictCheckedHardeningPlan(bb *Blackboard) HardeningPlan {
	allFindings := bb.Findings()
	topPush := core.SelectTopPushFindings(allFindings)

	// Collect all active/proposed canary callback hosts so egress restriction steps never sever canary alerting!
	var canaryEgress []string
	if cbHost := extractCallbackHost(bb.CallbackURL()); cbHost != "" {
		canaryEgress = mergeUniqueStrings(canaryEgress, []string{cbHost})
	}
	for _, dp := range bb.DecoyProposals() {
		if dp.CallbackHost != "" {
			canaryEgress = mergeUniqueStrings(canaryEgress, []string{dp.CallbackHost})
		}
	}
	if tb := bb.TrapBundle(); tb != nil {
		for _, tr := range tb.Traps {
			if h := extractCallbackHost(tr.CallbackURL); h != "" {
				canaryEgress = mergeUniqueStrings(canaryEgress, []string{h})
			}
		}
	}

	var conflictsResolved []string
	steps := make([]HardeningStep, 0, len(topPush))

	for idx, f := range topPush {
		plan := f.Remediation.Clone()
		cmds := plan.Commands
		var conflictNote string
		lowerRule := strings.ToLower(f.RuleID + " " + f.Module + " " + f.Remediation.TemplateID + " " + strings.Join(cmds, " "))

		isEgressStep := strings.Contains(lowerRule, "egress") ||
			strings.Contains(lowerRule, "outbound") ||
			strings.Contains(lowerRule, "iptables") ||
			strings.Contains(lowerRule, "nft") ||
			strings.Contains(lowerRule, "ufw") ||
			strings.Contains(lowerRule, "networkpolicy")

		if isEgressStep && len(canaryEgress) > 0 {
			missingAllow := true
			for _, h := range canaryEgress {
				if strings.Contains(strings.Join(cmds, " "), h) {
					missingAllow = false
					break
				}
			}
			if missingAllow {
				conflictNote = fmt.Sprintf("Exempt canary callback egress (%s) in outbound allowlist prior to enforcing default-deny egress", strings.Join(canaryEgress, ", "))
				conflictsResolved = mergeUniqueStrings(conflictsResolved, []string{
					fmt.Sprintf("step %d (%s): preserved canary callback egress to %s", idx+1, f.RuleID, strings.Join(canaryEgress, ", ")),
				})
			}
		}

		isSSHStep := strings.Contains(lowerRule, "sshd") || strings.Contains(lowerRule, "ssh")
		if isSSHStep && strings.Contains(lowerRule, "passwordauthentication") {
			note := "Verify active Ed25519/RSA authorized_keys session before reloading sshd to prevent operator lockout"
			if conflictNote != "" {
				conflictNote += "; " + note
			} else {
				conflictNote = note
			}
		}

		steps = append(steps, HardeningStep{
			Order:           idx + 1,
			FindingID:       f.ShortID(),
			RuleID:          f.RuleID,
			Title:           f.Title,
			Severity:        f.Severity,
			PublicKEV:       f.IsPublicKEV(),
			RemediationPlan: plan,
			ConflictChecked: true,
			ConflictNotes:   conflictNote,
		})
	}

	narrative := fmt.Sprintf("Prioritized %d hardening steps (Top-5 + uncapped public KEV) out of %d total findings.", len(steps), len(allFindings))
	if len(conflictsResolved) > 0 {
		narrative += fmt.Sprintf(" Resolved %d egress/deception policy conflict(s).", len(conflictsResolved))
	}

	return HardeningPlan{
		TopPushFindings:     topPush,
		Steps:               steps,
		AllowedCanaryEgress: canaryEgress,
		ConflictsResolved:   conflictsResolved,
		Narrative:           narrative,
	}
}

func strFromMap(m map[string]any, keys ...string) string {
	if len(m) == 0 {
		return ""
	}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func intFromMap(m map[string]any, keys ...string) (int, bool) {
	if len(m) == 0 {
		return 0, false
	}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch tv := v.(type) {
			case int:
				return tv, true
			case int64:
				return int(tv), true
			case float64:
				return int(tv), true
			case string:
				if n, err := strconv.Atoi(strings.TrimSpace(tv)); err == nil {
					return n, true
				}
			}
		}
	}
	return 0, false
}

func sliceFromMap(m map[string]any, keys ...string) []string {
	if len(m) == 0 {
		return nil
	}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch tv := v.(type) {
			case []string:
				return tv
			case []any:
				out := make([]string, 0, len(tv))
				for _, item := range tv {
					if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
						out = append(out, strings.TrimSpace(s))
					}
				}
				return out
			}
		}
	}
	return nil
}

func nonZeroTime(primary, fallback time.Time) time.Time {
	if !primary.IsZero() {
		return primary.UTC()
	}
	if !fallback.IsZero() {
		return fallback.UTC()
	}
	return time.Now().UTC()
}

func shortHex(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
