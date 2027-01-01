# KYUU Knowledge Base · 文档总目录

Unified index of architecture specs, agentic-defense guides, operator troubleshooting, and machine-readable GEO documentation for **KYUU** (v1.0.1, MINTNC-1.0).

## Deep Technical Specifications

| Document | Contents |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | End-to-end pipeline, finding lifecycle, read-only collection vs `kyuu-enforce` write channel, 2-layer redaction & prompt-injection boundary, 6-law Zero Trust engine, egress, Dashboard, MCP, and tarpit isolation |
| [AGENTIC_DEFENSE.md](AGENTIC_DEFENSE.md) | Threat mapping against ARTEX, PentAGI, HexStrike & autonomous offensive agents; behaviour signals; opt-in high-cost deception options; strictly no hack-back |
| [MULTI_AGENT_DFIR.md](MULTI_AGENT_DFIR.md) | Zero-config `kyuu defend`, L0→L1→L2 resolution, 6-agent blackboard, Forensic-Freeze-Before-Contain, and Ed25519 + SHA-256 Merkle + STIX 2.1 evidence bags |
| [PLUGIN_GUIDE.md](PLUGIN_GUIDE.md) | `<100 LoC` Go developer tutorials for `Collector`, `Notifier`, `Rule`, `RemediationTemplate`, and `TrapPlugin` |

## Operator Guides & Reference

| Document | Contents |
|---|---|
| [TROUBLESHOOTING.md](TROUBLESHOOTING.md) | SSH `kyuu-ro` onboarding, `known_hosts`, Windows partial collection, `kyuu-enforce` rollback & firewall requirements, Docker socket proxy, MCP vault unlock, and tarpit container checks |
| [FIXES.md](FIXES.md) | What became of each fix on Ubuntu, Debian, and Fedora, by setup and system |
| [FIXLAB.md](FIXLAB.md) | The lab that tries the fixes, what a run checks, and how to run it |
| [CODE_CHECKS.md](CODE_CHECKS.md) | The three checkers for source code, their versions, and what they leave unchecked |
| [MOVE.md](MOVE.md) | Connect the servers in `~/.ssh/config` at once, take over from fail2ban, undo it, and use the console with the keyboard alone (English / 中文) |
| [UPKEEP.md](UPKEEP.md) | New versions, known flaws, backups, upgrades, how KYUU starts by itself, and what tells you when it stops (English / 中文) |
| [PRIVACY.md](PRIVACY.md) | What leaves your computer, when, and to whom (English / 中文) |
| [UNINSTALL.md](UNINSTALL.md) | How to take KYUU off your servers and your computer (English / 中文) |
| [SITES.md](SITES.md) | What keeps a website out of search results and AI answers, and how an AI changes its source code (English / 中文) |
| [ABUSE_REPORTS.md](ABUSE_REPORTS.md) | `kyuu abuse`: who is reported, what the letters say, how they leave (English / 中文) |
| [FAQ.md](FAQ.md) | Bilingual (English / 中文) citation-ready Q&A covering CTEM, `--no-llm`, Wazuh comparison, anti-lockout safety, and self-hosted AI audits |
| [Demo Lab Guide](../demo/README.md) | Offline 3-host golden lab, 15-person SaaS team scenario, and isolated Docker Compose lab |
| [Tarpit Deployment Guide](../deploy/tarpit/README.md) | Isolated non-root read-only DMZ container, token budget caps, and egress isolation |
| [Release Notes](releases/) | Per-release notes (`v1.0.1.md`, `v1.0.0.md`, `v0.15.0.md`, `v0.14.0.md`, `v0.13.1.md`, `v0.13.0.md`, `v0.12.0.md`, `v0.11.0.md`, `v0.10.0.md`, `v0.9.0.md`, `v0.8.1.md`, `v0.8.0.md`, `v0.7.1.md`, `v0.7.0.md`, `v0.5.2.md`) |
| [Security Policy](../SECURITY.md) | Supported versions, scope, and private vulnerability disclosure |

## Web Guides & Machine-Readable GEO Files

- **Web pages:** [Homepage](https://link2theworld.github.io/kyuu/) · [Self-Hosted AI Security](https://link2theworld.github.io/kyuu/self-hosted-ai-security/) · [Agentic & ARTEX Defense](https://link2theworld.github.io/kyuu/agentic-defense/) · [KYUU vs Wazuh](https://link2theworld.github.io/kyuu/wazuh-alternative/)
- **Root docs:** [English README](../README.md) · [简体中文 README](../README.zh-CN.md) · [llms.txt](../llms.txt) · [llms-full.txt](../llms-full.txt) · [CITATION.cff](../CITATION.cff)
