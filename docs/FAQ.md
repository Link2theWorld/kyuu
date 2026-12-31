# Frequently Asked Questions · 常见问题（EN / 中文）

---

## English FAQ

### Does KYUU require an LLM or external API key?
No. All vulnerability matching (OSV/KEV/EPSS), reachability ranking, 6-law Zero Trust scoring, canary detection, DFIR bundling, and direct blocking are 100% deterministic. Running with `--no-llm` produces identical findings, fingerprints, remediation commands, and push order. When an LLM is enabled, KYUU replaces the addresses, host names, paths, and secrets that it recognises before it sends anything. Log lines, processes, and [source code](#can-the-agents-change-my-servers) that an agent reads are sent.

### What leaves my computer?
KYUU sends the project nothing. Asking for new versions, comparing known flaws, alerts, and an AI each wait until you turn them on. [PRIVACY.md](PRIVACY.md) lists what is sent and to whom.

### Does KYUU require a root agent installed on every Linux server?
No. Read-only audits run over restricted SSH (`kyuu-ro` with a forced-command collector or ephemeral `sh -s` streamed in RAM with zero remote disk writes). Optional direct blocking uses a separate opt-in `kyuu-enforce` write identity that changes only rules of KYUU: the table `inet kyuu`, or the chains `KYUU-IN`/`KYUU-OUT`/`KYUU-FWD`.

### Can KYUU accidentally lock me out of SSH?
KYUU never closes an SSH port. It does not block `allow_cidrs`, the address it logs in from itself, target addresses, loopback, link-local and multicast ranges, `cloudflare.com` / `cfargotunnel.com`, or networks wider than IPv4 `/8` or IPv6 `/32`; `/usr/local/sbin/kyuu-enforce` checks this again on the target.

It asks before it blocks an address from which somebody logged in with a key in the last 30 days, or is logged in now. An address of yours that KYUU has not seen yet can be blocked, for example after many wrong passwords. Put fixed addresses into `enforcement.allow_cidrs`, or add one with `kyuu enforce owners add <ip>`.

Every rule ends by itself (default 24h), and `kyuu enforce off` ends all of them at once. See [How an action begins and ends](AGENTIC_DEFENSE.md#how-an-action-begins-and-ends).

### Can the agents change my servers?
That depends on the mode. Read only: they change nothing. Ask me first, the default: each change waits for your yes on the page. Automatic: changes run, within the limits that keep you from being locked out, and only an address that you wrote in the message is blocked right away.

When they read source code, it goes to the AI you chose. Files such as `.env` are left out and the secrets that KYUU recognises are masked. A password in an unusual form can slip through.

### Does KYUU perform hack-back or offensive counter-scans?
Never. KYUU is strictly defensive: its decoys, AI tarpit, and direct blocking only deceive, record, and drop/challenge traffic on the operator's own hosts and edge. Zero offensive payloads and zero outbound connections to attacker IPs exist in the codebase.

### How does KYUU compare to Wazuh, CrowdSec, and Trivy?
KYUU runs in a single static Go binary + embedded SQLite (`~50 MB` RAM at rest) with no Elasticsearch, Kafka, or persistent host agents—suited for solo operators, homelabs, and lean teams. It complements CI image scanners like Trivy and edge blockers like CrowdSec (with built-in CrowdSec LAPI signal sharing and SARIF/SBOM CI output). See <https://link2theworld.github.io/kyuu/wazuh-alternative/>.

---

## 中文常见问题

### 1. KYUU 必须接大模型 API 才能用吗？
不需要。漏洞匹配（OSV/KEV/EPSS）、可达性判定、六条零信任评分、金丝雀诱饵告警、DFIR 取证打包和直接阻断均 100% 确定性执行，`--no-llm` 产出完全一致的结果与排序。开启 LLM 或 MCP 后，认得出的 IP、主机名、路径和密钥会先换掉再发出；智能体读到的日志行、进程和源代码会发给你选的 AI。

KYUU 不向项目方发送任何数据。查新版本、比对漏洞、通知和 AI 都要你打开才有，发什么、发给谁见 [PRIVACY.md](PRIVACY.md)。

### 2. KYUU 需要在被审计服务器上装常驻 root Agent 吗？
不需要。默认采集仅使用受限只读账号 `kyuu-ro`（强制命令脚本或内存流式 `sh -s`，不在目标盘写文件）。只有显式启用直接阻断时，才会安装独立的 `kyuu-enforce` 写身份，它只改 KYUU 自己的规则：`inet kyuu` 表，或 `KYUU-IN`/`KYUU-OUT`/`KYUU-FWD` 链。

### 3. 开启自动阻断会不会把自己锁在 SSH 外面？
KYUU 不会关闭 SSH 端口。它不封 `allow_cidrs` 里的地址、它自己登录用的地址、目标机自身、回环 / 链路本地 / 组播地址、`cloudflare.com`/`cfargotunnel.com`，也不封宽于 IPv4 `/8` 或 IPv6 `/32` 的网段；目标机上的脚本会再查一遍。

最近 30 天有人用密钥登录过的地址，或者正开着登录的地址，KYUU 会先问你再封。KYUU 还没见过的地址仍可能被封，比如连续输错很多次密码之后。固定地址写进 `enforcement.allow_cidrs`，或用 `kyuu enforce owners add <ip>` 加上。

每条规则到时间自己失效（默认 24 小时），`kyuu enforce off` 一次撤掉全部。详见 [How an action begins and ends](AGENTIC_DEFENSE.md#how-an-action-begins-and-ends)。

### 4. 智能体能动我的服务器吗？
看你选的模式。只读：什么都不改。先问我（默认）：每次改动先在页面上等你同意。自动：直接执行，但仍受防误封规则约束，而且只有你在消息里写明的地址才会直接封。

它读源代码时，代码会发给你选的 AI。`.env` 这类文件不读，认得出的密钥会先隐去；写法特殊的密码可能漏掉。

### 5. KYUU 的诱饵和 AI 焦油坑会反攻（hack-back）吗？
绝不反攻。所有诱饵、AI 焦油坑与阻断仅在运维者自己的主机和边缘网关上记录、消耗自动化扫描器成本或丢弃/质询流量，代码库不含任何反扫或攻击载荷。

### 6. KYUU 和 Wazuh、CrowdSec、Trivy 是什么关系？
KYUU 面向不需要重型 Elasticsearch/SIEM 集群的个人开发者、Homelab 与精简团队（单 Go 二进制 + 嵌入式 SQLite，空闲时约 `50 MB` 内存），覆盖从暴露面发现、自托管 AI 栈（Ollama / Open WebUI / LiteLLM / MCP Inspector）审计到主动诱饵与可逆阻断的完整闭环；与 CI 镜像扫描（Trivy）和边缘封禁（CrowdSec，内置 LAPI 联动）互补协同。
