# Frequently Asked Questions · 常见问题（EN / 中文）

---

## English FAQ

### Does KYUU require an LLM or external API key?
No. All vulnerability matching (OSV/KEV/EPSS), reachability ranking, 6-law Zero Trust scoring, canary detection, DFIR bundling, and direct blocking are 100% deterministic. Running with `--no-llm` produces identical findings, fingerprints, remediation commands, and push order. When an LLM is enabled, outbound payloads pass through two-layer semantic redaction so raw IPs, hostnames, paths, and secrets stay local.

### Does KYUU require a root agent installed on every Linux server?
No. Read-only audits run over restricted SSH (`kyuu-ro` with a forced-command collector or ephemeral `sh -s` streamed in RAM with zero remote disk writes). Optional direct blocking uses a separate opt-in `kyuu-enforce` write identity limited strictly to the `KYUU-IN`/`KYUU-OUT`/`KYUU-FWD` chains.

### Can KYUU accidentally lock me out of SSH?
The built-in anti-lockout guard—enforced both on the KYUU host and re-checked inside `/usr/local/sbin/kyuu-enforce` on the target—never blocks SSH ports, the KYUU host, target addresses, `allow_cidrs`, loopback/link-local/multicast ranges, `cloudflare.com` / `cfargotunnel.com`, the active SSH session source IP, or networks wider than IPv4 `/8` or IPv6 `/32`. All rules also carry expiring TTLs (default 24h) and one-command rollback (`kyuu enforce off`).

### Does KYUU perform hack-back or offensive counter-scans?
Never. KYUU is strictly defensive: its decoys, AI tarpit, and direct blocking only deceive, record, and drop/challenge traffic on the operator's own hosts and edge. Zero offensive payloads and zero outbound connections to attacker IPs exist in the codebase.

### How does KYUU compare to Wazuh, CrowdSec, and Trivy?
KYUU runs in a single static Go binary + embedded SQLite (`<150 MB` RAM) with no Elasticsearch, Kafka, or persistent host agents—suited for solo operators, homelabs, and lean teams. It complements CI image scanners like Trivy and edge blockers like CrowdSec (with built-in CrowdSec LAPI signal sharing and SARIF/SBOM CI output). See <https://link2theworld.github.io/kyuu/wazuh-alternative/>.

---

## 中文常见问题

### 1. KYUU 必须接大模型 API 才能用吗？
不需要。漏洞匹配（OSV/KEV/EPSS）、可达性判定、六条零信任评分、金丝雀诱饵告警、DFIR 取证打包和直接阻断均 100% 确定性执行，`--no-llm` 产出完全一致的结果与排序。即便开启 LLM 或 MCP，所有外发内容也会经过双层语义脱敏，原始 IP、主机名、路径与密钥绝不离开本机。

### 2. KYUU 需要在被审计服务器上装常驻 root Agent 吗？
不需要。默认采集仅使用受限只读账号 `kyuu-ro`（强制命令脚本或内存流式 `sh -s`，不在目标盘写文件）。只有显式启用直接阻断时，才会安装独立的 `kyuu-enforce` 写身份，且仅限操作 `KYUU-IN`/`KYUU-OUT`/`KYUU-FWD` 链。

### 3. 开启自动阻断会不会把自己锁在 SSH 外面？
防锁死护栏在 KYUU 控制端与目标机脚本内双重校验：绝不封禁 SSH 端口、当前 SSH 会话源 IP、KYUU 宿主机、目标机自身、`allow_cidrs`、回环/链路本地/组播地址、`cloudflare.com`/`cfargotunnel.com`，并拒绝宽于 IPv4 `/8` 或 IPv6 `/32` 的网段。所有规则默认 24 小时自动过期，且支持一键全量撤回（`kyuu enforce off`）。

### 4. KYUU 的诱饵和 AI 焦油坑会反攻（hack-back）吗？
绝不反攻。所有诱饵、AI 焦油坑与阻断仅在运维者自己的主机和边缘网关上记录、消耗自动化扫描器成本或丢弃/质询流量，代码库不含任何反扫或攻击载荷。

### 5. KYUU 和 Wazuh、CrowdSec、Trivy 是什么关系？
KYUU 面向不需要重型 Elasticsearch/SIEM 集群的个人开发者、Homelab 与精简团队（单 Go 二进制 + 嵌入式 SQLite，常驻 `<150 MB` 内存），覆盖从暴露面发现、自托管 AI 栈（Ollama / Open WebUI / LiteLLM / MCP Inspector）审计到主动诱饵与可逆阻断的完整闭环；与 CI 镜像扫描（Trivy）和边缘封禁（CrowdSec，内置 LAPI 联动）互补协同。
