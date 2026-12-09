<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/kyuu-logo-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/kyuu-logo.png">
  <img src="docs/brand/kyuu-logo.png" width="160" alt="KYUU — 自托管蓝队防御与取证框架">
</picture>

# KYUU — 自托管蓝队安全与数字取证（DFIR）框架

**单个 Go 静态二进制即可运行：面向 Linux、VPS、Docker 与 Homelab 服务器的只读安全审计、金丝雀诱饵陷阱、隔离式 AI 蜜罐（Tarpit）与加密取证工具链。**

[![Latest Release](https://img.shields.io/github/v/release/Link2theWorld/kyuu?style=flat&color=B83A73)](https://github.com/Link2theWorld/kyuu/releases/latest)
[![CI](https://github.com/Link2theWorld/kyuu/actions/workflows/kyuu-ci.yml/badge.svg)](https://github.com/Link2theWorld/kyuu/actions/workflows/kyuu-ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/github/go-mod/go-version/Link2theWorld/kyuu)](go.mod)
[![SQLite Only](https://img.shields.io/badge/dependencies-zero%20(SQLite%20embedded)-2ea44f)](docs/ARCHITECTURE.md)
[![GitHub Stars](https://img.shields.io/github/stars/Link2theWorld/kyuu?style=flat&color=B83A73)](https://github.com/Link2theWorld/kyuu/stargazers)

[English](README.md) | **简体中文**

[30 秒上手](#30-秒体验-kyuu) · [v0.4 多智能体取证](#v04-零配置多智能体防御与加密取证) · [工具对比](#与常见开源安全工具对比) · [MCP 服务](#只读-mcp-服务器) · [英文完整文档](README.md)

</div>

---

**面向独立开发者、站长、Homelab 玩家与没有专职安全工程师的小团队：用极低运维成本，把攻击者的入侵成本抬高数个数量级。**

KYUU 通过**只读 SSH 与只读 API** 审计自建 Linux 服务器、VPS、Docker 宿主机、Coolify / Dokploy / Portainer 面板、K3s / Kubernetes 集群、多云账号与身份提供商（IdP）。它能筛选真正公网可达的高危 N-day 漏洞、找出孤立 SSH 公钥与离职员工残留凭证、按 6 条零信任基线量化评分、生成 `ufw`/`nftables` 出站白名单草案、在薄弱路径旁布设两层金丝雀陷阱、用隔离式 AI Tarpit 消耗扫描器与自动化攻击代理的算力，并一键封装 **Ed25519 签名 + STIX 2.1 取证包**。

无需 Elasticsearch、无需 Kafka、无需 Neo4j、无需在目标机常驻 Agent。单二进制 + 内置 SQLite，常驻内存低于 150 MB。

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/dashboard-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/dashboard-light.png">
  <img src="docs/brand/dashboard-dark.png" width="900" alt="KYUU 内置只读 Web 仪表盘：展示金丝雀入侵告警、六项零信任评分与高危漏洞排序">
</picture>

<sub>单二进制内置只读 Web 仪表盘（<code>kyuu serve --dashboard</code>），无外部 CDN、无外部字体、无集群依赖。</sub>

</div>

---

## 30 秒体验 KYUU

### 方式一：直接下载已签名的预编译二进制（无需安装 Go）

每次 Release 均附带 CycloneDX 1.5 SBOM、`SHA256SUMS` 与 cosign 签名。

```sh
# Linux (amd64) — 可按需替换为 linux_arm64、darwin_arm64 或 darwin_amd64
curl -fL "https://github.com/Link2theWorld/kyuu/releases/download/v0.4.0/kyuu_v0.4.0_linux_amd64" -o kyuu
chmod +x kyuu

# 离线运行内置 3 节点靶场 + 模拟金丝雀入侵（无需连接真实服务器或 Docker）
./kyuu demo --simulate-intrusion --no-llm
```

### 方式二：离线体验 15 人 SaaS 团队多云场景

一次性演示 Hetzner + AWS + Cloudflare + Docker/Coolify + K3s + GitHub Org + Google Workspace 全链路审计与 6/6 零信任评分：

```sh
./kyuu demo --team --no-llm
```

### 方式三：v0.4 零配置单目标多智能体防御

无需编写 `kyuu.yaml`，直接对域名、IP、SSH 主机或本地目录启动防御与取证任务：

```sh
export KYUU_PASSPHRASE="replace-with-strong-passphrase"
./kyuu defend ./demo/fixtures/host-01 --no-llm --trace
```

所有告警与工单可直接推送至你日常使用的工具：**Telegram、ntfy、Email、Discord、Slack、Microsoft Teams、PagerDuty、Linear、GitHub Issues、GitLab Issues、Jira Cloud、SARIF v2.1.0 与 JSONL**。

---

## 为什么强调「成本不对称」

自动化漏洞扫描器与 AI 渗透代理探测公网资产的边际成本已接近于零，而独立开发者与小团队既买不起商业漏洞管理平台，也没有精力维护多节点 ELK / Wazuh / SIEM 集群。

KYUU 借鉴密码学的核心思想（加密极廉价、暴力破解极昂贵），确保每一项防御能力都能用 1 小时投入换取攻击者数天的成本：

| 能力模块 | 防御方成本 | 强加给攻击者的成本 |
|---|---|---|
| **暴露面收敛** | 跑一次审计，把暴露端口收进 Tailscale 或 Cloudflare Tunnel | 自动化公网扫荡失去直接入口，被迫转向更高成本路径 |
| **公网可达 N-day 修复** | 仅修复 Top 5 真正公网可达高危漏洞（OSV 发行版补丁 + KEV + EPSS） | 公开的一键利用脚本全部失效 |
| **影子账号与密钥审计** | 自动比对 GitHub/GitLab Org、受信密钥与 IdP 离职状态 | 清理遗忘 SSH 公钥、离职残留权限、`NOPASSWD` sudo 与过期云密钥 |
| **实用零信任（6 大定律）** | 围绕 6 项可量化规则渐进加固 | 单一容器或主机沦陷不再导致内网横向失守 |
| **出站白名单（Egress）** | 审核生成好的 `ufw` / `nftables` 出站脚本（附回滚脚本） | 反弹 Shell、挖矿木马与数据外传直接撞墙 |
| **两层金丝雀诱饵** | 在薄弱路径旁放置假 `.env`、假运维文档与反代诱饵路由 | 攻击者进入后的每一次试探都可能瞬间触发高置信 `INTRUSION` 告警 |
| **隔离式 AI Tarpit 蜜罐** | 单个 DMZ 隔离容器 + 硬性每日 LLM Token 上限 | 让自动化扫描器与 AI 代理困在假后台、无限分页与 MFA 死循环中 |
| **多智能体加密取证（v0.4）** | 通过临时只读 SSH 运行 `kyuu defend` / `kyuu forensics` | 遏制前先将易失性证据封印为 Ed25519 + Merkle + STIX 2.1 取证包 |

---

## 与常见开源安全工具对比

| 能力维度 | **KYUU** | Wazuh / ELK SIEM | Trivy / Vuls | Lynis | CrowdSec | OpenCanary / Canarytokens |
|---|---|---|---|---|---|---|
| **部署体量** | 单 Go 二进制 + SQLite（`<150 MB` 内存） | 多节点索引集群 + 主机 Agent | CLI / CI 扫描器 | 本机脚本 | 主机 Agent + LAPI | 独立蜜罐/服务端 |
| **无 Agent 只读 SSH 审计** | 支持（强制命令 & 内存流式 `sh -s`） | 需装 Agent | Vuls 支持 · Trivy 偏镜像/仓库 | 本地执行 | 需装 Agent | 不支持 |
| **公网可达 N-day 排序** | 支持（端口+防火墙+反代+云安全组） | 漏洞清点 | 支持（镜像/系统/依赖） | 部分支持 | 不支持 | 不支持 |
| **孤立 SSH 密钥 + IdP 离职交叉审计** | 原生支持 | 需自写规则 | 不支持 | 仅本机 | 不支持 | 不支持 |
| **出站白名单生成（ufw/nftables）** | 原生支持（含回滚脚本） | 不支持 | 不支持 | 不支持 | 不支持 | 不支持 |
| **两层金丝雀 + 隔离式 AI Tarpit** | 内置（并支持 Thinkst 联动） | 不支持 | 不支持 | 不支持 | 不支持 | 专注诱饵/蜜罐 |
| **Ed25519 + STIX 2.1 加密取证包** | 原生支持（`kyuu forensics`） | 日志存储 | 不支持 | 不支持 | 不支持 | 不支持 |
| **只读脱敏 MCP 服务器** | 内置（支持 Claude Code / Cursor / Gemini） | 不支持 | 不支持 | 不支持 | 不支持 | 不支持 |

KYUU 并非要取代 CI 镜像扫描器或边缘拦截器，它可以与 **CrowdSec**、**Thinkst Canarytokens** 以及 CI 中的 **Trivy** 协同工作。

---

## v0.4 零配置多智能体防御与加密取证

`kyuu defend <target>` 无需预先配置 `kyuu.yaml`，自动完成 **L0 被动外网侦察 → L1 零落盘内存流式只读 SSH（`sh -s`）→ L2 反代与 Docker 拓扑自动发现**。

内部由 6 个专职蓝队 Agent 通过线程安全共享黑板协同执行（传入 `--no-llm` 可运行完全等价的确定性剧本）：

- **`commander`**：制定执行 DAG，并在发现活跃入侵指标时自动单调升级任务模式（`posture_defense` → `intrusion_hunt` → `emergency_ir`）。
- **`surface`**：评估暴露面、公网可达 N-day（KEV/EPSS）、出站连接与 L2 拓扑。
- **`identity`**：审计 SSH 密钥、影子账号、`NOPASSWD` sudo、`docker` 组提权与凭证横向影响面。
- **`deception`**：按目标技术栈生成定制的一级内部金丝雀与二级 Tarpit 诱饵方案。
- **`forensics`**：采集易失性取证快照（已删除/`memfd` 进程、Web 进程派生 Shell、`/etc/ld.so.preload` 劫持、异常持久化、容器层篡改），生成 UTC MITRE ATT&CK 时间线与 OASIS STIX 2.1 情报包，并封装 **Ed25519 + SHA-256 Merkle `.kyuu-evidence.tar.gz`** 证据袋。
- **`response`**：严格遵守**「先封存证据、再执行遏制（Forensic-Freeze-Before-Contain）」**红线，所有动作写入防篡改 SHA-256 哈希链审计账本。

详细设计文档见 [docs/MULTI_AGENT_DFIR.md](docs/MULTI_AGENT_DFIR.md)。

---

## 只读 MCP 服务器

`kyuu mcp` 通过 `stdio` JSON-RPC 2.0 提供 7 个严格只读工具（`kyuu_list_findings`、`kyuu_get_finding`、`kyuu_zero_trust_score`、`kyuu_trap_status`、`kyuu_recon_digest`、`kyuu_egress_summary`、`kyuu_ask`）。所有输出均经过双层语义脱敏（`HOST_XX`、`USER_XX`、`IP_*`、`DOMAIN_XX`、`PATH_XX`），绝不向模型泄露明文密钥或原始敏感配置。

**Claude Code 一键接入：**

```sh
claude mcp add kyuu -- kyuu mcp --config /home/ops/kyuu/kyuu.yaml --no-llm
```

**Cursor (`.cursor/mcp.json`) / Gemini CLI (`~/.gemini/settings.json`)：**

```json
{
  "mcpServers": {
    "kyuu": {
      "command": "kyuu",
      "args": ["mcp", "--config", "/home/ops/kyuu/kyuu.yaml", "--no-llm"]
    }
  }
}
```

---

## 六条安全设计红线

1. **零重型依赖（纯 SQLite）**：内嵌纯 Go SQLite（WAL 模式），拒绝 ELK / Kafka / Neo4j 运维负担。
2. **确定性优先，LLM 可选（`--no-llm` 完全等价）**：漏洞匹配、可达性分级、零信任评分、取证规则与 Top 5 排序均由确定性代码完成。
3. **默认只读，零写入凭证**：所有修复命令、防火墙规则与诱饵部署包均以人工可审计脚本形式输出并记录到 SHA-256 审计账本。
4. **原始数据永不出本地**：外部 LLM 与 MCP 仅接收双层脱敏后的结构化事实；明文密钥永不入库、永不外传。
5. **采集数据一律视为不可信输入**：对攻击者可控的 UA、日志与 HTTP 负载做截断、转义、防提示词注入隔离与严格 JSON Schema 校验。
6. **寄生式工作流集成**：直接接入团队现有的聊天、值班、工单与 CI 工具，不强迫每天盯新控制台。

---

## 文档与开源协议

- 完整英文 README、CLI 参数与 `kyuu.yaml` 配置字典：[README.md](README.md)
- v0.4 多智能体防御与加密取证规范：[docs/MULTI_AGENT_DFIR.md](docs/MULTI_AGENT_DFIR.md)
- 系统架构文档：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- `<100 行 Go` 插件开发指南：[docs/PLUGIN_GUIDE.md](docs/PLUGIN_GUIDE.md)
- 贡献指南（DCO 署名，无 CLA）：[CONTRIBUTING.md](CONTRIBUTING.md)

如果 KYUU 帮你守护了服务器或 Homelab，欢迎点一颗 **Star** 支持项目，或在 [GitHub Discussions](https://github.com/Link2theWorld/kyuu/discussions) 分享你的自托管防线架构。

KYUU 采用 **GNU Affero General Public License v3.0 (AGPL-3.0)** 协议开源，自托管与内部使用完全免费、无功能限制。
