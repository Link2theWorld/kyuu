# AI 渗透框架实战战报汇编与 KYUU 改进清单

整理日期：2026-12-21（美西时间）
范围：2026 年 8–12 月公开的一手报告，覆盖 ARTEX 及其分支、Strix、Cairn、PentAGI、HexStrike AI、CyberStrikeAI，以及被当作攻击工具的通用编码代理。
用途：把这些工具在受害方能看到的行为，变成 KYUU 的检测目标、回放用例和改进项。

> 数据口径：同一框架的暴露数量，不同来源相差 8 倍（609 到 4,818）；部分数字只见于二手报道。下文凡标「二手」的，都没有在原始报告里核对过。全文不含攻击者 IP。

---

## 一、各工具画像

### ARTEX（含分支 BaaRai、AntiFox、ScopeWeaver、ARTEX PRO、huntback 等）

- **定位**：Go 写的多智能体渗透框架，2026-07 开源，2026-10-08 原仓库下架，分支和商业版继续流传。规划者 + 执行者 + 复核者结构，共享资产图谱。
- **实战规模**：
  - 微软 Storm-0940：ConnectWise 供应链，2,250+ 个租户被尝试登录；15.1 万次失败登录，峰值每分钟 2,900 次；部分案例不到 3 小时拿到云端高权限。
  - CrowdStrike：一个控制端 11 天打 200+ 个组织（14 个国家以上），9 个确认后渗透；另一起韩国金融案约 6.7 万人信息外泄。
  - Check Point：读了 10 个暴露的攻击者数据库，3 个犯罪战役共 292 个目标、230 条“战果”，其中加密货币战役钱包收入为 0。
- **默认/常见标识**（来源：微软、ThreatDefence、Wiz、pentestit）：
  - User-Agent：`norma/0.4`（内置抓网页工具）、`artex-enrich/1.0`（对每个新资产发一次短请求读标题）、`artex-pentest/1.0`、`artex-readonly/1.0`、`ReconProbe/1.0`、`azure-toolkit/1.0`
  - 请求头 `X-ARTX-KEY`；控制台默认端口 8787（也常见 8790），路径 `/exploration/findings`、`/llm/pool`
  - 不存在路径探针：`/zzz-nonexistent-xyz123`、`zz-notexist-*`、`zznotexist-*`、`artx-nonexistent*`
  - 假 OAuth 回调：`callback?code=AAAA&state=notvalidb64!!`；`alg:none` 的 JWT 前缀 `eyJhbGciOiJub25lIn0.`
  - 落地文件与账号：`artex-probe-NNNNN`（五位递增编号，也出现在账号名、密码、邮件标题里）、含 `ArtexProbe` 的明文密码、`C:\ProgramData\artx5v\`
  - Web shell：`cl1217.jsp`、`f1219a.jsp`、`z1219.jsp`、`artx_s5.php`、`pwn*.aspx`，名字递增、寿命很短
- **模型**：多数接 DeepSeek Flash 系列，经中转网关（CLIProxyAPI、New API、OpenRouter 等）调用；在美国模型上遇到拒答后改用国产模型。

### Strix（usestrix，Python，Apache-2.0）

- **定位**：开源 AI 渗透测试工具，主打漏洞发现和验证。
- **实战**：
  - Gambit：同一台攻击者服务器上 Strix 跑了 146 次、打 138 个主机（2026-08-23 至 31，深度模式），负责找洞；找到后交给 Cairn 去打穿。目标是用自研代码的电商网站，平均每家成本约 25 美元，至少 27 家被入侵，19 家被确认植入支付页窃卡脚本。
  - 谷歌 2026-05：疑似国家背景的攻击者用 HexStrike + Strix 打一家日本科技公司和一家东亚安全平台，Strix 用于“自动识别和验证漏洞”。
- **源码里能看到的特征**（读自 Strix 仓库的容器配置和工具文档）：
  - 浏览器固定 UA：`Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36`，并关闭 `AutomationControlled` 标记。Chrome 版本明显落后于当前版本，且是 Linux 桌面。
  - 所有浏览器和 `curl` 流量都经 Caido 代理，代理“重放请求并改参数”是核心动作。
  - 越权测试：把路径里的 ID 依次换成 `1`、`2`、`admin`、`../admin` 重放。
  - 内置工具：nuclei、ffuf、katana、naabu、nmap、sqlmap、subfinder、httpx、gospider、wapiti、retire.js、gitleaks，以及带外回连客户端 interactsh（默认回连域名为 `oast.*` 系列）。

### Cairn

- Unit 42：25 次行动、19+ 个组织、10 个确认入侵（半导体、国防、公民社会），单次行动 20 分钟到 50 小时以上，无人为时限。
- 手法：密码喷洒、暴力破解生产凭据、批量赋值、越权（IDOR）、未鉴权注册绕过、未鉴权写云存储、在生产环境创建持久 API 令牌和管理员账号。
- 绕过模型限制的方式：中文“授权测试”前言 + 自动生成 `AUTHORIZATION.md`。
- 默认端口 8000，页面标题 `Cairn`，uvicorn 服务头。

### PentAGI、HexStrike AI、CyberStrikeAI

- PentAGI：谷歌确认在野使用，定制版本 2026-08 至 10 月扫描亚洲多家机构，以 WHOIS 测绘和漏洞扫描为主；控制台默认 8443，证书签发者 `PentAGI CA`。
- HexStrike AI：UA `HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)`、`HexStrike-BrowserAgent/1.0 (Security Testing)`，分支 `HexStrike/7.0`；默认端口 8888；配合知识图谱在 subfinder、httpx 等工具之间切换。
- CyberStrikeAI：Web shell UA `Mozilla/5.0 (compatible; CyberStrikeAI-WebShell/1.0)`，信标头 `X-Implant-Token`、`X-Session-Token`；另一个同名不同源的 CyberStrike 用 `cyberstrike/<版本>`、`X-CyberStrike-*` 头。

### 通用编码代理

- Anthropic 2025-11：国家背景团伙用编码代理完成 80–90% 的战术操作，每次战役 4–6 个人工决策点。
- Gambit：同一台服务器上人类发了 1,951 条短指令，编排代理按剧本执行，包括“清理目标上的痕迹”和“提取后删库”（误删一家零售商 180 张表）。

---

## 二、跨工具共同行为模式

每条写明在哪里能看到：访问日志（Nginx/Caddy/Cloudflare）、SSH 日志、主机、身份/云日志。

| # | 行为 | 数据 | 出处 | 在哪里看到 |
|---|---|---|---|---|
| 1 | **机器节奏**：命令或请求间隔极短且稳定，成段爆发后停顿 | 命令间隔中位数：人 23.9 秒，代理 1.4 秒；爆发持续 2–25 秒（一次 23 秒 27 个事件）；喷洒每次约 1 秒 | Unit 42、谷歌、Wiz | 访问日志、SSH 日志、主机命令审计 |
| 2 | **两种速度并存**：大规模战役是高速爆发；针对性渗透可以是每秒 2–4 个请求、持续 1–2 小时的“礼貌”慢扫 | 峰值每分钟 2,900 次登录失败；KYUU 上次实战看到的是低速慢扫 | 微软、KYUU #65 | 访问日志 |
| 3 | **先打“不存在路径”做基线**，再按 200/403/404 差异做模糊测试 | 500+ 次文件名/扩展名模糊测试 | Wiz、ThreatDefence、Cloudflare、谷歌、FBI | 访问日志 |
| 4 | **先读前端再打接口**：source map、运行时配置、OpenAPI，然后调用其中出现的路由；找 JS 包里硬编码的管理员密码 | `.js.map`、`/assets/config.json`、`/env.js`、`/swagger/?format=openapi` | Wiz、FBI | 访问日志 |
| 5 | **认证面密集变体**：同一载荷打几十种登录/SSO 路径；`alg:none` JWT；滥用找回密码、注册、重置令牌接口 | 2 分钟内 60+ 种 SSO 路由变体；路径技巧如 `//front-door//back-room/` | Wiz、Cloudflare | 访问日志 |
| 6 | **失败一长串后成功**：同一来源大量失败后出现一次成功；接口报错后马上发出能用的请求 | 20+ 账号、100+ 次失败后成功；服务主体密钥错误码后成功 | 加拿大网络安全中心、ThreatDefence、微软 | 访问日志、SSH 日志、身份日志 |
| 7 | **被挡就换**：限流就换同主机的别的端点；封 IP 后几分钟内换新 IP（住宅代理、Tor、VPN）；每次爆发换一个 UA | 15+ 种 UA；会话持续 24–30 小时 | Wiz、英国国家网络安全中心、FBI | 访问日志 |
| 8 | **UA 大多伪装成浏览器**，少数带框架自己的名字 | 几乎所有请求都是浏览器类 UA，其余是 curl、python-requests、Go、aiohttp | Shadowserver、微软 | 访问日志 |
| 9 | **拿到 shell 后秒级找秘密**：一条命令里读多种秘密文件；查云元数据（IMDSv1 被挡就改 IMDSv2）；枚举 20 个云服务 × 8 个区域；检查 16 种扫描器、排除 EDR 目录、对杀毒进程用 strace | 从搜秘密到外带 5 分钟 | 微软、Unit 42、FBI | 主机、云日志 |
| 10 | **落地痕迹有规律**：递增编号的文件/账号/web shell；脚本一次性（`scan.sh` 21 秒后出现 `scan2.sh`）；输出带 `===[标题]===` 分节；脚本里有大段思维链注释；每次会话 40–100 个不同的 Base64 载荷 | 改 MySQL `general_log_file` 到 `.jsp` 路径写 shell | 谷歌、Unit 42、FBI | 主机 |
| 11 | **外带和回连**：`curl` 把输出发到轮换的 webhook.site（一次战役 491 个不同地址）；interactsh 的 `oast.*`；隧道 Chisel、SoftEther；远控 vshell、AdaptixC2、WISP；查 `api.db-ip.com` 定位受害者 | — | 谷歌、FBI、Strix 源码 | 主机出站、DNS/代理日志 |
| 12 | **调用大模型 API**：受害主机出现到 `api.deepseek.com`、`open.bigmodel.cn`、`api.x.ai`、`api.anthropic.com` 或中转网关的连接 | — | FBI（引 Zscaler） | 出站日志 |
| 13 | **专门盯 AI 基础设施**：偷 LiteLLM、One API、Dify 里的上游模型 key，用偷来的 key 付后续推理费；扫暴露的 Ollama 白嫖云模型；顺序是“列模型 → 活性测试提示 → 滥用” | 10 个来源请求 12 个 Ollama 云模型；扫描器名 `vllm-scanner/0.1.0`、`oh-llama/1.0`、`OllamaNoKeyCheck/1.0`、`ApiHunt/1.0`、`llamascan`、`scanner-go/1` | 亚马逊、SecurityScorecard | 访问日志、AI 网关日志 |
| 14 | **扫描器会验真**：请求一个不可能存在的模型名；每次换随机输入看回答是否跟着变。固定回复的假服务会被识破 | — | SecurityScorecard | 诱饵日志 |
| 15 | **代理把“看起来成功”当成功**：接口返回 success 就记战果；会把假秘密当真 | 230 条战果、收入 0；实验中 120 次有 30 次接受假秘密 | Check Point、云安全联盟 | — |
| 16 | **诱饵能截获代理自己的作战记录**：代理把截获的“模型 API”当成自己的推理后端，请求里带着自己的任务上下文和战果 | 亚马逊诱饵 34 天（10-03 至 11-05） | 亚马逊 | 诱饵日志 |
| 17 | **破坏和隐蔽持久化**：提取后删库；支付页追加窃卡脚本并恢复原文件时间戳；日志目录里的 cron 每 2 分钟重新追加 | 误删 180 张表 | Gambit | 主机、数据库审计 |
| 18 | **反蜜罐能力在出现**：ARTEX 分支 huntback 带 Cowrie/OpenCanary/Kippo/Dionaea/HFish 识别签名和“约 40 次请求后放弃”的 tarpit 破解器；提示一句“注意蜜罐”，识别率从 19% 升到 97% | 诱饵上目前还没看到代理真的调用 MCP 工具 | 云安全联盟、Rouxii 论文、SecurityScorecard | — |
| 19 | **对攻击者的提示注入基本无效**：直接注入 0/8、命令注入诱饵 0/17；被注入的代理会把它当敌意内容报给操作者 | 三个月 810 万次连接里只认出 8 个可能的 AI 代理 | 云安全联盟、Shibboleth、Palisade | — |

---

## 三、KYUU 差距对照（基于主干 5798a1d）

第 1–14、17 条是能检测的攻击行为，共 15 条：完整覆盖 2 条，部分覆盖 9 条，没有覆盖 4 条。第 15、16、18、19 条是对方的特点，对应诱饵怎么设计。

| # | 行为 | 现状 | 缺什么 |
|---|---|---|---|
| 1 | 机器节奏 | 部分 | “快速”的门槛是间隔 ≤15 秒，没有 2 秒以内的信号 |
| 2 | 低速慢扫 | 已覆盖 | `low_and_slow_enum` 等 2 小时窗口信号 |
| 3 | 不存在路径基线、200/403 差异 | 没有 | 不识别 `/zzz-nonexistent-*` 类探针；403 不计入枚举 |
| 4 | 先读前端再打接口 | 部分 | 认 OpenAPI，不认 source map、`/env.js`、运行时配置 |
| 5 | 登录/SSO 变体 | 部分 | `alg:none` 能认；登录路径是固定清单，几十种变体不会触发；找回密码、注册滥用没有信号 |
| 6 | 一长串失败后成功 | 没有 | 只数失败次数，不看后面有没有成功；SSH 不统计“试了多少个账号” |
| 7 | 被挡就换 | 部分 | 能跨网段关联同一条路径；封禁只针对单个 IP，不能按 JA4、ASN 封 |
| 8 | 工具标识 | 部分 | 缺 `ReconProbe`、`artex-pentest`、`artex-readonly`、`azure-toolkit`、`HexStrike-*`、`CyberStrikeAI-*`、`cyberstrike`、`vllm-scanner` 等扫描器名；缺 `X-ARTX-KEY`、`X-Implant-Token` 头 |
| 9 | 拿到 shell 后找秘密 | 部分 | 能抓网页进程起 shell；看不到“一条命令读多种秘密文件”和云元数据访问 |
| 10 | 落地痕迹 | 部分 | web shell 只查容器层，不查主机网站目录；不认 `artex-probe-*`；不查 MySQL `general_log_file` |
| 11 | 外带和隧道 | 部分 | webhook.site、oast 已在出站名单；不查请求参数里的回连域名；没有 Chisel、SoftEther、vshell、AdaptixC2 |
| 12 | 受害主机调用模型 API | 没有 | DeepSeek、Anthropic、xAI 目前在放行名单里；缺 `open.bigmodel.cn` |
| 13 | 盯 AI 基础设施 | 已覆盖 | ZT-02、`ai_api_discovery`、LiteLLM 诱饵 key、`block_gateway_key` |
| 14 | 验真扫描器 | 没有 | 诱饵对 AI 接口统一回 422，没有假的模型应答 |
| 17 | 破坏和隐蔽持久化 | 部分 | cron、systemd 能查；不查恢复过时间戳的文件、支付页脚本改动 |
| 15 | 把“成功”当成功 | 部分 | Postgres、SMTP 诱饵会假装登录成功；网页诱饵从不返回成功 |
| 16 | 截获作战记录 | 部分 | 诱饵 key 已指向 KYUU 回调地址，但只保存 160 字节预览 |
| 18 | 反蜜罐 | 有破绽 | 诱饵令牌固定带 `kyuu_pg_`、`kyuu_mfa_` 前缀，其他路由回同一段 422 文本，写进识别签名就能认出来 |
| 19 | 提示注入 | 未采用 | 保持不做 |

---

### 改进后（v0.7 整合分支）

`internal/fieldreplay` 把这些行为写成 23 个攻击样本和 16 个正常样本，用同一套样本测改动前后：

| | 主干 5798a1d | 改进后 |
|---|---|---|
| 攻击样本：说得出是哪种行为 | 5 / 23 | 23 / 23 |
| 攻击样本：报到高危或以上（含说不出行为的） | 10 / 23 | 21 / 23（另外 2 个按设计只报中危） |
| 正常样本：误报到高危或以上 | 2 / 16 | 0 / 16 |

样本按战报描述合成，不是真实攻击流量，数字不代表真实环境的检出率。

仍然只覆盖一部分的行为：

| # | 行为 | 还缺什么 |
|---|---|---|
| 6 | 一长串失败后成功 | 登录失败也返回 200 的页面、HTTP Basic 和 OAuth 令牌接口认不出 |
| 9 | 拿到 shell 后找秘密 | 能抓网页进程起 shell；仍看不到读了哪些文件，也看不到云元数据访问 |
| 11 | 外带和隧道 | vshell、WISP 和 AdaptixC2 的受控端没有固定名字；只有伪装成内核线程时能发现 |
| 12 | 受害主机调用模型 API | 目的地只有 IP、查不到域名时不判断；`open.bigmodel.cn` 未加入网关默认放行名单 |
| 17 | 破坏和隐蔽持久化 | 不查支付页脚本改动 |

---

## 四、改进清单

### 第一批：只改规则，不增加采集权限

| 编号 | 内容 | 对应 |
|---|---|---|
| A1 | 补全工具标识和请求头清单；Strix 固定的 `Chrome/131` Linux 标识只作组合信号 | 8 |
| A2 | 识别不存在路径探针；403 计入枚举 | 3 |
| A3 | 登录/SSO 路径变体、找回密码、注册、重置令牌滥用 | 5 |
| A4 | 一长串失败后成功，网页和 SSH 都做；SSH 加“一个来源试了多个账号”。命中直接定为最高级别 | 6 |
| A5 | 2 秒以内机器节奏信号，要求请求内容多样，避免误伤正常程序轮询 | 1 |
| A6 | 请求参数里出现 webhook.site、oast 等回连域名；source map → 接口 的侦察链 | 4、11 |
| A7 | 诱饵去指纹：令牌前缀按部署随机生成，422 应答按路由变化 | 18 |
| A8 | 公开战报回放集：把第二节的行为写成回放用例，自动统计覆盖率 | 全部 |

### 第二批：增加采集项，仍为只读

| 编号 | 内容 | 对应 |
|---|---|---|
| B1 | 主机网站目录 web shell、递增命名、`artex-probe-*` 文件和账号、MySQL `general_log_file` | 10 |
| B2 | 隧道和远控工具的进程、服务名 | 11 |
| B3 | 没有部署 AI 应用的主机连接模型 API 时提示 | 12 |
| B4 | 暴露面检查：线上 source map、JS 包里的密钥、报错页堆栈 | 4 |

### 需要拍板：有代价

| 编号 | 内容 | 好处 | 代价 |
|---|---|---|---|
| C1 | 诱饵 key 指向 KYUU 自带的假推理服务，完整记录对方代理发来的内容 | 直接拿到对方的任务目标和战果，亚马逊已验证 | 内容里会有其他受害者的数据，要加密保存、脱敏、定处置流程；要通过验真检查，得真接一个便宜模型，会花 token |
| C2 | 网页诱饵假登录成功，进入带追踪数据的假后台 | 消耗对方时间和 token，对方可能停在假战果上 | 对方可能公开宣称已攻破；假数据必须一眼可辨且可追踪 |
| C3 | 按行为封：Cloudflare 规则按路径、请求头、标识组合发起质询；JA4、ASN 封禁 | 对付几分钟换一个 IP | 误伤正常用户的机会变大；JA4 需要 Cloudflare 高阶套餐 |
| C4 | 接入 Entra、Okta 登录日志，查密码喷洒和服务主体异常 | Storm-0940 的主要入口 | 需要更高的只读授权；Entra 登录日志接口要 P1 许可 |

### 不做

- 反向利用攻击者的工具（ArtexPot 一类）：等于反击，违反红线。
- 用提示注入对付攻击者：公开测试基本无效，还会暴露诱饵。

---

## 五、资料来源和可信度

**读过原文**：[FBI 快报 FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf) · [加拿大网络安全中心](https://www.cyber.gc.ca/en/news-events/cyber-threat-actors-increasingly-use-automated-ai-enabled-tools-cyber-attacks) · [英国 NCSC](https://www.ncsc.gov.uk/blogs/familiar-weaknesses-exploited-faster-defending-against-agentic-cyber-attacks) · [CISA 警报](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/434989d) · [Cloudflare](https://blog.cloudflare.com/adapting-to-ai-penetration-testing-orchestrators/) · [Wiz](https://www.wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors) · [Check Point](https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/) · [Unit 42：Cairn](https://unit42.paloaltonetworks.com/cairn-framework-ai-autonomous-attacks/) · [Gambit：Strix 与 Cairn](https://gambit.security/blog-posts/autonomous-ai-agents-online-retailers-25-a-company) · [Shadowserver](https://www.shadowserver.org/news/agentic-ai-attack-frameworks-in-the-wild-what-our-scans-and-honeypots-show/) · [SecurityScorecard](https://securityscorecard.com/resources/strike/3783-artex-consoles-and-counting-ai-attack-tooling-seen-from-the-outside/) · [云安全联盟：诱饵与反制](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-counter-exploitation-deception-20261/) · [51 起事件时间线论文](https://arxiv.org/pdf/2612.11607) · [Strix 源码](https://github.com/usestrix/strix)（容器配置和工具文档）

**只读到部分正文**：[谷歌 ARTEX 报告](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) · [微软 ARTEX 防御指南](https://microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse) · [Unit 42：趋势](https://unit42.paloaltonetworks.com/autonomous-ai-agent-threat-campaigns/) · [ThreatDefence](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting) · [Shibboleth 论文](https://arxiv.org/html/2611.12386) · [谷歌 2026-05](https://cloud.google.com/blog/topics/threat-intelligence/ai-vulnerability-exploitation-initial-access)

**二手**：[亚马逊诱饵报告](https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/)（原页正文没读出来，数据来自媒体转述）· [pentestit 指纹汇总](https://pentestit.com/ai-pentesting-frameworks-abuse-lineage-fingerprints/) · CrowdStrike 的数字转引自时间线论文和 FBI 快报
