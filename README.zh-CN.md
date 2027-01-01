<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/kyuu-logo-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/kyuu-logo.png">
  <img src="docs/brand/kyuu-logo.png" width="140" alt="KYUU">
</picture>

# KYUU — 帮你看住服务器

**黑客能从哪里进来、先修哪个、怎么修，KYUU 直接告诉你。**

免费，源码公开，装在你自己的电脑上。

[![最新版本](https://img.shields.io/github/v/release/Link2theWorld/kyuu?style=flat&color=B83A73&label=%E6%9C%80%E6%96%B0%E7%89%88%E6%9C%AC)](https://github.com/Link2theWorld/kyuu/releases/latest)
[![CI](https://github.com/Link2theWorld/kyuu/actions/workflows/kyuu-ci.yml/badge.svg)](https://github.com/Link2theWorld/kyuu/actions/workflows/kyuu-ci.yml)
[![License: MINTNC-1.0](https://img.shields.io/badge/License-MINTNC--1.0-10b981.svg)](LICENSE)

[English](README.md) | **简体中文**

[能做什么](#能做什么) · [开始用](#开始用) · [常见问题](#常见问题) · [更多用法](#更多用法) · [给懂技术的人](#给懂技术的人) · [官网](https://link2theworld.github.io/kyuu/)

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/zh/overview-dark.webp"><img src="docs/images/zh/overview-light.webp" width="900" alt="KYUU 总览：发现入侵、安全分、告警和服务器"></picture>

</div>

## 能做什么

<table>
<tr>
<td width="50%" valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/zh/alerts-dark.webp"><img src="docs/images/zh/alerts-light.webp" width="100%" alt="告警列表，最要紧的排在前面"></picture><br><b>找问题</b><br>登录你的服务器看一遍，只看不改。最要紧的排在最前面。</td>
<td width="50%" valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/zh/fix-dark.webp"><img src="docs/images/zh/fix-light.webp" width="100%" alt="一个问题的修复步骤和命令"></picture><br><b>教你修</b><br>每个问题都写明怎么修，多数有现成的命令，复制就能用。</td>
</tr>
<tr>
<td width="50%" valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/zh/intrusions-dark.webp"><img src="docs/images/zh/intrusions-light.webp" width="100%" alt="入侵路径和处理步骤"></picture><br><b>抓闯进来的人</b><br>在服务器上放假密码。谁用了，谁就是闯进来的人，马上通知你。</td>
<td width="50%" valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/zh/chat-dark.webp"><img src="docs/images/zh/chat-light.webp" width="100%" alt="在对话里处理一次入侵"></picture><br><b>说一声就去办</b><br>用大白话告诉它要做什么。可以接上你常用的 AI，不接也能用。</td>
</tr>
</table>

还能把攻击者拦在门外：你同意了才拦，到时间自动解除，随时能撤回。

```mermaid
flowchart LR
    A["你的电脑<br/>KYUU 在这里"] -- "登录进去看，只看不改" --> B["你的服务器"]
    A -- "出事就通知" --> C["你的手机、邮箱"]
```

## 开始用

要准备：一台 Mac 或 Linux 电脑，一台你自己的服务器。用 Windows 的[看这里](#windows)。没有服务器，可以[先看示例](#demo)。

### 1. 下载

打开「终端」，粘贴这一行，按回车。它会自动选对版本，大约 60 MB。

```sh
curl -fL "https://github.com/Link2theWorld/kyuu/releases/download/v1.0.1/kyuu_v1.0.1_$(uname -s | tr A-Z a-z)_$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')" -o kyuu && chmod +x kyuu
```

### 2. 打开

```sh
./kyuu serve --dashboard --dashboard-interactive
```

在浏览器打开 <http://127.0.0.1:8787>。终端窗口别关，关了 KYUU 就停。

### 3. 接入服务器

<div align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/zh/add-dark.webp"><img src="docs/images/zh/add-light.webp" width="760" alt="添加服务器：填地址、登录账号和端口"></picture></div>

1. 点「添加服务器」，填服务器的地址和登录账号，再设一个口令。**口令要记住**，以后打开 KYUU 要用。
2. 页面会给出一条命令。新开一个终端窗口，粘贴进去运行，要密码时在那里输。
3. 第一次连接时，终端会显示服务器的指纹，核对后输入 `yes`。
4. 回到页面，体检自动开始。

没接上时，页面会写明原因和怎么办。

<details id="demo">
<summary><b>没有服务器，先看示例</b></summary>

三台假服务器，里面正好有一次入侵。全是假数据，不碰你的东西。

```sh
(export KYUU_PASSPHRASE="kyuu-demo-ephemeral-passphrase"
./kyuu demo --work-dir ./lab --simulate-intrusion --no-llm
./kyuu --config ./lab/kyuu.yaml serve --dashboard --dashboard-interactive)
```

在浏览器打开 <http://127.0.0.1:8787>。看完按 Ctrl+C，再删掉 `lab` 文件夹。

</details>

<details id="levels">
<summary><b>完全没有基础，先闯关</b></summary>

<div align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/zh/level-dark.webp"><img src="docs/images/zh/level-light.webp" width="760" alt="闯关第一题：服务器是什么"></picture></div>

守住小镇五个夜晚，全是看图选答案。守完就去修好自己服务器上的第一个问题。

做完第 2 步，在浏览器打开 <http://127.0.0.1:8787/levels>。

“战绩”页的段位，按你在真实服务器上做过的事算，可以存成图片，图片里没有服务器名和地址。排行榜点了才会去项目网站读；登记要你自己在 GitHub 上提交，内容公开。

</details>

<details id="windows">
<summary><b>我用 Windows</b></summary>

KYUU 没有 Windows 版，用 Windows 自带的 WSL 运行，它相当于 Windows 里的一台 Linux。

1. 用管理员身份打开 PowerShell，运行下面这条命令，按提示重启电脑，再从开始菜单打开 Ubuntu，设一个账号和密码：

   ```powershell
   wsl --install
   ```

2. 后面的命令都在 Ubuntu 的窗口里运行，照 [Linux 的步骤](#1-下载)做。
3. 在 Windows 的浏览器里打开 <http://localhost:8787>。Ubuntu 的窗口关了，KYUU 也会停。

登录服务器的密钥文件如果在 Windows 里，先复制过来（把 `你的用户名` 换成 Windows 的用户名）：

```sh
mkdir -p ~/.ssh && cp /mnt/c/Users/你的用户名/.ssh/id_ed25519 ~/.ssh/ && chmod 600 ~/.ssh/id_ed25519
```

</details>

<details id="move">
<summary><b>服务器不止一台，或者装了 fail2ban</b></summary>

在「资产」页点「搬家」。KYUU 读 `~/.ssh/config`，一条命令接入你选的全部服务器，再问你 fail2ban 怎么办：留着、换成 KYUU，或者两个都开。整个过程可以撤回。

习惯用键盘的，在右上角切到「敲命令」。

[搬家的详细说明](docs/MOVE.md)

</details>

<details id="systems">
<summary><b>支持哪些系统</b></summary>

| | |
|---|---|
| 运行 KYUU 的电脑 | macOS 13 或更新，Linux。Windows 10（2004 或更新）和 11 [用 WSL](#windows) |
| 被检查的服务器 | Ubuntu、Debian、Fedora，和其他 Linux。Windows Server 2019 或更新、Windows 10 和 11（[在命令行里接入](README.md#3b-onboard-windows-hosts)，不支持域控制器） |

修复命令在 Ubuntu 22.04、24.04、26.04，Debian 12、13 和 Fedora 45 上[逐条试过](docs/FIXES.md)。

</details>

<details id="verify">
<summary><b>核对下载的文件是不是原版</b></summary>

`SHA256SUMS` 由 KYUU 的发布流程签名。先验证签名，再用它核对二进制：

```sh
base="https://github.com/Link2theWorld/kyuu/releases/download/v1.0.1"
curl -fL -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.sigstore.json"

cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/Link2theWorld/kyuu/.github/workflows/release.yml@refs/tags/v1.0.1" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"

# 平台名要和下载的一致；macOS 上改用 `shasum -a 256 -c -`
grep ' kyuu_v1.0.1_linux_amd64$' SHA256SUMS | awk '{print $1"  kyuu"}' | sha256sum -c -
```

两条命令应分别输出 `Verified OK` 和 `kyuu: OK`。

</details>

## 常见问题

<details>
<summary><b>会改我的服务器吗？</b></summary>

体检只看不改。接入时会新建一个只读账号 `kyuu-ro`，放几个检查脚本。

修复命令由你自己运行。拦截要你先开启，默认每次都先问你。

</details>

<details>
<summary><b>要花钱吗？</b></summary>

KYUU 免费。接上 AI 时用的是你自己的账号，费用由那家 AI 收。

</details>

<details>
<summary><b>谁能用？</b></summary>

个人都能用，拿来赚钱也行。公司看注册地和总部：在中国大陆、香港、新加坡、印度等名单内地区的不能用，替这些公司干活时也不能用。[完整名单](https://link2theworld.github.io/mintnc/zh/guide/who-can-use-mintnc/)

</details>

<details>
<summary><b>一定要接 AI 吗？</b></summary>

不用。找问题、排先后、给修复命令、报警和拦截都不靠 AI。

</details>

<details>
<summary><b>我的数据会发给谁？</b></summary>

KYUU 不向项目方发送任何数据，结果和钥匙都留在你的电脑上。

查新版本、比对漏洞、通知和 AI，都要你打开才有。[每一项发什么、发给谁](docs/PRIVACY.md)

</details>

<details>
<summary><b>会不会把我自己锁在外面？</b></summary>

KYUU 不会关掉 SSH 端口。你最近用密钥登录过的地址，它会先问你再拦。每次拦截默认 24 小时后自动解除。

没见过的地址还是可能被拦，比如连续输错很多次密码。一次全部放开：

```sh
./kyuu enforce off
```

</details>

<details>
<summary><b>电脑关了还管用吗？</b></summary>

关机或睡着时，KYUU 不体检，也不报警。服务器上已有的拦截照样有效，到时间自己解除。

想让它一直开着，可以装在一台不关机的电脑上，[设成开机自动启动](docs/UPKEEP.md#always-on--一直开着)。

</details>

<details>
<summary><b>不想用了怎么办？</b></summary>

[卸载说明](docs/UNINSTALL.md)，服务器和电脑上的都能清干净。

</details>

更多问题：[常见问题全集](docs/FAQ.md) · [出错了怎么办](docs/TROUBLESHOOTING.md)

## 更多用法

<details id="notify">
<summary><b>出事时通知我</b></summary>

打开「设置」→「通知」，选一个：手机推送（ntfy）、Telegram、Discord、Slack、Teams 或邮箱。

所有告警与工单可直接推送至你日常使用的工具：**Telegram、ntfy、Email、Discord、Slack、Microsoft Teams、PagerDuty、Linear、GitHub Issues、GitLab Issues、Jira Cloud、SARIF v2.1.0、JSONL 与自包含 HTML 审计报告**。

消息可以用中文、英文、韩文或日文（`notifiers.language: zh-CN | en | ko | ja`，默认 `en`；初始化时用 `kyuu init --message-language zh-CN` 设置）。邮件标题方括号里的标签也会跟着变。

等待批准的拦截可以在 Slack 和 Discord 的消息下面直接点“批准”或“拒绝”，只有 `chatops.allowed_approvers` 名单里的人点了才算数。Discord 的频道 Webhook 不能带按钮，要用机器人发消息，配置步骤见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#buttons-in-discord)；只有 Webhook 时，消息里写着用来批准的命令。

</details>

<details id="block">
<summary><b>把攻击者拦在门外</b></summary>

打开「防护」，点「开启拦截」，选服务器，把页面给的命令粘贴到终端运行。它在服务器上再建一个账号 `kyuu-enforce`，只能改防火墙规则。

三种模式：

| 模式 | 会怎样 |
|---|---|
| 只读 | 不拦 |
| 先问我（默认） | 每次都等你同意 |
| 自动 | 有把握的直接拦，再告诉你；没把握的还是先问 |

[拦截的全部规则和设置](#direct-blocking)

</details>

<details id="decoys">
<summary><b>放诱饵</b></summary>

打开「入侵」，点「放诱饵」，选服务器，在终端里输密码。KYUU 在每台放一个文件，里面是另一台服务器的假登录信息，不建账号。有人拿去登录，KYUU 就报警。不需要公网地址。

- KYUU 每 2 分钟看一次登录日志。电脑睡着时看不到，醒来后补查最多 14 天。
- 支持使用 systemd 日志的 Linux。SSH 日志级别要是 INFO 或更详细。
- 诱饵文件里有你另一台服务器的地址。不想让一台知道另一台时，不要选它们。
- 自己或自己的 AI 拿这份信息去登录，也会报警。
- 它只能发现会拿去登录的人，不能代替补漏洞。
- 被人改过的诱饵文件，撤的时候会留在服务器上，页面和终端会写出是哪个。
- 退回旧版本前先撤掉诱饵。

</details>

<details id="cloudflare">
<summary><b>接入 Cloudflare</b></summary>

在「资产」页点「添加」→「Cloudflare」。第 1 步打开填好只读权限的 Cloudflare 令牌页面；KYUU 会验证令牌并列出站点。多数令牌能不能修改，Cloudflare 不会告诉 KYUU，所以请照填好的权限创建，不要多勾。第 2 步（可选）为单个站点填入独立的拦截令牌（勾选 `Firewall Services: Edit` 与 `Zone → Zone WAF → Edit`）。令牌只存在加密保险箱里，不写入 `kyuu.yaml` 或审计账本。接好后，每个站点会出现在「资产」页，显示 24 小时和 7 天拦下的攻击。在对话里可以问谁在攻击网站，也可以让它在 Cloudflare 上拦截地址；拦截只能用于一个站点。接好拦截后，再打开这个窗口点「试一下拦截」：KYUU 拦一个没有人用的地址（`192.0.2.1`），确认规则生效，再撤掉。

</details>

<details id="chat">
<summary><b>接上 AI，用对话干活</b></summary>

在「对话」页选用哪个：电脑上登录好的 Claude Code、Codex、Antigravity，本机的 Ollama，或者填一个 API 密钥。

加上 `--dashboard-interactive` 可以用对话派出智能体团队：检查服务器、顺着可疑进程一步步追查、读你的程序源代码、拦截地址。三种模式：只读、先问我（默认）、自动；拦截随时能撤回。读代码会把代码发给你选的 AI。来源、诱饵或工具对得上的多次攻击会归成一次安全事件，标为疑似同一伙并列出依据；每次事件一段对话，处理完自动归档。

</details>

<details id="abuse">
<summary><b>举报攻击来源</b></summary>

在「防护」页的「举报攻击来源」里，选哪一天或哪次攻击。KYUU 整理证据，查到对方机房的举报邮箱，写好信。你看过才寄出。

[怎么设置](docs/ABUSE_REPORTS.md)

</details>

<details id="sites">
<summary><b>让网站更容易被搜到</b></summary>

打开「资产」→「网站」，选一个网站。KYUU 列出搜索引擎和 AI 看不到什么，再让 Claude Code 或 Codex 在副本里改。你选中的改动才会写进你的文件夹。

[详细说明](docs/SITES.md)

</details>

<details id="token">
<summary><b>从别的电脑打开控制台，设访问令牌</b></summary>

KYUU 装在另一台机器上时，先在自己的电脑上运行这条命令（换成那台机器的账号和地址），再打开同一个网址：

```sh
ssh -L 8787:127.0.0.1:8787 root@203.0.113.20
```

没设访问令牌时，控制台只能在装 KYUU 的那台电脑上打开（`127.0.0.1` 或 `localhost`），或者用上面的命令连过去。连过去的账号要能登录系统，登录程序是 `nologin` 的账号不行。前面要放 nginx、Caddy、frp、端口转发这类任何转发，都要先设访问令牌（至少 16 个字符），否则外人可能直接进来。

这台电脑还有别人的账号时，也要先设访问令牌。没有令牌，别的账号打开同一个网址就能看到你的服务器和问题；加了 `--dashboard-interactive`，还能改设置。

```sh
./kyuu vault set console_token
```

```yaml
dashboard:
    auth_token_vault_ref: console_token
```

下次启动后，浏览器打开控制台要先输入令牌登录；KYUU 重启后要重新登录。反向代理要用 HTTPS，并把主机名和访客地址传过来。不传访客地址，陌生人猜错令牌时你也要跟着等：

```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;
}
```

`kyuu.yaml` 里填了公网的 `serve.canary_callback_url`（或 Slack、Discord 按钮的签名密钥、公钥），或者开了 `auto_defense.webhook_enabled`，又没设令牌时，原来的端口只收这些外来请求，控制台换到旁边的空端口（比如 `127.0.0.1:8788`），启动时会打印出来。想固定端口，填 `dashboard.listen_addr`。用 `ssh -L` 连接的，端口也要跟着改。

</details>

<details id="upkeep">
<summary><b>备份、升级、一直开着</b></summary>

加上 `--dashboard-interactive` 后，控制台左侧的「设置」可以每天查新版本、每天把服务器上的软件和已知漏洞比对一次，也可以做加密备份、从备份恢复。每天的两件事都要你先选，页面写明会发出什么。那里还能打开每日小结，看 KYUU 占了多少磁盘。在终端里备份：

```sh
./kyuu backup create kyuu.backup
./kyuu backup restore kyuu.backup   # 换电脑或数据丢了时用；先停下 kyuu serve
```

开机自动启动、升级也在 [照看 KYUU 自己](docs/UPKEEP.md) 里。不想用了，看 [卸载](docs/UNINSTALL.md)。

</details>

<details id="terminal">
<summary><b>不用页面，全程敲命令接入</b></summary>

把 `203.0.113.10` 换成服务器的地址。登录服务器用的不是 `root` 时，把 `root` 换成那个账号；它要有 `sudo` 权限。先做完上面的「1. 下载」。

### 2. 初始化

```sh
./kyuu init
```

在 `Target SSH host` 后面填服务器的地址（SSH 端口不是 22 时写成 `203.0.113.10:2222`），其余问题直接按回车，最后给保险箱设一个口令，要输入两遍，屏幕上不显示。记下口令，以后运行 KYUU 时还要输入。以后要加服务器，再运行一次 `kyuu init`，其他设置不变。

KYUU 会生成一对登录钥匙：私钥加密后存进保险箱，公钥写到 `.kyuu/kyuu_ro.pub`。结束时会打印第 3 到第 5 步的命令，地址、端口和公钥都已填好，可以直接复制。

### 3. 在服务器上运行接入脚本

```sh
scp .kyuu/scripts/kyuu-target-init.sh .kyuu/scripts/kyuu-readonly-collect.sh .kyuu/scripts/kyuu-look.sh root@203.0.113.10:
```

把接入脚本、采集脚本和单次查看脚本传到服务器。

```sh
ssh -t root@203.0.113.10 "sh kyuu-target-init.sh --pubkey '$(cat .kyuu/kyuu_ro.pub)'"
```

在服务器上新建只读账号 `kyuu-ro`，KYUU 用它登录时只能运行采集脚本。服务器上没有 `sudo` 时会先装上。不用 `root` 登录时，在 `sh` 前加 `sudo`。看到 `KYUU target onboarding complete` 就完成了。

服务器上有蜜罐时，加上 `--decoy-log '/srv/honeypot/*.jsonl'` 写明它的日志，可以写多次。路径存进 `/etc/kyuu/decoy-logs`，每行一个，也可以手动改；这个文件和它所在的目录只能让 root 修改。日志每行一个 JSON，用到的字段见[英文说明](README.md#3-run-the-onboarding-script-on-the-server)。每次检查时汇总最近 24 小时，结果在「入侵」页的「蜜罐」一栏。蜜罐会给每个来访者发假钥匙时，用 `--decoy-keys` 写明发放记录，用 `--decoy-uses` 写明假钥匙指向的监听程序的日志，就能看到一共发出多少把、谁拿到别处用了。钥匙本身不会离开服务器。

### 4. 记录并核对服务器的指纹

```sh
ssh-keyscan -p 22 203.0.113.10 >> ~/.ssh/known_hosts
```

记录服务器的指纹。KYUU 每次连接都会核对，对不上就不连接。

```sh
ssh-keygen -l -F 203.0.113.10
```

显示记录下来的指纹。

```sh
for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done
```

登录服务器后运行，显示服务器自己的指纹。类型相同的两行，`SHA256:` 后面的内容要一样。

### 5. 第一次体检

```sh
./kyuu audit
```

用只读账号检查服务器，列出最要紧的 5 个问题。每行末尾是这个问题的编号。

```sh
./kyuu show afab9c92
```

显示一个问题和它的修复命令，把 `afab9c92` 换成你看到的编号。`./kyuu show` 列出全部问题。

```sh
./kyuu intel sync --inventory && ./kyuu audit
```

查服务器上的软件有哪些已知漏洞，再体检一次。前一条命令会把系统版本、软件包的名字和版本发给 osv.dev；服务器用 Fedora 时，还会把版本号发给 fedoraproject.org。

### 6. 打开控制台

```sh
./kyuu serve --dashboard
```

启动网页控制台，在浏览器打开 <http://127.0.0.1:8787>。启动后先体检一次，之后每 15 分钟一次。没查到的服务器会列在首页，并写明原因。在「告警」页点开一个问题，可以看到修复命令。加上 `--dashboard-interactive`，可以在页面上添加服务器，修完可以点「再体检一次」。按 Ctrl+C 停止。

控制台开着的时候，用 `kyuu init` 接入了服务器或登记了登录钥匙，KYUU 会自己按新的 `kyuu.yaml` 重新开始；它还没有口令时，会在自己的终端里问。`kyuu.yaml` 的其他改动，下次启动时生效。

</details>

## 给懂技术的人

<details id="full">
<summary><b>完整能力</b></summary>

KYUU 是自托管的持续威胁暴露管理（CTEM）平台，通过**只读 SSH 与只读 API** 审计自建 Linux 与 Windows 服务器、VPS、Docker 宿主机、宝塔 / 1Panel / Coolify / Dokploy / Portainer 面板、自建 AI 服务、K3s / Kubernetes 集群、多云账号、身份提供商（IdP）与 Active Directory。它能筛选真正公网可达的高危 N-day 漏洞、找出孤立 SSH 公钥与离职员工残留凭证、按 6 条零信任基线量化评分、生成 `ufw`/`nftables` 出站白名单草案、在薄弱路径旁布设两层金丝雀陷阱、用隔离式 AI Tarpit 消耗扫描器与自动化攻击代理的算力，并一键封装 **Ed25519 签名 + STIX 2.1 取证包**。通过单独的写入身份，它还能收紧暴露的 AI 服务端口，拦截带外出站连接和使用内部诱饵的地址，并停用被植入后门的 Open WebUI 工具与 LiteLLM 密钥；每个动作都可以回滚。

无需 Elasticsearch、无需 Kafka、无需 Neo4j、无需在目标机常驻 Agent。单二进制 + 内置 SQLite，空闲时约占 50 MB 内存。

网页控制台内置在同一个二进制里（`kyuu serve --dashboard`），支持中文、英语、韩语、日语，无外部 CDN、无外部字体、无集群依赖。

每次发版都附带 CycloneDX 1.5 SBOM、`SHA256SUMS` 与 cosign 签名。

</details>

<details>
<summary><b>其他试用方式：团队多云示例、单目标防御</b></summary>

一次性演示 Hetzner + AWS + Cloudflare + Docker/Coolify + K3s + GitHub Org + Google Workspace 全链路审计与 6/6 零信任评分：

```sh
./kyuu demo --team --no-llm
```

无需编写 `kyuu.yaml`，直接对域名、IP、SSH 主机或本地目录启动防御与取证任务：

```sh
export KYUU_PASSPHRASE="replace-with-strong-passphrase"
./kyuu defend ./demo/fixtures/host-01 --no-llm --trace
```

</details>

<details id="ctem">
<summary><b>持续威胁暴露管理（CTEM）的五个阶段</b></summary>

KYUU 按持续威胁暴露管理（CTEM）的五个阶段工作。`kyuu serve` 会用增量审计不断重复这五步，新出现的暴露面会及时报出来。

| 阶段 | KYUU 怎么做 |
|---|---|
| **划定范围** | 在 `kyuu.yaml` 里列出主机、集群、云账号和身份提供商，或用 `kyuu defend` 直接指定一个域名、IP、SSH 主机或目录。 |
| **发现** | 通过只读 SSH 和只读 API 收集监听服务、软件包、SSH 公钥和 sudoers、组织与身份提供商成员、自建 AI 服务和出站连接。 |
| **排序** | 用 OSV 发行版补丁数据、CISA KEV 和 EPSS 匹配 N-day 漏洞，按可达性排序，优先推送前 5 个。 |
| **验证** | 逐条核对监听端口、防火墙、反向代理和云安全组，确认是否真的可达；金丝雀诱饵和 AI 蜜罐能看出攻击者实际碰了哪些暴露面。 |
| **推动修复** | 生成修复命令和带回滚脚本的出站白名单，在 GitHub、GitLab、Jira、Linear 建工单，提供合并前 CI 门禁，经审批后通过 `kyuu-enforce` 下发会自动过期的拦截。 |

</details>

<details id="agentic">
<summary><b>对抗 ARTEX 等自主渗透代理</b></summary>

以 **ARTEX**（及其衍生分支、以及 PentAGI、HexStrike、Cairn 等同类自主渗透框架）为代表的 Agentic 攻击工具，把侦察、漏洞利用、凭据收割与横向移动从“按天算”压缩到“按分钟算”。纯人工告警队列来不及响应，而生产环境又无法承担反杀式蜜罐（Hack-back）带来的法律与误伤风险。

KYUU 坚持**零反攻（Strictly No Hack-Back）**红线，在暴露面管理全链路上拆解自主代理的攻击循环：

| Agentic 攻击阶段 | KYUU 如何抬高攻击成本并阻断链路 |
|---|---|
| **机器速度侦察与 AI 服务探测** | 按公网真实可达性排序 N-day 漏洞（OSV + CISA KEV + EPSS），重点审计暴露的 **Ollama、Open WebUI、LiteLLM、vLLM 与 MCP Inspector**（`ZT-02`）及其认证配置（`ENABLE_SIGNUP`、`WEBUI_AUTH`、`DANGEROUSLY_OMIT_AUTH`）。 |
| **抢占无鉴权端口** | `kyuu serve` 通过独立的 `kyuu-enforce` 写入身份收口公网可达的无鉴权 AI 端口，默认先经批准，内置防锁死保护、规则到期自动失效与一键回滚（`kyuu enforce rollback`）。 |
| **自动化凭据窃取与秒级重放** | 布设两层内部金丝雀（假 `.env`、运维文档、LLM 网关密钥、Postgres `DATABASE_URL`、SMTP 账号）；已验证的外部来源一旦使用内部诱饵，立即在主机与 Cloudflare WAF 边缘双层拦截。 |
| **自主代理持续试探循环** | 隔离式 DMZ `kyuu tarpit` 无任何出站权限并带每日 LLM Token 硬上限，用假后台、无限分页和 MFA 死循环消耗代理算力，同时识别爬虫 UA 轮换（`crawler_ua_rotation`）、跨网段重放（`distributed_replay`）与 AI API 探测（`ai_api_discovery`）。 |
| **绕过技巧与口令猜解** | 从访问日志与 SSH 日志识别：先请求不存在的路径做基线、按 200/403 差异探测、批量试登录路径、滥用找回密码、伪造 OAuth 回调、变换路径写法绕过、大量失败后登录成功（[信号列表](docs/AGENTIC_DEFENSE.md#behaviour-signals)）。 |
| **批量注册、改动网关与流量突增** | 只提醒，不拦截：同一来源接连注册账号、陌生地址改动 AI 网关、访问量突然变大（[清单](docs/AGENTIC_DEFENSE.md#told-not-blocked)）。 |
| **带外回传与后门持久化** | 识别并拦截 `webhook.site`、`*.trycloudflare.com`、`oast.fun` 等带外回连服务；停用被植入后门的 Open WebUI 工具与异常 LiteLLM 密钥；审计 AI / 云 CLI 凭据文件与 Active Directory / IdP 离职残留。 |
| **事件取证与可审计闭环** | 遏制前通过 `kyuu forensics` 封存易失性证据为 Ed25519 + SHA-256 Merkle + OASIS STIX 2.1 取证包，每次拦截动作写入 SHA-256 哈希链审计账本。 |

完整英文对抗映射与部署指南见 [docs/AGENTIC_DEFENSE.md](docs/AGENTIC_DEFENSE.md) 与官网专题页 [Agentic Defense](https://link2theworld.github.io/kyuu/agentic-defense/)。

KYUU 的设计基于对 2024 年以来公开安全事件的分析，以及作者自有传感器收集到的、针对自建 AI 基础设施（LLM 网关、聊天界面、模型服务、MCP 工具链）的攻击，其中包括自动化与类智能体来源。自动化扫描器与自主渗透代理几分钟内就能发现这些服务，泄露的凭据几秒内就会被尝试使用，而且尝试者往往和发现者不在同一个网络。KYUU 的每项能力针对这条链路中的一步，抬高攻击者的成本。实验性 Tarpit 面向自动化与 Agentic 客户端：用假后台、无限分页与 MFA 循环消耗它们，并对 LLM Token 设置每日硬上限。

</details>

<details>
<summary><b>防守方花多少力气，攻击者多花多少力气</b></summary>

自动化漏洞扫描器与 AI 渗透代理探测公网资产的边际成本已接近于零，而独立开发者与小团队既买不起商业漏洞管理平台，也没有精力维护多节点 ELK / Wazuh / SIEM 集群。

KYUU 挑的是防守方花力气少、攻击者却要绕路的做法。下表说明各自要做什么、会挡住什么，没有折算成时间或倍数：

| 能力模块 | 防守方要做的 | 对攻击者的影响 |
|---|---|---|
| **暴露面收敛** | 跑一次审计，把暴露端口收进 Tailscale 或 Cloudflare Tunnel | 自动化公网扫描够不到这些端口，要另找入口 |
| **公网可达 N-day 修复** | 仅修复 Top 5 真正公网可达高危漏洞（OSV 发行版补丁 + KEV + EPSS） | 针对这些漏洞的公开利用脚本不再有效 |
| **影子账号与密钥审计** | 自动比对 GitHub/GitLab Org、受信密钥与 IdP 离职状态 | 清理遗忘 SSH 公钥、离职残留权限、`NOPASSWD` sudo 与过期云密钥 |
| **实用零信任（6 大定律）** | 围绕 6 项可量化规则渐进加固 | 拿下一个容器或一台主机后，更难在内网里继续扩散 |
| **出站白名单（Egress）** | 审核生成好的 `ufw` / `nftables` 出站脚本（附回滚脚本） | 反弹 Shell、挖矿木马与数据外传连不上白名单以外的地址 |
| **两层金丝雀诱饵** | 在薄弱路径旁放置假 `.env`、假运维文档与反代诱饵路由 | 攻击者进来后用了诱饵，就会触发 `INTRUSION` 告警 |
| **隔离式 AI Tarpit 蜜罐** | 单个 DMZ 隔离容器 + 硬性每日 LLM Token 上限 | 把自动化扫描器与 AI 代理引到假后台、无限分页与 MFA 循环里，占用它们的时间和 token |
| **多智能体加密取证（v0.4）** | 通过临时只读 SSH 运行 `kyuu defend` / `kyuu forensics` | 遏制前先将易失性证据封印为 Ed25519 + Merkle + STIX 2.1 取证包 |
| **直接抵挡（v0.5）** | 在每台目标机上安装单独的 `kyuu-enforce` 写入身份 | 暴露的 AI 服务端口被收紧，带外出站被丢弃，使用内部诱饵的已验证地址被拦截 |

</details>

<details id="compare">
<summary><b>与常见开源安全工具对比</b></summary>

| 能力维度 | **KYUU** | Wazuh / ELK SIEM | Trivy / Vuls | Lynis | CrowdSec | OpenCanary / Canarytokens |
|---|---|---|---|---|---|---|
| **部署体量** | 单 Go 二进制 + SQLite（空闲时约 `50 MB` 内存） | 多节点索引集群 + 主机 Agent | CLI / CI 扫描器 | 本机脚本 | 主机 Agent + LAPI | 独立蜜罐/服务端 |
| **无 Agent 只读 SSH 审计** | 支持（强制命令 & 内存流式 `sh -s`） | 需装 Agent | Vuls 支持 · Trivy 偏镜像/仓库 | 本地执行 | 需装 Agent | 不支持 |
| **公网可达 N-day 排序** | 支持（端口+防火墙+反代+云安全组） | 漏洞清点 | 支持（镜像/系统/依赖） | 部分支持 | 不支持 | 不支持 |
| **孤立 SSH 密钥 + IdP 离职交叉审计** | 原生支持 | 需自写规则 | 不支持 | 仅本机 | 不支持 | 不支持 |
| **出站白名单生成（ufw/nftables）** | 原生支持（含回滚脚本） | 不支持 | 不支持 | 不支持 | 不支持 | 不支持 |
| **两层金丝雀 + 隔离式 AI Tarpit** | 内置（并支持 Thinkst 联动） | 不支持 | 不支持 | 不支持 | 不支持 | 专注诱饵/蜜罐 |
| **Ed25519 + STIX 2.1 加密取证包** | 原生支持（`kyuu forensics`） | 日志存储 | 不支持 | 不支持 | 不支持 | 不支持 |
| **只读脱敏 MCP 服务器** | 内置（支持 Claude Code / Codex / Antigravity CLI / Cursor） | 不支持 | 不支持 | 不支持 | 不支持 | 不支持 |

KYUU 并非要取代 CI 镜像扫描器或边缘拦截器，它可以与 **CrowdSec**、**Thinkst Canarytokens** 以及 CI 中的 **Trivy** 协同工作。

</details>

<details id="dfir">
<summary><b>多智能体防御与加密取证</b></summary>

`kyuu defend <target>` 无需预先配置 `kyuu.yaml`，自动完成 **L0 被动外网侦察 → L1 零落盘内存流式只读 SSH（`sh -s`）→ L2 反代与 Docker 拓扑自动发现**。写 `kyuu.yaml` 里服务器的编号或地址，就用那里登记的账号登录。

内部由 6 个专职蓝队 Agent 通过线程安全共享黑板协同执行（传入 `--no-llm` 可运行完全等价的确定性剧本）：

- **`commander`**：制定执行 DAG，并在发现活跃入侵指标时自动单调升级任务模式（`posture_defense` → `intrusion_hunt` → `emergency_ir`）。
- **`surface`**：评估暴露面、公网可达 N-day（KEV/EPSS）、出站连接与 L2 拓扑。
- **`identity`**：审计 SSH 密钥、影子账号、`NOPASSWD` sudo、`docker` 组提权与凭证横向影响面。
- **`deception`**：按 `kyuu trap plan` 的规则放置一级内部金丝雀，并按目标技术栈生成二级 Tarpit 诱饵方案。
- **`forensics`**：采集易失性取证快照（已删除/`memfd` 进程、Web 进程派生 Shell、`/etc/ld.so.preload` 劫持、异常持久化、容器层篡改），生成 UTC MITRE ATT&CK 时间线与 OASIS STIX 2.1 情报包，并封装 **Ed25519 + SHA-256 Merkle `.kyuu-evidence.tar.gz`** 证据袋。
- **`response`**：严格遵守**「先封存证据、再执行遏制（Forensic-Freeze-Before-Contain）」**红线，所有动作写入防篡改 SHA-256 哈希链审计账本。

详细设计文档见 [docs/MULTI_AGENT_DFIR.md](docs/MULTI_AGENT_DFIR.md)。

</details>

<details>
<summary><b>按公开战报新增的检查，和默认关闭的选项</b></summary>

- **对外网站**：`kyuu defend` 读取网站发给浏览器的脚本，报告公开的 source map、脚本里的密钥、运行时配置文件、调试报错页，以及代码里写明的 API 路径。每个目标最多多发 36 个 GET 请求；不在配置目标内的主机只列出，不请求。
- **主机**：`kyuu forensics capture` 检查网站目录里的可疑脚本、`artex-probe-*` 文件与账号、写进网站目录的数据库日志、隧道工具，以及没有部署 AI 应用却连接模型 API 的进程。文件内容只留 SHA-256 与特征名。
- **Tarpit**：路由、文案与令牌按部署随机生成，由 `<db>.seed` 决定。

以下默认关闭，各有代价：

| 配置 | 作用 | 代价 |
|---|---|---|
| `traps.inference_decoy` | 像 OpenAI 兼容服务与 Ollama 一样应答被盗的诱饵 AI 密钥，记录对方发来的内容 | `capture: full` 会存下可能含第三方数据的请求正文，加密保存、到期删除；`responder: llm` 消耗 token，并把对方的提示词发给所配置的模型服务商 |
| `tarpit.fake_console` | 诱饵登录成功，进入假后台；每条假数据可追溯到读取它的会话 | 对方可能宣称已攻破 |
| `enforcement.hold` | 确认是攻击者就先拦 15 分钟，同时问你；你不答，到点自己解开 | 认错的话，对方这段时间打不开你的服务器 |
| `enforcement.local_waf.decoy` | 不拦攻击网站的人，改把对方转进假网站 | 认错的话，对方看到的是假内容，直到解除 |
| `cloudflare.waf.behavior_rules` | 按路径、请求头、JA4、ASN 组合生成 Cloudflare 规则 | 可能质询到行为相同的正常访客；JA4 需要 Cloudflare Enterprise 与 Bot Management |
| `cloud.idps[].sign_in_logs` | 读取 Entra ID、Okta 登录日志，识别密码喷洒与服务主体异常，包括应用用有效密钥从陌生网络登录 | 需要额外的只读权限；Entra ID 需要 P1 许可 |
| `cloud.idps[].app_inventory` | 列出 Entra ID 里的应用：哪家公司在用、权限、密钥、最近登录，用 `kyuu show --apps` 看 | 需要 `Application.Read.All`，能读到租户里所有应用 |

</details>

<details id="direct-blocking">
<summary><b>自建 AI 基础设施防御与直接抵挡</b></summary>

- **直接抵挡**：`kyuu serve` 把发现与诱饵事件转成可回滚的拦截动作：收紧公网可达的自建 AI 服务端口、拦截连往带外回连服务的出站流量、拦截使用内部诱饵的已验证地址，并停用被植入后门的 Open WebUI 工具与 LiteLLM 密钥。主机防火墙动作经由运维在每台目标机上安装的 `kyuu-enforce` 写入身份执行；启用 Cloudflare WAF 后，诱饵来源地址也会在边缘被拦截；Open WebUI 与 LiteLLM 动作使用 `enforcement.ai_apps` 中的管理员密钥。默认每条都等你同意；写了 `enforcement.mode: auto` 之后，由确定性分类器逐条决定执行、等待审批或拒绝；防锁死保护不拦截 SSH 端口、KYUU 主机、目标地址与 `allow_cidrs`。你自己的地址（有人用密钥登录过、正登录着，或打开过控制台），以及很多访客共用的地址，KYUU 先问再拦，名单见 `kyuu enforce owners`。KYUU 自己动手的拦截先试 5 分钟，登录或网站因此打不开就撤掉。一场攻击一小时内来了 12 个以上的地址时，其余的合成一份名单一起拦；访问量突然暴涨时，先问你一次再拦。拦过的地址 30 天内再来，拦 3 天，再来拦 7 天。放出某一个地址用 `kyuu enforce rollback <地址>`。防火墙规则默认 24 小时后由系统内核自己结束，Cloudflare 上的拦截规则也写着结束时间，KYUU 关着也一样；`kyuu serve` 每分钟核对一次服务器上的规则和账本。每个动作执行前先写入审计账本，某一步失败时回滚已执行的步骤。直接抵挡不会先封存证据，`--auto-contain` 会。
- **网站后面的面板和数据库**：读取 nginx、Apache 与 Caddy 的配置，找出陌生人经网站能打开的面板（如 Portainer、Grafana），以及不用登录的数据库。修复命令让网站只放行内网和 VPN。
- **自建 AI 服务**：`ZT-02` 覆盖暴露的 LLM 网关、聊天界面、模型服务与 MCP Inspector，并从容器环境读取 Open WebUI、LiteLLM 与 MCP Inspector 的部分设置（如 `ENABLE_SIGNUP`、`WEBUI_AUTH`、`DANGEROUSLY_OMIT_AUTH`）。
- **应用的密码文件**：检查 `.env` 与 Compose 文件，不论应用部署在哪个目录。只有属主和用到它的程序能读的文件不报告。报告的是：服务器上每个账号都能读的文件、被 git 仓库收录且仓库在别处有副本的文件、nginx、Apache 或 Caddy 会交给访客的文件，以及用说明书里的默认密码运行的容器。采集脚本只输出键名、属主与权限，不输出值；其他账号读不到的文件，只有 git 仓库里有相同版本时才会打开。
- **凭证文件**：检查 Claude Code、Codex、MCP 客户端与云 CLI 的凭证文件，以及 LiteLLM 网关 `config.yaml` 中的明文或默认主密钥；键名、文件权限、属主、存在时长与指纹在主机上计算。较早上线的主机需要重新运行 `kyuu-target-init.sh` 安装新版采集脚本。
- **漏洞情报**：`kyuu intel sync` 更新 CISA KEV、自建 AI 组件（LiteLLM、Open WebUI、vLLM、Ollama、MCP Inspector）的 OSV 公告与 EPSS 分数。加上 `--inventory`，再查体检时读到的软件包，系统版本、软件包的名字和版本会发给 OSV；有服务器用 Fedora 时，还会向 Fedora 官方取这个版本的安全更新，只发版本号，第一次要几分钟；不加时，软件包只和自带的少量公告比对。哪台服务器的哪些软件还没比对、哪些系统没有公告（如乌班图 20.04、CentOS 9），体检会列在「没读到」里。自建 AI 服务的版本取自容器镜像标签；L0 侦察时取自 LiteLLM 的版本响应头，或在启用 `--enable-version-probe` 后请求其版本接口。
- **带外出站**：在连接、DNS 与代理日志中识别 `webhook.site`、`*.trycloudflare.com`、`oast.fun` 等带外回连服务；除非显式豁免，生成的出站白名单不放行这些服务。
- **本机 nginx 或 Caddy 的规则**（默认关闭）：在 `enforcement.local_waf` 里启用，并让每个站点读取规则目录：nginx 在 `server` 块里写 `include /etc/nginx/kyuu-waf.d/*.conf;`，Caddy 在站点块里写 `import /etc/caddy/kyuu-waf.d/*.caddy`。代理读不到或无法匹配的规则，KYUU 不写。被拦的地址收到 429，并写明多久后解除。设置见 [Local nginx or Caddy](README.md#local-nginx-or-caddy)。
- **举报攻击来源**：`kyuu abuse` 从日志里整理证据，查到对方机房的举报邮箱，给每家写好一封信。你看过、点头后才寄出，用自己的邮箱或服务器的 25 端口。在控制台“防护”页可以选某一天、某段时间或某条事件来整理和寄出，也可以在对话里说一声让 AI 整理，发信邮箱在页面上就能设置。设置见 [docs/ABUSE_REPORTS.md](docs/ABUSE_REPORTS.md)。
- **诱饵与 Tarpit**：诱饵值可以是 LLM 网关主密钥、Postgres `DATABASE_URL` 或 SMTP 凭据；`kyuu serve --postgres <地址> --smtp <地址>` 应答 Postgres 与 SMTP 诱饵登录，不返回数据，也不转发邮件，诱饵登录会进入直接抵挡（单独运行的 `kyuu trap listen` 只告警）。诱饵指向 5432 与 587 端口；以非 root 用户监听 587 需要 `CAP_NET_BIND_SERVICE`（systemd `AmbientCapabilities=CAP_NET_BIND_SERVICE`），或把 587 转发到更高的端口。Tarpit 能识别同一来源轮换爬虫 User-Agent、同一路径或诱饵令牌在 5 分钟内被 10 个以上网络重放，以及对 LLM 网关与模型服务 API 的探测。
- **Windows 与 Active Directory**：只读审计 Windows Server 2019+ 与 Windows 10/11（OpenSSH + Windows PowerShell 5.1）；用普通域用户以只读 LDAP 审计 Active Directory，包括已禁用但仍在主机上持有 SSH 密钥的 AD 账号。
- **主机指纹**：`kyuu init` 把 SSH 目标的 `known_hosts_path` 设为 `~/.ssh/known_hosts`，也可用 `--known-hosts` 指定文件。第一次体检前要[记录并核对服务器的指纹](#4-记录并核对服务器的指纹)。
- **运维**：`kyuu vault set|list|delete` 管理 `*_vault_ref` 引用的密钥；某个数据源采集失败时，`kyuu audit` 仍保存并推送其他来源的发现，最后以退出码 `1` 结束，`kyuu serve` 记录失败后继续运行；其他命令同样会列出没读到的来源和原因，并以退出码 `1` 结束；诱饵分布在多台主机时，诱饵包按主机分目录生成。

在 KYUU 主机上生成写入密钥并存入 vault：

```sh
ssh-keygen -t ed25519 -f ~/.ssh/kyuu_enforce_ed25519 -N "" -C "kyuu-enforce"
./kyuu vault set web_01_enforce_key < ~/.ssh/kyuu_enforce_ed25519
```

在每台目标机上带 `--enforce` 运行接入脚本，并在 `kyuu.yaml` 中为该目标设置 `enforce_key_vault_ref: web_01_enforce_key`：

```sh
scp .kyuu/scripts/kyuu-target-init.sh .kyuu/scripts/kyuu-readonly-collect.sh .kyuu/scripts/kyuu-look.sh .kyuu/scripts/kyuu-enforce.sh root@203.0.113.10:
ssh -t root@203.0.113.10 "sh kyuu-target-init.sh --pubkey '$(cat .kyuu/kyuu_ro.pub)' --enforce --enforce-pubkey '$(cat ~/.ssh/kyuu_enforce_ed25519.pub)'"
```

动作的执行条件、`enforcement` 配置与 `kyuu enforce` 命令见英文 README 的 [Direct blocking](README.md#direct-blocking)；Windows 接入步骤、配置项与完整命令见 [Reference](README.md#reference)。

</details>

<details id="mcp">
<summary><b>只读 MCP 服务器，和用命令行 AI 做分析</b></summary>

`kyuu mcp` 通过 `stdio` JSON-RPC 2.0 提供 7 个严格只读工具（`kyuu_list_findings`、`kyuu_get_finding`、`kyuu_zero_trust_score`、`kyuu_trap_status`、`kyuu_recon_digest`、`kyuu_egress_summary`、`kyuu_ask`）。所有输出均经过双层语义脱敏（`HOST_XX`、`USER_XX`、`IP_*`、`DOMAIN_XX`、`PATH_XX`），绝不向模型泄露明文密钥或原始敏感配置。

### 将 KYUU 接入编程工具

在平时执行审计的目录运行。首次使用先执行 `kyuu init`，以下三条按需选择。

```sh
kyuu connect claude-code
kyuu connect codex
kyuu connect antigravity
```

`kyuu connect` 自动检测本机的 `claude`、`codex`、`agy`。检测到多个客户端时列出选择，可用 `kyuu connect all --dry-run` 预览，也可用 `kyuu connect all` 一起注册。Claude Code 按当前项目注册，另外两者沿用客户端默认范围。注册完成后重启客户端。

MCP 使用绝对路径、标准输入输出和 `--no-llm`。加密 Vault 仍需由 MCP 进程解锁。若使用环境变量，可在 Codex 的 `[mcp_servers.kyuu]` 下设置 `env_vars = ["KYUU_PASSPHRASE"]`，避免把口令值写进客户端配置。

### 让 KYUU 调用已登录的 CLI 做分析

```sh
kyuu ask "列出高危问题" --provider codex
kyuu defend ./demo/fixtures/host-01 --provider claude-code
kyuu ask "列出高危问题" --provider antigravity
```

可用 `kyuu init --llm-provider antigravity` 初始化，或在现有配置中设置 `llm.provider` 和 `llm.no_llm: false`，移除 API 地址和密钥引用。CLI 默认使用客户端的模型，也可用 `--llm-model` 指定。原有 `claude` 仍代表 Anthropic API。

每次推理都从标准输入传递脱敏内容。客户端的登录、网络、记录和计费规则照常生效，用量上限按 KYUU 发出的文本估算。控制台对话使用命令行客户端时，用量由客户端的订阅限制。同一段对话由客户端接着答，脱敏后的内容会留在它自己的历史记录里。答案边写边显示，干活时也可以接着补充。控制台对话用哪个模型由你选，名单是你的 AI 现有的最新型号，出了新版会自动换上；思考强度按任务自动调。KYUU 调用 Codex 时会关掉你 ChatGPT 账号连着的应用，比如邮箱和网盘。传入 `--no-llm` 可禁用推理。此功能无需先注册 MCP。

在 `kyuu ask` 后加 `--json`，查看 `llm_used`。值为 `true` 表示查询使用了模型返回的筛选条件。值为 `false` 表示查询使用了本地规则，例如模型不可用、超出预算或输出格式无效时。

**Cursor (`.cursor/mcp.json`)**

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

</details>

<details>
<summary><b>六条安全设计红线</b></summary>

1. **零重型依赖（纯 SQLite）**：内嵌纯 Go SQLite（WAL 模式），拒绝 ELK / Kafka / Neo4j 运维负担。
2. **确定性优先，LLM 可选（`--no-llm` 完全等价）**：漏洞匹配、可达性分级、零信任评分、取证规则与 Top 5 排序均由确定性代码完成。
3. **采集只读，写入走独立身份**：采集只用受限的只读凭据；写操作只经过运维在每台目标机上安装的 `kyuu-enforce` 身份、可选的 Cloudflare WAF token、`enforcement.ai_apps` 中的管理员密钥，以及在 KYUU 所在主机上可选启用的 `--auto-contain`。每次写入都可回滚，防火墙规则会过期，动作执行前先写入 SHA-256 哈希链审计账本；修复命令、出站白名单、账号锁定与诱饵部署包仍以人工审核的命令、diff 或脚本形式输出。
4. **原始数据留在本地**：审计、报告、`kyuu ask` 与 MCP 只发出双层脱敏后的结构化事实。对话里的智能体会逐条读取进程、日志行和文件，在你指定文件夹后也会读[源代码](docs/FAQ.md)；读到的内容会发给你选的 AI，KYUU 认得的密钥会先遮住。
5. **采集数据一律视为不可信输入**：对攻击者可控的 UA、日志与 HTTP 负载做截断、转义、防提示词注入隔离与严格 JSON Schema 校验。
6. **寄生式工作流集成**：直接接入团队现有的聊天、值班、工单与 CI 工具，不强迫每天盯新控制台。

</details>

<details id="docs">
<summary><b>全部文档</b></summary>

- 完整英文 README、CLI 参数与 `kyuu.yaml` 配置字典：[README.md](README.md)
- 对抗 ARTEX 等自主渗透代理防御指南：[docs/AGENTIC_DEFENSE.md](docs/AGENTIC_DEFENSE.md)
- v0.4 多智能体防御与加密取证规范：[docs/MULTI_AGENT_DFIR.md](docs/MULTI_AGENT_DFIR.md)
- 系统架构文档：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 代码检查：[docs/CODE_CHECKS.md](docs/CODE_CHECKS.md)，在断网容器里跑 Gitleaks、Semgrep、Trivy，写明版本和查不到的东西
- 网站怎么被搜到：[docs/SITES.md](docs/SITES.md)，查搜索引擎和 AI 看不到什么，让 Claude Code 或 Codex 改源代码
- 搬家和操作习惯：[docs/MOVE.md](docs/MOVE.md)，一次接入 `~/.ssh/config` 里的服务器、接手 fail2ban、全程用键盘
- 修复对照表：[docs/FIXES.md](docs/FIXES.md)，每条修复在 Ubuntu、Debian、Fedora 上的实测结果；[docs/FIXLAB.md](docs/FIXLAB.md) 说明怎么重跑
- `<100 行 Go` 插件开发指南：[docs/PLUGIN_GUIDE.md](docs/PLUGIN_GUIDE.md)
- 贡献指南（无 CLA）：[CONTRIBUTING.md](CONTRIBUTING.md)

</details>

## 参与和许可

有问题或想法，来 [GitHub Discussions](https://github.com/Link2theWorld/kyuu/discussions)。想写代码，看[贡献指南](CONTRIBUTING.md)。觉得有用，点一颗 **Star**。

自 [v1.0.1](docs/releases/v1.0.1.md) 起，KYUU 采用 [MINTNC-1.0](LICENSE)。源码公开，但不是开源许可证：个人和符合条件的公司可以使用、修改、出售，许可证里列出的官方机构和公司不可以。[谁能用](https://link2theworld.github.io/mintnc/zh/guide/who-can-use-mintnc/)

v0.5.2 至 v1.0.0 仍按 [Apache-2.0](https://github.com/Link2theWorld/kyuu/blob/v1.0.0/LICENSE) 发布，v0.3.0 至 v0.5.1 仍按 [AGPL-3.0-only](https://github.com/Link2theWorld/kyuu/blob/v0.5.1/LICENSE) 发布。KYUU 用到的外部代码保留各自的许可证，见 [NOTICE](NOTICE)。

贡献者保留著作权，提交的贡献按 MINTNC-1.0 授权，无需签署贡献者许可协议（CLA）。
