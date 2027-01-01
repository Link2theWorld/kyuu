# What leaves your computer · 哪些数据会发出去

KYUU runs on your computer and has no server of its own. It sends the project no usage data and no crash reports. Results,
settings and keys stay in the folder of `kyuu.yaml`, the keys encrypted. Records of attacks and old results are deleted
after 90 days, unless you choose [another time](UPKEEP.md#disk-space--占用空间).

KYUU 在你自己的电脑上运行，没有自己的服务器。它不向项目方发送使用数据，也不发崩溃报告。结果、设置和钥匙都存在 `kyuu.yaml`
所在的文件夹里，钥匙是加密的。攻击记录和旧结果默认 90 天后自动删除，
[天数可以改](UPKEEP.md#disk-space--占用空间)。

## Always · 一定会有的连接

| When · 什么时候 | What is sent · 发什么 | To whom · 发给谁 |
|---|---|---|
| A check, every 15 minutes with `kyuu serve` · 体检，`kyuu serve` 开着时每 15 分钟一次 | A login and read-only commands · 登录和只读命令 | Your servers · 你的服务器 |
| Before and after a block, once an hour while KYUU reads the log of a website, and with `kyuu defend` · 拦截前后；KYUU 在读网站日志时每小时一次；以及 `kyuu defend` | Requests to your own websites · 访问你自己的网站 | Your websites · 你的网站 |

## Only after you turn it on · 你打开之后才有

| What · 功能 | What is sent · 发什么 | To whom · 发给谁 |
|---|---|---|
| New versions · 检查新版本 | One request a day, without data · 每天问一次，不带数据 | `api.github.com` |
| Known flaws, or `kyuu intel sync` · 比对已知漏洞 | The system version, the names and versions of the software on your servers, the package names of your repositories, and the numbers of the flaws found · 服务器的系统版本、软件名和版本，代码里用到的软件包名，查到的漏洞编号 | `api.osv.dev`, `api.first.org`. `www.cisa.gov` only sends a list · 从 `www.cisa.gov` 只下载名单 |
| The same with a server that runs Fedora · 同上，有服务器用 Fedora 时 | The release, such as 45 · 版本号，比如 45 | `bodhi.fedoraproject.org` |
| An AI · 接入 AI | See [below](#ai) · 见[下面](#ai) | The company of the AI you chose. Ollama stays on your computer · 你选的那家 AI 公司；Ollama 在本机 |
| Alerts · 通知渠道 | The names of your servers, the problems found, the addresses of attackers. With `notifiers.minimal_detail: true` only what kind of message it is and how many problems, and when it happened if the message comes more than an hour late · 服务器名、发现的问题、攻击者的地址；设了 `notifiers.minimal_detail: true` 就只发消息类型和数量，晚了一小时以上的再加上发生时间 | The channel you set up · 你设的渠道 |
| Daily summary · 每日小结 | "Send it to me": the names of servers and the problems found, or only the numbers with `notifiers.minimal_detail: true`. "Let the AI write it": numbers and kinds of alerts · 选“发给我”：服务器名和发现的问题，设了 `notifiers.minimal_detail: true` 就只有件数；选“让 AI 写”：件数和告警类型 | The channels you set up, and the company of the AI you chose · 你设的渠道；你选的那家 AI 公司 |
| Calls to a monitoring service · 向监测服务报到 | An empty request every 5 minutes · 每 5 分钟一次，不带内容 | The address you enter · 你填的网址 |
| Cloudflare, cloud, GitHub, GitLab and identity accounts · Cloudflare、云、代码托管和身份账号 | Read-only questions with the key that you gave. Blocks, where you allowed them · 用你给的钥匙做只读查询；你允许了拦截，才会写入规则 | That provider · 那家服务商 |
| Login keys of `trust.github_users` · 按 GitHub 用户名认钥匙 | The user names · 用户名 | `github.com` |
| `external_view: shodan_internetdb` | The public addresses of your servers · 服务器的公网地址 | `internetdb.shodan.io` |
| `external_view: external_probe` | The same, and the ports to try · 同上，加上要试的端口 | The address you enter · 你填的地址 |
| `kyuu defend --enable-ct` | Your domain · 你的域名 | `crt.sh` |
| `kyuu egress --enable-rdap` | The domains that your servers contacted · 你的服务器访问过的域名 | `rdap.org` |
| CrowdSec | The addresses of attackers · 攻击者的地址 | The CrowdSec you set up · 你设的 CrowdSec |

## Only when you press a button or run a command · 你点了或运行了才有

| What · 功能 | What is sent · 发什么 | To whom · 发给谁 |
|---|---|---|
| Prepare abuse letters · 整理举报材料 | The addresses of attackers · 攻击者的地址 | The address registries · 地址登记处 |
| Send the letters · 寄出举报信 | Your name and mailbox, the addresses, times and masked log lines · 你的名字和邮箱、攻击地址、时间、遮盖过的日志 | The network of the attacker, through your mailbox · 经你的邮箱寄给对方机房 |
| Check a website · 检查网站 | Requests for the home page, `robots.txt`, the sitemap and up to eight more pages · 访问首页、`robots.txt`、站点地图和最多八个页面 | That website · 那个网站 |
| Have an AI change a website · 让 AI 改网站 | The source code it reads, see [below](#ai) · 它读到的源代码，见[下面](#ai) | Claude Code or Codex · Claude Code 或 Codex |
| Tickets for GitHub, GitLab, Linear or Jira · 建工单 | The problem and its fix, with the name of the server · 问题、修法和服务器名 | That service · 那家服务 |
| The leaderboard in Levels · 闯关里的排行榜 | A request for the list. You post your own entry on GitHub, where it is public · 只读取名单；登记要自己在 GitHub 上提交，内容公开 | `link2theworld.github.io` |
| **Report a Problem** in the Mac app · Mac 软件的“反馈问题” | Nothing. It opens a public page · 不带任何内容，只打开一个公开的页面 | `github.com` |

The Mac app also opens the home pages of your sites once a day for their pictures: those on your Cloudflare account and
those you added.
Mac 软件每天会打开一次你的网站首页来截图：Cloudflare 账号里的，和你自己添加的。

## AI

Off until you choose one. With `--no-llm` it cannot be turned on.
默认不用 AI，你选了才有。加 `--no-llm` 启动就打不开。

- KYUU replaces the addresses, server names, domains, user names and paths that it recognises with placeholders such as
  `HOST_01`. Your question is treated the same way · 认得出的地址、服务器名、域名、用户名和路径，会先换成 `HOST_01` 这样的代号；你输入的问题也一样
- Software names, versions, ports, flaw numbers and times are sent as they are · 软件名、版本、端口、漏洞编号和时间照原样发
- **An agent that checks something sends what it reads:** processes, log lines, and source code after you name a folder. Files
  such as `.env` are left out, and the secrets that KYUU recognises are masked. A password in an unusual form can slip through ·
  **智能体查东西时，读到的内容会发出去**：进程、日志行，以及你指定文件夹后的源代码。`.env` 这类文件不读，认得出的密钥先遮住；写法特殊的密码可能漏掉
- An AI program connected with `kyuu connect` gets the same placeholders · 用 `kyuu connect` 接进来的 AI 工具，拿到的也是代号
- How long the company keeps it is up to its terms and your account there · 对方保存多久，看它的条款和你在那边的设置

## On your servers · 服务器上

The account `kyuu-ro` can only run the scripts that read. What they read goes to your computer and nowhere else.
[Take KYUU off again](UNINSTALL.md).

账号 `kyuu-ro` 只能运行读取脚本，读到的内容只传回你的电脑。[怎么卸载](UNINSTALL.md)。
