# Moving in with the servers you have · 带着现有的服务器搬进来

For those who already run servers on Debian or Fedora, with `~/.ssh/config` and perhaps fail2ban. Tried on Debian 13 and
Fedora 45. Your SSH settings and your fail2ban settings are read and never changed.

给已经在管 Debian 或 Fedora 服务器的人：有 `~/.ssh/config`，可能还装了 fail2ban。在 Debian 13 和 Fedora 45 上实测过。
你的 SSH 设置和 fail2ban 设置只读不改。

## Connect them at once · 一次接入

In the console, **Assets → Move in**, on the computer that runs `kyuu serve --dashboard --dashboard-interactive`. Choose the
servers, or paste a list with one address per line. KYUU gives you one command for all of them. It logs in to each with your
own account and adds the read-only account `kyuu-ro`. When one fails, the page says why, and a second run does only that one.

在控制台点 **资产 → 搬家**（要在运行 KYUU 的电脑上打开）。勾选服务器，或者贴一份名单，每行一个地址。KYUU 给出一条命令，所有服务器
一起做：用你自己的账号逐台登录，新建只读账号 `kyuu-ro`。哪台没做成，页面写明原因，改好后再运行一次，只做那一台。

In a terminal · 在终端里:

```sh
./kyuu move                  # what is there · 列出有哪些
./kyuu move web-1 db-1       # or --all · 或者 --all 全部
```

Not possible: servers behind a jump host (`ProxyJump`, `ProxyCommand`). Entries for GitHub and the like are left out.
接不了：要经过跳板机的服务器。代码网站那类条目不会列出来。

## fail2ban

After the first audit KYUU shows what fail2ban does there, and you choose. Nothing is chosen for you.
第一次体检后，KYUU 列出服务器上的 fail2ban 在做什么，由你来选，不会替你选好。

| | What happens · 会怎样 | What it costs · 代价 |
|---|---|---|
| Keep it · 原样留着 | It goes on blocking, and KYUU only alerts you · 它继续封，KYUU 只报警 | KYUU blocks nothing there · KYUU 在那台上什么都不封 |
| Use KYUU instead · 换成 KYUU | fail2ban stops once KYUU can block · KYUU 能封之后，fail2ban 才停 | While KYUU is off, nobody blocks. In the mode "Ask me first" every block waits for you · KYUU 关着时没人封；“先问我”模式下，每次封都要你同意 |
| Use both · 两个都开 | Both block · 两个都封 | An address can be blocked twice, and then has to be unblocked twice · 同一个地址可能封两次，解封也要解两次 |

KYUU also offers to take over the addresses that fail2ban never blocks (`ignoreip`). Names and wide networks cannot come
along, and the page marks them.
fail2ban 里“永远不封”的地址也可以搬过来。域名和范围太大的网段带不过来，页面会标出来。

```sh
./kyuu move --fail2ban replace --never-block all
./kyuu move --fail2ban return      # back to fail2ban · 换回 fail2ban
```

To let KYUU stop fail2ban, the command writes `/etc/kyuu/fail2ban` on the server. Without that file KYUU cannot. `kyuu enforce
off`, the emergency stop, starts fail2ban again.
允许 KYUU 停掉 fail2ban，要在服务器上写一个文件 `/etc/kyuu/fail2ban`，没有它 KYUU 停不了。紧急停止 `kyuu enforce off` 会把
fail2ban 重新打开。

## Undo · 撤回

**Undo all of it** at the end of the move, or · 搬完那一步的 **全部撤回**，或者：

```sh
./kyuu move --undo web-1 db-1
```

The accounts, scripts and rules of KYUU go from the servers, the fail2ban that it stopped starts again, and the servers go
from `kyuu.yaml`.
服务器上 KYUU 的账号、脚本和规则都清掉，停掉的 fail2ban 重新打开，`kyuu.yaml` 里也去掉这几台。

## Click or type · 点着用，或者敲命令

The round button at the top right of the console, or **Settings → How you work**. The browser remembers it.
控制台右上角的圆按钮，或者 **设置 → 操作习惯**。浏览器会记住。

**Type** puts a command line on every page. Its commands do what the buttons do, and ask the same questions first.
**敲命令** 会在每页顶上加一行命令。命令做的事和按钮一样，该问你的也照样先问。

| | |
|---|---|
| `/` | To the command line · 到命令行 |
| Tab | Completes · 补全 |
| Enter · 回车 | Runs a command that is written out, completes any other · 写全了就执行，没写全先补全 |
| `j` `k` Enter | Down, up, open · 下、上、打开 |
| `u` | One level up · 上一层 |
| `g` + `o` `c` `i` `a` `s` `p` `,` | Overview, chat, intrusions, alerts, assets, protection, settings · 总览、对话、入侵、告警、资产、防护、设置 |
| `?` | All commands · 全部命令 |

Alerts then also show the name of the rule and their number, and each page shows the command for a terminal that does the same.
告警还会写出规则名和编号，每页会写出终端里做同一件事的命令。
