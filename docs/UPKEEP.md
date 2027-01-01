# Keeping KYUU in order · 照看 KYUU 自己

**Settings** in the console, on a page opened on the computer that runs `kyuu serve --dashboard --dashboard-interactive`.
Nothing below leaves this computer until you turn it on.

控制台左侧的 **设置**，要在运行 KYUU 的电脑上打开页面才能改。下面这些，你打开之前都不会发出去。

| | What leaves this computer · 会发出什么 | Off by default · 默认 |
|---|---|---|
| Notifications · 通知 | To the channel that you set: the name of the server, the address of the attacker, what happened and what to do. With `minimal_detail: true` only the kind and the number, and the time if the message comes more than an hour late · 发到你设的地方：服务器名、攻击者地址、出了什么事、该做什么；设了 `minimal_detail: true` 就只有类型和件数，晚了一小时以上的再加上时间 | not chosen · 等你选 |
| Daily summary · 每日小结 | Only if you choose "Send it to me": the text that the page shows, to your channels. Only if you let the AI write it: numbers and kinds of alerts, no server names and no addresses · 选了“发给我”，才把页面上那段原文发到你的渠道；让 AI 写，才把件数和告警类型发给它，没有服务器名和地址 | off · 关 |
| New versions · 新版本 | One request a day to `api.github.com`, which sees your network address · 每天问一次，对方看得到你的网络地址 | not chosen · 等你选 |
| Known flaws · 已知漏洞 | Once a day, or as often as you choose, to `api.osv.dev`: the system version and the names and versions of the packages on your servers, and the package names of your repositories. To `api.osv.dev` and `api.first.org`: the numbers of the flaws found. `www.cisa.gov` only sends a list. With a server on Fedora, its release goes to `bodhi.fedoraproject.org` · 每天一次，或按你选的频率：服务器的系统版本、软件名和版本，以及你代码里用到的软件包名；查到的漏洞编号发给 `api.osv.dev` 和 `api.first.org`；从 `www.cisa.gov` 只下载一份名单；有服务器用 Fedora 时，把它的版本号发给 `bodhi.fedoraproject.org` | not chosen · 等你选 |
| Calls to a monitoring service · 向监测服务报到 | One request every 5 minutes to the address you enter, with nothing in it · 每 5 分钟访问一次你填的网址，不带内容 | off · 关 |
| KYUU itself · KYUU 自己 | Nothing · 不外发 | keeps records for 90 days · 记录留 90 天 |

KYUU never installs a version by itself. It names the version and links to its release.
KYUU 不会自己装新版本，只告诉你有新版本，并给出下载页。

## Notifications · 通知

**Settings → Notifications** sends to one place: ntfy, Telegram, Discord, Slack, Teams, or your own mailbox. KYUU sends a
test first, and keeps the channel only when that went out. It works at once, without a restart. What lets KYUU send there
(the address, the token or the password) is kept in the vault, and the page does not show it again.

**设置 → 通知** 发到一个地方：ntfy、Telegram、Discord、Slack、Teams，或你自己的邮箱。先发一条试试，发出去了才保存，不用重启。
网址、令牌、密码存在保险箱里，页面不再显示。

Three switches say what it is about · 三个开关：

- Intrusions. One message an hour about the same address on the same server · 入侵。同一个地址在同一台服务器上，一小时只发一条
- Alerts to fix now · 要立即处理的告警
- Actions that wait for your OK · 等你点头的动作

Channels that `kyuu init` or you wrote to `kyuu.yaml` stay as they are, and get every message.
`kyuu init` 或你自己写进 `kyuu.yaml` 的渠道不受影响，每条消息都发。

The Mac app also shows notifications of its own, about intrusions and new alerts to fix now, while its window is not in
front. The page has the switch.
Mac 软件自己也会弹通知：入侵，和要立即处理的新告警。窗口在前面时不弹。开关在同一页。

## Daily summary · 每日小结

**Settings → Daily summary** makes one in the morning, in the evening, or both, at an hour that you choose. It says what is
new since the last one: servers that could not be checked, intrusions, new and fixed alerts, what was blocked, what waits
for your OK, and how long KYUU was off. The page shows what it would say now, and those of the last 7 days.

**设置 → 每日小结** 早上、晚上各可以来一份，几点由你选。写的是上一份之后的事：没查到的服务器、入侵、新告警和修好的告警、拦下了多少、
什么在等你点头、KYUU 停了多久。页面上能看到现在发会是什么样，还有最近 7 天的每一份。

- **Only here** or **Send it to me**, to every channel that takes messages except PagerDuty. With `minimal_detail: true` it has
  only numbers · **只在这里看** 或 **发给我**：发到你设的每个渠道，PagerDuty 除外；设了 `minimal_detail: true` 就只有件数
- When the computer sleeps at that hour, the summary comes after it wakes and KYUU has checked the servers. After 12 hours it
  becomes part of the next one · 到点时电脑睡着，醒来体检完再补；过了 12 小时就并进下一份
- When no channel takes it, KYUU tries again for 12 hours. When a channel got the message and gave no answer, or KYUU ended
  while it sent it, the page says so and KYUU does not send it twice · 渠道发不出去，12 小时内会再试；对方收了没回话，或者发到一半 KYUU
  停了，页面会写明不确定，不会重发

**The AI** can write a short text above the lines. It is the one that the chat uses, and it is not asked when there is no
news or with `minimal_detail: true`. The page shows what it gets: numbers, and what KYUU says about a kind of alert. Servers
and titles have marks, which KYUU fills in on this computer. A text that names a number of its own, says that all is well or
leaves out something important is not used. The lines are always there.

**让 AI 写成一段话**：用对话页上接的那个 AI，写在固定几行的上面。没有新事，或者设了 `minimal_detail: true`，就不用它。页面上能看到
发给它的内容：件数，和 KYUU 对这类告警的说法；服务器和标题只有代号，由 KYUU 在本机填回去。AI 自己写了数字、说一切正常，或者漏了要紧的
事，那段就不用。固定的几行一直都在。

## How often KYUU looks for known flaws · 多久比对一次

**Settings → Known flaws** has two paces: hourly, every 6 hours, or daily. Both are daily until you choose.

| Pace · 频率 | Programs · 软件 |
|---|---|
| Software that strangers reach · 外面连得到的软件 | Behind an open port or a tunnel, the libraries that it has loaded, web shops, and the kernels of those servers · 开着的端口和隧道后面的程序、它们加载的库、网店，以及这些服务器的内核 |
| Other software · 其余软件 | Everything else. This comparison covers all programs · 其余的全部；这一次会连同上面那些一起查 |

When a comparison finds something new, KYUU audits at once and sends the alert.
比对到新东西，KYUU 会马上体检并发出告警。

A flaw counts for as much as strangers can do with it on that server. An update of the kernel closes hundreds of flaws at
once, and few of them can be used over the network:

漏洞有多严重，要看外面的人在这台服务器上用不用得了。一次内核更新会修几百个漏洞，能从网络上利用的只有几个：

| A flaw rated 9 or more · 评分 9 以上的漏洞 | Severity · 级别 |
|---|---|
| In the network code that every server uses, and a port is open · 每台服务器都用的网络代码，且有端口开着 | Critical · 紧急 |
| Needs IPv6, and the server has no public IPv6 address · 要走 IPv6，而服务器没有公网 IPv6 | High · 高 |
| Needs IPv6, and the server has none · 要走 IPv6，而服务器没有 IPv6 | Medium · 中 |
| In a part that few servers use, such as SCTP · 很少有服务器用到的部分，比如 SCTP | Medium · 中 |

### Flaws without an update · 还没有补丁的漏洞

KYUU reports them when attackers already use them. The others are up to you: **Settings → Known flaws → Big flaws without
an update, too** is off until you turn it on. It adds the flaws that

已经有人拿来攻击的，KYUU 一直会报。其余的由你决定：**设置 → 已知漏洞 → 没补丁的大漏洞也提醒**，默认关。打开后会多报这样的漏洞：

- are rated 9 or more · 评分 9 以上
- can be reached from outside, or from the same network · 外面或同一个内网里的人打得到
- became public less than a year ago · 公布不到一年

You hear again when the update is out. Until then, close the port, or limit who can reach it.
补丁出来时会再提醒一次。在那之前，只能先关端口，或限制谁能连。

- A flaw in a library, or one that only the same network can reach, is Medium at most: nobody knows whether the program uses
  that part · 程序带的库里的漏洞，或只有同一内网打得到的，最高算“中”，因为不确定程序用没用到那一部分
- For the kernel, this works on Debian and Ubuntu, whose lists name flaws before the update · 内核只支持 Debian 和 Ubuntu，它们会在补丁之前先列出漏洞
- The first comparison takes a few minutes longer · 第一次比对会多花几分钟

## Backup · 备份

One encrypted file holds `kyuu.yaml`, the results, the audit ledger, the secrets of the vault, the state of blocks and
letters, and the host keys of your servers. Advisories are left out, since they can be fetched again. The file is
encrypted with AES-256-GCM. Its key comes from your password through Argon2id.

一个加密文件，装着 `kyuu.yaml`、体检结果、操作记录、保险箱里的钥匙、拦截和举报的状态，以及服务器的主机指纹。漏洞资料可以重新下载，不在里面。

**Whoever has the file and its password can log in to your servers as KYUU does.** Nobody can recover the password.
**拿到文件和口令的人，能像 KYUU 一样登录你的服务器。** 口令忘了没法找回。

```sh
kyuu backup create  kyuu.backup     # also while kyuu serve runs · KYUU 开着也可以
kyuu backup restore kyuu.backup     # stop kyuu serve first · 先停下 kyuu serve
```

A backup made on the page counts once you have downloaded it. After an hour KYUU deletes the file.
在页面上做的备份，下载了才算数。一小时后 KYUU 会删掉那个文件。

The password has at least 10 characters. Scripts give it in `KYUU_BACKUP_PASSWORD`. The page does both without stopping KYUU
by hand.

- A restore moves the data from before to `.kyuu/upkeep/before-restore/<time>` and deletes nothing.
- When KYUU cannot run with the restored data, the page puts the data from before back.
- A restore changes nothing on your servers, so the decoys that are there now stay known.
- What you decided since the backup stays: undone blocks, rejected requests and your own addresses. The working mode does not get stronger than it is now.
- KYUU refuses while it still blocks something, because the old data would not know of those blocks. Undo them first.
- A backup from a newer version needs that version.

恢复时，原来的数据会移到 `.kyuu/upkeep/before-restore/<时间>`，不会删。新数据跑不起来，页面会换回原来的数据。服务器上什么都不改，现在放着的诱饵也还认得。备份之后你撤回的拦截、拒绝的请求和你自己的地址都会保留，工作模式不会比现在更强。KYUU 还拦着地址时不能恢复，先解除。

## Disk space · 占用空间

**Settings → KYUU itself** shows what KYUU keeps on this computer and how much room the disk has left.
**设置 → KYUU 自己** 里能看到 KYUU 占了多少、磁盘还剩多少。

**How long records are kept**: 30, 90, 180 or 365 days, 90 until you choose. After that KYUU deletes attack records, fixed
alerts, check results and summaries. Open alerts, the audit ledger and the totals stay. When a shorter time deletes something now, the
page says how much and asks first. Whatever is deleted cannot be brought back, except from a [backup](#backup--备份).

**记录留多久**：30、90、180 或 365 天，没选就是 90 天。到期会删攻击记录、修好的告警、检查结果和小结。打开的告警、账本和累计次数一直留着。
改短时如果马上要删东西，页面会先告诉你删多少，你同意了才删。删掉的只能从[备份](#backup--备份)里找回。

**Clean up** deletes · **清理** 会删：

- temporary files of KYUU that nothing has touched for a day · 一天没人动过的临时文件
- a backup made on the page, once you have downloaded it · 页面上做的、已经下载过的备份
- old files of a website that no undo needs, after 7 days · 不能再撤销的网站旧文件，满 7 天才删
- the previous log · 上一次的日志
- empty space inside the file of the records · 记录文件里的空隙

It does not touch evidence, abuse letters, undo files or records. The data from before a restore has its own button, which
asks first. KYUU cannot shrink the file of the records while another program reads it, or when the disk has too little room.

取证、举报信、还能撤销的文件和记录都不动。恢复前的旧数据另有按钮，删之前会问。有别的程序正在读记录，或者磁盘空间太少时，记录文件收缩不了。

With less than 1 GB left on the disk, the overview says so: KYUU may be unable to record new attacks.
磁盘剩不到 1 GB 时，总览会提醒：新的攻击可能记不下来。

## Upgrade · 升级

1. Make a [backup](#backup--备份). To go back to the old version, restore it there. An old KYUU cannot read a backup of a newer one.
2. Quit KYUU and put the new program in the place of the old one. Your settings and results stay.
3. Start it. When the notes of the release say that the scripts on the servers changed, connect the servers again.

1. 先做一份[备份](#backup--备份)。想退回旧版本，就在旧版本里恢复它。新版做的备份，旧版读不了。
2. 退出 KYUU，用新程序换掉旧程序。设置和结果都会留着。
3. 重新打开。版本说明里写了服务器脚本有变化，就把服务器重新接入一次。

| | |
|---|---|
| Mac app · Mac 软件 | The releases do not hold it. [Build it](../desktop/macos/README.md) again from the new source and put it in the place of the old one · 发布页没有现成的，用新的源代码[重新做一个](../desktop/macos/README.md)，换掉旧的 |
| Linux and macOS in a terminal · 终端里用的 | Download the new file as in the [README](../README.md#option-1-download-a-signed-prebuilt-binary-linux--macos), then `chmod +x kyuu` · 照[说明书](../README.zh-CN.md#方式一直接下载已签名的预编译二进制无需安装-go)下载新文件，再运行 `chmod +x kyuu` |
| With Go · 用 Go 装的 | `go install github.com/Link2theWorld/kyuu/cmd/kyuu@latest` |
| Started by itself · 设了自动启动的 | Afterwards · 换完后：`systemctl --user restart kyuu`，macOS `launchctl kickstart -k "gui/$(id -u)/kyuu"` |

## Always on · 一直开着

The Mac app has **View → Open at Login**. In a terminal, set it up once. Both examples expect the program, `kyuu.yaml` and
`.kyuu` in `~/kyuu`, and open the console at <http://127.0.0.1:8787>.

Mac 软件用菜单 **显示 → 登录时打开**。终端里用的，照下面设一次。两个例子都假设程序、`kyuu.yaml` 和 `.kyuu` 在 `~/kyuu`，
控制台在 <http://127.0.0.1:8787>。

### Linux

Put the passphrase into a file that only you can read · 把口令写进只有你能读的文件:

```sh
install -m 600 /dev/null ~/.config/kyuu.env
nano ~/.config/kyuu.env        # KYUU_PASSPHRASE='your passphrase · 你的口令'
```

Save as `~/.config/systemd/user/kyuu.service` · 存成这个文件:

```ini
[Unit]
Description=KYUU

[Service]
WorkingDirectory=%h/kyuu
EnvironmentFile=%h/.config/kyuu.env
ExecStart=%h/kyuu/kyuu serve --dashboard --dashboard-interactive
Restart=on-failure
RestartSec=30

[Install]
WantedBy=default.target
```

```sh
loginctl enable-linger                  # also without a login · 没有登录时也开着
systemctl --user daemon-reload
systemctl --user enable --now kyuu
journalctl --user -u kyuu -f            # its log · 看日志
```

### macOS

Put the passphrase into the keychain. It asks for it · 把口令存进钥匙串，运行后输入:

```sh
security add-generic-password -a "$USER" -s kyuu-vault -w
```

Save as `~/Library/LaunchAgents/kyuu.plist` · 存成这个文件:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>kyuu</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>cd "$HOME/kyuu" &amp;&amp; KYUU_PASSPHRASE="$(security find-generic-password -s kyuu-vault -w)" exec ./kyuu serve --dashboard --dashboard-interactive >> .kyuu/serve.log 2>&amp;1</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>30</integer>
</dict>
</plist>
```

```sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/kyuu.plist
```

The log is `~/kyuu/.kyuu/serve.log`. [Undo all of this](UNINSTALL.md#from-your-computer--从电脑上).
日志在 `~/kyuu/.kyuu/serve.log`。[怎么撤掉](UNINSTALL.md#from-your-computer--从电脑上)。

## When KYUU stops · KYUU 停了

A program that has stopped cannot say so. Create a check in a service such as Healthchecks or Uptime Kuma, and enter
its address under **Settings → Staying on**. KYUU calls it every 5 minutes, and the service tells you when the calls stop.
The address is kept in the vault.

停掉的程序没法自己报信。在 Healthchecks、Uptime Kuma 这类服务里新建一个监测，把网址填到 **设置 → 一直开着**。

After it ended unexpectedly for 10 minutes or more, KYUU also sends a message through the channels in `kyuu.yaml` that get
every message once it is back, with the time in which nobody watched the servers.

意外停了 10 分钟以上，KYUU 恢复后会通过 `kyuu.yaml` 里每条消息都发的渠道，说明停了多久。

## kyuu.yaml

```yaml
storage:
  retention_days: 90            # how long records are kept · 记录留多少天
upkeep:
  digest:                       # missing: no summary · 没写就是不做小结
    morning: 8                  # 5 to 11, missing: none · 几点，没写就是早上不做
    evening: 20                 # 17 to 23
    send: true                  # to the channels, missing: only on the page · 没写就只在页面上看
    ai: true                    # missing: off · 没写就是关
    language: zh-CN             # en, zh-CN, ko or ja, missing: notifiers.language
  check_releases: true          # missing: nobody has chosen, and KYUU does not ask · 没写就是还没选，不会去问
  compare_advisories: true
  compare_exposed_every: 1h     # 15m to 168h, missing: 24h · 外面连得到的软件，没写就是每天
  compare_every: 24h            # all programs · 全部软件
  report_unfixed: true          # missing: off · 没补丁的大漏洞也提醒，没写就是关
  ping_url_vault_ref: upkeep_ping_url
  no_messages: true             # you said no to notifications, and the page asks no more · 选了不要通知，页面不再问
notifiers:
  channels:
    - id: console               # the one of the page · 页面上设的那个
      type: ntfy
      enabled: true
      secret_vault_ref: notifier_console
      only: {intrusions: true, urgent: true, approvals: false} # missing: every message · 没写就是每条都发
```
