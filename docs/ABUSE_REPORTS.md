# Abuse reports · 举报攻击来源

`kyuu abuse` finds attackers in your logs or KYUU's own records, asks the address registries where their networks take
reports, and writes a letter to each network with masked evidence lines. Nothing leaves before you press send.

`kyuu abuse` 从日志或 KYUU 自己的记录里找出攻击来源，向地址登记处查到对方机房的举报邮箱，给每家机房写好一封信并附上脱敏后的记录。你点击寄出之前，一封也不会发出去。

## Use · 用法

```sh
kyuu abuse prepare      # look for attackers, write the letters · 整理材料、写好信
kyuu abuse show 3       # read one, or open its file to change it · 看一封；要改就直接改文件
kyuu abuse send 3 4     # send, after a question; --all for every letter that is ready · 确认后寄出
kyuu abuse done 5       # you reported it with a form · 这一条已经自己在网页上举报过
kyuu abuse list
```

`prepare` reads the logs in `auto_defense.access_log_paths` and `ssh_log_paths` with what log rotation put aside, or those
of `--from-access-log` and `--from-ssh-log`, as well as KYUU's stored decoy and attack records. An attack can be up to seven
days old by default (`--since`).

### In the console · 在控制台里一键举报

On the Protection page, **Prepare letters** opens a dialog where you can choose today, yesterday, the last 7 days, a
custom date and time period (in your browser's time zone), or one recorded event. The Intrusions page and the attack
groups on the Protection page also have a **Report** button that opens the same dialog with that event chosen.

在“防护”页点击**整理材料**，可以选择今天、昨天、近 7 天、自选时段（按浏览器时区），或某一条记录到的事件。“入侵”页与“防护”页的攻击条目上也有**举报**按钮，点开后会直接选中那条事件。

- While preparing, the dialog shows each real step as it runs (reading records, picking addresses, finding the network,
  writing letters). If the chosen period begins before the oldest line that log rotation kept, the page says which part
  had logs.
- Preparing letters for one period never discards waiting letters from another period.
- At the end of the dialog, you can open and read each letter, deselect any you do not want to send, and press **Send N**
  once to send them. Nothing is ever sent without that press—not in automatic mode and not by an AI agent.

### By chat · 在对话里说一句

Ask in Chat, for example "report everyone who attacked me yesterday". The Report agent prepares the letters for that
time or that event and says which addresses it left out and why. It has no tool that sends: the letters wait on the
Protection page for you.

在“对话”里说一句，比如“把昨天攻击我的人都举报了”，“举报”专员会整理好信，并说明哪些地址没写、为什么。它没有寄信的工具，信会在“防护”页等你点寄出。

## Evidence from logs and records · 日志与本地记录

When KYUU runs on another computer than the server and has no local log files, KYUU turns its own recorded decoy uses
and stored attack events into masked evidence lines of the same kind. A letter never says or hints that a page was a
decoy, and masks any path that holds a decoy token. If there is neither a log nor a record, the page shows where to set
the log paths.

当 KYUU 运行在别的电脑上、本机没有日志文件时，它会自动使用自身记录的诱饵触发和攻击事件作为证据，用同样的脱敏代码处理。信里不会提及或暗示诱饵，路径中的诱饵令牌也会被遮盖。若既没有日志也没有记录，页面会提示填写日志路径。

## Who is reported · 举报谁

| In a letter · 会写进信里 | Left out · 不会 |
|---|---|
| Addresses that attacked: KYUU rates what they did as high or worse, and is sure who sent it | Your servers, `auto_defense.ignore_cidrs`, `enforcement.allow_cidrs`, private addresses |
| One letter for each network, with every address in the text | Addresses from which somebody logged in to the server: look who that was first |
| At most `abuse.max_letters` networks at once, those who did most first | Cloudflare addresses, and those whose log lines may be forged |
| An address again after three days, if it came back | Networks for which the registry names no mailbox |
| One recorded event that you pick yourself, even if it is a single request | Addresses with fewer than three records of KYUU's own that are not grave, when you report a period |

DigitalOcean and Google Cloud take reports only on their websites. For these KYUU writes a text for each address and
gives you the link.

## What the letters say · 信里有什么

The addresses, when, what they did, and up to 40 evidence lines for each. Your server's names and addresses, decoy
tokens, tokens and passwords in URLs, and everything else that a log line has are left out. Some networks pass a report
on to their customer. The letter asks them not to pass on your name and your mailbox.

With an AI engine configured, KYUU adds up to 3 plain English sentences on what happened. The AI receives only counts,
attack kinds, first and last times, and masked sample lines—never your address or server names. Every answer is checked before use
(plain ASCII, length limit, no links, no addresses or numbers absent from the brief, no mention of decoys or honeypots);
otherwise, or if the AI fails or takes over 60 seconds, KYUU writes the letter without it.

KYUU asks only the registries (RDAP), and tells them only the address that attacked. A letter goes to the mailbox for abuse. In
some countries the registry writes its own there: then it goes to the technical contact of the network.

## Settings · 设置

You can set up mail directly inside the report dialog on the Protection page (no hand-editing of `kyuu.yaml` required):

可以直接在“防护”页的举报弹窗里设置发信，无需手写 `kyuu.yaml`：

- **My mailbox · 用我的邮箱**: enter your name, address, and app password. KYUU fills in the SMTP host and port for
  common providers (Gmail, QQ, Foxmail, 163, 126, Yeah, Sina, iCloud, Yahoo, Fastmail, Zoho, Naver, Daum) and looks up
  DNS SRV records (`_submissions._tcp` / `_submission._tcp`) for other domains. A server that only DNS names, outside the
  domain of your address, is used after you confirm it. A saved password is never used for another mailbox or server. Outlook and Hotmail no longer accept a
  password over SMTP and cannot be used. The password is stored only in the encrypted vault—never in `kyuu.yaml`, an API
  response, or the audit ledger. **Test** signs in and sends nothing.
- **Port 25 of this computer · 使用本机 25 端口**: uses port 25 of the computer KYUU runs on. **Test** generates a DKIM
  key in the vault if needed, checks port 25 and DNS records, and shows any missing DNS TXT records to copy one by one.
  If port 25 is blocked, the dialog says so and offers your mailbox instead.
- **Send one to yourself · 寄一封给自己** appears after a passed test. It sends one short letter to your own address, never to anybody else.
  测试通过后出现，只寄到你自己的邮箱。
- **Save** writes only the `abuse` section of `kyuu.yaml` and stores secrets in the vault.

You can also edit `kyuu.yaml` directly:

With your own mailbox · 用自己的邮箱寄:

```yaml
abuse:
  name: Ada Example            # who signs · 落款
  from: ada@example.org        # answers go here · 对方回信寄到这里
  smtp: smtp.example.org:587
  password_vault_ref: mail_password   # kyuu vault set mail_password
```

From this server, on port 25 · 从服务器直接寄（25 端口）:

```yaml
abuse:
  name: Ada Example
  from: abuse@example.org
  method: direct
  helo: mail.example.org       # the name of this server
  dkim_selector: kyuu
```

`kyuu abuse check` signs in, or looks at port 25 and the DNS records, and prints what is missing. `--new-key` makes the
DKIM key first. It sends nothing. Many hosting companies block port 25 until you ask them.

| Setting | Default | |
|---|---|---|
| `method` | `smtp` | `smtp` or `direct` |
| `user` | `from` | name for the sign-in at `smtp` |
| `max_letters` | `20` | networks at once, up to 200 |
| `daily` | `false` | `kyuu serve` prepares the letters once a day. You still send them |
| `dkim_key_vault_ref` | `abuse_dkim` | name of the DKIM key in the vault |

## States · 状态

| | |
|---|---|
| `ready` | waits for you · 等你确认 |
| `sent` | a mail server took it. That is no answer yet · 对方邮件服务器已收下，不等于已处理 |
| `refused` | the mail server did not take it · 被退回 |
| `sending` | the connection broke after the letter was sent. It may have arrived, so KYUU does not send it again · 可能已送达，不会自动重寄 |
| `by_hand` | you reported it yourself · 自己举报过 |

Each letter that leaves is recorded in the audit ledger.
