# Abuse reports · 举报攻击来源

`kyuu abuse` finds attackers in your logs, asks the address registries where their networks take reports, and writes a
letter to each network with the log lines. Nothing leaves before you agree.

`kyuu abuse` 从日志里找出攻击来源，向地址登记处查到对方机房的举报邮箱，给每家机房写好一封信并附上日志。你确认之前，一封也不会寄出。

## Use · 用法

```sh
kyuu abuse prepare      # look for attackers, write the letters · 整理材料、写好信
kyuu abuse show 3       # read one, or open its file to change it · 看一封；要改就直接改文件
kyuu abuse send 3 4     # send, after a question; --all for every letter that is ready · 确认后寄出
kyuu abuse done 5       # you reported it with a form · 这一条已经自己在网页上举报过
kyuu abuse list
```

`prepare` reads the logs in `auto_defense.access_log_paths` and `ssh_log_paths` with what log rotation put aside, or those
of `--from-access-log` and `--from-ssh-log`. An attack can be up to seven days old (`--since`).

The Protection page of the console (`kyuu serve`) does the same: prepare the letters, read them, choose, and send after a
question. 控制台的“防护”页也能做同样的事：整理材料、看信、勾选、确认后寄出。

## Who is reported · 举报谁

| In a letter · 会写进信里 | Left out · 不会 |
|---|---|
| Addresses that attacked: KYUU rates what they did as high or worse, and is sure who sent it | Your servers, `auto_defense.ignore_cidrs`, `enforcement.allow_cidrs`, private addresses |
| One letter for each network, with every address in the text | Addresses from which somebody logged in to the server: look who that was first |
| At most `abuse.max_letters` networks at once, those who did most first | Cloudflare addresses, and those whose log lines may be forged |
| An address again after three days, if it came back | Networks for which the registry names no mailbox |

DigitalOcean and Google Cloud take reports only on their websites. For these KYUU writes a text for each address and
gives you the link.

## What the letters say · 信里有什么

The addresses, when, what they did, and up to 40 log lines for each. Your server's names and addresses, tokens and
passwords in URLs, and everything else that a log line has are left out. Some networks pass a report on to their customer.
The letter asks them not to pass on your name and your mailbox.

KYUU asks only the registries (RDAP), and tells them only the address that attacked. A letter goes to the mailbox for abuse. In
some countries the registry writes its own there: then it goes to the technical contact of the network.

## Settings · 设置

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
