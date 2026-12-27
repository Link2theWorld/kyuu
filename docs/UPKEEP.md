# Keeping KYUU in order · 照看 KYUU 自己

**Settings** in the console, on a page opened on the computer that runs `kyuu serve --dashboard --dashboard-interactive`.
None of the three below happens until you turn it on.

控制台左侧的 **设置**，要在运行 KYUU 的电脑上打开页面才能改。下面三项，你打开之前都不会发生。

| | What leaves this computer · 会发出什么 | Off by default · 默认 |
|---|---|---|
| New versions · 新版本 | One request a day to `api.github.com`, which sees your network address · 每天问一次，对方看得到你的网络地址 | not chosen · 等你选 |
| Known flaws · 已知漏洞 | Once a day, to `api.osv.dev`: the system version and the names and versions of the packages on your servers, and the package names of your repositories. To `api.first.org`: the numbers of the flaws found. `www.cisa.gov` only sends a list · 每天一次：服务器的系统版本、软件名和版本，以及你代码里用到的软件包名；查到的漏洞编号发给 `api.first.org`；从 `www.cisa.gov` 只下载一份名单 | not chosen · 等你选 |
| Calls to a monitoring service · 向监测服务报到 | One request every 5 minutes to the address you enter, with nothing in it · 每 5 分钟访问一次你填的网址，不带内容 | off · 关 |

KYUU never installs a version by itself. It names the version and links to its release.
KYUU 不会自己装新版本，只告诉你有新版本，并给出下载页。

## Backup · 备份

One encrypted file holds `kyuu.yaml`, the results, the audit ledger, the secrets of the vault, the state of blocks and
letters, and the host keys of your servers. Advisories are left out, since they can be fetched again. The file is
encrypted with AES-256-GCM. Its key comes from your password through Argon2id.

一个加密文件，装着 `kyuu.yaml`、体检结果、操作记录、保险箱里的钥匙、封锁和举报的状态，以及服务器的主机指纹。漏洞资料可以重新下载，不在里面。

**Whoever has the file and its password can log in to your servers as KYUU does.** Nobody can recover the password.
**拿到文件和口令的人，能像 KYUU 一样登录你的服务器。** 口令忘了没法找回。

```sh
kyuu backup create  kyuu.backup     # also while kyuu serve runs · KYUU 开着也可以
kyuu backup restore kyuu.backup     # stop kyuu serve first · 先停下 kyuu serve
```

The password has at least 10 characters. Scripts give it in `KYUU_BACKUP_PASSWORD`. The page does both without stopping KYUU
by hand.

- A restore moves the data from before to `.kyuu/upkeep/before-restore/<time>` and deletes nothing.
- When KYUU cannot run with the restored data, the page puts the data from before back.
- KYUU refuses while it still blocks something, because the old data would not know of those blocks. Undo them first.
- A backup from a newer version needs that version.

恢复时，原来的数据会移到 `.kyuu/upkeep/before-restore/<时间>`，不会删。新数据跑不起来，页面会换回原来的数据。KYUU 还拦着地址时不能恢复，先解除。

## When KYUU stops · KYUU 停了

A program that has stopped cannot say so. Create a check in a service such as Healthchecks or Uptime Kuma, and enter
its address under **Settings → Staying on**. KYUU calls it every 5 minutes, and the service tells you when the calls stop.
The address is kept in the vault.

停掉的程序没法自己报信。在 Healthchecks、Uptime Kuma 这类服务里新建一个监测，把网址填到 **设置 → 一直开着**。

After it ended unexpectedly for 10 minutes or more, KYUU also sends a message through your channels once it is back, with the
time in which nobody watched the servers.

意外停了 10 分钟以上，KYUU 恢复后会通过你设的通知渠道说明停了多久。

## kyuu.yaml

```yaml
upkeep:
  check_releases: true          # missing: nobody has chosen, and KYUU does not ask · 没写就是还没选，不会去问
  compare_advisories: true
  ping_url_vault_ref: upkeep_ping_url
```
