# Remove KYUU · 卸载 KYUU

First the servers, then the computer: the servers need what is on the computer.
先清服务器，再清电脑。清服务器要用到电脑上的文件。

## From a server · 从服务器上

On its page under **Assets**, press **Remove**. KYUU then shows a command that takes everything of KYUU off the server.
在 **资产** 里点开这台服务器，点 **移除**，KYUU 会给出一条命令，把服务器上 KYUU 的东西清掉。

Without the page, for a server that you can log in to from this computer · 不用页面，这台电脑能直接登录的服务器:

```sh
./kyuu move --undo web-1
```

By hand · 自己动手:

```sh
./kyuu enforce off        # ends all blocks · 撤掉全部拦截
scp .kyuu/scripts/kyuu-target-remove.sh root@203.0.113.10:
ssh -t root@203.0.113.10 "sh kyuu-target-remove.sh"
```

As another user than `root`, put `sudo` before `sh`. When the file is missing, `./kyuu init --non-interactive
--write-target-script .kyuu/scripts` writes it.
不用 `root` 登录时，在 `sh` 前加 `sudo`。没有这个文件，就先运行 `./kyuu init --non-interactive --write-target-script .kyuu/scripts`。

| Goes · 会删 | Stays · 会留 |
|---|---|
| The blocks of KYUU. They end first, and nothing is removed while one is left · KYUU 的拦截规则。先撤规则，没撤干净就什么都不删 | Your own firewall rules, accounts and SSH settings · 你自己的防火墙规则、账号和 SSH 设置 |
| The accounts `kyuu-ro` and `kyuu-enforce`, with their keys and sudo rules · 账号 `kyuu-ro` 和 `kyuu-enforce`，连同钥匙和 sudo 规则 | What you changed with the fixes that KYUU gave you · 按 KYUU 的修复命令改过的设置 |
| The scripts of KYUU, `/etc/kyuu`, and the container `kyuu-docker-socket-proxy` · KYUU 的脚本、`/etc/kyuu` 和容器 `kyuu-docker-socket-proxy` | Evidence in `/var/lib/kyuu-evidence`, and `sudo` · `/var/lib/kyuu-evidence` 里的证据，以及 `sudo` |

The command of the page also takes the decoys that the page placed. One that somebody changed stays, and the command names
it. Without the page, press **Remove all** under **Intrusions** first. The decoys of `trap-bundles` have a `rollback.sh` there.
页面给出的命令会一起删掉在页面上放的诱饵。被人改过的会留下，命令会写出是哪个。不用页面清理的话，先在 **入侵** 里点 **全部撤掉**。
`trap-bundles` 里的诱饵用那里的 `rollback.sh` 撤掉。

### Windows

In an elevated PowerShell · 在管理员 PowerShell 里:

1. Open `%ProgramData%\ssh\sshd_config` and delete the lines from `# BEGIN KYUU kyuu-ro` to `# END KYUU kyuu-ro`. · 打开这个文件，删掉这两行和它们之间的内容。
2. `sshd -t` must print nothing. Then `Restart-Service sshd`. · `sshd -t` 没有输出，再运行 `Restart-Service sshd`。
3. Remove the account and its files · 删掉账号和文件:

```powershell
Get-CimInstance Win32_UserProfile | Where-Object LocalPath -like '*\kyuu-ro' | Remove-CimInstance
Remove-LocalUser -Name kyuu-ro
Remove-Item -Recurse -Force "$env:ProgramData\KYUU"
```

## From your computer · 从电脑上

This deletes all results and the keys to your servers. A [backup](UPKEEP.md#backup--备份) keeps them.
这会删掉全部结果和登录服务器的钥匙。想留着，先做一份[备份](UPKEEP.md#backup--备份)。

**Mac app · Mac 软件**

1. In the menu **View**, turn off **Open at Login**. Then quit KYUU. · 在菜单 **显示** 里关掉 **登录时打开**，再退出 KYUU。
2. Move KYUU from Applications to the Trash. · 把“应用程序”里的 KYUU 移到废纸篓。
3. Delete its data · 删掉它的数据:

```sh
rm -rf ~/Library/"Application Support"/KYUU
rm -rf ~/Library/WebKit/io.github.link2theworld.kyuu ~/Library/Caches/io.github.link2theworld.kyuu ~/Library/HTTPStorages/io.github.link2theworld.kyuu
defaults delete io.github.link2theworld.kyuu
while security delete-generic-password -s KYUU >/dev/null 2>&1; do :; done
```

**In a terminal · 终端里用的 KYUU**

1. If it [starts by itself](UPKEEP.md#always-on--一直开着), stop that · 设过[自动启动](UPKEEP.md#always-on--一直开着)的，先撤掉:

```sh
# Linux
systemctl --user disable --now kyuu
rm ~/.config/systemd/user/kyuu.service ~/.config/kyuu.env
# macOS
launchctl bootout "gui/$(id -u)/kyuu"
rm ~/Library/LaunchAgents/kyuu.plist
security delete-generic-password -s kyuu-vault
```

2. Delete the program, and from its folder `kyuu.yaml` and `.kyuu`. · 删掉程序，以及那个文件夹里的 `kyuu.yaml` 和 `.kyuu`。
3. After `kyuu connect`: `claude mcp remove kyuu`, `codex mcp remove kyuu`. · 用过 `kyuu connect` 的，运行这两条。

## Elsewhere · 别处

Delete the keys that you made for KYUU: at [Cloudflare](https://dash.cloudflare.com/profile/api-tokens), at your cloud, at the
company of your AI, and the bots of your message channels.
删掉为 KYUU 建的令牌：[Cloudflare](https://dash.cloudflare.com/profile/api-tokens)、云服务商、AI 公司，以及通知渠道的机器人。
