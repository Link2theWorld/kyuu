# How a website is found · 网站怎么被搜到

**Assets → Sites** in the console, or `kyuu site check example.com`. KYUU reads a website as a crawler does and lists
what keeps it out of search results and out of the answers of AI assistants. Claude Code or Codex can change the source
code. Nothing happens until you press a button.

控制台的 **资产 → 网站**，或命令 `kyuu site check example.com`。KYUU 像爬虫一样读你的网站，列出哪些地方让搜索引擎和 AI
看不到它。可以让 Claude Code 或 Codex 改源代码。你按下按钮之前，什么都不会发生。

## What it reads · 读什么

The home page with and without `https` and `www`, `robots.txt`, the sitemap, one address that does not exist, and up to
eight more pages. It opens no page behind a login, and no address inside your network.

首页（带和不带 `https`、`www`）、`robots.txt`、站点地图、一个不存在的网址，再加最多八个页面。不看要登录的页面，也不访问内网地址。

- There is no score. KYUU says how many things to improve it found, and "not read" where it could not look · 不打分，只写有几项可以改；看不到的写“没查到”
- The table of companies follows `robots.txt`. A firewall can still turn a crawler away · 各家能不能进，看的是 `robots.txt`；防火墙仍可能另外拦下它们
- Whether models may learn from your text is your choice, so KYUU does not count it as a problem · 让不让拿去训练由你决定，不算问题

## When an AI changes the code · 让 AI 改

| | |
|---|---|
| What leaves this computer · 会发出什么 | The source code that the AI reads, to the company of the AI. Files such as `.env` and keys are left out, and lines with a password that KYUU recognizes are masked. One in an unusual form can stay · AI 读到的源代码会发给它的公司。`.env`、密钥这类文件不给，认得出密码的行先抹掉，写法特殊的可能漏掉 |
| Where it works · 在哪改 | On a copy. It has five tools: list, search, read, replace and make a file. It cannot run a program or go online · 在副本上改。只能列、搜、读、改、新建文件，不能运行程序，也不能上网 |
| What it cannot change · 不能改什么 | `package.json`, lock files, deployment files, scripts, notes for AI tools such as `CLAUDE.md`, the masked lines, and files that are not in UTF-8 · `package.json`、锁定文件、部署文件、脚本、`CLAUDE.md` 这类给 AI 工具看的文件、抹掉的那些行，以及不是 UTF-8 编码的文件 |
| What is not chosen for you · 哪些不会先勾上 | Changes that name another site, add code that runs, touch a file that runs when the site is built, or are too long to show · 提到别的网站、加了会运行的代码、动了构建时会运行的文件，或太长没显示全的改动 |
| When your folder changes · 什么时候动你的文件夹 | After you have seen the changes and chosen the files. Until then the changes wait, also when KYUU restarts. **Undo** brings the old files back, except those you changed since · 你看过并勾选之后。在那之前改动一直留着，重启 KYUU 也在。**撤回** 会还原，后来又改过的文件除外 |

KYUU does not publish the site. Do that as usual, then check again.
KYUU 不负责发布网站。照平常那样发布，再检查一次。

## In a terminal · 在终端里

```bash
kyuu site check example.com           # what to improve · 哪些可以改
kyuu site brief example.com | claude  # in the folder with the source code · 在源代码文件夹里运行
```

`kyuu site brief` prints the same task without the copy and without the limits above.
`kyuu site brief` 只打印任务，没有副本，也没有上面那些限制。
