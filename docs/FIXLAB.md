# Fix lab

Every fix that KYUU proposes for a Linux host or a Kubernetes cluster is tried on real systems before a release. The lab starts a server, sets up the problem, and types the commands of the plan the way an administrator does. [Clouds, code hosts and Windows](#beyond-linux-servers) are tried in other ways.

```sh
go test -tags fixlab -timeout 0 ./internal/fixlab
```

It needs Docker, Go and the release tags of the repository. The servers run systemd, sshd and the packages of their distribution. They have no route out of the computer that runs the lab.

| Variable | Meaning |
| --- | --- |
| `-run 'TestFixes/ZT-02/close-port/redis-ufw/debian-12'` | Fix, setup and system to try |
| `FIXLAB_TARGETS` | Servers at the same time, over all labs on the computer. Default 2 |
| `FIXLAB_KEEP=1` | Keep the server of a failed run |
| `FIXLAB_REAL=1` | Start the real Open WebUI and LiteLLM in place of their stand-ins. The images take 3.6 GB |
| `FIXLAB_RESULTS` | Directory of the results. Default `internal/fixlab/results` |
| `FIXLAB_KYUU`, `FIXLAB_SCRIPTS` | Binary and scripts of another version to try |

The results of a run replace the earlier ones. `go generate ./internal/fixlab` writes [FIXES.md](FIXES.md) and the list of tested systems that KYUU prints with a fix.

On GitHub, the workflow `Fix lab` runs for a branch whose name starts with `fixlab/`, and by hand. It takes all runners for hours, so pull requests do not start it. The check of a pull request fails when the results do not cover its fixes. The artifact `fixes` of a run holds the results, FIXES.md and the list.

## What a run checks

1. `kyuu audit` reports the problem, over SSH as `kyuu-ro`. It runs on the server itself for the packages that programs bring along, the settings of a web server and the list of connections. For signs of a break-in, `kyuu forensics capture` takes its place, over SSH as root.
2. The administrator does what the plan asks for first, then types the commands into a login shell. Each ends with status 0, and a new login works after each.
3. A stranger can no longer do what the problem allowed. The service still works for those who are meant to use it, and every other port answers as before.
4. The next `kyuu audit` reports neither this problem nor a new one.
5. All of this still holds after a restart of the server, and after the same commands a second time.
6. The undo brings back the files, users, services, ports and firewall rules of the start. A plan that pauses a program is undone first. The run then pauses the program again and ends it.
7. A change that can cut off the administrator undoes itself when nobody confirms it: after 10 minutes, and when the server restarts before.

Where a setup hides a part of the server from KYUU, the first audit has to name that part in place of the problem.

A plan without commands has to give the reason that the setup expects. Once a person did what its notes say, the problem is gone, or the next plan holds commands. Where that ends the problem, the run also checks points 3 to 5.

## Blocks

`TestEnforce/<case>/<system>` lets KYUU change the firewall of such a server. The owner has set up the firewall that comes with the distribution: ufw on Ubuntu, `nftables.conf` on Debian, firewalld on Fedora. `kyuu-target-init.sh --enforce` has added the write identity, and a second server in `kyuu.yaml` never answers.

| Case | What happens |
| --- | --- |
| `guesser` | Somebody guesses passwords over SSH. `kyuu serve` blocks the address by itself. An open login of the administrator stays, and `--mistake` lets the address in again |
| `owner` | The administrator types wrong passwords, and KYUU asks. A person approves a block of a network in which the administrator has an open login: it goes on, and a new one is refused |
| `expiry` | The rules end while KYUU is off |
| `lost-rules` | The owner loads his firewall again, runs `nft flush ruleset`, restarts the server. The rules come back with the same end |
| `limit` | With a rate limit on port 80, a page with 70 files takes at most twice as long, and a flood does not get through |
| `container-port` | Two containers have crossed ports. Closing one port closes the container behind it and no other |
| `container-source` | With nftables and with iptables, an address, a /64 and a list are blocked. None of them reaches a port that Docker publishes, over IPv4 and IPv6, and open connections end. Others still reach it, and after the undo everybody does |
| `ipv6` | An attacker comes over IPv6. KYUU blocks the /64, so another address of it is shut out too, and lets it in again. The administrator over IPv6 stays logged in and can log in anew |
| `botnet` | KYUU blocks the sources of one attack as a list, over IPv4 and IPv6, on the server and on the ports of containers |
| `stop` | `kyuu enforce off` leaves nothing and names the server that does not answer. Nothing comes back |
| `fail2ban` | The server has the fail2ban of its distribution. KYUU cannot stop it before the owner allows that. Then it stops once KYUU can block, and the emergency stop and the owner each bring it back with the addresses that it blocked |

After each case the rules of the owner are the ones from before, and the administrator can log in.

`go test ./internal/containment` plays blocks, undos, restarts, lost answers and wrong clocks against simulated servers in random orders. `KYUU_ORDERS` sets how many, and `KYUU_ORDER` plays one and prints what happens in it. `KYUU_STEPS` sets how many requests compare the simulated servers with `kyuu-enforce.sh`.

The firewall of a Mac is not in the lab. The job `mac-firewall` of the workflow for pull requests runs `TestRealPF` on a runner of GitHub: it blocks an address, a /64 and a list with the pf of that Mac, waits for the end and undoes everything. The test changes `/etc/pf.conf` and starts only as root with `KYUU_PF_TEST=1`. Do not run it on a computer that you use.

## Beyond Linux servers

| What | How | Run |
| --- | --- | --- |
| Kubernetes | A server with k3s for each version, which all setups share. KYUU reads the cluster with the rights that its own plan gives it | `-run TestClusterFixes` |
| Clouds and code hosts | `aws`, `gcloud`, `hcloud`, `doctl`, `vultr-cli`, `gh` and `glab` on a laptop without a way out. moto answers as AWS, and `internal/fixlab/standin` as the others, by their references | `-run TestCloudFixes` |
| Windows | `internal/fixlab/windows.ps1`, on a computer that is thrown away | The workflow `Fix lab for Windows` |
| Active Directory, sign-ins at identity providers | Not tried. The commands follow the reference of Microsoft, and what has none is done on a page of the provider | |

A run in a cluster checks what a run on a server does, and two things more. The commands stop at a cluster that is not the audited one, and at an account that would lose its own access. A program that needs the right it loses gets it back, and the commands fail.

A run at a stand-in checks that the audit finds the problem, that the commands end it, that a second run changes nothing, and that the undo brings the start back. It does not show that the provider behaves like its reference.

## Rules for a fix

- Write it for the host. A template with `render: func(h *Host, f core.Finding, params map[string]string) core.RemediationPlan` gets what the audit read there: system, firewall, services, accounts, containers.
- No commands when something is missing or unknown. A note in `Before` says what is missing and how to get it. Never guess a path, a name or a version.
- Never take away the last way in. A change to logins, accounts or keys leaves an administrator who can log in with what the audit read, and goes through `Host.applyGuarded`.
- Change what the finding names and nothing else. Leave the files of the distribution alone where a file of its own does the job.
- Services keep running. A restart that interrupts one is named in a note.
- One command line, joined by `Host.command`, that stops at the first step that fails. No editor, no question except the password of `sudo`.
- `Undo` restores what was there. What it cannot restore is named in a note.
- Values from the host go through `shellQuote` or a strict pattern.
- Any account of the host can choose names of processes, files and directories. A command for root runs no program, follows no link and trusts no file that another account can replace.
- What is no host gets a template of the type `remediation.Elsewhere`, whose finding holds all that the plan needs. Commands that run on the computer of the administrator stop with `false`, never with `exit`.
- Notes are sentences in `internal/remediation/notes.go`, with translations in `internal/dashboard/assets/notes.js`. They state facts and actions.
- A rule reports what the fix can end. When the problem is gone, so is the finding.

## Adding a setup

A setup is one way to run into a problem, in a `_test.go` file of `internal/fixlab`:

```go
setups = append(setups, setup{
	template: remediation.TemplateZT02ClosePort, name: "redis-ufw", about: "Redis package, ufw allow 6379/tcp",
	rule: "zt02.public_database", asset: ":tcp:6379", variant: "ufw",
	skip:   map[string]string{"dnf": "Red Hat systems use firewalld"},
	make:   func(h *host) { … },
	attack: func(h *host) error { … },
	works:  func(h *host) error { … },
})
```

`setup` in `internal/fixlab/run_test.go` describes the fields. A setup that a system does not have names the reason in `skip`. Those for clusters are in `k8s_test.go`, and those for providers in `cloud_test.go`.
