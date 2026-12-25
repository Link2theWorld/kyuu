# Fixes tried on real systems

Generated from `internal/fixlab/results` by `go generate ./internal/fixlab`. Each cell is one run of the [fix lab](FIXLAB.md) on a server with the problem: audit, fix, audit again, restart, undo.

## Close a port to the internet

`ZT-02/close-port`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1Panel (stand-in), its port opened in firewalld by its installer | – | n/a<sup>1</sup> | – | n/a<sup>1</sup> | – | ✓ firewalld | ✓ firewalld | ✓ firewalld |
| 1Panel (stand-in), its port opened in ufw by its installer | – | ✓ ufw | ✓ ufw | ✓ ufw | – | – | n/a<sup>2</sup> | – |
| BT Panel (stand-in), no firewall | ✓ nft | ✓ nft | – | ✓ nft | – | ✓ nft | ✓ nft | – |
| Docker API on port 2375, no firewall | ✓ nft | ✓ nft | – | ✓ nft | – | – | ✓ nft | ✓ nft |
| Memcached package over TCP and UDP, no firewall | – | ✓ nft | ✓ nft | ✓ nft | – | ✓ nft | ✓ nft | ✓ nft |
| Memcached package over TCP and UDP, ufw allow 11211 | ✓ ufw | ✓ ufw | – | ✓ ufw | – | – | n/a<sup>2</sup> | – |
| MinIO in Docker (stand-in), its storage port stays open | – | ✓ nft | – | ✓ nft | ✓ nft | – | ✓ nft | – |
| nginx on port 8443 behind Cloudflare, ufw allow 8443/tcp | – | ✓ nft | – | – | – | – | – | – |
| phpMyAdmin next to a database in Docker Compose (stand-ins), no firewall | – | ✓ nft | ✓ nft | ✓ nft | – | – | ✓ nft | ✓ nft |
| Portainer in Docker, installed the way its manual says | – | ✓ nft | – | ✓ nft | ✓ nft | ✓ nft | ✓ nft | – |
| Redis package on the private address of a cloud server | – | ✓ nft | – | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft |
| Redis in Docker, firewalld without a rule for it | – | – | – | – | – | – | ✓ nft | – |
| Redis package, no firewall, somebody uses it over the internet | – | – | – | ✓ nft | – | – | – | – |
| Redis package, no firewall | – | – | – | – | – | – | – | ✓ nft |
| Redis as a service of a Docker swarm, firewalld without a rule for it | – | n/a<sup>1</sup> | – | n/a<sup>1</sup> | – | ✓ nft | ✓ nft | – |
| Redis as a service of a Docker swarm, ufw without a rule for it | – | ✓ nft | – | ✓ nft | – | – | n/a<sup>2</sup> | – |
| Redis package, ufw allow 6379/tcp | – | ✓ ufw | – | – | – | – | – | – |

1. Debian and Ubuntu use ufw
2. Red Hat systems use firewalld

## Close SSH to the internet behind a private tunnel

`ZT-02/ssh-restrict-tailscale`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| firewalld, no tunnel | n/a<sup>1</sup> | n/a<sup>1</sup> | n/a<sup>1</sup> | n/a<sup>1</sup> | n/a<sup>1</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> |
| no firewall, no tunnel | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> |
| firewalld, WireGuard | n/a<sup>1</sup> | n/a<sup>1</sup> | n/a<sup>1</sup> | n/a<sup>1</sup> | n/a<sup>1</sup> | ✓ firewalld | ✓ firewalld | ✓ firewalld |
| no firewall, WireGuard | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft |
| ufw allow OpenSSH, WireGuard | ✓ ufw | ✓ ufw | ✓ ufw | ✓ ufw | ✓ ufw | n/a<sup>3</sup> | n/a<sup>3</sup> | n/a<sup>3</sup> |
| ufw limit 22/tcp, WireGuard | ✓ ufw | ✓ ufw | ✓ ufw | ✓ ufw | ✓ ufw | n/a<sup>3</sup> | n/a<sup>3</sup> | n/a<sup>3</sup> |
| ufw allow 20:25/tcp, WireGuard | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | n/a<sup>3</sup> | n/a<sup>3</sup> | n/a<sup>3</sup> |
| ufw allow OpenSSH, no tunnel | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | n/a<sup>3</sup> | n/a<sup>3</sup> | n/a<sup>3</sup> |
| ufw allow 22/tcp, no tunnel | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | n/a<sup>3</sup> | n/a<sup>3</sup> | n/a<sup>3</sup> |

1. Debian and Ubuntu use ufw
2. Connect this host to Tailscale or WireGuard, log in over it, then run kyuu audit again. Without a tunnel, closing port 22 locks you out.
3. Red Hat systems use firewalld

## Log in with keys only

`ZT-02/ssh-keys-only`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| PasswordAuthentication yes in 50-cloud-init.conf | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | n/a<sup>1</sup> | ✓ sshd_config.d | ✓ sshd_config.d |
| sshd as installed | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config | ✓ sshd_config.d | ✓ sshd_config.d |
| AuthenticationMethods: a key and a code, or the password | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> |
| sshd_config without Include | ✓ sshd_config | ✓ sshd_config | ✓ sshd_config | ✓ sshd_config | ✓ sshd_config | ✓ sshd_config | ✓ sshd_config | ✓ sshd_config |
| nobody has a key | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config | ✓ sshd_config.d | ✓ sshd_config.d |
| PasswordAuthentication no, and PAM still asks for the password | ✓ sshd_config | ✓ sshd_config | ✓ sshd_config | ✓ sshd_config | ✓ sshd_config | ✓ sshd_config | ✓ sshd_config | ✓ sshd_config |
| root logs in, sudo is not installed | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config | ✓ sshd_config.d | ✓ sshd_config.d |
| sshd as installed, and nobody confirms the change | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config.d | ✓ sshd_config | ✓ sshd_config.d | ✓ sshd_config.d |

1. sshd of Rocky Linux 8 reads no sshd_config.d
2. AuthenticationMethods of sshd is publickey,keyboard-interactive password. Put publickey into every list of it, reload sshd, then run kyuu audit again.

## Settings of AI services

`ZT-02/ai-service-settings`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| LiteLLM with sk-1234 in .env and models in its database (stand-in image) | ✓ litellm | ✓ litellm | ✓ litellm | ✓ litellm | ✓ litellm | ✓ litellm | ✓ litellm | ✓ litellm |
| LiteLLM with sk-1234 in its settings file (stand-in image) | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> |
| LiteLLM with a settings file and no master key (stand-in image) | ✓ litellm | ✓ litellm | ✓ litellm | ✓ litellm | ✓ litellm | ✓ litellm | ✓ litellm | ✓ litellm |
| MCP Inspector with DANGEROUSLY_OMIT_AUTH | ✓ mcp-inspector | ✓ mcp-inspector | ✓ mcp-inspector | ✓ mcp-inspector | ✓ mcp-inspector | ✓ mcp-inspector | ✓ mcp-inspector | ✓ mcp-inspector |
| docker run -e WEBUI_AUTH=False (stand-in image) | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> |
| Open WebUI with WEBUI_AUTH: False (stand-in image) | ✓ open-webui-login | ✓ open-webui-login | ✓ open-webui-login | ✓ open-webui-login | ✓ open-webui-login | ✓ open-webui-login | ✓ open-webui-login | ✓ open-webui-login |
| Open WebUI with sign-up open at every start, values in .env (stand-in image) | ✓ open-webui-signup | ✓ open-webui-signup | ✓ open-webui-signup | ✓ open-webui-signup | ✓ open-webui-signup | ✓ open-webui-signup | ✓ open-webui-signup | ✓ open-webui-signup |

1. litellm takes its key from its settings file, where it is sk-1234, the example that everybody knows. Write another one there, such as the output of this command, and restart the container: echo sk-$(openssl rand -hex 24)
2. open-webui does not come from a Compose file. Remove it and create it again with the command that made it, and this change. Files inside that are in no volume are lost.

## Keep one machine of the private network away from a port

`ZT-04/segment-east-west-network`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| PostgreSQL package, a program on the machine that tries the port uses it | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> |
| PostgreSQL package, the firewall lets the private network in | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft |
| Redis in Docker, no firewall | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft |
| The port on which administrators log in | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> |

1. A program on laptop is connected to port 5432 now. Move it to another machine, or take this port out of zero_trust.east_west.targets in kyuu.yaml if it may use it. Then run kyuu audit again.
2. Administrators log in on port 22, so it stays open.

## Refuse connections to an address on the internet

`EGRESS-02/block-anomalous-egress`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| The administrator logs in from an address in egress.malicious_ips | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> |
| A container is connected to port 4444 of an unknown address | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft |
| A program loaded a script from a bare address, says the log of a proxy | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft |
| A program is connected to an address in egress.malicious_ips, ufw or firewalld | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft |
| A program is connected to an IPv6 address in egress.malicious_ips | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft |
| A container uses the bare address of a payment provider | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>3</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>4</sup> |
| A program is connected to port 4444 of an unknown address, no firewall | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft |
| A program stays connected to an unknown address, which its owner then puts into egress.malicious_ips | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft | ✓ nft |

1. Somebody is logged in over SSH from 192.0.2.50 now. If that is you, add 192.0.2.50 to egress.approved_endpoints in kyuu.yaml. If not, this shows the account and the key: sudo journalctl -q -t sshd -t sshd-session | grep 'Accepted .* from 192.0.2.50 '
2. jobs is connected to 198.51.100.50:443. If you know this service, add 198.51.100.50:443 to egress.approved_endpoints in kyuu.yaml. If not, add 198.51.100.50 to egress.malicious_ips. Then run kyuu audit again: for an address in the second list it has the commands that refuse it.
3. jobs is connected to 198.51.100.52:443. If you know this service, add 198.51.100.52:443 to egress.approved_endpoints in kyuu.yaml. If not, add 198.51.100.52 to egress.malicious_ips. Then run kyuu audit again: for an address in the second list it has the commands that refuse it.
4. jobs is connected to 198.51.100.53:443. If you know this service, add 198.51.100.53:443 to egress.approved_endpoints in kyuu.yaml. If not, add 198.51.100.53 to egress.malicious_ips. Then run kyuu audit again: for an address in the second list it has the commands that refuse it.

## Limit what a server connects to

`EGRESS-01/restrict-outbound-allowlist`

Not tried: it has no commands: only the owner knows what the programs of the server need.

## A tool that lets people in past the firewall

`EGRESS-03/review-tunnel-or-remote-control-tool`

Not tried: it has no commands: the tool can be the way its owner logs in.

## A connection to an AI service

`EGRESS-04/review-model-api-connection`

Not tried: it has no commands: only the owner knows whether the program needs it.

## A management service with a public name

`ZT-02/cloudflare-tunnel-access`

Not tried: it has no commands: it is a setting at Cloudflare.

## An admin address without a login in front

`ZT-05/add-route-auth-middleware`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## An address that answers without a limit

`ZT-05/enable-endpoint-rate-limit`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## Logins that never end

`ZT-05/enforce-jwt-apikey-ttl`

Not tried: it has no commands: it names the setting, the file and the line.

## A program that runs without a file

`DFIR-01/capture-and-terminate-volatile-process`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## A shell below a service

`DFIR-02/contain-service-shell-breakout`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## A program with the name of a system process

`DFIR-19/capture-disguised-process`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## A program with a connection that speaks against it

`DFIR-06/sever-c2-egress-and-quarantine-binary`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## A library that every program loads

`DFIR-03/remove-ld-preload-hook`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## Something suspicious that starts by itself

`DFIR-04/quarantine-persistence-artifact`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## A script of unknown origin in a website

`DFIR-15/preserve-and-remove-web-script`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## Traces of an attack program

`DFIR-16/preserve-and-trace-probe-artifact`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## A container whose files were changed

`DFIR-05/quarantine-and-rebuild-tampered-container`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## A tunnel tool in a capture

`DFIR-18/review-tunnel-or-remote-control-tool`

Not tried: it has no commands: the tool can be the way its owner logs in.

## A connection to an AI service in a capture

`DFIR-20/review-model-api-connection`

Not tried: it has no commands: only the owner knows whether the program needs it.

## A database log in a website

`DFIR-17/move-database-log-out-of-web-root`

Not tried: it has no commands: it names the setting, the file and the line.

## Suspicious code in Open WebUI

`DFIR-07/disable-and-preserve-chat-ui-code`

Not tried: it has no commands: it names what to look for in the settings of the application.

## A function of Open WebUI that runs what people write

`DFIR-08/disable-message-executing-function`

Not tried: it has no commands: it names what to look for in the settings of the application.

## Keys of unknown origin in LiteLLM

`DFIR-09/revoke-unrecognized-gateway-keys`

Not tried: it has no commands: it names what to look for in the settings of the application.

## Settings of LiteLLM in its database

`DFIR-10/export-db-backed-gateway-state`

Not tried: it has no commands: it names what to look for in the settings of the application.

## A model of LiteLLM at an unlisted address

`DFIR-11/remove-unapproved-model-route`

Not tried: it has no commands: it names what to look for in the settings of the application.

## A setting of LiteLLM with an unknown address

`DFIR-12/remove-callback-and-rotate-credentials`

Not tried: it has no commands: it names what to look for in the settings of the application.

## A tool server of LiteLLM that runs a command

`DFIR-13/remove-mcp-stdio-server`

Not tried: it has no commands: it names what to look for in the settings of the application.

## Code in the settings of LiteLLM

`DFIR-14/remove-custom-gateway-code`

Not tried: it has no commands: it names what to look for in the settings of the application.

## Take privileges from a container

`ZT-06/container-least-privilege`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Backup with /etc writable and SYS_ADMIN, two Compose files, docker-compose as a program of its own | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose |
| Home Assistant (stand-in image), privileged and in the network of the host, with a USB stick | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose |
| privileged: true that nothing needs, a database next to it, a variable that only the shell of the administrator had | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose |
| WireGuard (stand-in image) in a privileged container, through which the administrator logs in | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose | ✓ compose |
| An application with privileged: true that Coolify deployed | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> |
| docker run --privileged | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> |
| Podman container of a system service (Quadlet), with --privileged | n/a<sup>3</sup> | n/a<sup>3</sup> | n/a<sup>3</sup> | n/a<sup>3</sup> | n/a<sup>3</sup> | no commands<sup>4</sup> | no commands<sup>4</sup> | no commands<sup>4</sup> |
| Traefik with the socket of Docker, read-only | no commands<sup>5</sup> | no commands<sup>5</sup> | no commands<sup>5</sup> | no commands<sup>5</sup> | no commands<sup>5</sup> | no commands<sup>5</sup> | no commands<sup>5</sup> | no commands<sup>5</sup> |

1. app-k4o8 comes from Coolify, which writes its Compose file. Make the change there and deploy it again.
2. builder does not come from a Compose file. Remove it and create it again with the command that made it, and this change. Files inside that are in no volume are lost.
3. Debian and Ubuntu use Docker
4. builder is created by a service of the system. Make this change in /etc/containers/systemd/builder.container, then run: sudo systemctl daemon-reload && sudo systemctl restart builder.service
5. traefik controls Docker through /var/run/docker.sock, and with it the server, also when the mount is read-only. Put a proxy between them that lets only the requests through it needs, such as docker-socket-proxy. If it needs none, take the mount out.

## Remove an unknown SSH key

`ID-01/remove-orphan-ssh-key`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| the only key that lets an administrator in | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys |
| a stranger's key in a file that chattr locks, and an administrator without a key | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys |
| a stranger's key, with options, next to that of the administrator | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys |
| a stranger's key for root, on a server without sudo | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys |
| the only key of a second administrator, in /etc/ssh/authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys |

## Ask for a password at sudo

`ID-02/revoke-nopasswd-sudo`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| the user of a cloud image, without a password | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d |
| a rule at the end of /etc/sudoers | ✓ sudoers | ✓ sudoers | ✓ sudoers | ✓ sudoers | ✓ sudoers | ✓ sudoers | ✓ sudoers | ✓ sudoers |
| a rule for the group of the administrators | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d |
| /etc/sudoers.d/ops with rules for two accounts | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d |
| the account of a web application, without a password | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d |

## Lock an account nobody uses

`ID-03/disable-legacy-account`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| a test account with every right, next to the administrator | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod |
| an account with a key, not used for 100 days | ✓ usermod | ✓ usermod | n/a<sup>1</sup> | ✓ usermod | n/a<sup>1</sup> | ✓ usermod | ✓ usermod | ✓ usermod |
| a test account, and no administrator whose key is known | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod |
| a test account that runs a program | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod |
| a test account with a password | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod |

1. no record of the last login

## Upgrade a package

`NDAY-01/upgrade-package`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Docker of the distribution, a container that does not start by itself | ✓ apt-containers | ✓ apt-containers | ✓ apt-containers | ✓ apt-containers | ✓ apt-containers | n/a<sup>1</sup> | n/a<sup>1</sup> | n/a<sup>1</sup> |
| The C library, which every program uses | ✓ apt | ✓ apt | ✓ apt | ✓ apt | ✓ apt | ✓ dnf | ✓ dnf | ✓ dnf |
| Linux kernel (stand-in packages with the names of the real ones) | ✓ apt-kernel | ✓ apt-kernel | ✓ apt-kernel | ✓ apt-kernel | ✓ apt-kernel | ✓ dnf-kernel | ✓ dnf-kernel | ✓ dnf-kernel |
| nginx with a changed nginx.conf (Rocky Linux 8: module stream 1.24) | ✓ apt | ✓ apt | ✓ apt | ✓ apt | ✓ apt | ✓ dnf | ✓ dnf | ✓ dnf |
| nginx, package sources without the security updates | ✓ apt | ✓ apt | ✓ apt | ✓ apt | ✓ apt | n/a<sup>2</sup> | n/a<sup>2</sup> | n/a<sup>2</sup> |
| OpenSSH on two ports, a mistake in sshd_config that sshd has not read yet | ✓ apt | ✓ apt | ✓ apt | ✓ apt | ✓ apt | ✓ dnf | ✓ dnf | ✓ dnf |
| OpenSSL held back with excludepkgs, a package source that is gone | n/a<sup>3</sup> | n/a<sup>3</sup> | n/a<sup>3</sup> | n/a<sup>3</sup> | n/a<sup>3</sup> | ✓ dnf | ✓ dnf | ✓ dnf |
| OpenSSL held back with apt-mark hold, a package source that is gone | ✓ apt | ✓ apt | ✓ apt | ✓ apt | ✓ apt | n/a<sup>4</sup> | n/a<sup>4</sup> | n/a<sup>4</sup> |

1. Red Hat systems have no Docker of their own
2. Red Hat systems have their updates in the sources that every package comes from
3. Debian and Ubuntu use apt
4. Red Hat systems use dnf

## Upgrade a dependency

`NDAY-02/upgrade-dependency`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Go with a vendor directory | ✓ go | ✓ go | ✓ go | ✓ go | ✓ go | ✓ go | ✓ go | ✓ go |
| npm, a service account without a home, no development packages | ✓ npm | ✓ npm | ✓ npm | ✓ npm | ✓ npm | ✓ npm | ✓ npm | ✓ npm |
| pip, a package that needs the old version is updated first | ✓ pip | ✓ pip | ✓ pip | ✓ pip | ✓ pip | ✓ pip | ✓ pip | ✓ pip |
| pip, requirements.txt with checksums | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> | no commands<sup>1</sup> |
| pnpm, a program of the administrator, version ~7.3.0 | ✓ pnpm | ✓ pnpm | ✓ pnpm | ✓ pnpm | ✓ pnpm | ✓ pnpm | ✓ pnpm | ✓ pnpm |
| Yarn 1, everything belongs to root, version ^7.0.0 | ✓ yarn | ✓ yarn | ✓ yarn | ✓ yarn | ✓ yarn | ✓ yarn | ✓ yarn | ✓ yarn |

1. Set idna to 3.7 or later in /srv/api/requirements.txt. Install or build the program again, then restart it.

## Protect the passwords in a Compose file

`ZT-01/compose-secret-rotate`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Compose file and .env in a git repository | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file |
| Compose file with mode 644, administrator in the group docker | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group |

## Protect the secrets in an .env file

`ZT-01/env-token-rotate`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| keys of the AWS CLI with mode 644, open home directory | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode |
| Dokploy (stand-in), .env of an application in /etc/dokploy | ✓ platform | ✓ platform | ✓ platform | ✓ platform | ✓ platform | ✓ platform | ✓ platform | ✓ platform |
| .env in a git repository, changed on the server since | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> |
| .env with mode 644, nginx and PHP-FPM without idle workers | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group |
| .env with mode 644, nginx on the host and PHP-FPM in Docker Compose | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group |
| .env with mode 644, service of root | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode |
| .env with mode 644, service with an account of its own | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group |
| .env with mode 644, a service and a cron job with an account each | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group |

1. /srv/shop/.env is part of the repository /srv/shop. Where you work on the repository, take it out and push that: git rm --cached '.env' && echo '/.env' >> .gitignore && git add .gitignore && git commit -m 'Remove .env' && git push

## Hide a file with secrets from visitors of a website

`ZT-01/secret-on-website`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OpenResty of 1Panel (stand-in), .env in the site directory | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container |
| Apache package, Compose file in /var/www/html | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache |
| nginx of 宝塔 (stand-in), .env in /www/wwwroot | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx |
| Caddy as its package runs it, .env in the site directory | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy |
| Caddy in Docker Compose, .env in the site directory | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container |
| nginx and PHP-FPM, root directory with .env | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx |

## Change a default password

`ZT-01/default-password`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| PostgreSQL in Docker Compose, password postgres | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> |
| MariaDB with docker run, password of its manual | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> |

1. shop-db-1 uses a password that manuals and sample files print. Think of a new one for POSTGRES_PASSWORD.
2. db uses a password that manuals and sample files print. Think of a new one for MARIADB_ROOT_PASSWORD.

## Keep a change before it undoes itself

`FIX-01/keep-change`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| sshd takes keys only, and nobody confirmed that | ✓  | ✓  | ✓  | ✓  | ✓  | ✓  | ✓  | ✓  |

## Take a secret out of code

`ZT-01/secret-in-code`

Not tried: it is a change in the code of a program.

## Answer no TLS on the bare address

`PROXY-01/nginx-ssl-reject-handshake`

Not tried: the lab does not cover it yet.

## Say less in error pages

`PROXY-02/nginx-uniform-error-envelope`

Not tried: the lab does not cover it yet.

## Challenge at Cloudflare

`WAF-01/anti-ocr-auth-challenge`

Not tried: the lab does not cover it yet.
