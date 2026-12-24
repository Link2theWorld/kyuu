# Fixes tried on real systems

Generated from `internal/fixlab/results` by `go generate ./internal/fixlab`. Each cell is one run of the [fix lab](FIXLAB.md) on a server with the problem: audit, fix, audit again, restart, undo.

## Close a port to the internet

`ZT-02/close-port`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## Close SSH to the internet behind a private tunnel

`ZT-02/ssh-restrict-tailscale`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## Log in with keys only

`ZT-02/ssh-keys-only`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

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

Not tried: the lab does not cover it yet.

## Ask for a password at sudo

`ID-02/revoke-nopasswd-sudo`

Not tried: the lab does not cover it yet.

## Lock an account nobody uses

`ID-03/disable-legacy-account`

Not tried: the lab does not cover it yet.

## Upgrade a package

`NDAY-01/upgrade-package`

Not tried: the lab does not cover it yet.

## Upgrade a dependency

`NDAY-02/upgrade-dependency`

Not tried: the lab does not cover it yet.

## Take a secret out of a Compose file

`ZT-01/compose-secret-rotate`

Not tried: the lab does not cover it yet.

## Protect the secrets in an .env file

`ZT-01/env-token-rotate`

Not tried: the lab does not cover it yet.

## Answer no TLS on the bare address

`PROXY-01/nginx-ssl-reject-handshake`

Not tried: the lab does not cover it yet.

## Say less in error pages

`PROXY-02/nginx-uniform-error-envelope`

Not tried: the lab does not cover it yet.

## Challenge at Cloudflare

`WAF-01/anti-ocr-auth-challenge`

Not tried: the lab does not cover it yet.
