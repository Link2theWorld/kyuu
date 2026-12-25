# Fixes tried on real systems

Generated from `internal/fixlab/results` by `go generate ./internal/fixlab`. Each cell is one run of the [fix lab](FIXLAB.md) on a server with the problem: audit, fix, audit again, restart, undo.

A stand-in is a machine that answers like the provider. The program of the provider, such as `aws` or `gh`, runs against it.

## Close a port to the internet

`ZT-02/close-port`

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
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

## Refuse strangers where a web server passes them on

`ZT-02/close-route`

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OpenResty of 1Panel, 1Panel itself behind its reverse proxy (stand-ins) | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container |
| Apache package, Portainer and Grafana (stand-in) in Docker, their websites let everybody in | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache |
| nginx of 宝塔, Nacos 2 behind its reverse proxy (stand-ins) | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx |
| Caddy package, Grafana and Elasticsearch 7 (stand-ins) in Docker at two websites | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy |
| Caddy in Docker Compose in a directory of the administrator's account, Elasticsearch 7 (stand-in) below a website for everybody | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container |
| nginx package behind Cloudflare, Grafana (stand-in) below a website for everybody | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx |
| nginx in Docker with its settings in the image, Elasticsearch 7 (stand-in) below a website for everybody | ✓ by hand<sup>1</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>3</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>3</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> |
| nginx package, Portainer and Grafana (stand-in) in Docker, their websites in one file | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx |
| Nginx Proxy Manager with Grafana (stand-ins) in Docker Compose | ✓ nginx_container_all | ✓ nginx_container_all | ✓ nginx_container_all | ✓ nginx_container_all | ✓ nginx_container_all | ✓ nginx_container_all | ✓ nginx_container_all | ✓ nginx_container_all |

1. The web server in the container shop-web-1 passes visitors of http://203.0.113.54/search/ on, and its settings are part of the image. Add this at the top of the block that does, build the image again and start the container from it: 
allow 10.0.0.0/8; allow 192.168.0.0/16; allow fc00::/7; deny all;
2. The web server in the container shop-web-1 passes visitors of http://203.0.113.50/search/ on, and its settings are part of the image. Add this at the top of the block that does, build the image again and start the container from it: 
allow 10.0.0.0/8; allow 192.168.0.0/16; allow fc00::/7; deny all;
3. The web server in the container shop-web-1 passes visitors of http://203.0.113.52/search/ on, and its settings are part of the image. Add this at the top of the block that does, build the image again and start the container from it: 
allow 10.0.0.0/8; allow 192.168.0.0/16; allow fc00::/7; deny all;

## Close SSH to the internet behind a private tunnel

`ZT-02/ssh-restrict-tailscale`

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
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

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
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

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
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

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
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

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| the only key that lets an administrator in | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys |
| a stranger's key in a file that chattr locks, and an administrator without a key | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys |
| a stranger's key, with options, next to that of the administrator | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys |
| a stranger's key for root, on a server without sudo | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys |
| the only key of a second administrator, in /etc/ssh/authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys |

## Ask for a password at sudo

`ID-02/revoke-nopasswd-sudo`

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| the user of a cloud image, without a password | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d |
| a rule at the end of /etc/sudoers | ✓ sudoers | ✓ sudoers | ✓ sudoers | ✓ sudoers | ✓ sudoers | ✓ sudoers | ✓ sudoers | ✓ sudoers |
| a rule for the group of the administrators | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d |
| /etc/sudoers.d/ops with rules for two accounts | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d |
| the account of a web application, without a password | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d |

## Lock an account nobody uses

`ID-03/disable-legacy-account`

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| a test account with every right, next to the administrator | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod |
| an account with a key, not used for 100 days | ✓ usermod | ✓ usermod | n/a<sup>1</sup> | ✓ usermod | n/a<sup>1</sup> | ✓ usermod | ✓ usermod | ✓ usermod |
| a test account, and no administrator whose key is known | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod |
| a test account that runs a program | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod |
| a test account with a password | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod | ✓ usermod |

1. no record of the last login

## Upgrade a package

`NDAY-01/upgrade-package`

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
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

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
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

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Compose file in a git repository, container with .env and an account of its own | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file |
| Compose file and .env in a git repository | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file | ✓ env_file |
| Compose file with mode 644, administrator in the group docker | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group |

## Protect the secrets in an .env file

`ZT-01/env-token-rotate`

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| keys of the AWS CLI with mode 644, open home directory | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode |
| Dokploy (stand-in), .env of an application in /etc/dokploy | ✓ platform | ✓ platform | ✓ platform | ✓ platform | ✓ platform | ✓ platform | ✓ platform | ✓ platform |
| .env in a git repository, changed on the server since | ✓ by hand<sup>1</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> |
| .env with mode 644, nginx and PHP-FPM without idle workers | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group |
| .env with mode 644, nginx on the host and PHP-FPM in Docker Compose | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group |
| .env with mode 644, a link to it in every release of a PHP application | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group |
| .env with mode 644, service of root | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode | ✓ mode |
| .env with mode 644, service with an account of its own | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group |
| .env with mode 644, a service and a cron job with an account each | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group | ✓ group |

1. /srv/shop/.env is part of the repository /srv/shop. Where you work on the repository, take it out and push that: git rm --cached '.env' && echo '/.env' >> .gitignore && git add .gitignore && git commit -m 'Remove .env' && git push
2. /srv/shop/.env is part of the repository /srv/shop. Where you work on the repository, take it out and push that: git rm --cached '.env' && printf '\n%s\n' '/.env' >> .gitignore && git add .gitignore && git commit -m 'Remove .env' && git push

## Hide a file with secrets from visitors of a website

`ZT-01/secret-on-website`

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OpenResty of 1Panel (stand-in), .env in the site directory | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container |
| Apache package, Compose file in /var/www/html | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache |
| nginx of 宝塔 (stand-in), .env in /www/wwwroot | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx |
| Caddy as its package runs it, .env in the site directory | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy |
| Caddy in Docker Compose, .env in the site directory | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container | ✓ caddy_container |
| Caddy, two websites in one file that have the same root directory | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy | ✓ caddy |
| nginx and PHP-FPM, root directory with .env | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx |
| nginx that an account runs from its home directory | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> |
| nginx and PHP-FPM, root directory with a link to .env | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx |
| nginx, two websites in one file that have the same root directory | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx | ✓ nginx |

1. The settings in /home/deploy/nginx/nginx.conf hand out http://shop.example.com/.env. Add this to the block that does, then reload the web server: location ~ /\.env { return 404; }

## Change a default password

`ZT-01/default-password`

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| PostgreSQL in Docker Compose, password postgres | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> | ✓ by hand<sup>1</sup> |
| MariaDB with docker run, password of its manual | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> | ✓ by hand<sup>2</sup> |

1. shop-db-1 uses a password that manuals and sample files print. Think of a new one for POSTGRES_PASSWORD.
2. db uses a password that manuals and sample files print. Think of a new one for MARIADB_ROOT_PASSWORD.

## Keep a change before it undoes itself

`FIX-01/keep-change`

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| sshd takes keys only, and nobody confirmed that | ✓  | ✓  | ✓  | ✓  | ✓  | ✓  | ✓  | ✓  |

## Take a secret out of code

`ZT-01/secret-in-code`

Not tried: it is a change in the code of a program.

## Show nobody a certificate who names no website

`PROXY-01/nginx-ssl-reject-handshake`

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| nginx of 宝塔 (stand-in), two websites | ✓ certificate | ✓ reject | ✓ reject | ✓ reject | ✓ reject | ✓ certificate | ✓ reject | ✓ reject |
| nginx package, two websites with the settings that Certbot writes | ✓ certificate | ✓ reject | ✓ reject | ✓ reject | ✓ reject | ✓ certificate | ✓ reject | ✓ reject |
| nginx package, one of two websites has default_server | ✓ certificate | ✓ reject | ✓ reject | ✓ reject | ✓ reject | ✓ certificate | ✓ reject | ✓ reject |
| nginx package behind Cloudflare with its origin certificate, website without a name | ✓ certificate | ✓ reject | ✓ reject | ✓ reject | ✓ reject | ✓ certificate | ✓ reject | ✓ reject |
| nginx package, the account that deploys may write to conf.d | ✓ certificate | ✓ reject | ✓ reject | ✓ reject | ✓ reject | ✓ certificate | ✓ reject | ✓ reject |
| nginx in Docker Compose, settings of its websites from the host | ✓ reject_container | ✓ reject_container | ✓ reject_container | ✓ reject_container | ✓ reject_container | ✓ reject_container | ✓ reject_container | ✓ reject_container |
| nginx package, default server with return 444 and the certificate of a website | n/a<sup>1</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> | n/a<sup>1</sup> | no commands<sup>2</sup> | no commands<sup>2</sup> |
| nginx before 1.19.4, default server with return 444 and the certificate of a website | no commands<sup>3</sup> | n/a<sup>4</sup> | n/a<sup>4</sup> | n/a<sup>4</sup> | n/a<sup>4</sup> | no commands<sup>3</sup> | n/a<sup>4</sup> | n/a<sup>4</sup> |

1. its nginx is older than 1.19.4
2. The website that begins in line 1 of /etc/nginx/conf.d/00-default.conf turns visitors away who name none, but shows them the certificate for shop.example.com first. Write this into it, then reload nginx: ssl_reject_handshake on;
3. The website that begins in line 1 of /etc/nginx/conf.d/00-default.conf turns visitors away who name none, but shows them the certificate for shop.example.com first. Make one without a name: sudo openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=default.invalid -keyout /etc/nginx/default.pem -out /etc/nginx/default.pem. Write /etc/nginx/default.pem behind ssl_certificate and behind ssl_certificate_key there, then reload nginx.
4. its nginx knows ssl_reject_handshake

## Keep the version of the web server out of its answers

`PROXY-02/hide-version`

| Setup | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Apache package | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache | ✓ apache |
| nginx package | ✓ nginx | ✓ nginx | n/a<sup>1</sup> | ✓ nginx | n/a<sup>2</sup> | ✓ nginx | ✓ nginx | ✓ nginx |
| nginx in Docker, settings of its website from the host | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container | ✓ nginx_container |
| nginx package, server_tokens build in nginx.conf | ✓ nginx_line | ✓ nginx_line | ✓ nginx_line | ✓ nginx_line | ✓ nginx_line | ✓ nginx_line | ✓ nginx_line | ✓ nginx_line |

1. its nginx.conf has server_tokens build, see nginx-line
2. its nginx.conf has server_tokens off

## Hide the description of an API

`RECON-01/hide-api-description`

Not tried: it is a setting in the code of a program.

## Leave source maps out of a website

`RECON-02/remove-public-source-maps`

Not tried: it is a setting of the program that builds a website.

## Take a key out of a website

`RECON-03/rotate-bundle-key`

Not tried: it is a change in the code of a website.

## Limit the keys in a website

`RECON-04/restrict-public-key`

Not tried: it is a setting at the provider of a key.

## Take internal settings out of a website

`RECON-05/clean-runtime-config`

Not tried: it is a change in the code of a website.

## Keep details out of error pages

`RECON-06/disable-debug-errors`

Not tried: it is a setting in the code of a program.

## Check the addresses that a website names

`RECON-07/review-api-disclosure`

Not tried: it is a change in the code of a website.

## Take privileges from a pod

`K8S-01/pod-least-privilege`

| Setup | Kubernetes 1.35 | Kubernetes 1.37 |
| --- | --- | --- |
| CronJob, privileged: true | ✓ next run | ✓ next run |
| DaemonSet, privileged: true | ✓ rollout | ✓ rollout |
| Deployment, privileged: true | ✓ rollout | ✓ rollout |
| Deployment with a device of the node | no commands<sup>1</sup> | no commands<sup>1</sup> |
| Deployment with the marks of a Helm release | no commands<sup>2</sup> | no commands<sup>2</sup> |
| Deployment that cannot do without it | ✓ rollout<sup>3</sup> | ✓ rollout<sup>3</sup> |
| DaemonSet that cannot do without it | ✓ rollout<sup>3</sup> | ✓ rollout<sup>3</sup> |
| StatefulSet that cannot do without it | ✓ rollout<sup>3</sup> | ✓ rollout<sup>3</sup> |
| Pod of its own | no commands<sup>4</sup> | no commands<sup>4</sup> |
| StatefulSet, privileged: true | ✓ rollout | ✓ rollout |

1. app uses /dev/net/tun of its node. Kubernetes gives a container devices only with full rights, or through a device plugin.
2. In the settings of app, change this: app: securityContext.privileged: false
3. The program needs the right. The commands put it back and fail.
4. app is a pod of its own, and a running pod cannot be changed. Make the change in its file, delete the pod, and apply the file again. Files inside that are in no volume are lost.

## Take the files of its node from a pod

`K8S-02/remove-sensitive-hostpath`

| Setup | Kubernetes 1.35 | Kubernetes 1.37 |
| --- | --- | --- |
| DaemonSet that reads the whole disk | no commands<sup>1</sup> | no commands<sup>1</sup> |
| Deployment that can write to /etc of the node | ✓ rollout | ✓ rollout |
| Deployment with the socket of containerd | no commands<sup>2</sup> | no commands<sup>2</sup> |

1. app gets control of its node through /, also when the mount is read-only. Take the mount out, or mount only the directories that it needs.
2. app gets control of its node through /run/k3s/containerd/containerd.sock, also when the mount is read-only. Take the mount out, or mount only the directories that it needs.

## Take the processes of its node from a pod

`K8S-03/disable-host-namespace`

| Setup | Kubernetes 1.35 | Kubernetes 1.37 |
| --- | --- | --- |
| Deployment, hostPID: true | ✓ rollout | ✓ rollout |

## Take capabilities from a pod

`K8S-04/drop-dangerous-capabilities`

| Setup | Kubernetes 1.35 | Kubernetes 1.37 |
| --- | --- | --- |
| Deployment with NET_ADMIN and SYS_ADMIN | ✓ rollout | ✓ rollout |

## Take the rights of an administrator from an account in a cluster

`K8S-05/restrict-cluster-admin-binding`

| Setup | Kubernetes 1.35 | Kubernetes 1.37 |
| --- | --- | --- |
| Account of a program manages the cluster | ✓ account | ✓ account |
| Everybody who signs in manages the cluster | ✓ everyone | ✓ everyone |
| The account that KYUU reads with manages the cluster | ✓ kyuu | ✓ kyuu |

## Close a service of a cluster to the internet

`K8S-06/isolate-management-service`

| Setup | Kubernetes 1.35 | Kubernetes 1.37 |
| --- | --- | --- |
| Redis, externalIPs with a public address | ✓ ClusterIP | ✓ ClusterIP |
| Redis, type: LoadBalancer | ✓ LoadBalancer | ✓ LoadBalancer |
| Redis, type: NodePort | ✓ NodePort | ✓ NodePort |

## Close a port in the firewall of a cloud

`CLOUD-03/restrict-security-group-ingress`

| Setup | AWS (stand-in) | Google Cloud (stand-in) | Hetzner Cloud (stand-in) | DigitalOcean (stand-in) | Vultr (stand-in) |
| --- | --- | --- | --- | --- | --- |
| Database that everybody can reach | ✓ aws | ✓ gcp | ✓ hetzner | ✓ digitalocean | ✓ vultr |
| One rule for a database and a website | – | ✓ gcp | – | – | – |
| SSH that everybody can reach, and no other way in | – | – | no commands<sup>1</sup> | – | – |

1. Port 22 stays open, as it is for logging in over SSH. Connect the server to Tailscale or WireGuard, log in over it, then run kyuu audit again. Or let only your own address in, on the page Firewalls → login of the console.

## Switch off an old key of a cloud account

`CLOUD-01/rotate-iam-access-key`

| Setup | AWS (stand-in) | Google Cloud (stand-in) |
| --- | --- | --- |
| Old key that nothing uses | ✓ aws | no commands<sup>1</sup> |

1. See on the page IAM & Admin → Service Accounts → deploy@shop.iam.gserviceaccount.com → Metrics whether something still uses this key. If not, switch it off: gcloud iam service-accounts keys disable "$(gcloud iam service-accounts keys list --iam-account=deploy@shop.iam.gserviceaccount.com --project=shop --managed-by=user --filter='name~4567$' --format='value(name.basename())')" --iam-account=deploy@shop.iam.gserviceaccount.com --project=shop

## Take the cloud account from somebody who has left

`IDP-02/revoke-offboarded-credentials`

| Setup | AWS (stand-in) |
| --- | --- |
| Key of somebody who has left | ✓ aws |
| Password of somebody who has left | ✓ aws login |

## Ask an organization for a second factor

`ORG-01/enforce-org-2fa`

| Setup | GitLab (stand-in) |
| --- | --- |
| Owner without a second factor | ✓ gitlab |

## Take the right to write from a deploy key

`ORG-03/replace-rw-deploy-key`

| Setup | GitHub (stand-in) | GitLab (stand-in) |
| --- | --- | --- |
| Deploy key that can change the code | ✓ github | ✓ gitlab |

## Not tried

| Fixes | Why |
| --- | --- |
| `CLOUD-05/enforce-cloud-console-mfa`, `ORG-02/review-outside-collaborator`, `IDP-01/enforce-privileged-mfa`, `IDP-03/contain-password-spray`, `IDP-04/reset-account-after-spray`, `IDP-05/reset-service-principal`, `IDP-06/remove-added-credential` | The plans hold no commands. They name the page of the provider and what to do there. |
| `WIN-02/enable-firewall-profile`, `WIN-05/require-rdp-nla`, `WIN-06/disable-smb1`, `WIN-07/enable-defender-realtime`, `WIN-08/restrict-autostart-acl` | The lab has no Windows. `internal/fixlab/windows.ps1` holds the checks, and the workflow `Fix lab for Windows` has not run yet. |
| `AD/disable-stale-privileged`, `AD/renew-old-password`, `AD/password-required`, `AD/kerberoast-hardening`, `AD/require-preauth`, `AD/remove-unconstrained-delegation`, `AD/rotate-krbtgt`, `AD/machine-account-quota`, `AD/deploy-laps`, `AD/clear-admincount`, `AD/password-policy`, `AD/disable-reversible-encryption`, `AD/disable-des`, `AD/protected-users`, `AD/privileged-group-review` | The lab has no domain. The commands follow the reference of Microsoft. |
