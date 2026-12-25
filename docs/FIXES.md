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

## Log in with keys only

`ZT-02/ssh-keys-only`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |

## Settings of AI services

`ZT-02/ai-service-settings`

Not tried: the lab does not cover it yet.

## Take privileges from a container

`ZT-06/container-least-privilege`

Not tried: the lab does not cover it yet.

## Remove an unknown SSH key

`ID-01/remove-orphan-ssh-key`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| the only key that lets an administrator in | – | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | – | – | ✓ authorized_keys | – |
| a stranger's key in a file that chattr locks, and an administrator without a key | – | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | – | – | ✓ authorized_keys | – |
| a stranger's key, with options, next to that of the administrator | – | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | – | – | ✓ authorized_keys | – |
| a stranger's key for root, on a server without sudo | – | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | – | – | ✓ authorized_keys | – |
| the only key of a second administrator, in /etc/ssh/authorized_keys | – | ✓ authorized_keys | ✓ authorized_keys | ✓ authorized_keys | – | – | ✓ authorized_keys | – |

## Ask for a password at sudo

`ID-02/revoke-nopasswd-sudo`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| the user of a cloud image, without a password | – | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | – | – | ✓ sudoers.d | – |
| a rule at the end of /etc/sudoers | – | ✓ sudoers | ✓ sudoers | ✓ sudoers | – | – | ✓ sudoers | – |
| a rule for the group of the administrators | – | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | – | – | ✓ sudoers.d | – |
| /etc/sudoers.d/ops with rules for two accounts | – | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | – | – | ✓ sudoers.d | – |
| the account of a web application, without a password | – | ✓ sudoers.d | ✓ sudoers.d | ✓ sudoers.d | – | – | ✓ sudoers.d | – |

## Lock an account nobody uses

`ID-03/disable-legacy-account`

| Server | Ubuntu 22.04 | Ubuntu 24.04 | Ubuntu 26.04 | Debian 12 | Debian 13 | Rocky Linux 8 | Rocky Linux 9 | Rocky Linux 10 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| a test account with every right, next to the administrator | – | ✓ usermod | ✓ usermod | ✓ usermod | – | – | ✓ usermod | – |
| an account with a key, not used for 100 days | – | ✓ usermod | n/a<sup>1</sup> | ✓ usermod | – | – | ✓ usermod | – |
| a test account, and no administrator whose key is known | – | ✓ usermod | ✓ usermod | ✓ usermod | – | – | ✓ usermod | – |
| a test account that runs a program | – | ✓ usermod | ✓ usermod | ✓ usermod | – | – | ✓ usermod | – |
| a test account with a password | – | ✓ usermod | ✓ usermod | ✓ usermod | – | – | ✓ usermod | – |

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
