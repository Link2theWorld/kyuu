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
