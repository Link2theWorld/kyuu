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
