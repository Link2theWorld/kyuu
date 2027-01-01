# Ubuntu and Debian target for the fix lab: real systemd, sshd, ufw, databases, nginx and Docker.
# Every service is installed but disabled. A case enables what it needs.
ARG BASE=ubuntu:24.04
FROM ${BASE}
ENV DEBIAN_FRONTEND=noninteractive
# Keep package scripts from starting services while the image is built.
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod 0755 /usr/sbin/policy-rc.d \
 && apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      systemd systemd-sysv dbus openssh-server sudo ufw iproute2 iptables nftables procps passwd \
      curl ca-certificates openssl gnupg python3 cron wireguard-tools
RUN . /etc/os-release \
 && install -m 0755 -d /etc/apt/keyrings \
 && curl -fsSL "https://download.docker.com/linux/${ID}/gpg" -o /etc/apt/keyrings/docker.asc \
 && echo "deb [signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" > /etc/apt/sources.list.d/docker.list \
 && apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends docker-ce docker-ce-cli containerd.io docker-compose-plugin
RUN apt-get install -y -qq --no-install-recommends git apache2 php-fpm \
 && for u in apache2.service $(cd /usr/lib/systemd/system && ls php*-fpm.service); do systemctl disable "$u"; done
# MariaDB brings gawk. A server without it has mawk.
RUN apt-get install -y -qq --no-install-recommends redis-server memcached postgresql mariadb-server nginx-light \
 && update-alternatives --set awk /usr/bin/mawk && rm -f /usr/sbin/policy-rc.d
# systemctl stops at the first unit it does not know, so the units go one by one.
RUN for u in docker.service docker.socket containerd.service redis-server.service memcached.service postgresql.service mariadb.service nginx.service nftables.service; do \
      systemctl disable "$u" 2>/dev/null || true; done; \
    for u in getty.target console-getty.service systemd-logind.service systemd-udevd.service systemd-resolved.service \
      apt-daily.timer apt-daily-upgrade.timer motd-news.timer e2scrub_all.timer fstrim.timer dpkg-db-backup.timer man-db.timer; do \
      systemctl mask "$u" 2>/dev/null || true; done; \
    : > /etc/machine-id; mkdir -p /run/sshd; ssh-keygen -A; test -x /sbin/init && test -x /usr/bin/docker && test -x /usr/sbin/sshd
# Real servers have these, their container images do not: the tools of ext4, and sudo-rs, the sudo of Ubuntu 26.04.
RUN apt-get install -y -qq --no-install-recommends e2fsprogs $(apt-cache depends ubuntu-minimal 2>/dev/null | awk '$2 == "sudo-rs" { print $2 }')
# Containers have no kernel. These are empty packages with the names of real ones: an old one in /opt/old, and the fixed
# one in /opt/updates.
RUN . /etc/os-release && arch=$(dpkg --print-architecture) && mkdir -p /opt/updates /opt/old/kernel /tmp/kernel/DEBIAN \
 && empty() { printf 'Package: %s\nVersion: %s\nSource: %s\nDepends: %s\nArchitecture: %s\nMaintainer: Fix lab <lab@example.com>\nDescription: Stand-in without files\n' \
      "$2" "$3" "$4" "$5" "$arch" | sed '/^Depends: $/d' > /tmp/kernel/DEBIAN/control && dpkg-deb -b /tmp/kernel "$1" > /dev/null; } \
 && debian() { empty "$1" "linux-image-$2-$arch" "$3" "linux-signed-$arch" "" && empty "$1" "linux-image-$arch" "$3" "linux-signed-$arch" "linux-image-$2-$arch (= $3)"; } \
 && ubuntu() { empty "$1" "linux-image-$2-generic" "$3" linux-signed "" && empty "$1" linux-image-generic "$4" linux-meta "linux-image-$2-generic"; } \
 && case "$ID $VERSION_ID" in \
      "debian 12") debian /opt/old/kernel 6.1.0-9 6.1.27-1 && debian /opt/updates 6.1.0-59 6.1.195-1 ;; \
      "debian 13") debian /opt/old/kernel 6.12.38+deb13 6.12.38-1 && debian /opt/updates 6.12.122+deb13 6.12.122-1 ;; \
      "ubuntu 22.04") ubuntu /opt/old/kernel 5.15.0-25 5.15.0-25.25 5.15.0.25.27 && ubuntu /opt/updates 5.15.0-217 5.15.0-217.227 5.15.0.217.182 ;; \
      "ubuntu 24.04") ubuntu /opt/old/kernel 6.8.0-31 6.8.0-31.31 6.8.0-31.31 && ubuntu /opt/updates 6.8.0-163 6.8.0-163.163 6.8.0-163.163 ;; \
      "ubuntu 26.04") ubuntu /opt/old/kernel 7.0.0-14 7.0.0-14.14 7.0.0-14.14 && ubuntu /opt/updates 7.0.0-56 7.0.0-56.56 7.0.0-56.56 ;; \
      *) exit 1 ;; \
    esac && rm -r /tmp/kernel
# The container image of a release can be older than its updates.
RUN apt-get upgrade -y -qq
# The same for real programs, the way the release came out with them and with every update. This nginx comes with another
# nginx.conf, so dpkg asks what to do with a changed one.
RUN printf '%s\n' '#!/bin/sh -e' '# Makes a package source of the packages in a directory.' 'cd "$1"' \
      'for f in *%3a*; do [ ! -e "$f" ] || mv "$f" "$(echo "$f" | sed "s/_[0-9]*%3a/_/")"; done' \
      'for f in *.deb; do' '  dpkg-deb -f "$f"' \
      '  printf "Filename: ./%s\nSize: %s\nSHA256: %s\n\n" "$f" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d" " -f1)"' \
      'done > Packages' > /usr/local/sbin/package-source && chmod 0755 /usr/local/sbin/package-source \
 && . /etc/os-release && built() { dpkg-query -W -f '${source:Package} ${Package}\n' | awk -v s="$1" '$1 == s { print $2 }'; } \
 && programs="glibc nginx openssh openssl" && cd /opt/updates && for s in $programs; do apt-get download -qq $(built $s); done \
 && docker="apt-get install -y -qq --no-install-recommends --download-only docker.io docker-ce- docker-ce-cli- containerd.io- -o Dir::Cache::archives=" \
 && mkdir -p /opt/updates/partial /opt/old/docker/partial && ${docker}/opt/updates \
 && dpkg-deb -R nginx-common_*.deb /tmp/common && rm nginx-common_*.deb && echo '# Another default.' >> /tmp/common/etc/nginx/nginx.conf \
 && dpkg-deb -b /tmp/common . > /dev/null && rm -r /tmp/common && package-source /opt/updates \
 && case "$ID $VERSION_ID" in \
      "debian 12") release="[check-valid-until=no] http://snapshot.debian.org/archive/debian/20230701T000000Z $VERSION_CODENAME main" ;; \
      "debian 13") release="[check-valid-until=no] http://snapshot.debian.org/archive/debian/20250901T000000Z $VERSION_CODENAME main" ;; \
      *) release="$(cat /etc/apt/sources.list /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null | awk '/^(deb|URIs:) / { print $2; exit }') $VERSION_CODENAME main universe" ;; \
    esac && echo "deb $release" > /tmp/old.list && mkdir -p /tmp/lists/partial \
 && old() { "$@" -o Dir::Etc::SourceList=/tmp/old.list -o Dir::Etc::SourceParts=/dev/null -o Dir::State::Lists=/tmp/lists; } && old apt-get update -qq \
 && for s in $programs; do mkdir /opt/old/$s && cd /opt/old/$s && for p in $(built $s); do \
      old apt-get download -qq "$p=$(old apt-cache madison "$p" | awk 'END { print $3 }')"; done; done \
 && old ${docker}/opt/old/docker \
 && rm -r /tmp/old.list /tmp/lists \
 && mkdir -p /opt/needrestart/partial && apt-get install -y -qq --no-install-recommends --download-only -o Dir::Cache::archives=/opt/needrestart needrestart
# What Python needs for a virtual environment is a package of its own here.
RUN apt-get install -y -qq --no-install-recommends python3-venv
# Debian 13 has the docker command in a package of its own.
RUN . /etc/os-release && if [ "$ID $VERSION_ID" = "debian 13" ]; then \
      cd /opt/updates && apt-get download -qq docker-cli && package-source . \
      && cd /opt/old/docker && curl -fsSLO "http://snapshot.debian.org/archive/debian/20250901T000000Z/pool/main/d/docker.io/docker-cli_26.1.5+dfsg1-9+b9_$(dpkg --print-architecture).deb"; fi
# The lab has no way out: packages that a fix installs come from the image.
RUN mkdir /opt/repo && cd /opt/repo && apt-get download -qq nftables $(dpkg -l 'sudo*' | awk '$1 == "ii" { print $2 }') \
 && for f in *.deb; do dpkg-deb -f "$f"; \
      printf 'Filename: ./%s\nSize: %s\nSHA256: %s\n\n' "$f" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"; done > Packages \
 && rm -rf /etc/apt/sources.list /etc/apt/sources.list.d/* /var/lib/apt/lists/* \
 && echo 'deb [trusted=yes] file:/opt/repo ./' > /etc/apt/sources.list && apt-get update -qq && apt-get install -qq --reinstall sudo nftables
# What some servers had before KYUU. A case installs it.
RUN . /etc/os-release && case "$ID" in \
      debian) at=http://deb.debian.org/debian parts=main ;; \
      *) at=$([ "$(dpkg --print-architecture)" = amd64 ] && echo http://archive.ubuntu.com/ubuntu || echo http://ports.ubuntu.com/ubuntu-ports) parts="main universe" ;; \
    esac && for suite in "$VERSION_CODENAME" "$VERSION_CODENAME-updates"; do echo "deb $at $suite $parts"; done > /tmp/more.list && mkdir -p /tmp/lists/partial /opt/fail2ban/partial \
 && more() { apt-get -qq -o Acquire::Retries=5 -o Dir::Etc::SourceList=/tmp/more.list -o Dir::Etc::SourceParts=/dev/null -o Dir::State::Lists=/tmp/lists "$@"; } \
 && more update && more install -y --no-install-recommends --download-only -o Dir::Cache::archives=/opt/fail2ban fail2ban python3-systemd \
 && rm -r /tmp/more.list /tmp/lists && ls /opt/fail2ban/fail2ban_*.deb
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
