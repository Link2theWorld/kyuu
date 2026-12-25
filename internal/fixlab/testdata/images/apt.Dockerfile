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
# The lab has no way out: packages that a fix installs come from the image.
RUN mkdir /opt/repo && cd /opt/repo && apt-get download -qq nftables $(dpkg -l 'sudo*' | awk '$1 == "ii" { print $2 }') \
 && for f in *.deb; do dpkg-deb -f "$f"; \
      printf 'Filename: ./%s\nSize: %s\nSHA256: %s\n\n' "$f" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"; done > Packages \
 && rm -rf /etc/apt/sources.list /etc/apt/sources.list.d/* /var/lib/apt/lists/* \
 && echo 'deb [trusted=yes] file:/opt/repo ./' > /etc/apt/sources.list && apt-get update -qq && apt-get install -qq --reinstall sudo nftables
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
