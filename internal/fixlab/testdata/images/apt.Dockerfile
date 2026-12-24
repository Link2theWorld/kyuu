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
      curl ca-certificates openssl gnupg python3 cron
RUN . /etc/os-release \
 && install -m 0755 -d /etc/apt/keyrings \
 && curl -fsSL "https://download.docker.com/linux/${ID}/gpg" -o /etc/apt/keyrings/docker.asc \
 && echo "deb [signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" > /etc/apt/sources.list.d/docker.list \
 && apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends docker-ce docker-ce-cli containerd.io docker-compose-plugin
RUN apt-get install -y -qq --no-install-recommends redis-server postgresql mariadb-server nginx-light \
 && rm -f /usr/sbin/policy-rc.d
RUN systemctl disable docker.service docker.socket containerd.service redis-server.service postgresql.service mariadb.service nginx.service ufw.service nftables.service 2>/dev/null; \
    systemctl mask getty.target console-getty.service systemd-logind.service systemd-udevd.service systemd-resolved.service \
      apt-daily.timer apt-daily-upgrade.timer motd-news.timer e2scrub_all.timer fstrim.timer dpkg-db-backup.timer man-db.timer 2>/dev/null; \
    : > /etc/machine-id; mkdir -p /run/sshd; ssh-keygen -A; test -x /sbin/init && test -x /usr/bin/docker && test -x /usr/sbin/sshd
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
