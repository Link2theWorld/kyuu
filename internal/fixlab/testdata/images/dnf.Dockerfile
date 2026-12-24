# Red Hat family target for the fix lab: real systemd, sshd, firewalld, databases, nginx, Podman and Docker.
# Every service is installed but disabled. A case enables what it needs.
ARG BASE=rockylinux/rockylinux:9
FROM ${BASE}
RUN dnf -y -q install --setopt=install_weak_deps=False \
      systemd openssh-server openssh-clients sudo firewalld iproute nftables procps-ng passwd shadow-utils util-linux \
      hostname openssl python3 cronie dnf-plugins-core policycoreutils findutils wireguard-tools
RUN dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo \
 && dnf -y -q install --setopt=install_weak_deps=False docker-ce docker-ce-cli containerd.io docker-compose-plugin
# Red Hat 10 ships Valkey in place of Redis.
RUN (dnf -y -q install --setopt=install_weak_deps=False redis || dnf -y -q install --setopt=install_weak_deps=False valkey) \
 && dnf -y -q install --setopt=install_weak_deps=False memcached postgresql-server mariadb-server nginx podman
# systemctl stops at the first unit it does not know, so the units go one by one.
RUN for u in docker.service docker.socket containerd.service redis.service valkey.service memcached.service postgresql.service mariadb.service nginx.service \
      firewalld.service nftables.service podman.socket; do systemctl disable "$u" 2>/dev/null || true; done; \
    for u in getty.target console-getty.service systemd-logind.service systemd-udevd.service systemd-resolved.service dnf-makecache.timer; do \
      systemctl mask "$u" 2>/dev/null || true; done; \
    : > /etc/machine-id; ssh-keygen -A; test -x /sbin/init && test -x /usr/bin/docker && test -x /usr/sbin/sshd
# The lab has no way out: packages that a fix installs come from the image.
RUN dnf -y -q install createrepo_c && mkdir /opt/repo && dnf -q download --destdir=/opt/repo sudo nftables && createrepo_c -q /opt/repo \
 && dnf -y -q remove createrepo_c && rm -f /etc/yum.repos.d/* \
 && printf '[lab]\nname=Fix lab\nbaseurl=file:///opt/repo\ngpgcheck=0\n' > /etc/yum.repos.d/lab.repo && dnf -y -q reinstall sudo nftables && dnf clean -q all
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
