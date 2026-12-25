# Red Hat family target for the fix lab: real systemd, sshd, firewalld, databases, nginx, Podman and Docker.
# Every service is installed but disabled. A case enables what it needs.
ARG BASE=rockylinux/rockylinux:9
FROM ${BASE}
RUN dnf -y -q install --setopt=install_weak_deps=False \
      systemd openssh-server openssh-clients sudo firewalld iproute nftables procps-ng passwd shadow-utils util-linux \
      hostname openssl python3 cronie dnf-plugins-core policycoreutils findutils
# Red Hat 8 has the tools of WireGuard in EPEL only.
RUN dnf -y -q install wireguard-tools || (dnf -y -q install epel-release && dnf -y -q install wireguard-tools)
# Docker and Podman do not fit on one Red Hat 8. A setup with Podman installs it there in place of Docker.
RUN mkdir /opt/repo && . /etc/os-release \
 && if [ "${VERSION_ID%%.*}" = 8 ]; then dnf -q download --resolve --destdir=/opt/repo podman; \
    else dnf -y -q install --setopt=install_weak_deps=False podman; fi
RUN dnf config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo \
 && dnf -y -q install --setopt=install_weak_deps=False docker-ce docker-ce-cli containerd.io docker-compose-plugin
RUN dnf -y -q install --setopt=install_weak_deps=False git httpd php-fpm
# Red Hat 10 ships Valkey in place of Redis.
RUN (dnf -y -q install --setopt=install_weak_deps=False redis || dnf -y -q install --setopt=install_weak_deps=False valkey) \
 && dnf -y -q install --setopt=install_weak_deps=False memcached postgresql-server mariadb-server nginx
# systemctl stops at the first unit it does not know, so the units go one by one.
RUN for u in docker.service docker.socket containerd.service redis.service valkey.service memcached.service postgresql.service mariadb.service nginx.service \
      firewalld.service nftables.service podman.socket; do systemctl disable "$u" 2>/dev/null || true; done; \
    for u in getty.target console-getty.service systemd-logind.service systemd-udevd.service systemd-resolved.service dnf-makecache.timer; do \
      systemctl mask "$u" 2>/dev/null || true; done; \
    : > /etc/machine-id; ssh-keygen -A; test -x /sbin/init && test -x /usr/bin/docker && test -x /usr/sbin/sshd
# Real servers have the tools of ext4, their container image does not. Docker does not start without iptables, which
# its package only recommends on Red Hat 10.
RUN dnf -y -q install e2fsprogs iptables
# Containers have no kernel. These are empty packages with the names of real ones: an old one in /opt/old, and the fixed
# one in /opt/updates.
RUN . /etc/os-release && dnf -y -q install rpm-build && mkdir -p /opt/updates /opt/old/kernel \
 && { printf '%s\n' 'Name: kernel' 'Version: %{ver}' 'Release: %{rel}' 'Summary: Stand-in without files' 'License: GPLv2' \
        'Requires: kernel-core = %{version}-%{release}' 'Requires: kernel-modules = %{version}-%{release}' '%description' 'Stand-in without files.' '%files'; \
      for p in core modules; do printf "%%package $p\nSummary: Stand-in without files\nProvides: installonlypkg(kernel)\n%%description $p\nStand-in without files.\n%%files $p\n"; done; } > /tmp/kernel.spec \
 && kernel() { rpmbuild -bb --quiet --define "ver $2" --define "rel $3" --define "_rpmdir $1" --define '_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm' /tmp/kernel.spec; } \
 && case "$VERSION_ID" in \
      8.*) kernel /opt/old/kernel 4.18.0 513.5.1.el8_9 && kernel /opt/updates 4.18.0 553.201.1.el8_10 ;; \
      9.*) kernel /opt/old/kernel 5.14.0 611.5.1.el9_7 && kernel /opt/updates 5.14.0 741.38.1.el9_9 ;; \
      10.*) kernel /opt/old/kernel 6.12.0 124.8.1.el10_1 && kernel /opt/updates 6.12.0 264.29.1.el10_3 ;; \
      *) exit 1 ;; \
    esac && rm /tmp/kernel.spec && dnf -y -q remove rpm-build
# The container image of a release can be older than its updates.
RUN dnf -y -q upgrade
# The same for real programs, as in the last minor release and with every update. The nginx of Red Hat 8 itself gets no
# updates, so there it is the module stream 1.24. The sources of a PC also have packages for 32 bits.
RUN . /etc/os-release && echo 'excludepkgs=*.i686' >> /etc/dnf/dnf.conf && built() { rpm -qa --qf '%{SOURCERPM} %{NAME}\n' | awk -v s="$1" 'sub(/-[^-]*-[^-]* /, " ") && $1 == s { print $2 }'; } \
 && nginx="$(built nginx)" && dnf -y -q install createrepo_c \
 && case "$VERSION_ID" in 8.*) v=8.9 ;; 9.*) v=9.8 ;; *) v=10.2 ;; esac \
 && for r in BaseOS AppStream; do printf '[old-%s]\nname=%s %s\nbaseurl=https://dl.rockylinux.org/vault/rocky/%s/%s/$basearch/os/\ngpgcheck=0\nenabled=0\n' $r $r $v $v $r; done \
      > /etc/yum.repos.d/old.repo \
 && old() { dnf -q --disablerepo='*' --enablerepo='old-*' download --destdir="$@"; } \
 && for s in glibc openssh openssl; do dnf -q download --destdir=/opt/updates $(built $s) && old /opt/old/$s $(built $s); done \
 && if [ $v != 10.2 ]; then dnf -q download --destdir=/opt/updates pam_ssh_agent_auth && old /opt/old/openssh pam_ssh_agent_auth; fi \
 && if [ $v = 8.9 ]; then \
      dnf -y -q module reset nginx && dnf -y -q module enable nginx:1.24 && dnf -q download --destdir=/opt/updates $nginx \
      && dnf -q download --destdir=/opt/old/nginx rocky-logos-httpd $(for p in $nginx; do echo "$p-1:1.24.0-1.*"; done) \
      && xzcat /var/cache/dnf/appstream-*/repodata/*-modules.yaml.xz | awk -v RS='(^|\n)---\n' '/\n  name: nginx\n  stream: "1.24"\n/ { print "---\n" $0 }' > /tmp/modules.yaml \
      && dnf -y -q module reset nginx; \
    else dnf -q download --destdir=/opt/updates $nginx && old /opt/old/nginx $nginx; fi \
 && createrepo_c -q /opt/updates && if [ -e /tmp/modules.yaml ]; then modifyrepo_c --mdtype=modules /tmp/modules.yaml /opt/updates/repodata > /dev/null && rm /tmp/modules.yaml; fi \
 && dnf -y -q remove createrepo_c && rm /etc/yum.repos.d/old.repo
# OpenSSL and OpenSSH of an early minor release: the sshd of Red Hat 9 starts with one version of OpenSSL only until 9.4,
# and Rocky Linux 8 had another vendor name. The later Python, rpm and systemd of 9 do not run with that OpenSSL.
RUN . /etc/os-release && early="openssl openssl-libs openssh openssh-clients openssh-server" \
 && case "$VERSION_ID" in \
      8.*) v=8.5 ;; \
      9.*) v=9.3 && early="$early ima-evm-utils $(rpm -qa --qf '%{NAME} %{SOURCERPM}\n' | awk '$2 ~ /^(python3\.9|rpm|systemd)-[0-9]/ { print $1 }')" ;; \
      *) exit 0 ;; \
    esac \
 && for r in BaseOS AppStream; do printf '[early-%s]\nname=%s %s\nbaseurl=https://dl.rockylinux.org/vault/rocky/%s/%s/$basearch/os/\ngpgcheck=0\n' $r $r $v $v $r; done \
      > /etc/yum.repos.d/early.repo \
 && dnf -q --disablerepo='*' --enablerepo='early-*' download --destdir=/opt/old/early $early && rm /etc/yum.repos.d/early.repo
# The lab has no way out: packages that a fix installs come from the image.
RUN dnf -y -q install createrepo_c && dnf -q download --destdir=/opt/repo sudo nftables && createrepo_c -q /opt/repo \
 && dnf -y -q remove createrepo_c && rm -f /etc/yum.repos.d/* && sed -i '/^excludepkgs=/d' /etc/dnf/dnf.conf \
 && printf '[lab]\nname=Fix lab\nbaseurl=file:///opt/repo\ngpgcheck=0\nmodule_hotfixes=1\n' > /etc/yum.repos.d/lab.repo && dnf -y -q reinstall sudo nftables && dnf clean -q all
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
