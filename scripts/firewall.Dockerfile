ARG BASE_IMAGE=debian:bookworm-slim
FROM ${BASE_IMAGE}
COPY host-ca.pem /tmp/opsview-host-ca.pem
# Bootstrap the distribution trust store using its original signed APT
# repositories, then require HTTPS. Keep package signature verification enabled.
RUN set -eu; \
    install_packages() { \
      for delay in 0 5 15; do \
        sleep "$delay"; \
        rm -rf /var/lib/apt/lists/*; \
        if apt-get -o Acquire::Retries=3 -o Acquire::http::No-Cache=true \
              -o Acquire::https::No-Cache=true -o APT::Update::Error-Mode=any update -qq && \
           DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=3 install -y -qq --no-install-recommends "$@"; then \
          return 0; \
        fi; \
      done; \
      return 1; \
    }; \
    install_packages ca-certificates; \
    mkdir -p /usr/local/share/ca-certificates && \
    cp /tmp/opsview-host-ca.pem /usr/local/share/ca-certificates/opsview-test-host.crt && \
    update-ca-certificates && \
    find /etc/apt -type f \( -name '*.list' -o -name '*.sources' \) -exec sed -i 's@http://@https://@g' {} + && \
    install_packages \
      ca-certificates ufw firewalld ipset dbus iproute2 fail2ban python3-systemd openssh-server iputils-ping && \
    mkdir -p /run/sshd && \
    rm -rf /var/lib/apt/lists/*
COPY firewall.test /tmp/firewall.test
COPY firewall-peer.py /tmp/firewall-peer.py
CMD ["sleep", "infinity"]
