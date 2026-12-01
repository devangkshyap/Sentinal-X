FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/home/terminal \
    TERM=xterm-256color

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        coreutils \
        curl \
        dnsutils \
        ffuf \
        git \
        gobuster \
        hydra \
        iptables \
        iproute2 \
        iputils-ping \
        john \
        jq \
        libcap2-bin \
        netcat-openbsd \
        nikto \
        nmap \
        python3 \
        python3-pip \
        python3-venv \
        sqlmap \
        traceroute \
        util-linux \
        wget \
        whois \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && setcap -r /usr/lib/nmap/nmap \
    && groupadd --gid 10001 terminal \
    && useradd --uid 10001 --gid terminal --create-home --shell /bin/bash terminal \
    && mkdir -p /workspace \
    && chown 10001:10001 /workspace /home/terminal

ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV PIP_CACHE_DIR=/tmp/pip-cache \
    XDG_CACHE_HOME=/tmp/.cache

USER 10001:10001
WORKDIR /workspace
CMD ["sleep", "infinity"]
