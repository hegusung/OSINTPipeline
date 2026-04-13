FROM python:3.11-slim

# ── System deps ───────────────────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    wget \
    ca-certificates \
    unzip \
    nmap \
    whois \
    python3-pip \
    python3-venv \
    git \
    gcc \
    make \
    libc6-dev \
    build-essential \
    libssl-dev \
    zlib1g-dev \
    libbz2-dev \
    libreadline-dev \
    libsqlite3-dev \
    libncursesw5-dev \
    xz-utils \
    tk-dev \
    libxml2-dev \
    libxmlsec1-dev \
    libffi-dev \
    liblzma-dev \
    && git clone --depth 1 https://github.com/pyenv/pyenv.git /opt/pyenv \
    && export PYENV_ROOT=/opt/pyenv \
    && export PATH="$PYENV_ROOT/bin:$PATH" \
    && eval "$(pyenv init -)" \
    && pyenv install 3.12.10 \
    && PY312_BIN="$PYENV_ROOT/versions/3.12.10/bin" \
    && "$PY312_BIN/python3.12" -m venv /opt/theharvester-venv \
    && /opt/theharvester-venv/bin/pip install --upgrade pip setuptools wheel \
    && /opt/theharvester-venv/bin/pip install git+https://github.com/laramies/theHarvester.git \
    && ln -sf /opt/theharvester-venv/bin/theHarvester /usr/local/bin/theHarvester \
    && rm -rf /var/lib/apt/lists/* /tmp/*

# ── Docker CLI + buildx (for Lambda auto-deploy via mounted socket) ───────────
RUN set -eux; \
    ARCH=$(dpkg --print-architecture); \
    case "$ARCH" in \
      amd64) DOCKER_ARCH="x86_64" ; BUILDX_ARCH="linux-amd64" ;; \
      arm64) DOCKER_ARCH="aarch64"; BUILDX_ARCH="linux-arm64" ;; \
      *)     DOCKER_ARCH="x86_64" ; BUILDX_ARCH="linux-amd64" ;; \
    esac; \
    DOCKER_VER=$(curl -fsSL https://download.docker.com/linux/static/stable/${DOCKER_ARCH}/ 2>/dev/null \
      | grep -oP 'docker-\K[0-9]+\.[0-9]+\.[0-9]+' | sort -V | tail -1 || echo "27.3.1"); \
    curl -fsSL "https://download.docker.com/linux/static/stable/${DOCKER_ARCH}/docker-${DOCKER_VER}.tgz" \
      | tar -xz --strip-components=1 -C /usr/local/bin docker/docker; \
    chmod +x /usr/local/bin/docker; \
    BUILDX_VER=$(curl -s https://api.github.com/repos/docker/buildx/releases/latest \
      | grep '"tag_name"' | head -1 | cut -d'"' -f4 || echo "v0.19.3"); \
    mkdir -p /usr/lib/docker/cli-plugins; \
    curl -fsSL "https://github.com/docker/buildx/releases/download/${BUILDX_VER}/buildx-${BUILDX_VER}.${BUILDX_ARCH}" \
      -o /usr/lib/docker/cli-plugins/docker-buildx; \
    chmod +x /usr/lib/docker/cli-plugins/docker-buildx

# ── AWS CLI v2 ────────────────────────────────────────────────────────────────
RUN set -eux; \
    ARCH=$(dpkg --print-architecture); \
    case "$ARCH" in \
      amd64) AWS_ARCH="x86_64" ;; \
      arm64) AWS_ARCH="aarch64" ;; \
      *)     AWS_ARCH="x86_64" ;; \
    esac; \
    curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-${AWS_ARCH}.zip" -o /tmp/awscliv2.zip; \
    unzip -q /tmp/awscliv2.zip -d /tmp; \
    /tmp/aws/install; \
    rm -rf /tmp/awscliv2.zip /tmp/aws

# ── Install ProjectDiscovery tools ───────────────────────────────────────────
# We detect the host architecture and grab the correct release binaries

ARG TARGETARCH
RUN set -eux; \
    ARCH=$(dpkg --print-architecture); \
    case "$ARCH" in \
      amd64)  PD_ARCH="amd64" ;; \
      arm64)  PD_ARCH="arm64" ;; \
      armhf)  PD_ARCH="armv6" ;; \
      *)      PD_ARCH="amd64" ;; \
    esac; \
    \
    # ── subfinder ─────────────────────────────────────────────────────────── \
    SF_VER=$(curl -s https://api.github.com/repos/projectdiscovery/subfinder/releases/latest \
             | grep '"tag_name"' | head -1 | cut -d'"' -f4); \
    echo "Installing subfinder ${SF_VER}"; \
    wget -qO /tmp/subfinder.zip \
      "https://github.com/projectdiscovery/subfinder/releases/download/${SF_VER}/subfinder_${SF_VER#v}_linux_${PD_ARCH}.zip"; \
    unzip -o /tmp/subfinder.zip subfinder -d /usr/local/bin/; \
    chmod +x /usr/local/bin/subfinder; \
    rm /tmp/subfinder.zip; \
    \
    # ── httpx ─────────────────────────────────────────────────────────────── \
    HTTPX_VER=$(curl -s https://api.github.com/repos/projectdiscovery/httpx/releases/latest \
                | grep '"tag_name"' | head -1 | cut -d'"' -f4); \
    echo "Installing httpx ${HTTPX_VER}"; \
    wget -qO /tmp/httpx.zip \
      "https://github.com/projectdiscovery/httpx/releases/download/${HTTPX_VER}/httpx_${HTTPX_VER#v}_linux_${PD_ARCH}.zip"; \
    unzip -o /tmp/httpx.zip httpx -d /usr/local/bin/; \
    mv /usr/local/bin/httpx /usr/local/bin/pd-httpx; \
    chmod +x /usr/local/bin/pd-httpx; \
    rm /tmp/httpx.zip; \
    \
    # ── nuclei ────────────────────────────────────────────────────────────── \
    NUCLEI_VER=$(curl -s https://api.github.com/repos/projectdiscovery/nuclei/releases/latest \
                 | grep '"tag_name"' | head -1 | cut -d'"' -f4); \
    echo "Installing nuclei ${NUCLEI_VER}"; \
    wget -qO /tmp/nuclei.zip \
      "https://github.com/projectdiscovery/nuclei/releases/download/${NUCLEI_VER}/nuclei_${NUCLEI_VER#v}_linux_${PD_ARCH}.zip"; \
    unzip -o /tmp/nuclei.zip nuclei -d /usr/local/bin/; \
    chmod +x /usr/local/bin/nuclei; \
    rm /tmp/nuclei.zip; \
    \
    # ── dnsx ──────────────────────────────────────────────────────────────── \
    DNSX_VER=$(curl -s https://api.github.com/repos/projectdiscovery/dnsx/releases/latest \
               | grep '"tag_name"' | head -1 | cut -d'"' -f4); \
    echo "Installing dnsx ${DNSX_VER}"; \
    wget -qO /tmp/dnsx.zip \
      "https://github.com/projectdiscovery/dnsx/releases/download/${DNSX_VER}/dnsx_${DNSX_VER#v}_linux_${PD_ARCH}.zip"; \
    unzip -o /tmp/dnsx.zip dnsx -d /usr/local/bin/; \
    chmod +x /usr/local/bin/dnsx; \
    rm /tmp/dnsx.zip; \
    \
    # ── amass ─────────────────────────────────────────────────────────────── \
    AMASS_VER=$(curl -s https://api.github.com/repos/owasp-amass/amass/releases/latest \
                | grep '"tag_name"' | head -1 | cut -d'"' -f4); \
    echo "Installing amass ${AMASS_VER}"; \
    wget -qO /tmp/amass.tar.gz \
      "https://github.com/owasp-amass/amass/releases/download/${AMASS_VER}/amass_linux_${PD_ARCH}.tar.gz"; \
    tar -xzf /tmp/amass.tar.gz -C /tmp/; \
    find /tmp -name "amass" -type f -exec mv {} /usr/local/bin/amass \; ; \
    chmod +x /usr/local/bin/amass; \
    rm -rf /tmp/amass.tar.gz /tmp/amass_*; \
    \
    # ── alterx ────────────────────────────────────────────────────────────── \
    ALTERX_VER=$(curl -s https://api.github.com/repos/projectdiscovery/alterx/releases/latest \
                | grep '"tag_name"' | head -1 | cut -d'"' -f4); \
    echo "Installing alterx ${ALTERX_VER}"; \
    wget -qO /tmp/alterx.zip \
      "https://github.com/projectdiscovery/alterx/releases/download/${ALTERX_VER}/alterx_${ALTERX_VER#v}_linux_${PD_ARCH}.zip"; \
    unzip -o /tmp/alterx.zip alterx -d /usr/local/bin/; \
    chmod +x /usr/local/bin/alterx; \
    rm /tmp/alterx.zip; \
    \
    # ── trufflehog ────────────────────────────────────────────────────────── \
    TH_VER=$(curl -s https://api.github.com/repos/trufflesecurity/trufflehog/releases/latest \
             | grep '"tag_name"' | head -1 | cut -d'"' -f4); \
    echo "Installing trufflehog ${TH_VER}"; \
    wget -qO /tmp/trufflehog.tar.gz \
      "https://github.com/trufflesecurity/trufflehog/releases/download/${TH_VER}/trufflehog_${TH_VER#v}_linux_${PD_ARCH}.tar.gz"; \
    tar -xzf /tmp/trufflehog.tar.gz -C /tmp/; \
    find /tmp -name "trufflehog" -type f -exec mv {} /usr/local/bin/trufflehog \; ; \
    chmod +x /usr/local/bin/trufflehog; \
    rm -rf /tmp/trufflehog.tar.gz /tmp/trufflehog*

# ── gotator (subdomain permutation) ─────────────────────────────────────────
RUN ARCH=$(uname -m); PD_ARCH=$([ "$ARCH" = "aarch64" ] && echo "arm64" || echo "amd64"); \
    GO_VER="1.22.4"; \
    wget -qO /tmp/go.tgz "https://go.dev/dl/go${GO_VER}.linux-${PD_ARCH}.tar.gz"; \
    tar -C /usr/local -xzf /tmp/go.tgz; \
    rm /tmp/go.tgz; \
    export PATH="/usr/local/go/bin:$PATH"; \
    go install github.com/Josue87/gotator@latest; \
    cp /root/go/bin/gotator /usr/local/bin/gotator; \
    chmod +x /usr/local/bin/gotator; \
    rm -rf /root/go /usr/local/go; \
    gotator --help 2>&1 | head -3 || true

# ── regulator (Python ML-based DNS permutation) ───────────────────────────────
RUN apt-get update && apt-get install -y gcc g++ python3-dev && \
    git clone --depth 1 https://github.com/cramppet/regulator /opt/regulator && \
    pip install --no-cache-dir dank datrie dnspython tldextract editdistance

# ── massdns (puredns backend) ────────────────────────────────────────────────
RUN apt-get install -y gcc make 2>/dev/null || yum install -y gcc make 2>/dev/null || true
RUN git clone --depth 1 https://github.com/blechschmidt/massdns /tmp/massdns && \
    make -C /tmp/massdns && \
    cp /tmp/massdns/bin/massdns /usr/local/bin/massdns && \
    chmod +x /usr/local/bin/massdns && \
    rm -rf /tmp/massdns

# ── puredns ───────────────────────────────────────────────────────────────────
RUN ARCH=$(uname -m); PD_ARCH=$([ "$ARCH" = "aarch64" ] && echo "arm64" || echo "amd64"); \
    PUREDNS_VER=$(curl -s https://api.github.com/repos/d3mondev/puredns/releases/latest \
                  | grep '"tag_name"' | head -1 | cut -d'"' -f4); \
    echo "Installing puredns ${PUREDNS_VER}"; \
    wget -qO /tmp/puredns.tgz \
      "https://github.com/d3mondev/puredns/releases/download/${PUREDNS_VER}/puredns-Linux-${PD_ARCH}.tgz"; \
    tar -xzf /tmp/puredns.tgz -C /usr/local/bin/ puredns; \
    chmod +x /usr/local/bin/puredns; \
    rm /tmp/puredns.tgz; \
    mkdir -p /opt/resolvers; \
    wget -qO /opt/resolvers/resolvers.txt \
      "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt" || \
    printf "1.1.1.1\n8.8.8.8\n9.9.9.9\n8.8.4.4\n1.0.0.1\n208.67.222.222\n" > /opt/resolvers/resolvers.txt

# ── DNS bruteforce wordlists ──────────────────────────────────────────────────
RUN mkdir -p /opt/wordlists && \
    wget -qO /opt/wordlists/seclists-top5000.txt \
      "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt" || true; \
    wget -qO /opt/wordlists/onelistforallmicro.txt \
      "https://raw.githubusercontent.com/six2dez/OneListForAll/main/onelistforallmicro.txt" || true; \
    wget -qO /opt/wordlists/onelistforallshort.txt \
      "https://raw.githubusercontent.com/six2dez/OneListForAll/main/onelistforallshort.txt" || true; \
    # best-dns-wordlist: 9M entries
    wget -qO /opt/wordlists/best-dns-wordlist.txt \
      "https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt" || true; \
    cat /opt/wordlists/seclists-top5000.txt /opt/wordlists/onelistforallmicro.txt 2>/dev/null \
      | grep -v '^#' | grep -v '\.' | sort -u \
      > /opt/wordlists/dns_bruteforce_merged.txt; \
    echo "Standard wordlist: $(wc -l < /opt/wordlists/dns_bruteforce_merged.txt) words"

# ── Python deps ───────────────────────────────────────────────────────────────
WORKDIR /app
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# ── Application code ──────────────────────────────────────────────────────────
COPY backend/ ./backend/
COPY frontend/ ./frontend/
# Bust browser cache by injecting build timestamp into asset URLs
RUN TS=$(date +%s) && \
    sed -i "s/app\.js?v=[0-9]*/app.js?v=${TS}/g; s/style\.css?v=[0-9]*/style.css?v=${TS}/g" /app/frontend/index.html

# ── Data directory ────────────────────────────────────────────────────────────
RUN mkdir -p /data
ENV DATA_DIR=/data
ENV DB_PATH=/data/osint.db

# ── Runtime ───────────────────────────────────────────────────────────────────
WORKDIR /app/backend
EXPOSE 8000

# Default: run the API server
# For Lambda deployment: override CMD with ["python", "lambda_handler.handler"]
# or set LAMBDA_TASK_ROOT and AWS_LAMBDA_RUNTIME_API env vars
CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
