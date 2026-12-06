# syntax=docker/dockerfile:1
#
# osbx GPU agent image. Embedded in the osbx binary and built with
# `osbx image build`, which feeds this file to `docker build -` (no context).
#
# OpenShell replaces CMD/ENTRYPOINT with its supervisor, injects the NVIDIA
# driver libraries and device nodes through CDI when a sandbox requests a GPU,
# and drops the workload to the non-root USER declared below.

ARG CUDA_IMAGE=nvidia/cuda:12.8.1-cudnn-runtime-ubuntu24.04
FROM ${CUDA_IMAGE}

ARG UID=1000
ARG GID=1000
ARG NODE_MAJOR=22

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    DISABLE_AUTOUPDATER=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash-completion build-essential ca-certificates curl git gnupg jq less \
      openssh-client procps python3 python3-dev python3-pip python3-venv \
      ripgrep unzip xz-utils \
 && rm -rf /var/lib/apt/lists/*

# Node.js from NodeSource so `npm root -g` is /usr/lib/node_modules, the path
# the upstream OpenShell codex provider profile allows.
RUN curl -fsSL "https://deb.nodesource.com/setup_${NODE_MAJOR}.x" | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && rm -rf /var/lib/apt/lists/*

RUN npm install -g @openai/codex opencode-ai @google/gemini-cli @github/copilot \
 && npm cache clean --force

# Claude Code native binary at /usr/local/bin/claude (the path the upstream
# claude-code provider profile allows). Auto-update is disabled above.
RUN curl -fsSL https://claude.ai/install.sh | bash \
 && install -m 0755 "$(readlink -f /root/.local/bin/claude)" /usr/local/bin/claude \
 && rm -rf /root/.local /root/.claude /root/.claude.json \
 && /usr/local/bin/claude --version

# The other sbx agents. Each installer runs with its own HOME under
# /opt/agents and the result is linked into /usr/local/bin. A failing
# installer only skips that agent (the build prints a warning).
ARG DOCKER_AGENT_VERSION=latest
ARG DEVIN_INSTALL_URL=https://cli.devin.ai/install.sh
RUN set -u; mkdir -p /opt/agents; \
    agent() { name="$1"; bin="$2"; shift 2; \
      mkdir -p "/opt/agents/$name"; \
      if HOME="/opt/agents/$name" sh -c "$*" >"/tmp/$name.log" 2>&1 \
         && target="$(readlink -f "/opt/agents/$name/.local/bin/$bin")" && [ -x "$target" ]; then \
        ln -sf "$target" "/usr/local/bin/$bin"; echo "installed $bin"; \
      else echo "WARNING: $name not installed"; tail -5 "/tmp/$name.log"; fi; }; \
    agent cursor cursor-agent 'curl -fsSL https://cursor.com/install | bash'; \
    agent droid droid 'curl -fsSL https://app.factory.ai/cli | sh'; \
    agent kiro kiro-cli 'curl -fsSL https://cli.kiro.dev/install | bash -s -- --no-modify-path'; \
    agent devin devin "curl -fsSL '$DEVIN_INSTALL_URL' -o /tmp/devin-install.sh && bash /tmp/devin-install.sh </dev/null; true"; \
    arch="$(dpkg --print-architecture)"; \
    if [ "$DOCKER_AGENT_VERSION" = latest ]; then url="https://github.com/docker/docker-agent/releases/latest/download/docker-agent-linux-$arch"; \
    else url="https://github.com/docker/docker-agent/releases/download/$DOCKER_AGENT_VERSION/docker-agent-linux-$arch"; fi; \
    if curl -fsSL -o /usr/local/bin/docker-agent "$url"; then chmod 0755 /usr/local/bin/docker-agent; echo "installed docker-agent"; \
    else rm -f /usr/local/bin/docker-agent; echo "WARNING: docker-agent not installed"; fi; \
    chmod -R a+rX /opt/agents; rm -f /tmp/*.log

# uv for fast Python environments (torch, jax, ...).
RUN curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin UV_NO_MODIFY_PATH=1 sh

# Workload identity. UID/GID default to the invoking host user (osbx passes
# them) so files written to a bind-mounted workspace keep host ownership.
RUN set -eux; \
    if getent passwd ubuntu >/dev/null; then userdel -r ubuntu || userdel ubuntu; fi; \
    if ! getent group "${GID}" >/dev/null; then groupadd -g "${GID}" agent; fi; \
    if getent passwd "${UID}" >/dev/null; then userdel "$(getent passwd "${UID}" | cut -d: -f1)"; fi; \
    useradd -u "${UID}" -g "${GID}" -d /sandbox -M -s /bin/bash agent; \
    install -d -o "${UID}" -g "${GID}" /sandbox; \
    printf '%s\n' 'export PATH="$HOME/.local/bin:$PATH"' > /etc/profile.d/osbx.sh; \
    # Persistent environment (sbx's /etc/sandbox-persistent.sh, in the
    # writable home): BASH_ENV loads it in non-interactive shells,
    # CLAUDE_ENV_FILE before each Claude Code Bash call, these two in
    # login and interactive shells.
    printf '%s\n' '[ -r /sandbox/.sandbox-persistent.sh ] && . /sandbox/.sandbox-persistent.sh' > /etc/profile.d/zz-sandbox-persistent.sh; \
    printf '%s\n' '[ -r /sandbox/.sandbox-persistent.sh ] && . /sandbox/.sandbox-persistent.sh' >> /etc/bash.bashrc

LABEL org.opencontainers.image.title="osbx-gpu-agent" \
      org.opencontainers.image.description="CUDA agent image for osbx/OpenShell sandboxes"

ENV HOME=/sandbox \
    BASH_ENV=/sandbox/.sandbox-persistent.sh \
    CLAUDE_ENV_FILE=/sandbox/.sandbox-persistent.sh
USER ${UID}:${GID}
WORKDIR /sandbox
CMD ["/bin/bash", "-l"]
