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
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    MISE_HIDE_UPDATE_WARNING=1

# mise (https://mise.jdx.dev) provisions the image from the system config
# below: `mise bootstrap` installs the apt packages (with the NodeSource
# repository, its key checked against a pinned fingerprint) and writes the
# system files; `mise install --system` installs the image's tools read-only
# under /usr/local/share/mise. In the sandbox, a project's mise.toml or
# .tool-versions adds its own pinned versions in the writable home (osbx runs
# `mise install` and the project's bootstrap task in the workspace at create).
# Every bash gets the tools and [env] of its directory through `mise hook-env`
# (see the shell environment below); other programs go through the shims,
# which fall back to the system binaries (/usr/bin/node, python3, ...) where
# no version is pinned.
#
# docker-agent is a mise tool (a pinned GitHub release). The other agent CLIs
# stay outside mise: the OpenShell provider profiles match fixed executable
# paths (/usr/local/bin/claude, NodeSource's /usr/lib/node_modules), and
# Cursor, Droid, Kiro and Devin ship only as vendor install scripts.
#
# `osbx image build --mise-config FILE` (and ~/.config/osbx/image/mise/*.toml)
# add your own mise config to /etc/mise/conf.d at the marker below: its
# [bootstrap] packages, sources and files and its [tools] are provisioned in
# the same steps as the image's own.
ARG MISE_VERSION=2026.11.16
ARG DOCKER_AGENT_VERSION=1.166.0
RUN set -eu; \
    apt-get update; apt-get install -y --no-install-recommends ca-certificates curl; rm -rf /var/lib/apt/lists/*; \
    case "$(dpkg --print-architecture)" in amd64) a=x64;; arm64) a=arm64;; *) echo "unsupported architecture"; exit 1;; esac; \
    f="mise-v${MISE_VERSION}-linux-$a"; base="https://github.com/jdx/mise/releases/download/v${MISE_VERSION}"; \
    cd /tmp; curl -fsSLO "$base/$f"; \
    curl -fsSL "$base/SHASUMS256.txt" | grep -E "  (\./)?$f\$" | sha256sum -c -; \
    install -m 0755 "$f" /usr/local/bin/mise; rm -f "$f"; mise --version

# The image's system config. Build args are substituted (`\$` is a literal
# `$`). Every directory inside the sandbox is trusted: the sandbox is the
# isolation boundary, and the workspace is the user's own project.
COPY <<EOF /etc/mise/config.toml
[settings]
trusted_config_paths = ["/"]

[tools]
uv = "0.13.10"
"github:docker/docker-agent" = "${DOCKER_AGENT_VERSION}"

# ---- image provisioning (mise bootstrap) ----------------------------------

[bootstrap.files."/etc/apt/apt.conf.d/99osbx-no-recommends"]
phase = "pre-packages"
content = '''
APT::Install-Recommends "0";
APT::Install-Suggests "0";
'''

# Node.js from NodeSource so npm root -g is /usr/lib/node_modules, the path
# the upstream OpenShell codex provider profile allows.
[bootstrap.apt.sources.nodesource]
uris = "https://deb.nodesource.com/node_${NODE_MAJOR}.x"
suites = "nodistro"
components = "main"
key = "https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key"
fingerprint = "6F71 F525 2828 41EE DAF8 51B4 2F59 B5F9 9B1B E0B4"

[bootstrap.packages]
"apt:bash-completion" = "latest"
"apt:build-essential" = "latest"
"apt:git" = "latest"
"apt:gnupg" = "latest"
"apt:jq" = "latest"
"apt:less" = "latest"
"apt:nodejs" = "latest"
"apt:openssh-client" = "latest"
"apt:procps" = "latest"
"apt:python3" = "latest"
"apt:python3-dev" = "latest"
"apt:python3-pip" = "latest"
"apt:python3-venv" = "latest"
"apt:ripgrep" = "latest"
"apt:unzip" = "latest"
"apt:xz-utils" = "latest"

[bootstrap.files."/etc/profile.d/osbx.sh"]
content = '''
export PATH="\$HOME/.local/bin:\$PATH"
'''

[bootstrap.files."/etc/profile.d/mise.sh"]
content = '''
case ":\$PATH:" in *":\$HOME/.local/share/mise/shims:"*) ;; *) export PATH="\$HOME/.local/share/mise/shims:/usr/local/share/mise/shims:\$PATH";; esac
'''

# Shell environment. Every bash gets the project's mise tools and [env] for
# its directory (https://mise.jdx.dev/agents.html): non-interactive shells,
# such as an agent's commands, run `mise hook-env` through BASH_ENV, login
# shells through profile.d, interactive shells `mise activate`. Then the
# persistent environment (sbx's /etc/sandbox-persistent.sh, in the writable
# home), which Claude Code also sources before each Bash call
# (CLAUDE_ENV_FILE).
[bootstrap.directories."/etc/osbx"]
mode = "0755"

[bootstrap.files."/etc/osbx/bash-env.sh"]
content = '''
if command -v mise >/dev/null 2>&1; then eval "\$(mise hook-env -s bash 2>/dev/null)"; fi
[ -r /sandbox/.sandbox-persistent.sh ] && . /sandbox/.sandbox-persistent.sh
'''

[bootstrap.files."/etc/profile.d/zz-sandbox-persistent.sh"]
content = '''
if [ -n "\${BASH_VERSION-}" ]; then . /etc/osbx/bash-env.sh
elif [ -r /sandbox/.sandbox-persistent.sh ]; then . /sandbox/.sandbox-persistent.sh; fi
'''

[bootstrap.files."/etc/bash.bashrc"]
id = "osbx-persistent-env"
block = '''
if command -v mise >/dev/null 2>&1; then eval "\$(mise activate bash)"; fi
[ -r /sandbox/.sandbox-persistent.sh ] && . /sandbox/.sandbox-persistent.sh
'''
EOF

# osbx:mise-conf.d

RUN cd / && mise bootstrap --yes --skip tools \
 && mise install --system && mise reshim --system \
 && ln -sf "$(mise which docker-agent)" /usr/local/bin/docker-agent \
 && rm -rf /var/lib/apt/lists/* /root/.cache/mise /root/.local/share/mise /root/.local/state/mise \
 && node --version && /usr/local/share/mise/shims/uv --version && docker-agent version >/dev/null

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
    chmod -R a+rX /opt/agents; rm -f /tmp/*.log

# Antigravity and the self-contained T3 Code server. Both installers verify
# the release archive for the current architecture. Keep the T3 runtime in
# /opt and let the server use the workload user's home for its state.
ARG T3_VERSION=0.1.17
RUN curl -fsSL https://antigravity.google/cli/install.sh -o /tmp/install-agy.sh \
 && bash /tmp/install-agy.sh --dir /usr/local/bin \
 && curl -fsSL https://t3.codes/install.sh -o /tmp/install-t3.sh \
 && T3CODE_VERSION="${T3_VERSION}" T3CODE_HOME=/opt/t3 T3CODE_INSTALL_BIN_DIR=/usr/local/bin sh /tmp/install-t3.sh \
 && chmod -R a+rX /opt/t3 \
 && rm -rf /tmp/install-agy.sh /tmp/install-t3.sh /root/.cache/antigravity

# Workload identity. UID/GID default to the invoking host user (osbx passes
# them) so files written to a bind-mounted workspace keep host ownership.
RUN set -eux; \
    if getent passwd ubuntu >/dev/null; then userdel -r ubuntu || userdel ubuntu; fi; \
    if ! getent group "${GID}" >/dev/null; then groupadd -g "${GID}" agent; fi; \
    if getent passwd "${UID}" >/dev/null; then userdel "$(getent passwd "${UID}" | cut -d: -f1)"; fi; \
    useradd -u "${UID}" -g "${GID}" -d /sandbox -M -s /bin/bash agent; \
    install -d -o "${UID}" -g "${GID}" /sandbox; \
    install -d -m 0700 -o "${UID}" -g "${GID}" /opt/osbx/home

LABEL org.opencontainers.image.title="osbx-gpu-agent" \
      org.opencontainers.image.description="CUDA agent image for osbx/OpenShell sandboxes"

# Keep SQLite temporary files in /tmp for older policies that restrict /var/tmp.
ENV HOME=/sandbox \
    SQLITE_TMPDIR=/tmp \
    PATH=/sandbox/.local/share/mise/shims:/usr/local/share/mise/shims:${PATH} \
    BASH_ENV=/etc/osbx/bash-env.sh \
    CLAUDE_ENV_FILE=/sandbox/.sandbox-persistent.sh
USER ${UID}:${GID}
WORKDIR /sandbox
# T3 enables Claude and Codex by default. osbx seeds the writable sandbox
# home from this directory on creation, preserving existing user settings.
RUN umask 077 && mkdir -p /opt/osbx/home/.t3/userdata \
 && echo '{"providerInstances":{"antigravity":{"driver":"antigravity","enabled":true}}}' > /opt/osbx/home/.t3/userdata/settings.json
RUN claude --version && codex --version && agy --version && t3 --version
CMD ["/bin/bash", "-l"]
