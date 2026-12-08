#!/usr/bin/env bash
# Ubuntu deployment setup. Default mode is read-only inventory.
# Sources: docs.docker.com/engine/install/ubuntu/ and docs.ollama.com/linux
set -Eeuo pipefail
umask 077

RR_SETUP_APPLY=0
RR_SETUP_APP_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
RR_SETUP_DATA_ROOT=/data/rr-agent
RR_SETUP_PYTHON=
RR_SETUP_RRUDROK=rrudrok
RR_SETUP_MODEL=gpt-oss:20b  # the model config.toml uses (r7i.xlarge CPU)
RR_SETUP_SKIP_DOCKER=0
RR_SETUP_SKIP_OLLAMA=0
RR_SETUP_MIN_FREE_GIB=20  # gpt-oss:20b is about 13 GiB on disk
RR_SETUP_OLLAMA_MEMORY=16G
RR_SETUP_OLLAMA_CPUS=4

die() { printf '%s\n' "ERROR: $*" >&2; exit 1; }
usage() {
  cat <<'EOF'
Usage: bash deploy/setup_ec2.sh [--apply] [--app-dir DIR] [--data-root DIR]
       [--python PYTHON] [--rrudrok PATH] [--model NAME] [--ollama-memory SIZE]
       [--ollama-cpus COUNT]
       [--skip-docker] [--skip-ollama]

Without --apply: read-only deployment inventory.
With --apply: Ubuntu root installs missing dependencies, uses a project venv,
configures loopback-only Ollama, pulls one model, builds the CodeAct image.
It never removes packages, changes group membership, captures dumps, runs
analysis, publishes container ports, or edits K3s configuration.
EOF
}
while (($#)); do
  case "$1" in
    --apply) RR_SETUP_APPLY=1; shift ;;
    --app-dir) (($#>=2)) || die '--app-dir needs a value'; RR_SETUP_APP_DIR=$2; shift 2 ;;
    --data-root) (($#>=2)) || die '--data-root needs a value'; RR_SETUP_DATA_ROOT=$2; shift 2 ;;
    --python) (($#>=2)) || die '--python needs a value'; RR_SETUP_PYTHON=$2; shift 2 ;;
    --rrudrok) (($#>=2)) || die '--rrudrok needs a value'; RR_SETUP_RRUDROK=$2; shift 2 ;;
    --model) (($#>=2)) || die '--model needs a value'; RR_SETUP_MODEL=$2; shift 2 ;;
    --ollama-memory) (($#>=2)) || die '--ollama-memory needs a value'; RR_SETUP_OLLAMA_MEMORY=$2; shift 2 ;;
    --ollama-cpus) (($#>=2)) || die '--ollama-cpus needs a value'; RR_SETUP_OLLAMA_CPUS=$2; shift 2 ;;
    --skip-docker) RR_SETUP_SKIP_DOCKER=1; shift ;;
    --skip-ollama) RR_SETUP_SKIP_OLLAMA=1; shift ;;
    --help|-h) usage; exit 0 ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ $RR_SETUP_MODEL =~ ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$ ]] || die 'Invalid model name'
[[ $RR_SETUP_OLLAMA_MEMORY =~ ^[1-9][0-9]*[MG]$ ]] || die 'Ollama memory must be a positive integer followed by M or G (for example 4G)'
RR_SETUP_HOST_CPUS=$(nproc)
[[ $RR_SETUP_HOST_CPUS =~ ^[1-9][0-9]{0,8}$ ]] || die 'Cannot determine available CPU count with nproc'
[[ $RR_SETUP_OLLAMA_CPUS =~ ^[1-9][0-9]*$ && ${#RR_SETUP_OLLAMA_CPUS} -le ${#RR_SETUP_HOST_CPUS} ]] && (( RR_SETUP_OLLAMA_CPUS <= RR_SETUP_HOST_CPUS )) || die "Ollama CPUs must be a positive integer no greater than nproc (${RR_SETUP_HOST_CPUS})"
[[ $RR_SETUP_APP_DIR == /* && $RR_SETUP_DATA_ROOT == /* ]] || die 'Use absolute application and data-root paths'
[[ -f $RR_SETUP_APP_DIR/pyproject.toml && -f $RR_SETUP_APP_DIR/deploy/preflight.py ]] || die 'Application source is missing'
RR_SETUP_APP_DIR=$(realpath -- "$RR_SETUP_APP_DIR")
RR_SETUP_DATA_ROOT=$(realpath -m -- "$RR_SETUP_DATA_ROOT")
[[ $RR_SETUP_DATA_ROOT != / && $RR_SETUP_DATA_ROOT != "$RR_SETUP_APP_DIR" ]] || die 'Unsafe data-root'

select_python() {
  if [[ -n $RR_SETUP_PYTHON ]]; then
    command -v "$RR_SETUP_PYTHON" >/dev/null 2>&1 || [[ -x $RR_SETUP_PYTHON ]] || die 'Requested Python executable is missing'
    "$RR_SETUP_PYTHON" -c 'import sys; raise SystemExit(sys.version_info < (3,11))' || die 'Python 3.11 or newer is required'
    return
  fi
  local candidate
  for candidate in python3.13 python3.12 python3.11 python3; do
    if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; raise SystemExit(sys.version_info < (3,11))'; then
      RR_SETUP_PYTHON=$(command -v "$candidate")
      return
    fi
  done
  RR_SETUP_PYTHON=
}
select_python
if (( ! RR_SETUP_APPLY )); then
  RR_SETUP_INVENTORY_PYTHON=${RR_SETUP_PYTHON:-python3}
  command -v "$RR_SETUP_INVENTORY_PYTHON" >/dev/null || die 'Python3 is required for the read-only inventory'
  exec "$RR_SETUP_INVENTORY_PYTHON" "$RR_SETUP_APP_DIR/deploy/preflight.py" --source "$RR_SETUP_APP_DIR" --data-root "$RR_SETUP_DATA_ROOT" --rrudrok "$RR_SETUP_RRUDROK" --model "$RR_SETUP_MODEL"
fi

(( EUID == 0 )) || die '--apply must run as root; no automatic privilege or docker-group changes are made'
[[ $(uname -s) == Linux ]] || die 'Linux is required'
. /etc/os-release
[[ ${ID:-} == ubuntu ]] || die 'This setup supports Ubuntu only'
[[ -n ${VERSION_CODENAME:-${UBUNTU_CODENAME:-}} ]] || die 'Cannot determine Ubuntu codename'
RR_SETUP_CODENAME=${UBUNTU_CODENAME:-$VERSION_CODENAME}
RR_SETUP_ARCH=$(dpkg --print-architecture)
case "$RR_SETUP_ARCH" in amd64|arm64) ;; *) die 'Only amd64 and arm64 are supported by this deployment script' ;; esac

RR_SETUP_EXISTING_PARENT=$RR_SETUP_DATA_ROOT
while [[ ! -d $RR_SETUP_EXISTING_PARENT ]]; do RR_SETUP_EXISTING_PARENT=$(dirname -- "$RR_SETUP_EXISTING_PARENT"); done
RR_SETUP_FREE_KIB=$(df --output=avail -k "$RR_SETUP_EXISTING_PARENT" | tail -n 1 | tr -d ' ')
(( RR_SETUP_FREE_KIB >= RR_SETUP_MIN_FREE_GIB*1024*1024 )) || die "Need ${RR_SETUP_MIN_FREE_GIB} GiB free for a new installation; no files will be removed automatically"
RR_SETUP_MEM_AVAILABLE_KIB=$(awk '$1=="MemAvailable:" {print $2}' /proc/meminfo)
(( RR_SETUP_MEM_AVAILABLE_KIB >= 2*1024*1024 )) || die 'Need 2 GiB currently available RAM before model setup'

RR_SETUP_TMP=$(mktemp -d -t rr-agent-setup.XXXXXXXX)
RR_SETUP_DOCKER_MASKED=0
cleanup() {
  local status=$?
  trap - EXIT
  if (( RR_SETUP_DOCKER_MASKED )); then
    # Restore only the temporary masks created by this invocation. Never start
    # a partially installed daemon after a failed installation.
    systemctl unmask --runtime docker.service docker.socket || true
  fi
  rm -rf -- "$RR_SETUP_TMP"
  exit "$status"
}
trap cleanup EXIT

apt_install_checked() {
  local simulation
  simulation=$(apt-get -s --no-remove install "$@") || die 'APT dependency simulation failed'
  if grep -Eq '^Remv |[1-9][0-9]* to remove' <<<"$simulation"; then
    printf '%s\n' "$simulation" >&2
    die 'APT proposed package removal; nothing was installed'
  fi
  DEBIAN_FRONTEND=noninteractive apt-get -y --no-remove install "$@"
}

apt_has_candidate() {
  local policy
  # Drain apt-cache completely before testing its output. With pipefail,
  # `apt-cache ... | grep -q ...` can report failure after grep exits early.
  policy=$(LC_ALL=C apt-cache policy "$1") || return 1
  [[ $policy =~ Candidate:[[:space:]]+([^[:space:]]+) ]] || return 1
  [[ ${BASH_REMATCH[1]} != '(none)' ]]
}

apt-get update
apt_install_checked ca-certificates curl gnupg iproute2
if [[ -z $RR_SETUP_PYTHON ]]; then
  for RR_SETUP_PY_PACKAGE in python3.13 python3.12 python3.11; do
    if apt_has_candidate "$RR_SETUP_PY_PACKAGE"; then
      apt_install_checked "$RR_SETUP_PY_PACKAGE" "${RR_SETUP_PY_PACKAGE}-venv"
      RR_SETUP_PYTHON=$(command -v "$RR_SETUP_PY_PACKAGE")
      break
    fi
  done
  [[ -n $RR_SETUP_PYTHON ]] || die 'No Python>=3.11 package exists in configured Ubuntu repositories; supply --python to a trusted existing runtime'
fi
RR_SETUP_PY_MINOR=$("$RR_SETUP_PYTHON" -c 'import sys; print("python%d.%d" % sys.version_info[:2])')
# Ubuntu exposes venv's --help even when the separately packaged ensurepip
# wheels are absent. Probe the modules required to create a usable venv.
if ! "$RR_SETUP_PYTHON" -c 'import ensurepip, venv' >/dev/null 2>&1; then
  apt_has_candidate "${RR_SETUP_PY_MINOR}-venv" || die "Missing ensurepip/venv and no ${RR_SETUP_PY_MINOR}-venv package candidate; preserve the runtime and review manually"
  apt_install_checked "${RR_SETUP_PY_MINOR}-venv"
fi
"$RR_SETUP_PYTHON" -c 'import ensurepip, venv' >/dev/null 2>&1 || die 'Selected Python still lacks ensurepip/venv after dependency installation'

if (( ! RR_SETUP_SKIP_DOCKER )); then
  if ! command -v docker >/dev/null 2>&1; then
    [[ ! -e /etc/docker/daemon.json && ! -L /etc/docker/daemon.json ]] || die 'Existing Docker daemon configuration must be reviewed manually; no file was overwritten'
    for RR_SETUP_UNIT in docker.service docker.socket; do
      [[ $(systemctl show "$RR_SETUP_UNIT" --property=LoadState --value) == not-found ]] || die "Existing ${RR_SETUP_UNIT} must be reviewed manually; no service state was changed"
    done
    for RR_SETUP_PACKAGE in docker.io docker-compose docker-compose-v2 docker-doc docker-buildx podman-docker containerd runc; do
      if [[ $(dpkg-query -W -f='${db:Status-Abbrev}' "$RR_SETUP_PACKAGE" 2>/dev/null || true) == ii* ]]; then
        die "Conflicting package ${RR_SETUP_PACKAGE} is installed. Preserve K3s/containerd and review installation manually; no removal was attempted"
      fi
    done
    install -d -m 0755 /etc/apt/keyrings
    curl --fail --show-error --silent --location --proto '=https' --tlsv1.2 --max-time 90 https://download.docker.com/linux/ubuntu/gpg -o "$RR_SETUP_TMP/docker.asc"
    gpg --show-keys "$RR_SETUP_TMP/docker.asc" >/dev/null
    if [[ -f /etc/apt/keyrings/docker.asc ]] && ! cmp -s "$RR_SETUP_TMP/docker.asc" /etc/apt/keyrings/docker.asc; then
      die 'Existing Docker repository key differs; preserve it and review manually'
    fi
    install -m 0644 "$RR_SETUP_TMP/docker.asc" /etc/apt/keyrings/docker.asc
    cat >"$RR_SETUP_TMP/docker.sources" <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $RR_SETUP_CODENAME
Components: stable
Architectures: $RR_SETUP_ARCH
Signed-By: /etc/apt/keyrings/docker.asc
EOF
    if [[ -f /etc/apt/sources.list.d/docker.sources ]] && ! cmp -s "$RR_SETUP_TMP/docker.sources" /etc/apt/sources.list.d/docker.sources; then
      die 'Existing Docker repository configuration differs; preserve it and review manually'
    fi
    install -m 0644 "$RR_SETUP_TMP/docker.sources" /etc/apt/sources.list.d/docker.sources
    apt-get update
    # Debian post-install hooks would start Docker with its default bridge and
    # firewall rules. Block both activation paths until the isolated config is
    # present. The preflight above established that no existing masks exist.
    RR_SETUP_DOCKER_MASKED=1
    systemctl mask --runtime docker.service docker.socket
    apt_install_checked docker-ce docker-ce-cli containerd.io docker-buildx-plugin
    [[ ! -e /etc/docker/daemon.json && ! -L /etc/docker/daemon.json ]] || die 'Docker installation created a daemon configuration; preserve it and review manually'
    cat >"$RR_SETUP_TMP/daemon.json" <<'EOF'
{
  "bridge": "none",
  "iptables": false,
  "ip6tables": false,
  "ip-forward": false
}
EOF
    dockerd --validate --config-file "$RR_SETUP_TMP/daemon.json"
    install -d -m 0755 /etc/docker
    install -m 0644 "$RR_SETUP_TMP/daemon.json" /etc/docker/daemon.json
    systemctl unmask --runtime docker.service docker.socket
    RR_SETUP_DOCKER_MASKED=0
    systemctl enable --now docker
  fi
  # An existing installation must already be running; do not restart it or
  # change its daemon/network configuration.
  docker info >/dev/null
  docker build --network none --tag rr-codeact-runner:1 "$RR_SETUP_APP_DIR/sandbox"
  docker run --rm --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m --user 65534:65534 --cap-drop ALL --security-opt no-new-privileges:true --memory 128m --cpus 1 --pids-limit 32 --entrypoint python rr-codeact-runner:1 -I -c 'import os; print("runner_uid="+str(os.getuid()))'
fi

if (( ! RR_SETUP_SKIP_OLLAMA )); then
  if ! command -v ollama >/dev/null 2>&1; then
    # The official installer mutates group memberships and can install GPU
    # drivers. Use its documented archive instead; no usermod/useradd is run.
    [[ ! -e /opt/rr-agent-ollama && ! -L /opt/rr-agent-ollama ]] || die 'Existing /opt/rr-agent-ollama must be reviewed manually'
    [[ ! -e /usr/local/bin/ollama && ! -L /usr/local/bin/ollama ]] || die 'Existing Ollama link must be reviewed manually'
    if systemctl cat ollama >/dev/null 2>&1; then die 'An existing Ollama service without its binary must be reviewed manually'; fi
    apt_install_checked zstd
    curl --fail --show-error --silent --location --proto '=https' --tlsv1.2 --max-time 1800 "https://ollama.com/download/ollama-linux-${RR_SETUP_ARCH}.tar.zst" -o "$RR_SETUP_TMP/ollama.tar.zst"
    sha256sum "$RR_SETUP_TMP/ollama.tar.zst"
    tar --zstd -tf "$RR_SETUP_TMP/ollama.tar.zst" >"$RR_SETUP_TMP/ollama.files"
    if grep -Eq '(^/|(^|/)\.\.(/|$))' "$RR_SETUP_TMP/ollama.files"; then die 'Unexpected archive path'; fi
    install -d -m 0755 "$RR_SETUP_TMP/ollama"
    (umask 022; tar --zstd --extract --file "$RR_SETUP_TMP/ollama.tar.zst" --directory "$RR_SETUP_TMP/ollama" --no-same-owner --no-same-permissions)
    [[ -x $RR_SETUP_TMP/ollama/bin/ollama ]] || die 'Ollama archive is missing bin/ollama'
    install -d -m 0755 /opt/rr-agent-ollama
    cp -a -- "$RR_SETUP_TMP/ollama/." /opt/rr-agent-ollama/
    ln -s /opt/rr-agent-ollama/bin/ollama /usr/local/bin/ollama
    cat >/etc/systemd/system/ollama.service <<'EOF'
[Unit]
Description=Local CPU Ollama for rr-agent
After=network-online.target

[Service]
ExecStart=/opt/rr-agent-ollama/bin/ollama serve
DynamicUser=yes
StateDirectory=rr-agent-ollama
StateDirectoryMode=0700
WorkingDirectory=/var/lib/rr-agent-ollama
Environment="HOME=/var/lib/rr-agent-ollama"
Environment="OLLAMA_MODELS=/var/lib/rr-agent-ollama/models"
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  fi
  systemctl cat ollama >/dev/null 2>&1 || die 'Ollama exists without a systemd service; preserve it and configure manually'
  install -d -m 0755 /etc/systemd/system/ollama.service.d
  cat >"$RR_SETUP_TMP/rr-agent-local.conf" <<EOF
[Service]
Environment="OLLAMA_HOST=127.0.0.1:11434"
Environment="OLLAMA_NO_CLOUD=1"
Environment="OLLAMA_NUM_PARALLEL=1"
Environment="OLLAMA_MAX_LOADED_MODELS=1"
Environment="OLLAMA_CONTEXT_LENGTH=16384"
Environment="OLLAMA_KEEP_ALIVE=-1"
MemoryMax=$RR_SETUP_OLLAMA_MEMORY
CPUQuota=$((RR_SETUP_OLLAMA_CPUS * 100))%
TasksMax=256
EOF
  RR_SETUP_RESTART_OLLAMA=0
  if ! cmp -s "$RR_SETUP_TMP/rr-agent-local.conf" /etc/systemd/system/ollama.service.d/rr-agent-local.conf; then
    install -m 0644 "$RR_SETUP_TMP/rr-agent-local.conf" /etc/systemd/system/ollama.service.d/rr-agent-local.conf
    RR_SETUP_RESTART_OLLAMA=1
  fi
  systemctl daemon-reload
  systemctl enable --now ollama
  if (( RR_SETUP_RESTART_OLLAMA )); then systemctl restart ollama; fi
  RR_SETUP_OLLAMA_READY=0
  for RR_SETUP_ATTEMPT in {1..30}; do
    if curl --noproxy '*' --fail --silent --max-time 2 http://127.0.0.1:11434/api/version >/dev/null; then RR_SETUP_OLLAMA_READY=1; break; fi
    sleep 1
  done
  (( RR_SETUP_OLLAMA_READY )) || die 'Ollama API did not become ready'
  if ss -H -ltn | awk '$4 ~ /:11434$/ && $4 !~ /^127\.0\.0\.1:11434$/ && $4 !~ /^\[::1\]:11434$/ {found=1} END {exit !found}'; then
    die 'Ollama still has a non-loopback listener; stop and review before sending evidence'
  fi
  OLLAMA_HOST=127.0.0.1:11434 ollama pull "$RR_SETUP_MODEL"
fi

install -d -m 0700 "$RR_SETUP_DATA_ROOT" "$RR_SETUP_DATA_ROOT/dumps" "$RR_SETUP_DATA_ROOT/runs" "$RR_SETUP_DATA_ROOT/reports" "$RR_SETUP_DATA_ROOT/state"
if [[ ! -x $RR_SETUP_APP_DIR/.venv/bin/python ]]; then
  "$RR_SETUP_PYTHON" -m venv "$RR_SETUP_APP_DIR/.venv"
fi
"$RR_SETUP_APP_DIR/.venv/bin/python" -c 'import sys; raise SystemExit(sys.version_info < (3,11))' || die 'Existing project venv uses Python older than 3.11; preserve it and replace manually'
if ! "$RR_SETUP_APP_DIR/.venv/bin/python" -m pip --version >/dev/null 2>&1; then
  # A failed earlier venv creation can leave an executable Python but no pip.
  # Bootstrap only pip in that same venv; never remove or clear the directory.
  "$RR_SETUP_APP_DIR/.venv/bin/python" -m ensurepip --upgrade || die 'Unable to repair pip in the existing project venv; no files were cleared'
fi
"$RR_SETUP_APP_DIR/.venv/bin/python" -m pip --version >/dev/null || die 'Project venv pip is still unavailable after repair'
"$RR_SETUP_APP_DIR/.venv/bin/python" -m pip install --disable-pip-version-check "$RR_SETUP_APP_DIR"
RR_AGENT_SETUP_APP=$RR_SETUP_APP_DIR RR_AGENT_SETUP_DATA=$RR_SETUP_DATA_ROOT RR_AGENT_SETUP_RR=$RR_SETUP_RRUDROK RR_AGENT_SETUP_MODEL=$RR_SETUP_MODEL "$RR_SETUP_APP_DIR/.venv/bin/python" - <<'PY'
import os
from pathlib import Path
app = Path(os.environ['RR_AGENT_SETUP_APP'])
data = Path(os.environ['RR_AGENT_SETUP_DATA'])
target = app/'config.server.toml'
quote = lambda s: '"' + str(s).replace('\\','\\\\').replace('"','\\"') + '"'
text = '[paths]\nrrudrok = '+quote(os.environ['RR_AGENT_SETUP_RR'])+'\n'
text += ''.join(name+' = '+quote(data/name)+'\n' for name in ('dumps','runs','reports','state'))
text += '\n[model]\nname = '+quote(os.environ['RR_AGENT_SETUP_MODEL'])+'\nhost = "http://127.0.0.1:11434"\ntemperature = 0\nnum_ctx = 16384\nreasoning = "medium"\nconfidence_threshold = 0.6\n'
try:
    with target.open('x',encoding='utf-8') as f:f.write(text)
    target.chmod(0o600)
    print('Created config.server.toml; register a NEW case before analysis.')
except FileExistsError:
    print('Preserved existing config.server.toml; check its paths and model.')
PY
"$RR_SETUP_APP_DIR/.venv/bin/python" "$RR_SETUP_APP_DIR/deploy/preflight.py" --source "$RR_SETUP_APP_DIR" --data-root "$RR_SETUP_DATA_ROOT" --rrudrok "$RR_SETUP_RRUDROK" --model "$RR_SETUP_MODEL"
printf '%s\n' 'Setup completed. No capture, full analysis, external IOC query, security-group change or Docker group grant was performed.'
printf 'Run: sudo %q --config %q --mcp\n' "$RR_SETUP_APP_DIR/.venv/bin/rr-agent" "$RR_SETUP_APP_DIR/config.server.toml"
