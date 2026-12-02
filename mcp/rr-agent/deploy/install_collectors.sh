#!/usr/bin/env bash
# Official PodDump/KernelDump releases and exact-running-kernel Ubuntu symbols.
# Default is inventory only. Does not capture, reboot, change K3s or build rrudrok.
set -Eeuo pipefail
umask 077
apply=0 symbols=0 base=/opt/rrudrok-tools
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
while (($#)); do
  case "$1" in
    --apply) apply=1; shift;;
    --symbols) symbols=1; shift;;
    --base) (($#>=2)) || die '--base requires a path'; base=$2; shift 2;;
    -h|--help) printf '%s\n' 'sudo bash install_collectors.sh --apply [--symbols] [--base /opt/rrudrok-tools]'; exit 0;;
    *) die "Unknown argument: $1";;
  esac
done
[[ $base == /* && $base != / ]] || die 'Use a dedicated absolute tools directory'
kernel=$(uname -r)
[[ $kernel =~ ^[A-Za-z0-9.+_-]+$ ]] || die 'Unexpected kernel release'
if ((!apply)); then
  printf 'Read-only inventory: kernel=%s arch=%s tools=%s\n' "$kernel" "$(uname -m)" "$base"
  for candidate in "$base/poddump-v0.5.0/poddump" "$base/kerneldump-v1.4.0/kerneldump" "$base/compare/symbols/linux/ubuntu-$kernel.json"; do
    if [[ -f $candidate ]]; then sha256sum "$candidate"; else printf 'Missing: %s\n' "$candidate"; fi
  done
  exit 0
fi
[[ $EUID == 0 && $(uname -m) == x86_64 ]] || die 'Run as root on x86_64 Linux'
. /etc/os-release
[[ ${ID:-} == ubuntu ]] || die 'Ubuntu is required for this symbols workflow'
apt_checked() {
  local simulation
  simulation=$(apt-get -s --no-remove install "$@") || die 'APT simulation failed'
  if grep -Eq '^Remv |[1-9][0-9]* to remove' <<<"$simulation"; then die 'APT proposed removals; no packages installed'; fi
  DEBIAN_FRONTEND=noninteractive apt-get -y --no-remove install "$@"
}
apt-get update
apt_checked ca-certificates curl python3
install -d -m 0755 "$base"
stage=$(mktemp -d "$base/.collector-stage.XXXXXXXX")
# Keep the staging directory as provenance and to avoid deleting partial downloads.
printf 'Installation staging: %s\n' "$stage"
download_release() {
  local repo=$1 version=$2 binary=$3 expected=$4 dest="$base/$3-$2" asset
  install -d -m 0755 "$dest" "$stage/$binary"
  for asset in "$binary" manifest.json SHA256SUMS.txt source_commit.json; do
    curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 --retry 2 --connect-timeout 15 --max-time 180 \
      "https://github.com/KKudroK/$repo/releases/download/$version/$asset" -o "$stage/$binary/$asset"
  done
  (cd "$stage/$binary" && sha256sum -c SHA256SUMS.txt)
  printf '%s  %s\n' "$expected" "$stage/$binary/$binary" | sha256sum -c -
  for asset in "$binary" manifest.json SHA256SUMS.txt source_commit.json; do
    if [[ -e $dest/$asset ]]; then
      cmp -s "$dest/$asset" "$stage/$binary/$asset" || die "Existing file differs: $dest/$asset"
    else
      install -m 0644 "$stage/$binary/$asset" "$dest/$asset"
    fi
  done
  chmod 0755 "$dest/$binary"
  "$dest/$binary" --version
}
download_release PodDump v0.5.0 poddump 871c0387c2dd69e0a8cd90afbaf8f051e6ee799cd7a272e67f62250f1597b9e2
download_release KernelDump v1.4.0 kerneldump 140caff46cbc45d9b2483d1c5f64cd5986c59df9e6ed3618bb9306254ae2ea58
((symbols)) || exit 0

symbol_dir="$base/compare/symbols/linux"
isf="$symbol_dir/ubuntu-$kernel.json"
[[ ! -e $isf ]] || die "Existing ISF preserved: $isf; validate it separately instead of replacing it"
install -d -m 0755 "$symbol_dir"
apt_checked ubuntu-dbgsym-keyring golang-go git binutils
codename=${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}
[[ $codename =~ ^[a-z]+$ ]] || die 'Cannot identify Ubuntu codename'
cat >"$stage/rr-agent-ddebs.sources" <<EOF
Types: deb
URIs: http://ddebs.ubuntu.com/
Suites: $codename $codename-updates
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-dbgsym-keyring.gpg
EOF
if [[ -e /etc/apt/sources.list.d/rr-agent-ddebs.sources ]]; then
  cmp -s "$stage/rr-agent-ddebs.sources" /etc/apt/sources.list.d/rr-agent-ddebs.sources || die 'Existing ddebs configuration differs'
else
  install -m 0644 "$stage/rr-agent-ddebs.sources" /etc/apt/sources.list.d/rr-agent-ddebs.sources
fi
apt-get update
# Installing debug symbols does not install a different running kernel or reboot.
debug_package=
for package in "linux-image-unsigned-$kernel-dbgsym" "linux-image-$kernel-dbgsym"; do
  if apt-cache policy "$package" | grep -Eq 'Candidate: [^ (]'; then debug_package=$package; break; fi
done
[[ -n $debug_package ]] || die 'No debug package for this exact kernel ABI exists; do not use an adjacent kernel ISF'
apt_checked "$debug_package"
vmlinux=
for candidate in "/usr/lib/debug/boot/vmlinux-$kernel" "/usr/lib/debug/lib/modules/$kernel/vmlinux" "/usr/lib/debug/lib/modules/$kernel/vmlinux.debug"; do
  if [[ -s $candidate ]]; then vmlinux=$candidate; break; fi
done
[[ -n $vmlinux ]] || die 'Debug package installed but vmlinux was not found in expected locations'
running_build_id=$(python3 - <<'PY'
import struct
from pathlib import Path
b=Path('/sys/kernel/notes').read_bytes(); p=0
while p+12<=len(b):
    namesz,descsz,kind=struct.unpack_from('<III',b,p); p+=12
    name=b[p:p+namesz].rstrip(b'\0'); p+=(namesz+3)&~3
    desc=b[p:p+descsz]; p+=(descsz+3)&~3
    if name==b'GNU' and kind==3:
        print(desc.hex()); break
else:
    raise SystemExit('Running kernel GNU build ID unavailable')
PY
)
debug_build_id=$(readelf -n "$vmlinux" | awk '/Build ID:/ {print $3; exit}')
[[ -n $running_build_id && $running_build_id == "$debug_build_id" ]] || die "Kernel/debug build IDs differ: running=$running_build_id debug=$debug_build_id"
printf 'Exact kernel build ID verified: %s\n' "$running_build_id"

dwarf_commit=9f14607e0d339d463ea725fbd5c08aa7b7d40f75
dwarf_source="$base/compare/dwarf2json-v0.9.0"
if [[ ! -e $dwarf_source ]]; then
  git clone --depth 1 --branch v0.9.0 https://github.com/volatilityfoundation/dwarf2json.git "$dwarf_source"
fi
[[ $(git -C "$dwarf_source" rev-parse HEAD) == "$dwarf_commit" ]] || die 'Unexpected dwarf2json source commit'
[[ -z $(git -C "$dwarf_source" status --porcelain --untracked-files=no) ]] || die 'Preserve locally edited dwarf2json; aborting build'
(cd "$dwarf_source" && GOTOOLCHAIN=local go build -trimpath -o "$stage/dwarf2json")
"$stage/dwarf2json" --version
printf '%s\n' 'Generating ISF; this may require substantial RAM. Run before loading Ollama.'
# Keep resource limits below host RAM; failure preserves .partial without claiming success.
timeout --signal=TERM --kill-after=20 1800 systemd-run --quiet --wait --pipe --collect \
  --property=MemoryMax=6G --property=CPUQuota=100% --property=TasksMax=128 \
  /usr/bin/env GOGC=30 GOMEMLIMIT=5GiB "$stage/dwarf2json" linux --elf "$vmlinux" >"$isf.partial"
python3 - "$isf.partial" "$kernel" <<'PY'
import base64,json,sys
with open(sys.argv[1],encoding='utf-8') as f: d=json.load(f)
for name in ('task_struct','mm_struct','file','sock'):
    if name not in d.get('user_types',{}): raise SystemExit('Missing kernel type: '+name)
for name in ('init_task','linux_banner'):
    if name not in d.get('symbols',{}): raise SystemExit('Missing kernel symbol: '+name)
banner=d['symbols']['linux_banner'].get('constant_data')
if banner and sys.argv[2].encode() not in base64.b64decode(banner): raise SystemExit('ISF banner kernel differs')
print('ISF JSON, required types/symbols, and available banner validated')
PY
# No previous final ISF is replaced.
ln "$isf.partial" "$isf"
RR_SYMBOL_ISF="$isf" RR_SYMBOL_VMLINUX="$vmlinux" RR_SYMBOL_BUILD_ID="$running_build_id" RR_SYMBOL_DWARF_COMMIT="$dwarf_commit" RR_SYMBOL_PACKAGE="$debug_package" python3 - <<'PY'
import hashlib,json,os,subprocess
from pathlib import Path
p=Path(os.environ['RR_SYMBOL_ISF'])
meta={k.removeprefix('RR_SYMBOL_').lower():v for k,v in os.environ.items() if k.startswith('RR_SYMBOL_')}
meta['sha256']=hashlib.file_digest(p.open('rb'),'sha256').hexdigest()
meta['kernel_release']=subprocess.check_output(['uname','-r'],text=True).strip()
meta['debug_package_version']=subprocess.check_output(['dpkg-query','-W','-f=${Version}',meta['package']],text=True)
with Path(str(p)+'.provenance.json').open('x',encoding='utf-8') as f: json.dump(meta,f,indent=2)
print(json.dumps(meta))
PY
printf 'Ready: %s\n' "$isf"
