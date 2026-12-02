#!/usr/bin/env bash
# Recover exact Canonical kernel build symbols without adding a PPA or apt work.
set -Eeuo pipefail
umask 077
mode=inventory
work=/opt/rrudrok-tools/compare/kernel-7.0.0-1018-aws
symbol_dir=/opt/rrudrok-tools/compare/symbols/linux
kernel=7.0.0-1018-aws
build_id=7c30dc1042238ba3a801efb66320760615c932b4
filename=linux-image-unsigned-7.0.0-1018-aws-dbgsym_7.0.0-1018.19~24.04.1_amd64.ddeb
package_sha=7862ff6d593ff5adcb4a5208382c85e2e1d04a083b5c731374f8ac2cf61c5704
package_size=1939011288
changes_sha=72728dde434a3da52ed96501006dc47002767bee3d6061a955fbca60f6cd105f
changes_name=linux-aws-7.0_7.0.0-1018.19~24.04.1_amd64.changes
dwarf_commit=9f14607e0d339d463ea725fbd5c08aa7b7d40f75
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
while (($#)); do
  case "$1" in
    --prepare) [[ $mode == inventory ]] || die 'Choose one phase'; mode=prepare; shift;;
    --generate) [[ $mode == inventory ]] || die 'Choose one phase'; mode=generate; shift;;
    --work) (($#>=2)) || die '--work needs a path'; work=$2; shift 2;;
    --help|-h)
      printf '%s\n' 'sudo bash complete_symbols.sh --prepare  # download/extract/verify exact build'
      printf '%s\n' 'sudo bash complete_symbols.sh --generate # separate opt-in after Rust build and model unload'
      printf '%s\n' 'Default is read-only. No apt, PPA configuration, kernel install, capture or reboot.'
      exit 0;;
    *) die "Unknown argument: $1";;
  esac
done
[[ $work == /* && $work != / ]] || die 'Use a dedicated absolute work directory'
if [[ $mode == inventory ]]; then
  printf 'Expected kernel=%s build_id=%s work=%s\n' "$kernel" "$build_id" "$work"
  for item in source.ddeb source.ddeb.partial prepared.json; do
    if [[ -e $work/$item ]]; then stat -c '%n %s bytes' "$work/$item"; else printf 'Missing: %s\n' "$work/$item"; fi
  done
  exit 0
fi
[[ $EUID == 0 && $(uname -m) == x86_64 && $(uname -r) == "$kernel" ]] || die 'Run as root on the original x86_64 kernel; no adjacent ISF is allowed'
for command in python3 sha256sum curl dpkg-deb readelf; do command -v "$command" >/dev/null || die "Missing $command (this script does not run apt)"; done
install -d -m 0755 "$work"
running_id=$(python3 - <<'PY'
import struct
from pathlib import Path
b=Path('/sys/kernel/notes').read_bytes(); p=0
while p+12<=len(b):
    n,d,k=struct.unpack_from('<III',b,p); p+=12
    name=b[p:p+n].rstrip(b'\0'); p+=(n+3)&~3
    desc=b[p:p+d]; p+=(d+3)&~3
    if name==b'GNU' and k==3: print(desc.hex()); break
else: raise SystemExit('Running kernel GNU build ID unavailable')
PY
)
[[ $running_id == "$build_id" ]] || die 'Running kernel build ID differs from this pinned package workflow'

if [[ $mode == prepare ]]; then
  if [[ ! -e $work/source.changes ]]; then
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 20 --max-time 120 \
      "https://launchpadlibrarian.net/884672007/$changes_name" -o "$work/source.changes"
  fi
  printf '%s  %s\n' "$changes_sha" "$work/source.changes" | sha256sum -c -
  python3 - "$work/source.changes" "$filename" "$package_sha" "$package_size" <<'PY'
from pathlib import Path
import sys
s=Path(sys.argv[1]).read_text(); section=''; found=False
for line in s.splitlines():
    if line and not line.startswith(' '): section=line
    if section=='Checksums-Sha256:' and line.split()==sys.argv[3:4]+sys.argv[4:5]+sys.argv[2:3]: found=True
if not found: raise SystemExit('Package digest/size absent from pinned Canonical build metadata')
PY
  if [[ ! -e $work/source.ddeb ]]; then
    if [[ -e $work/source.ddeb.partial ]]; then
      [[ $(stat -c %s "$work/source.ddeb.partial") == "$package_size" ]] || die 'Existing source.ddeb.partial is incomplete; wait for the already-started download, do not duplicate it'
    else
      printf '%s\n' 'Downloading 1.94 GB official exact-kernel debug package.'
      curl --fail --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 20 --max-time 1800 \
        "https://launchpadlibrarian.net/884672019/$filename" -o "$work/source.ddeb.partial"
    fi
    printf '%s  %s\n' "$package_sha" "$work/source.ddeb.partial" | sha256sum -c -
    ln -- "$work/source.ddeb.partial" "$work/source.ddeb"
  fi
  [[ $(stat -c %s "$work/source.ddeb") == "$package_size" ]] || die 'Incorrect package size'
  printf '%s  %s\n' "$package_sha" "$work/source.ddeb" | sha256sum -c -
  [[ $(dpkg-deb --field "$work/source.ddeb" Package) == linux-image-unsigned-7.0.0-1018-aws-dbgsym ]] || die 'Unexpected ddeb package name'
  [[ $(dpkg-deb --field "$work/source.ddeb" Version) == '7.0.0-1018.19~24.04.1' ]] || die 'Unexpected ddeb version'
  [[ $(dpkg-deb --field "$work/source.ddeb" Architecture) == amd64 ]] || die 'Unexpected ddeb architecture'
  if [[ ! -e $work/extracted ]]; then
    [[ $(df -k --output=avail "$work" | tail -n1 | tr -d ' ') -gt 12*1024*1024 ]] || die 'Need 12 GiB free for debug extraction'
    extract_stage=$(mktemp -d "$work/extracted.partial.XXXXXXXX")
    dpkg-deb --extract "$work/source.ddeb" "$extract_stage"
    mv -T -- "$extract_stage" "$work/extracted"
  fi
  vmlinux=
  for path in "$work/extracted/usr/lib/debug/boot/vmlinux-$kernel" "$work/extracted/usr/lib/debug/lib/modules/$kernel/vmlinux" "$work/extracted/usr/lib/debug/lib/modules/$kernel/vmlinux.debug"; do
    if [[ -s $path ]]; then vmlinux=$path; break; fi
  done
  [[ -n $vmlinux ]] || die 'Extracted package has no expected vmlinux file'
  debug_id=$(readelf -n "$vmlinux" | awk '/Build ID:/ {print $3; exit}')
  [[ $debug_id == "$build_id" ]] || die "Exact kernel ELF build ID mismatch: $debug_id"
  SYMBOL_WORK="$work" SYMBOL_ELF="$vmlinux" SYMBOL_BUILD_ID="$build_id" SYMBOL_DDEB_SHA="$package_sha" SYMBOL_CHANGES_SHA="$changes_sha" python3 - <<'PY'
from pathlib import Path
import hashlib,json,os
w=Path(os.environ['SYMBOL_WORK']); p=Path(os.environ['SYMBOL_ELF'])
meta={'vmlinux':str(p),'vmlinux_sha256':hashlib.file_digest(p.open('rb'),'sha256').hexdigest(),'kernel_release':'7.0.0-1018-aws','kernel_build_id':os.environ['SYMBOL_BUILD_ID'],'package_sha256':os.environ['SYMBOL_DDEB_SHA'],'changes_sha256':os.environ['SYMBOL_CHANGES_SHA'],'package_url':'https://launchpadlibrarian.net/884672019/linux-image-unsigned-7.0.0-1018-aws-dbgsym_7.0.0-1018.19~24.04.1_amd64.ddeb','build_api':'https://api.launchpad.net/1.0/~canonical-kernel-team/+archive/ubuntu/ppa/+build/33963950'}
out=w/'prepared.json'
if out.exists():
    if json.loads(out.read_text())!=meta: raise SystemExit('Existing preparation metadata differs')
else:
    with out.open('x',encoding='utf-8') as f: json.dump(meta,f,indent=2)
print(json.dumps(meta))
PY
  printf '%s\n' 'Exact kernel symbols prepared. Generation is a separate --generate action.'
  exit 0
fi

[[ -s $work/prepared.json ]] || die 'Run --prepare first'
for command in git go systemd-run; do command -v "$command" >/dev/null || die "Missing $command (no apt is run here)"; done
# Inspect actual process RSS before the large DWARF parse; never overlap Rust compilation.
python3 - <<'PY'
from pathlib import Path
heavy=[]; rust=[]
for p in Path('/proc').iterdir():
    if not p.name.isdigit(): continue
    try:
        name=(p/'comm').read_text().strip(); rss=0
        for l in (p/'status').read_text().splitlines():
            if l.startswith('VmRSS:'): rss=int(l.split()[1])
        if name in ('cargo','rustc'): rust.append({'pid':p.name,'name':name,'rss_kib':rss})
        if name in ('cargo','rustc','ollama','ld','ld.lld','cc1','cc1plus'): heavy.append({'pid':p.name,'name':name,'rss_kib':rss})
    except (OSError,ValueError): pass
import json
print('Resource check:',json.dumps(heavy))
if rust: raise SystemExit('Rust build is still running; wait before --generate')
mem={l.split(':')[0]:int(l.split()[1]) for l in Path('/proc/meminfo').read_text().splitlines() if l.startswith('MemAvailable:')}
if mem.get('MemAvailable',0)<5*1024*1024: raise SystemExit('Need 5 GiB available RAM; unload the model or wait for other jobs')
if sum(p['rss_kib'] for p in heavy if p['name']=='ollama')>256*1024: raise SystemExit('Ollama model appears loaded; unload before ISF generation')
PY
vmlinux=$(python3 - "$work/prepared.json" "$build_id" <<'PY'
import hashlib,json,sys
from pathlib import Path
m=json.loads(Path(sys.argv[1]).read_text()); p=Path(m['vmlinux'])
if m['kernel_build_id']!=sys.argv[2] or hashlib.file_digest(p.open('rb'),'sha256').hexdigest()!=m['vmlinux_sha256']: raise SystemExit('Prepared ELF metadata/hash differs')
print(p)
PY
)
[[ $(readelf -n "$vmlinux" | awk '/Build ID:/ {print $3; exit}') == "$build_id" ]] || die 'Prepared ELF build ID changed'
dwarf_source=/opt/rrudrok-tools/compare/dwarf2json-v0.9.0
if [[ ! -e $dwarf_source ]]; then git clone --depth 1 --branch v0.9.0 https://github.com/volatilityfoundation/dwarf2json.git "$dwarf_source"; fi
[[ $(git -C "$dwarf_source" rev-parse HEAD) == "$dwarf_commit" ]] || die 'Unexpected dwarf2json commit'
[[ -z $(git -C "$dwarf_source" status --porcelain --untracked-files=no) ]] || die 'dwarf2json has tracked edits; preserving them'
if [[ ! -x $work/dwarf2json ]]; then (cd "$dwarf_source" && GOTOOLCHAIN=local go build -trimpath -o "$work/dwarf2json"); fi
install -d -m 0755 "$symbol_dir"
isf="$symbol_dir/ubuntu-$kernel.json"
[[ ! -e $isf ]] || die 'Existing final ISF preserved; inspect it rather than overwriting'
partial=$(mktemp "$symbol_dir/ubuntu-$kernel.json.partial.XXXXXXXX")
systemd-run --quiet --wait --pipe --collect --unit="rr-agent-isf-$(date -u +%Y%m%dT%H%M%SZ)-$$" \
  --property=MemoryMax=6G --property=CPUQuota=100% --property=TasksMax=128 --property=RuntimeMaxSec=1800 --property=TimeoutStopSec=30 --property=KillMode=control-group \
  /usr/bin/env GOGC=30 GOMEMLIMIT=5GiB "$work/dwarf2json" linux --elf "$vmlinux" >"$partial"
python3 - "$partial" "$kernel" <<'PY'
import base64,json,sys
from pathlib import Path
d=json.loads(Path(sys.argv[1]).read_text())
for n in ('task_struct','mm_struct','file','sock'):
    if n not in d.get('user_types',{}): raise SystemExit('Missing type '+n)
for n in ('init_task','linux_banner'):
    if n not in d.get('symbols',{}): raise SystemExit('Missing symbol '+n)
banner=d['symbols']['linux_banner'].get('constant_data')
if banner and sys.argv[2].encode() not in base64.b64decode(banner): raise SystemExit('Kernel banner differs')
print('ISF JSON structure, kernel types/symbols and available banner verified')
PY
ln -- "$partial" "$isf"
python3 - "$work/prepared.json" "$isf" "$dwarf_commit" <<'PY'
import hashlib,json,sys
from pathlib import Path
m=json.loads(Path(sys.argv[1]).read_text()); p=Path(sys.argv[2])
m.update({'dwarf2json_commit':sys.argv[3],'isf_sha256':hashlib.file_digest(p.open('rb'),'sha256').hexdigest(),'isf':str(p)})
with Path(str(p)+'.provenance.json').open('x',encoding='utf-8') as f:json.dump(m,f,indent=2)
print(json.dumps(m))
PY
printf 'Ready: %s\n' "$isf"
