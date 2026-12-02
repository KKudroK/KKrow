#!/usr/bin/env bash
# Build the separately verified f5a46fe git archive; never fetch an unpinned main.
set -Eeuo pipefail
umask 077
apply=0 source_dir=/opt/rrudrok-build-f5a46fe destination=/opt/rrudrok-tools/rrudrok
source_commit=f5a46feb0ebeaff449f6eb4fee2b502c373d878f
toolchain=1.97.1
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
while (($#)); do
  case "$1" in
    --apply) apply=1; shift;;
    --source) (($#>=2)) || die '--source requires a path'; source_dir=$2; shift 2;;
    --destination) (($#>=2)) || die '--destination requires a path'; destination=$2; shift 2;;
    --help|-h)
      printf '%s\n' 'sudo bash build_rrudrok.sh [--apply] [--source /opt/rrudrok-build-f5a46fe] [--destination /opt/rrudrok-tools/rrudrok]'
      printf '%s\n' 'Prerequisite: verify the supplied source archive against its external manifest first.'
      exit 0;;
    *) die "Unknown argument: $1";;
  esac
done
[[ $source_dir == /* && $source_dir != / && $destination == /* && $destination != / ]] || die 'Use dedicated absolute source and binary paths'
[[ -f $source_dir/Cargo.toml && -f $source_dir/Cargo.lock && -f $source_dir/crates/rrudrok-cli/Cargo.toml ]] || die 'Expected rrudrok workspace is missing'
source_dir=$(realpath -- "$source_dir")
lock_before=$(sha256sum "$source_dir/Cargo.lock" | cut -d' ' -f1)
printf 'Source=%s declared_commit=%s toolchain=%s Cargo.lock=%s\n' "$source_dir" "$source_commit" "$toolchain" "$lock_before"
if ((!apply)); then
  if [[ -f $destination ]]; then sha256sum "$destination"; "$destination" --version; else printf 'Not installed: %s\n' "$destination"; fi
  printf '%s\n' 'Read-only inventory complete; archive identity must be verified separately before --apply.'
  exit 0
fi
[[ $EUID == 0 && $(uname -m) == x86_64 ]] || die 'Run as root on x86_64 Linux'
. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04 ]] || die 'This deployment build is for Ubuntu 24.04'
[[ ! -e $destination && ! -e $destination.provenance.json ]] || die 'Existing binary or provenance is preserved; select a new destination or inspect it manually'
command -v python3 >/dev/null || die 'Python3 is needed to validate source metadata'
python3 - "$source_dir" <<'PY'
import sys,tomllib
from pathlib import Path
p=Path(sys.argv[1])
workspace=tomllib.loads((p/'Cargo.toml').read_text())
assert workspace['workspace']['package']['version']=='1.0.1', 'Unexpected source package version'
cli=tomllib.loads((p/'crates/rrudrok-cli/Cargo.toml').read_text())
assert cli['package']['name']=='rrudrok-cli', 'Unexpected CLI package'
PY
apt-get update
simulation=$(apt-get -s --no-remove install build-essential pkg-config ca-certificates curl) || die 'APT simulation failed'
if grep -Eq '^Remv |[1-9][0-9]* to remove' <<<"$simulation"; then die 'APT proposed package removals; nothing installed'; fi
DEBIAN_FRONTEND=noninteractive apt-get -y --no-remove install build-essential pkg-config ca-certificates curl

export RUSTUP_HOME="$source_dir/.toolchain/rustup"
export CARGO_HOME="$source_dir/.toolchain/cargo"
export RUSTUP_TOOLCHAIN="$toolchain"
install -d -m 0700 "$RUSTUP_HOME" "$CARGO_HOME"
stage=$(mktemp -d "$source_dir/.build-stage.XXXXXXXX")
printf 'Build staging (retained): %s\n' "$stage"
if [[ ! -x $CARGO_HOME/bin/rustup ]]; then
  curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time 120 \
    https://sh.rustup.rs -o "$stage/rustup-init.sh"
  sha256sum "$stage/rustup-init.sh"
  RUSTUP_INIT_SKIP_PATH_CHECK=yes sh "$stage/rustup-init.sh" -y --profile minimal --no-modify-path --default-toolchain "$toolchain"
else
  "$CARGO_HOME/bin/rustup" toolchain install "$toolchain" --profile minimal --no-self-update
fi
rustc=$("$CARGO_HOME/bin/rustup" which --toolchain "$toolchain" rustc)
cargo=$("$CARGO_HOME/bin/rustup" which --toolchain "$toolchain" cargo)
rust_version=$("$rustc" --version)
[[ $rust_version == 'rustc 1.97.1 (8bab26f4f 2026-07-14)' ]] || die "Unexpected Rust compiler: $rust_version"
printf '%s\n' "$rust_version"
"$cargo" --version
# Transient service owns the full compiler process group and enforces its deadline.
# HOME and shell profiles are unchanged; PATH is modified only for this child build.
systemd-run --quiet --wait --pipe --collect \
  --unit="rrudrok-build-f5a46fe-$(date -u +%Y%m%dT%H%M%SZ)-$$" \
  --property=MemoryMax=4G --property=CPUQuota=100% --property=TasksMax=256 \
  --property=RuntimeMaxSec=1800 --property=TimeoutStopSec=30 --property=KillMode=control-group \
  /usr/bin/env RUSTUP_HOME="$RUSTUP_HOME" CARGO_HOME="$CARGO_HOME" RUSTUP_TOOLCHAIN="$toolchain" \
  RUSTC="$rustc" CARGO_TARGET_DIR="$stage/target" CARGO_BUILD_JOBS=1 PATH="$CARGO_HOME/bin:$PATH" \
  "$cargo" build --manifest-path "$source_dir/Cargo.toml" --locked -p rrudrok-cli --release --jobs 1
lock_after=$(sha256sum "$source_dir/Cargo.lock" | cut -d' ' -f1)
[[ $lock_before == "$lock_after" ]] || die 'Cargo.lock changed during build; no binary installed'
binary="$stage/target/release/rrudrok"
[[ -x $binary ]] || die 'Build did not produce the expected executable'
binary_version=$("$binary" --version)
[[ $binary_version == 'rrudrok 1.0.1'* ]] || die "Unexpected built version: $binary_version"
printf '%s\n' "$binary_version"
parent=$(dirname -- "$destination")
install -d -m 0755 "$parent"
binary_stage=$(mktemp "$parent/.rrudrok-install.XXXXXXXX")
install -m 0755 "$binary" "$binary_stage"
# Hard-link creation refuses a destination that appeared during this build.
ln -T -- "$binary_stage" "$destination"
RR_BUILD_SOURCE="$source_dir" RR_BUILD_COMMIT="$source_commit" RR_BUILD_LOCK="$lock_before" RR_BUILD_RUST="$rust_version" RR_BUILD_BINARY="$destination" RR_BUILD_VERSION="$binary_version" python3 - <<'PY'
from datetime import datetime,timezone
import hashlib,json,os,platform
from pathlib import Path
p=Path(os.environ['RR_BUILD_BINARY'])
record={
    'source_commit':os.environ['RR_BUILD_COMMIT'],
    'source_identity_check':'supplied git archive verified separately against external manifest',
    'source_directory':os.environ['RR_BUILD_SOURCE'],
    'cargo_lock_sha256':os.environ['RR_BUILD_LOCK'],
    'rustc':os.environ['RR_BUILD_RUST'],
    'binary':str(p),'version':os.environ['RR_BUILD_VERSION'],
    'binary_sha256':hashlib.file_digest(p.open('rb'),'sha256').hexdigest(),
    'architecture':platform.machine(),'built_at':datetime.now(timezone.utc).isoformat(),
    'build_args':['--locked','-p','rrudrok-cli','--release','--jobs','1'],
}
with Path(str(p)+'.provenance.json').open('x',encoding='utf-8') as f: json.dump(record,f,indent=2)
print(json.dumps(record))
PY
printf 'Installed: %s\n' "$destination"
