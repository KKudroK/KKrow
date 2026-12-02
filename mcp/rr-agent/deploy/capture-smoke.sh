#!/usr/bin/env bash
# New benign smoke capture only; never reuses the historical final W1 evidence.
set -Eeuo pipefail
umask 077

usage() {
  cat <<'EOF'
sudo bash capture-smoke.sh --node NODE --isf /absolute/kernel.isf.json \
  --namespace EXISTING_NS --pod BENIGN_POD [--pod BENIGN_POD2]
sudo bash capture-smoke.sh --node NODE --isf /absolute/kernel.isf.json \
  --create-fixture --image python:3.12-slim

Options: --evidence-root /evidence --replicas 2 --min-free-gib 4
         --poddump /opt/rrudrok-tools/poddump-v0.5.0/poddump
         --kerneldump /opt/rrudrok-tools/kerneldump-v1.4.0/kerneldump
Creation is opt-in. Existing resources and evidence are never deleted.
The selected node must be this collector host. No full-memory AVML is run.
EOF
}
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
namespace='' node='' isf='' image='' create=0 replicas=2 min_free_gib=4
evidence_root=/evidence
poddump=/opt/rrudrok-tools/poddump-v0.5.0/poddump
kerneldump=/opt/rrudrok-tools/kerneldump-v1.4.0/kerneldump
pods=()
while (($#)); do
  case "$1" in
    --create-fixture) create=1; shift;;
    --namespace|--node|--isf|--image|--replicas|--evidence-root|--min-free-gib|--poddump|--kerneldump|--pod)
      (($# >= 2)) || die "Missing value for $1"
      key=$1 value=$2; shift 2
      case "$key" in
        --namespace) namespace=$value;; --node) node=$value;; --isf) isf=$value;;
        --image) image=$value;; --replicas) replicas=$value;;
        --evidence-root) evidence_root=$value;; --min-free-gib) min_free_gib=$value;;
        --poddump) poddump=$value;; --kerneldump) kerneldump=$value;;
        --pod) pods+=("$value");;
      esac;;
    --help|-h) usage; exit 0;;
    *) die "Unknown option $1";;
  esac
done
[[ $EUID == 0 ]] || die 'Run on the analysis node as root.'
[[ -n $node && $isf == /* && -s $isf ]] || die 'Explicit --node and existing absolute --isf are required.'
[[ $evidence_root == /* ]] || die 'Evidence root must be absolute.'
[[ $replicas =~ ^[12]$ && $min_free_gib =~ ^[1-9][0-9]*$ ]] || die 'Use 1 or 2 replicas and a positive disk threshold.'
for cmd in python3 timeout sha256sum df hostname; do command -v "$cmd" >/dev/null || die "Missing $cmd"; done
[[ -x $poddump && -x $kerneldump ]] || die 'Install the real PodDump v0.5.0 and KernelDump v1.4.0 first.'
[[ $(sha256sum "$poddump" | cut -d' ' -f1) == 871c0387c2dd69e0a8cd90afbaf8f051e6ee799cd7a272e67f62250f1597b9e2 ]] || die 'Unexpected PodDump binary hash.'
[[ $(sha256sum "$kerneldump" | cut -d' ' -f1) == 140caff46cbc45d9b2483d1c5f64cd5986c59df9e6ed3618bb9306254ae2ea58 ]] || die 'Unexpected KernelDump binary hash.'
if command -v kubectl >/dev/null; then kube=(kubectl); elif command -v k3s >/dev/null; then kube=(k3s kubectl); else die 'kubectl/k3s missing'; fi
[[ -d $evidence_root ]] || die 'Evidence root must already exist.'
available=$(df -B1 --output=avail "$evidence_root" | tail -n1 | tr -d ' ')
((available >= min_free_gib * 1024 * 1024 * 1024)) || die 'Insufficient free evidence disk.'
node_json=$("${kube[@]}" get node "$node" -o json)
printf '%s' "$node_json" | python3 -c '
import json,sys,subprocess
n=json.load(sys.stdin); local=set(subprocess.check_output(["hostname","-I"],text=True).split())
ips={a["address"] for a in n["status"]["addresses"] if a["type"]=="InternalIP"}
if not local.intersection(ips): sys.exit("Selected node is not this collector host")
host_boot=open("/proc/sys/kernel/random/boot_id").read().strip()
if n["status"]["nodeInfo"]["bootID"].lower()!=host_boot.lower(): sys.exit("Node and host boot IDs differ")
if n["status"]["nodeInfo"]["kernelVersion"]!=subprocess.check_output(["uname","-r"],text=True).strip(): sys.exit("Node and host kernels differ")
'
if ((create)); then
  [[ -n $image && -z $namespace && ${#pods[@]} == 0 ]] || die 'Fixture mode requires --image and a generated new namespace; do not pass --namespace/--pod.'
else
  [[ -n $namespace && ${#pods[@]} -gt 0 && -z $image ]] || die 'Select existing benign --namespace/--pod or explicitly use --create-fixture --image.'
fi
run="rr-agent-smoke-$(date -u +%Y%m%dT%H%M%SZ | tr 'A-Z' 'a-z')-$(python3 -c 'import secrets;print(secrets.token_hex(2))')"
base="$evidence_root/$run"
[[ ! -e $base ]] || die 'Evidence directory already exists.'
mkdir -m 700 "$base"
mkdir -m 700 "$base/oracle" "$base/metadata"
printf '%s\n' "$run" > "$base/metadata/run.txt"
printf '%s\n' "$node_json" > "$base/metadata/node.json"
uname -a > "$base/metadata/uname.txt"
cat /proc/sys/kernel/random/boot_id > "$base/metadata/boot-id.txt"
sha256sum "$poddump" "$kerneldump" "$isf" > "$base/metadata/tools-isf.sha256"
date -u +%FT%TZ > "$base/metadata/started-at.txt"
# Oracle files describe intended workload and API state; they are not analyzer inputs.
if ((create)); then
  namespace=$run
  export SMOKE_NAMESPACE="$namespace" SMOKE_NODE="$node" SMOKE_IMAGE="$image" SMOKE_REPLICAS="$replicas"
  python3 - <<'PY' > "$base/oracle/fixture.json"
import json,os
ns=os.environ['SMOKE_NAMESPACE']
program='''import os,time,threading
state={"marker":"RR_AGENT_SMOKE_V1","pod":os.environ["POD_NAME"],"purpose":"benign rr-agent capture verification","records":[{"sequence":i,"status":"ready"} for i in range(32)]}
def idle():
    while True: time.sleep(1)
threading.Thread(target=idle,daemon=True).start()
print(state["marker"],state["pod"],flush=True)
while True: time.sleep(5)
'''
podspec={"nodeName":os.environ['SMOKE_NODE'],"automountServiceAccountToken":False,
 "securityContext":{"runAsNonRoot":True,"runAsUser":65534,"runAsGroup":65534,"seccompProfile":{"type":"RuntimeDefault"}},
 "containers":[{"name":"benign-marker","image":os.environ['SMOKE_IMAGE'],"imagePullPolicy":"IfNotPresent",
 "command":["python3","-u","-c",program],"env":[{"name":"POD_NAME","valueFrom":{"fieldRef":{"fieldPath":"metadata.name"}}}],
 "resources":{"requests":{"cpu":"10m","memory":"32Mi"},"limits":{"cpu":"200m","memory":"128Mi"}},
 "securityContext":{"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}}}]}
items=[{"apiVersion":"v1","kind":"Namespace","metadata":{"name":ns,"labels":{"rr-agent-smoke":ns}}},
 {"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"benign-marker","namespace":ns},"spec":{
 "replicas":int(os.environ['SMOKE_REPLICAS']),"selector":{"matchLabels":{"app":"benign-marker"}},
 "template":{"metadata":{"labels":{"app":"benign-marker"}},"spec":podspec}}}]
json.dump({"apiVersion":"v1","kind":"List","items":items},open('/dev/stdout','w'),indent=2)
PY
  # create refuses a preexisting namespace; no existing workload is patched.
  "${kube[@]}" create -f "$base/oracle/fixture.json" > "$base/oracle/create.log"
  "${kube[@]}" -n "$namespace" rollout status deployment/benign-marker --timeout=180s
  mapfile -t pods < <("${kube[@]}" -n "$namespace" get pods -l app=benign-marker -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
  [[ ${#pods[@]} == "$replicas" ]] || die 'Unexpected fixture pod count.'
fi
printf '%s\n' "$namespace" > "$base/metadata/namespace.txt"
export SMOKE_BASE="$base" SMOKE_NODE="$node" SMOKE_ISF="$isf" SMOKE_RUN="$run"
selected=()
for pod in "${pods[@]}"; do
  [[ $pod =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || die "Invalid pod name: $pod"
  [[ " ${selected[*]} " != *" $pod "* ]] || die "Duplicate pod: $pod"
  selected+=("$pod")
  "${kube[@]}" -n "$namespace" get pod "$pod" -o json > "$base/oracle/$pod.json"
  uid=$(python3 - "$base/oracle/$pod.json" "$node" <<'PY'
import json,sys
p=json.load(open(sys.argv[1]))
if p['spec'].get('nodeName')!=sys.argv[2]: sys.exit('Selected pod is on a different node')
if not any(c.get('type')=='Ready' and c.get('status')=='True' for c in p['status'].get('conditions',[])): sys.exit('Selected pod is not Ready')
print(p['metadata']['uid'])
PY
)
  printf '%s\t%s\n' "$pod" "$uid" >> "$base/metadata/pods.tsv"
done
capture_failed=0
capture() {
  local name=$1; shift
  date -u +%FT%TZ > "$base/metadata/$name.started-at.txt"
  local rc=0
  timeout --signal=TERM --kill-after=15s 300s "$@" > "$base/metadata/$name.log" 2>&1 || rc=$?
  printf '%s\n' "$rc" > "$base/metadata/$name.exit"
  date -u +%FT%TZ > "$base/metadata/$name.ended-at.txt"
  ((rc == 0)) || capture_failed=1
}
while IFS=$'\t' read -r pod uid; do
  capture "pod-$pod" "$poddump" --pod "$uid" --output "$base/pod-$pod"
done < "$base/metadata/pods.tsv"
capture kernel "$kerneldump" --output "$base/kernel"
date -u +%FT%TZ > "$base/metadata/ended-at.txt"
export SMOKE_CAPTURE_FAILED="$capture_failed"
python3 - <<'PY'
import hashlib,json,os,pathlib
b=pathlib.Path(os.environ['SMOKE_BASE']); rows=[s.split('\t') for s in (b/'metadata/pods.tsv').read_text().splitlines()]
missing=[]; manifests=[]; cores=[]; manifest_states=[]
for name,uid in rows:
    d=b/('pod-'+name); p=d/'manifest.json'
    if not p.is_file(): missing.append(str(p))
    else:
        manifests.append(str(p)); cores.append(str(d)); m=json.loads(p.read_text())
        targets=m.get('processes',[])
        manifest_states.append({'kind':'PodDump','pod':name,'status':m.get('status','unknown'),
            'target_statuses':[t.get('status',t.get('capture_status','unknown')) for t in targets]})
        if not targets: missing.append(str(p)+': no process targets')
        for t in targets:
            f=t.get('file') or t.get('partial_file') or t.get('core') or t.get('core_file')
            if t.get('status') in ('complete','partial') and (not f or not (d/f).is_file()): missing.append(str(d/f) if f else str(p)+': missing target core field')
kp=b/'kernel/manifest.json'
if not kp.is_file(): missing.append(str(kp))
else:
    m=json.loads(kp.read_text()); manifest_states.append({'kind':'KernelDump','status':m.get('status','unknown'),'errors':m.get('errors',[])})
    artifact=m.get('artifact')
    if not artifact or not (kp.parent/artifact).is_file(): missing.append(str(kp.parent/artifact) if artifact else str(kp)+': missing artifact field')
finished=os.environ['SMOKE_CAPTURE_FAILED']=='0' and not missing
policy_complete=finished and all(s['status'] in ('complete','complete_for_policy') and all(v=='complete' for v in s.get('target_statuses',[])) for s in manifest_states)
case={'version':1,'cluster':os.environ['SMOKE_RUN'],'nodes':[{'kernel_dump':str(b/'kernel'),'isf':os.environ['SMOKE_ISF'],'pod_manifests':manifests,'pod_core_dirs':cores}]}
candidate=b/('case.json' if policy_complete else 'case.partial.json')
candidate.write_text(json.dumps(case,indent=2)+'\n')
status={'collector_workflow_finished':finished,'capture_complete_under_collector_policy':policy_complete,'full_memory_capture':False,'atomic_snapshot':False,'run':os.environ['SMOKE_RUN'],'node':os.environ['SMOKE_NODE'],'missing_paths':missing,
 'manifest_states':manifest_states,
 'collector_failed':os.environ['SMOKE_CAPTURE_FAILED']!='0','analysis_executed':False,'oracle_is_analysis_input':False,
 'historical_final_w1':False,'limitations':['Sequential pod and kernel captures; no atomic snapshot.','No daemon core or full-memory AVML collected.','Collector success does not establish forensic analysis coverage.']}
(b/'capture-status.json').write_text(json.dumps(status,indent=2)+'\n')
with (b/'SHA256SUMS').open('w') as out:
    for p in sorted(b.rglob('*')):
        if p.is_file() and p.name!='SHA256SUMS':
            h=hashlib.sha256()
            with p.open('rb') as f:
                for chunk in iter(lambda:f.read(8*1024*1024),b''): h.update(chunk)
            out.write(h.hexdigest()+'  '+str(p.relative_to(b))+'\n')
print(json.dumps(status,indent=2)); print('Case:',candidate)
if not policy_complete: raise SystemExit(2)
PY
printf 'Evidence: %s\nNamespace retained: %s\n' "$base" "$namespace"
