"""Package only authored source; exclude evidence, keys and local runtimes."""
from pathlib import Path
import hashlib
import json
import zipfile

root=Path(__file__).resolve().parents[1]
paths=[]
for name in ("agent","mcp_server","sandbox","scripts","deploy","templates","tests","evaluations"):
    for path in (root/name).rglob("*"):
        if path.is_file() and "__pycache__" not in path.parts and path.suffix in {".py",".json",".j2",".sh"}:
            paths.append(path)
    if name=="sandbox":paths.append(root/"sandbox"/"Dockerfile")
paths += [root/name for name in ("cli.py","config.toml","pyproject.toml","README.md","VALIDATION.md",".gitignore")]
paths=sorted(set(paths))
manifest={str(p.relative_to(root)).replace("\\","/"):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
out=root/"dist"
out.mkdir(exist_ok=True)
target=out/"rr-agent-0.1.0-source.zip"
with zipfile.ZipFile(target,"w",zipfile.ZIP_DEFLATED) as archive:
    for path in paths:archive.write(path,"rr-agent/"+path.relative_to(root).as_posix())
    archive.writestr("rr-agent/source-manifest.json",json.dumps(manifest,ensure_ascii=False,indent=2))
record={"filename":target.name,"files":len(paths),"sha256":hashlib.sha256(target.read_bytes()).hexdigest(),"size":target.stat().st_size}
(out/"release.json").write_text(json.dumps(record,indent=2),encoding="utf-8")
print(json.dumps(record))
