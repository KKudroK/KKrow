"""Read-only integration check of the actual rrudrok JSON CLI and agent.

No analyze, cleanup, IOC lookup or generated code is executed.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from mcp_server.service import Service
from agent import InvestigationAgent

VIEWS="summary nodes pods diff processes code sockets between sessions secrets drift host-accesses indicators activities timeline log".split()


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--config",type=Path,required=True)
    parser.add_argument("--run",required=True)
    parser.add_argument("--output",type=Path,default=Path("validation/local-integration.json"))
    args=parser.parse_args()
    service=Service.from_config(args.config)
    rows=[]
    for view in VIEWS:
        result=service.call("get_result",{"run_id":args.run,"view":view,"limit":3})
        evidence=result.get("evidence",{})
        data=evidence.get("data")
        rows.append({"view":view,"status":result["status"],"evidence_id":evidence.get("id"),"raw_result_sha256":evidence.get("sha256"),"data_type":type(data).__name__,"top_level_fields":list(data)[:25] if isinstance(data,dict) else list(data[0])[:25] if isinstance(data,list) and data and isinstance(data[0],dict) else [],"truncated":evidence.get("truncated"),"error":result.get("error")})
    agent=InvestigationAgent(service,offline=True)
    agent.handle("/use "+args.run)
    answer=agent.handle("전체 요약")
    report=service.call("build_report",{"run_id":args.run,"format":"pdf"})
    record={"at":datetime.now(timezone.utc).isoformat(),"source_run":args.run,"scope":"Older local T2 evidence; not final replica W1. Read only queries and a new report.","views":rows,"agent_status":answer["status"],"graph_enabled":agent._graph is not None,"report":{k:v for k,v in report.items() if k!="path"},"passed":all(r["status"]=="ok" for r in rows) and answer["status"]=="ok" and report["status"]=="ok"}
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(record,ensure_ascii=False,indent=2),encoding="utf-8")
    print(json.dumps({"passed":record["passed"],"views":len(rows),"graph_enabled":record["graph_enabled"],"report":report.get("filename"),"output":str(args.output)},ensure_ascii=False))
    return 0 if record["passed"] else 1


if __name__=="__main__":raise SystemExit(main())
