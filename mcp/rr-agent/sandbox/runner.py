"""Container entrypoint for CodeAct; stdin/stdout form a bounded JSON relay."""

import hashlib
import json
import sys
import traceback

MAX_INPUT_BYTES = 1024 * 1024
MAX_SOURCE_BYTES = 64 * 1024
_input = sys.stdin.buffer
_output = sys.stdout
_next_id = 0


def _receive():
    line = _input.readline(MAX_INPUT_BYTES + 1)
    if not line or len(line) > MAX_INPUT_BYTES or not line.endswith(b"\n"):
        raise RuntimeError("Missing or oversized relay response")
    return json.loads(line)


def main():
    request = _receive()
    code, run_id = request.get("code"), request.get("run_id")
    if not isinstance(code, str) or len(code.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise ValueError("Code must be a string of at most 65536 UTF-8 bytes")
    if not isinstance(run_id, str) or not run_id:
        raise ValueError("run_id is required")

    def call(name, arguments):
        global _next_id
        _next_id += 1
        message = {"name": name, "arguments": arguments, "id": _next_id}
        _output.write("\n@@TOOL " + json.dumps(message, ensure_ascii=True) + "\n")
        _output.flush()
        response = _receive()
        if response.get("id") != _next_id:
            raise RuntimeError("Relay response id mismatch")
        if not response.get("ok"):
            raise RuntimeError(response.get("error", "Tool failed"))
        return response.get("result")

    def get_result(view="summary", **arguments):
        arguments["view"] = view
        arguments.setdefault("run_id", run_id)
        return call("get_result", arguments)

    def find_rows(view, where=None, fields=None, limit=20, **arguments):
        arguments.update(view=view, limit=limit)
        if where is not None:
            arguments["where"] = where
        if fields is not None:
            arguments["fields"] = fields
        arguments.setdefault("run_id", run_id)
        return call("find_rows", arguments)

    def extract_iocs(**arguments):
        arguments.setdefault("run_id", run_id)
        return call("extract_iocs", arguments)

    def get_evidence(evidence_id=None, **arguments):
        if evidence_id is not None:
            arguments["evidence_id"] = evidence_id
        arguments.setdefault("run_id", run_id)
        return call("get_evidence", arguments)

    namespace = {
        "__name__": "__codeact__",
        "get_result": get_result,
        "find_rows": find_rows,
        "extract_iocs": extract_iocs,
        "get_evidence": get_evidence,
        "run_id": run_id,
    }
    status = "ok"
    try:
        exec(compile(code, "<codeact>", "exec"), namespace)
    except BaseException:
        status = "error"
        traceback.print_exc(limit=8)
    _output.write("\n@@DONE " + json.dumps({
        "status": status,
        "code_sha256": hashlib.sha256(code.encode("utf-8")).hexdigest(),
    }) + "\n")
    _output.flush()


if __name__ == "__main__":
    main()
