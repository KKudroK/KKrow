#!/usr/bin/env python3
"""Evaluate Schema v13 17-verb fundamental provenance activities against RS01-RS10 answer keys.

Scoring is strictly read-only against analysis.db (never alters rrudrok behavior).
For any missed expected action, the script inspects Layer 1-3 raw evidence tables
to classify the exact root cause:
  - 'verb_mismatch_only': matching activity exists under a different verb
  - 'activity_projection_gap': raw evidence IS present in DB tables, not projected to an activity
  - 'evicted_or_not_captured': neither activities nor raw DB tables contain the expected marker
"""
import argparse
import json
import sqlite3
from pathlib import Path


def decompress_lz4_block(src: bytes, raw_len: int) -> bytes:
    """Decode raw LZ4 block bytes (matching crates/rrudrok-storage/src/lz4_block.rs)."""
    out = bytearray()
    i = 0
    n = len(src)
    while i < n:
        token = src[i]
        i += 1
        lit_len = token >> 4
        if lit_len == 15:
            while i < n:
                b = src[i]
                i += 1
                lit_len += b
                if b != 255:
                    break
        out.extend(src[i : i + lit_len])
        i += lit_len
        if i >= n:
            break
        offset = src[i] | (src[i + 1] << 8)
        i += 2
        if offset == 0 or offset > len(out):
            break
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while i < n:
                b = src[i]
                i += 1
                match_len += b
                if b != 255:
                    break
        for _ in range(match_len):
            out.append(out[-offset])
    return bytes(out[:raw_len])


def load_blob_text(db: sqlite3.Connection, sha_blob: bytes, cache: dict) -> str:
    if not sha_blob:
        return ""
    if sha_blob in cache:
        return cache[sha_blob]
    row = db.execute(
        "SELECT encoding, raw_length, data FROM content_blobs WHERE sha256 = ?", (sha_blob,)
    ).fetchone()
    if not row:
        cache[sha_blob] = ""
        return ""
    enc, raw_len, data = row
    if raw_len > 2 * 1024 * 1024:
        cache[sha_blob] = ""
        return ""
    raw = decompress_lz4_block(bytes(data), raw_len) if enc == "lz4" else bytes(data)
    text = raw[:8192].decode("utf-8", errors="replace").lower()
    cache[sha_blob] = text
    return text


def evaluate_db(db_path: Path, scenario_key: dict, stage_filter: str | None = None) -> dict:
    with sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True) as db:
        db.execute("PRAGMA query_only=ON")
        schema_ver = db.execute("PRAGMA user_version").fetchone()[0]
        if schema_ver != 13:
            raise ValueError(f"Expected Schema v13, got v{schema_ver} in {db_path}")

        proc_ctx: dict[tuple[str, str], str] = {}
        for nid, pk, pid, comm, exe, cmd, pname in db.execute(
            "SELECT node_id, process_key, host_pid, COALESCE(comm,''), COALESCE(exe_path,''), "
            "COALESCE(argv_json,''), COALESCE(pod_name,'') FROM processes"
        ):
            proc_ctx[(nid, pk)] = f"{comm} {exe} {cmd} {pname} pid={pid}".lower()

        pod_names: dict[tuple[str, str], str] = {}
        for nid, puid, pname, ns in db.execute(
            "SELECT node_id, pod_uid, COALESCE(pod_name,''), COALESCE(pod_namespace,'') FROM pods"
        ):
            pod_names[(nid, puid)] = f"{pname} {ns}".lower()

        ev_map: dict[int, list[str]] = {}
        for aid, tbl, key in db.execute(
            "SELECT activity_id, source_table, source_key FROM activity_evidence"
        ):
            ev_map.setdefault(aid, []).append(f"{tbl} {key}".lower())

        activities = []
        blob_cache: dict[bytes, str] = {}
        for row in db.execute(
            "SELECT activity_id, node_id, verb, temporal_state, certainty, "
            "subject_kind, subject_id, subject_label, subject_pod_uid, "
            "object_kind, object_id, object_label, object_pod_uid, "
            "basis, content_sha256, data_bytes, COALESCE(data_preview,''), COALESCE(detail_json,'') "
            "FROM activities"
        ):
            (
                aid, nid, verb, tstate, cert,
                skind, sid, slabel, spuid,
                okind, oid, olabel, opuid,
                basis, csha, dbytes, dprev, djson,
            ) = row
            p_extra = proc_ctx.get((nid, sid), "") if skind == "process" else ""
            spod = pod_names.get((nid, spuid), "") if spuid else ""
            opod = pod_names.get((nid, opuid), "") if opuid else ""
            blob_txt = load_blob_text(db, csha, blob_cache) if csha else ""
            ev_txt = " ".join(ev_map.get(aid, []))
            haystack = " ".join([
                slabel, spod, olabel, opod, basis, dprev, djson, p_extra, ev_txt, blob_txt
            ]).lower()
            activities.append({
                "activity_id": aid,
                "node_id": nid,
                "verb": verb,
                "temporal_state": tstate,
                "certainty": cert,
                "subject_label": slabel,
                "object_label": olabel,
                "basis": basis,
                "has_data": bool(csha or (dbytes and dbytes > 0) or dprev),
                "data_bytes": dbytes or 0,
                "haystack": haystack,
            })

        # Raw Layer 1-3 corpus for miss root-cause classification
        raw_texts = []
        raw_queries = [
            "SELECT COALESCE(comm,'') || ' ' || COALESCE(exe_path,'') || ' ' || COALESCE(argv_json,'') || ' ' || COALESCE(lifecycle,'') || ' ' || COALESCE(pod_name,'') FROM processes",
            "SELECT COALESCE(path,'') || ' ' || COALESCE(fs_type,'') FROM files",
            "SELECT COALESCE(path,'') || ' ' || COALESCE(fd_kind,'') FROM open_files",
            "SELECT COALESCE(protocol,'') || ' ' || COALESCE(state,'') || ' ' || COALESCE(src_ip,'') || ':' || COALESCE(src_port,'') || ' ' || COALESCE(dst_ip,'') || ':' || COALESCE(dst_port,'') || ' ' || COALESCE(unix_path,'') FROM sockets",
            "SELECT COALESCE(filter_kind,'') || ' ' || COALESCE(summary,'') FROM socket_filters",
            "SELECT COALESCE(protocol,'') || ' ' || COALESCE(method,'') || ' ' || COALESCE(host_header,'') || ' ' || COALESCE(path_or_uri,'') || ' ' || COALESCE(tls_sni,'') || ' ' || COALESCE(tls_cipher,'') || ' ' || COALESCE(preview_text,'') || ' ' || COALESCE(detail_json,'') FROM sessions",
            "SELECT COALESCE(secret_kind,'') || ' ' || COALESCE(key_or_label,'') || ' ' || COALESCE(jwt_service_account,'') || ' ' || COALESCE(raw_value,'') || ' ' || COALESCE(findings_json,'') FROM secrets",
            "SELECT COALESCE(drift_kind,'') || ' ' || COALESCE(path,'') || ' ' || COALESCE(preview_text,'') FROM drift_files",
            "SELECT COALESCE(pod_name,'') || ' ' || COALESCE(pod_namespace,'') || ' ' || COALESCE(containers_json,'') || ' ' || COALESCE(basis_json,'') FROM pods",
            "SELECT COALESCE(host_path,'') || ' ' || COALESCE(resource_path,'') || ' ' || COALESCE(access_kind,'') || ' ' || COALESCE(basis,'') FROM host_accesses",
            "SELECT COALESCE(indicator_kind,'') || ' ' || COALESCE(indicator_value,'') || ' ' || COALESCE(file_path,'') FROM indicators",
            "SELECT COALESCE(type_name,'') || ' ' || COALESCE(summary,'') FROM runtime_objects",
        ]
        for q in raw_queries:
            try:
                for (txt,) in db.execute(q):
                    if txt:
                        raw_texts.append(txt.lower())
            except sqlite3.Error:
                pass
        raw_corpus = "\n".join(raw_texts)

        verb_counts: dict[str, int] = {}
        temporal_counts: dict[str, int] = {}
        with_data = 0
        for a in activities:
            verb_counts[a["verb"]] = verb_counts.get(a["verb"], 0) + 1
            temporal_counts[a["temporal_state"]] = temporal_counts.get(a["temporal_state"], 0) + 1
            if a["has_data"]:
                with_data += 1

        stage_rank = {"S1": 1, "S2": 2, "S3": 3, "T0": 3, "T60": 3, "T300": 3}
        cur_rank = stage_rank.get(stage_filter or "S3", 3)

        action_results = []
        matched_count = 0
        applicable_count = 0
        mem_diff_total = 0
        mem_diff_matched = 0
        for act in scenario_key["expected_actions"]:
            req_rank = stage_rank.get(act["stage"], 3)
            if req_rank > cur_rank:
                continue
            applicable_count += 1
            if act.get("memory_differentiator"):
                mem_diff_total += 1
            expected_verbs = set(act["expected_verbs"])
            patterns = [p.lower() for p in act["patterns"]]

            strict_hits = []
            verb_relaxed_hits = []
            for a in activities:
                if any(pat in a["haystack"] for pat in patterns):
                    if a["verb"] in expected_verbs:
                        strict_hits.append(a)
                    else:
                        verb_relaxed_hits.append(a)

            if strict_hits:
                matched_count += 1
                if act.get("memory_differentiator"):
                    mem_diff_matched += 1
                best = max(strict_hits, key=lambda x: (1 if x["has_data"] else 0, x["data_bytes"]))
                status = "matched"
                root_cause = None
                sample = {
                    "activity_id": best["activity_id"],
                    "verb": best["verb"],
                    "temporal_state": best["temporal_state"],
                    "subject": best["subject_label"],
                    "object": best["object_label"],
                    "has_data": best["has_data"],
                    "data_bytes": best["data_bytes"],
                    "basis": best["basis"],
                }
            else:
                status = "missed"
                sample = None
                if verb_relaxed_hits:
                    root_cause = "verb_mismatch_only"
                    sample = {
                        "verb": verb_relaxed_hits[0]["verb"],
                        "subject": verb_relaxed_hits[0]["subject_label"],
                        "object": verb_relaxed_hits[0]["object_label"],
                        "basis": verb_relaxed_hits[0]["basis"],
                    }
                elif any(pat in raw_corpus for pat in patterns):
                    root_cause = "activity_projection_gap"
                else:
                    root_cause = "evicted_or_not_captured"

            action_results.append({
                "id": act["id"],
                "stage": act["stage"],
                "description": act["description"],
                "expected_verbs": act["expected_verbs"],
                "memory_differentiator": act.get("memory_differentiator", False),
                "status": status,
                "match_count": len(strict_hits),
                "data_attached_hits": sum(1 for h in strict_hits if h["has_data"]),
                "root_cause": root_cause,
                "sample": sample,
            })

        return {
            "db_path": str(db_path),
            "db_bytes": db_path.stat().st_size,
            "total_activities": len(activities),
            "activities_with_data": with_data,
            "data_attachment_rate": round(with_data / len(activities), 4) if activities else 0.0,
            "verb_counts": dict(sorted(verb_counts.items())),
            "temporal_counts": dict(sorted(temporal_counts.items())),
            "applicable_expected": applicable_count,
            "matched_expected": matched_count,
            "recall": round(matched_count / applicable_count, 4) if applicable_count else 0.0,
            "mem_diff_matched": mem_diff_matched,
            "mem_diff_total": mem_diff_total,
            "actions": action_results,
        }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--keys", type=Path, required=True)
    p.add_argument("--scenario", required=True)
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--stage", default="S3", choices=["S1", "S2", "S3", "T0", "T60", "T300"])
    args = p.parse_args()
    keys = json.loads(args.keys.read_text(encoding="utf-8"))
    if args.scenario not in keys["scenarios"]:
        raise SystemExit(f"Unknown scenario {args.scenario}")
    res = evaluate_db(args.db, keys["scenarios"][args.scenario], args.stage)
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
