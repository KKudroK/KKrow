"""Document all 51 STRICT user tables, their columns, primary keys, and foreign keys from a Schema v13 analysis.db."""

import argparse
from pathlib import Path
import sqlite3


GROUPS = {
    "1. 수집·실행 메타데이터 (5개)": """analysis_runs capture_nodes inputs diagnostics coverage""",
    "2. 원문 메모리·ELF Core 인벤토리 (7개)": """content_blobs memory_regions memory_gaps memory_extents elf_notes elf_threads elf_file_mappings""",
    "3. 커널 ISF 자료형·구조체 인벤토리 (3개)": """kernel_type_layouts kernel_structures kernel_field_reads""",
    "4. 프로세스·스레드·메모리 맵·네임스페이스 (6개)": """processes process_candidates threads vmas code_anomalies namespaces""",
    "5. 파일·파이프·소켓·버퍼·네트워크·호스트 접근 (11개)": """open_files files file_extents pipes sockets socket_owners socket_filters data_buffers conntrack neighbors host_accesses""",
    "6. 커널 잔존물 (2개)": """kernel_log carved_artifacts""",
    "7. 코드 복원·언어 런타임·자원 결합 (7개)": """code_units code_edges goroutines runtime_objects runtime_roots runtime_links resource_bindings""",
    "8. Kubernetes·자격 증명·세션·피어·드리프트·비교 (7개)": """pods secrets secret_sightings sessions peer_relations drift_files replica_differences""",
    "9. 지표·행위 프로비넌스 (3개)": """indicators activities activity_evidence""",
}


def catalog(database: Path) -> str:
    with sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True) as db:
        version = db.execute("pragma user_version").fetchone()[0]
        if version != 13:
            raise ValueError(f"Expected Schema v13 analysis.db, got v{version}.")
        names = {
            r[0]
            for r in db.execute(
                "select name from sqlite_schema where type='table' and name not glob 'sqlite_*'"
            )
        }
        views = sorted(
            r[0]
            for r in db.execute(
                "select name from sqlite_schema where type='view' and name not glob 'sqlite_*'"
            )
        )
        lines = [
            "# Schema v13 전체 테이블과 열 카탈로그",
            "",
            f"`analysis.db` (Schema v{version})는 물리 STRICT 테이블 {len(names)}개와 호환 뷰 {len(views)}개로 구성된다. "
            "단일 노드 분석과 다중 노드 클러스터 분석 모두 `node_id` 복합 키로 같은 51개 물리 테이블을 공유한다. "
            "모든 가상·물리 주소는 8바이트 big-endian `BLOB`으로, 원문 바이트와 대용량 JSON 상세는 SHA-256 내용 주소 지정 `content_blobs`로 저장한다. "
            "각 테이블의 저장 방식과 조회 연결은 [메모리 인벤토리 구조](memory_inventory.md)와 [CLI 참조](cli_design_and_reference.md)에서 확인한다.",
            "",
        ]
        assigned = set()
        for title, group in [*GROUPS.items(), ("기타 물리 테이블", "")]:
            tables = sorted(set(group.split()) & names if group else names - assigned)
            if not tables:
                continue
            assigned.update(tables)
            lines.extend([f"## {title}", "", "| 테이블 | 기본 키 | 외래 키 | 전체 열 |", "|---|---|---|---|"])
            for name in tables:
                columns = list(
                    db.execute("select name, type, pk from pragma_table_info(?) order by cid", (name,))
                )
                fks = list(
                    db.execute(
                        'select "table", group_concat("from" || \'->\' || "to", \', \') from pragma_foreign_key_list(?) group by id',
                        (name,),
                    )
                )
                keys = ", ".join(
                    f"`{col}`" for col, _, pk in sorted(columns, key=lambda row: row[2]) if pk
                )
                fk_text = "; ".join(f"`{tbl}`({cols})" for tbl, cols in fks) or "없음"
                fields = ", ".join(f"`{col}` {kind}" for col, kind, _ in columns)
                lines.append(f"| `{name}` | {keys or 'rowid'} | {fk_text} | {fields} |")
            lines.append("")
        return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.write_text(catalog(args.database), encoding="utf-8")
