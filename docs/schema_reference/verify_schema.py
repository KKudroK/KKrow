"""Check the reference DDL and access paths with synthetic data in RAM."""

from pathlib import Path
import re
import sqlite3


def refused(db, sql, expected):
    try:
        db.execute(sql)
    except sqlite3.IntegrityError as error:
        assert expected in str(error), (expected, str(error))
    else:
        raise AssertionError(f"Unexpectedly accepted: {sql}")


def add_observation(db, obs_id, capture_id, kind, span_id):
    db.execute(
        "INSERT INTO observation VALUES (?,?,?,'memory_state',?,'fixture',NULL,NULL,NULL)",
        (obs_id, capture_id, kind, span_id),
    )


def add_relation(db, relation_id, kind, status, members, span_id=None):
    db.execute(
        "INSERT INTO relation VALUES (?, ?, ?, 'fixture', '1', ?, 'unknown', 'fixture')",
        (relation_id, kind, str(relation_id), status),
    )
    db.executemany(
        "INSERT INTO relation_member VALUES (?, ?, ?, ?, ?)",
        [(relation_id, kind, *member) for member in members],
    )
    if span_id is not None:
        db.execute("INSERT INTO relation_evidence VALUES (?, ?, 'support')", (relation_id, span_id))


def verify(db):
    db.executescript(Path(__file__).with_name("schema.sql").read_text(encoding="utf-8"))
    refused(db, "INSERT INTO result VALUES (1,'r','c',1,'fixture',zeroblob(32),0,'ready')", "building")
    db.execute("INSERT INTO result VALUES (1,'r','c',1,'fixture',zeroblob(32),0,'building')")
    refused(db, "UPDATE result SET state='ready'", "missing required input kind")
    db.executemany("INSERT INTO capture VALUES (?, 'cluster', ?, ?, ?)", [
        (1, "node-a", "node-a-uid", "boot-a"), (2, "node-b", "node-b-uid", "boot-b"),
    ])
    db.executemany(
        "INSERT INTO source_input VALUES (?,?,?,'fixture',128,NULL,'unavailable',NULL,NULL,NULL,NULL)",
        [(1, 1, "core"), (2, 1, "pod_manifest"), (3, 1, "lime"), (4, 1, "isf"),
         (5, 2, "lime"), (6, 2, "isf")],
    )
    db.execute("UPDATE source_input SET kind='lime' WHERE input_id=6")
    refused(db, "UPDATE result SET state='ready'", "missing required input kind")
    db.execute("UPDATE source_input SET kind='isf' WHERE input_id=6")
    db.execute("UPDATE source_input SET capture_id=2 WHERE input_id=2")
    refused(db, "UPDATE result SET state='ready'", "missing required input kind")
    db.execute("UPDATE source_input SET capture_id=1 WHERE input_id=2")
    refused(db, "UPDATE result SET state='ready'", "missing capture coverage")
    db.execute("INSERT INTO coverage VALUES (1,'network','all','complete',NULL),(2,'network','all','partial','fixture')")
    db.execute("INSERT INTO source_span VALUES (1,3,'physical',NULL,0,64,NULL),(2,5,'physical',NULL,0,64,NULL)")
    for obs_id, capture, kind, span in [
        (1, 1, "process", 1), (2, 2, "process", 2), (3, 1, "process", 1),
        (4, 1, "fd", 1), (5, 1, "fd", 1), (6, 1, "socket", 1), (7, 2, "socket", 2),
        (8, 1, "socket", 1), (9, 1, "fd", 1), (10, 1, "endpoint", 1),
    ]:
        add_observation(db, obs_id, capture, kind, span)
    db.executemany(
        "INSERT INTO process_observation(obs_id,capture_id,input_task_key,host_pid,start_ticks) VALUES (?,?,?,42,?)",
        [(1, 1, "a-early", 100), (2, 2, "b-early", 100), (3, 1, "a-late", 200)],
    )
    assert db.execute("SELECT obs_id FROM process_observation WHERE capture_id=1 AND host_pid=42 ORDER BY start_ticks").fetchall() == [(1,), (3,)]
    refused(db, "INSERT INTO fd_observation VALUES (4,1,'fd',2,'process',7)", "FOREIGN KEY")
    db.execute("INSERT INTO fd_observation VALUES (4,1,'fd',1,'process',7),(5,1,'fd',1,'process',8),(9,1,'fd',3,'process',7)")
    db.execute("INSERT INTO socket_observation(obs_id,protocol) VALUES (6,'tcp'),(7,'tcp'),(8,'tcp')")
    db.execute("INSERT INTO endpoint_observation(obs_id,protocol,ip,port) VALUES (10,'tcp',x'c000020a',443)")
    db.execute("UPDATE observation SET primary_span_id=2 WHERE obs_id=1")
    refused(db, "UPDATE result SET state='ready'", "another capture")
    db.execute("UPDATE observation SET primary_span_id=1 WHERE obs_id=1")
    db.execute("INSERT INTO runtime_snapshot(runtime_snapshot_id,input_id,runtime,runtime_version,address_space_key) VALUES (1,3,'go','go1.26.8','fixture')")
    refused(db, "UPDATE result SET state='ready'", "invalid runtime input")
    db.execute("UPDATE runtime_snapshot SET input_id=1")
    db.execute("UPDATE source_span SET length_bytes=129 WHERE span_id=1")
    refused(db, "UPDATE result SET state='ready'", "out of bounds")
    db.execute("UPDATE source_span SET length_bytes=64 WHERE span_id=1")
    db.execute("INSERT INTO byte_chunk VALUES (1,zeroblob(32),'raw',16,zeroblob(16))")
    db.execute("INSERT INTO span_piece VALUES (1,0,1,0,17)")
    refused(db, "UPDATE result SET state='ready'", "out of bounds")
    db.execute("UPDATE span_piece SET length_bytes=16 WHERE span_id=1")
    db.execute("INSERT INTO span_piece VALUES (1,10,1,0,5)")
    refused(db, "UPDATE result SET state='ready'", "pieces overlap")
    db.execute("UPDATE span_piece SET span_offset=20 WHERE span_offset=10")
    db.execute("INSERT INTO relation_kind VALUES ('fd_socket','one_capture'),('peer_socket','cross_capture'),('network_path','cross_capture')")
    db.execute("""
        INSERT INTO relation_role VALUES
        ('fd_socket','holder','fd',1,1),('fd_socket','resource','socket',1,1),
        ('peer_socket','local','socket',1,1),('peer_socket','remote','socket',1,1),
        ('network_path','local_process','process',1,1),('network_path','peer_process','process',0,1),
        ('network_path','local_socket','socket',0,1),('network_path','peer_socket','socket',0,1),
        ('network_path','remote_endpoint','endpoint',0,1)
    """)
    add_relation(db, 1, "fd_socket", "confirmed", [("holder", 4, "fd"), ("resource", 6, "socket")], 1)
    refused(db, "INSERT INTO relation_member VALUES (1,'fd_socket','holder',1,'process')", "FOREIGN KEY")
    add_relation(db, 2, "fd_socket", "confirmed", [("holder", 5, "fd"), ("resource", 7, "socket")], 1)
    refused(db, "UPDATE result SET state='ready'", "crossed captures")
    db.execute("UPDATE relation_member SET obs_id=6 WHERE relation_id=2 AND role='resource'")
    assert db.execute("SELECT relation_id FROM relation_member WHERE obs_id=6 AND kind='fd_socket' AND role='resource' ORDER BY relation_id").fetchall() == [(1,), (2,)]
    add_relation(db, 3, "peer_socket", "candidate", [("local", 6, "socket"), ("remote", 7, "socket")], 2)
    add_relation(db, 4, "network_path", "candidate", [
        ("local_process", 1, "process"), ("local_socket", 6, "socket"), ("remote_endpoint", 10, "endpoint"),
    ])
    refused(db, "UPDATE result SET state='ready'", "no recorded basis")
    refused(db, "INSERT INTO relation_dependency VALUES (3,4)", "CHECK")
    db.execute("INSERT INTO relation_dependency VALUES (4,1),(4,3)")
    refused(db, "INSERT INTO network_path(path_id,local_process_id,peer_process_id,flow_basis,peer_state) VALUES (4,1,2,'socket_state','candidate')", "CHECK")
    refused(db, "INSERT INTO network_path(path_id,local_process_id,local_socket_id,peer_process_id,peer_socket_id,flow_basis,peer_state) VALUES (4,1,6,2,7,'configured','confirmed')", "CHECK")
    refused(db, "INSERT INTO network_path(path_id,local_process_id,flow_basis,peer_state) VALUES (4,1,'socket_state','endpoint_only')", "CHECK")
    db.execute("INSERT INTO network_path(path_id,local_process_id,local_socket_id,remote_endpoint_id,flow_basis,peer_state) VALUES (4,1,6,10,'socket_state','candidate')")
    refused(db, "UPDATE result SET state='ready'", "no saved steps")
    db.execute("INSERT INTO network_path_step VALUES (4,0,1),(4,2,3)")
    refused(db, "UPDATE result SET state='ready'", "step order has gaps")
    db.execute("UPDATE network_path_step SET step=1 WHERE path_id=4 AND step=2")
    db.execute("UPDATE network_path SET peer_state='confirmed',peer_process_id=2,peer_socket_id=7 WHERE path_id=4")
    refused(db, "UPDATE result SET state='ready'", "does not match its saved relation")
    db.execute("INSERT INTO relation_member VALUES (4,'network_path','peer_process',2,'process'),(4,'network_path','peer_socket',7,'socket')")
    refused(db, "UPDATE result SET state='ready'", "does not match its saved relation")
    db.execute("UPDATE relation SET status='confirmed' WHERE relation_id=4")
    refused(db, "UPDATE result SET state='ready'", "does not match its saved relation")
    db.execute("UPDATE relation SET status='candidate' WHERE relation_id=4")
    db.execute("UPDATE network_path SET peer_state='endpoint_only',peer_process_id=NULL,peer_socket_id=NULL WHERE path_id=4")
    db.execute("DELETE FROM relation_member WHERE relation_id=4 AND role IN ('peer_process','peer_socket')")
    assert db.execute("SELECT peer_process_id, hex(ip) FROM network_path JOIN endpoint_observation ON remote_endpoint_id=obs_id").fetchone() == (None, "C000020A")

    db.execute("INSERT INTO relation VALUES (5,'fd_socket','missing-member','fixture','1','candidate','unknown','fixture')")
    refused(db, "UPDATE result SET state='ready'", "invalid participants")
    db.execute("DELETE FROM relation WHERE relation_id=5")
    refused(db, "UPDATE result SET state='ready'", "requires ready_partial")
    db.execute("UPDATE result SET state='ready_partial'")
    refused(db, "UPDATE result SET state='building'", "invalid result state transition")
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]

    plans = [
        ("process_by_pid", "SELECT obs_id FROM process_observation WHERE capture_id=1 AND host_pid=42 ORDER BY start_ticks,obs_id"),
        ("relation_member_by_obs", "SELECT relation_id FROM relation_member WHERE obs_id=6 AND kind='fd_socket' AND role='resource' AND relation_id>0 ORDER BY relation_id LIMIT 20"),
        ("network_path_by_local", "SELECT path_id FROM network_path WHERE local_process_id=1 AND path_id>0 ORDER BY path_id LIMIT 20"),
        ("network_path_by_peer", "SELECT path_id FROM network_path WHERE peer_process_id=2 AND path_id>0 ORDER BY path_id LIMIT 20"),
        ("network_path_by_endpoint", "SELECT path_id FROM network_path WHERE remote_endpoint_id=10 AND path_id>0 ORDER BY path_id LIMIT 20"),
    ]
    for index, query in plans:
        plan = " ".join(row[3] for row in db.execute("EXPLAIN QUERY PLAN " + query))
        assert index in plan and "SEARCH " in plan and "TEMP B-TREE" not in plan, plan
        print(plan)


def verify_full_schema(db, design_dir):
    fragments = ("schema", "kernel", "runtime", "kubernetes", "records", "memory_relations", "raw_inventory")
    for fragment in fragments:
        db.executescript((design_dir / f"{fragment}.sql").read_text(encoding="utf-8"))

    db.execute("INSERT INTO result VALUES (1,'raw-only','fixture',1,'fixture',zeroblob(32),0,'building')")
    db.execute("INSERT INTO capture VALUES (1,'cluster','node','node-uid','boot')")
    db.executemany(
        "INSERT INTO source_input VALUES (?,1,?,'fixture',128,NULL,'unavailable',NULL,NULL,NULL,NULL)",
        [(1, "lime"), (2, "core"), (3, "isf"), (4, "pod_manifest")],
    )
    db.execute("INSERT INTO coverage VALUES (1,'raw_inventory','kernel','complete',NULL)")
    refused(db, "UPDATE result SET state='ready_partial'", "required analysis feature")
    db.execute("""
        INSERT INTO feature_result_state(feature,scope_key,state,reason_code)
        SELECT feature,'result','not_run','fixture_raw_only' FROM feature_contract WHERE required=1
    """)
    db.execute("UPDATE feature_result_state SET state='complete',result_count=1,reason_code=NULL WHERE feature='raw_inventory'")
    db.execute("INSERT INTO source_span VALUES (1,1,'physical',NULL,0,8,NULL),(2,2,'input',NULL,0,8,NULL)")
    db.execute("INSERT INTO raw_extractor VALUES (1,'kernel_fixture','1','kernel')")
    db.execute("INSERT INTO raw_scan_scope VALUES (1,1,1,'scan','physical','complete',1,NULL)")
    db.execute("INSERT INTO raw_layout VALUES (1,1,'fixture_type','layout_v1','little',NULL,3)")
    add_observation(db, 1, 1, "unclassified_structure", 2)
    db.execute("INSERT INTO raw_record VALUES (1,1,'fixture_type','record',1,NULL,'partial')")
    refused(db, "UPDATE result SET state='ready_partial'", "outside its scan scope")
    db.execute("UPDATE observation SET primary_span_id=1 WHERE obs_id=1")
    db.execute("INSERT INTO raw_scan_extent VALUES (1,0,1,'retained',NULL)")
    refused(db, "UPDATE result SET state='ready_partial'", "retained raw extent")
    db.execute("INSERT INTO byte_chunk VALUES (1,zeroblob(32),'raw',8,x'0000000001020304')")
    db.execute("INSERT INTO span_piece VALUES (1,0,1,0,8)")
    db.execute("""
        INSERT INTO raw_field_value(obs_id,field_path,encoding,value_integer,span_id,missing_reason)
        VALUES (1,'readable_zero','integer',0,1,NULL),
               (1,'unreadable_field','unavailable',NULL,NULL,'not_collected'),
               (1,'unparsed_bytes','byte_span',NULL,1,NULL)
    """)
    db.execute("INSERT INTO runtime_snapshot(input_id,runtime,address_space_key,source_mode) VALUES (1,'go','daemon','resident_lime')")
    db.execute("UPDATE result SET state='ready_partial'")
    assert db.execute("SELECT count(*) FROM relation").fetchone() == (0,)
    assert db.execute("SELECT field_path,value_integer,missing_reason FROM raw_field_value ORDER BY field_path").fetchall() == [
        ("readable_zero", 0, None), ("unparsed_bytes", None, None), ("unreadable_field", None, "not_collected"),
    ]
    assert db.execute("""
        SELECT hex(substr(b.bytes,p.chunk_offset+1,p.length_bytes)) FROM raw_field_value f
        JOIN span_piece p USING (span_id) JOIN byte_chunk b USING (chunk_id)
        WHERE f.field_path='unparsed_bytes' ORDER BY p.span_offset
    """).fetchone() == ("0000000001020304",)
    for query, index in [
        ("SELECT obs_id FROM raw_record WHERE record_type='fixture_type' AND scan_id=1 ORDER BY obs_id", "raw_record_type"),
        ("SELECT relation_id FROM kernel_program_attachment WHERE socket_obs_id=1 AND attach_kind='socket_filter' ORDER BY relation_id", "socket_filter_by_socket"),
    ]:
        plan = " ".join(row[3] for row in db.execute("EXPLAIN QUERY PLAN " + query))
        assert index in plan and "SEARCH " in plan and "TEMP B-TREE" not in plan, plan
        print(plan)
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    count = db.execute("SELECT count(*) FROM sqlite_schema WHERE type='table'").fetchone()[0]
    print(f"{count} tables loaded in one DB; raw records and bytes read with zero relationship rows")


def verify_cli_coverage(design_dir):
    coverage = (design_dir / "coverage.md").read_text(encoding="utf-8")
    source = design_dir.parents[1] / "crates" / "rrudrok-cli" / "src" / "main.rs"
    enum = source.read_text(encoding="utf-8").split("enum ShowView {", 1)[1].split("\n}", 1)[0]
    variants = re.findall(r"^    ([A-Z]\w*)(?:,| \{|\()", enum, re.MULTILINE)
    expected = {re.sub(r"(?<!^)(?=[A-Z])", "-", variant).lower() for variant in variants} - {"attack"}
    documented = set(re.findall(r"^\| `show ([a-z-]+)` \|", coverage, re.MULTILINE))
    assert len(expected) > 0 and documented == expected, (sorted(expected - documented), sorted(documented - expected))
    print(f"{len(expected)} existing non-MITRE show commands covered by the design matrix")


if __name__ == "__main__":
    design_dir = Path(__file__).resolve().parent
    with sqlite3.connect(":memory:") as connection:
        verify(connection)
    with sqlite3.connect(":memory:") as connection:
        verify_full_schema(connection, design_dir)
    verify_cli_coverage(design_dir)
    print(f"SQLite {sqlite3.sqlite_version}: reference schema checks passed")
