use super::*;
use crate::{activities::materialize_activities_v13, AnalysisReader, QueryFilter, SCHEMA_V13};
use kkrow_runtime::GoroutineRowRecord;

fn goroutine(id: i64, address: Option<&str>) -> GoroutineRowRecord {
    GoroutineRowRecord {
        target_id: "server".into(),
        goid: id.to_string(),
        g_address: address.map(str::to_owned),
        ..Default::default()
    }
}

fn record(kind: &str, payload: Value) -> EvidenceRecordItem {
    EvidenceRecordItem {
        record_id: "stack:7".into(),
        target_id: "server".into(),
        input_id: "core".into(),
        kind: kind.into(),
        detail_file: None,
        json_pointer: None,
        payload,
    }
}

#[test]
fn matches_stack_owners_and_legacy_records_without_reusing_ambiguous_evidence() {
    let rows = vec![
        goroutine(0, Some("0xA")),
        goroutine(0, Some("0xB")),
        goroutine(0, Some("0xC")),
        goroutine(7, Some("0xD")),
        goroutine(i64::MAX, None),
        goroutine(9, None),
        goroutine(10, Some("0x10")),
        goroutine(11, None),
        goroutine(11, Some("0xe")),
        goroutine(12, None),
        goroutine(-1, None),
    ];
    let rt = TargetAnalysisResult {
        goroutines: rows,
        records: vec![
            record(
                "frames",
                json!({"goid":0, "g_address":"0X000B", "frames":["b"]}),
            ),
            record(
                "frames",
                json!({"goid":0, "g_address":"0xa", "frames":["a"]}),
            ),
            record("frames", json!({"goid":0, "frames":["ambiguous"]})),
            record("go_goroutine", json!({"goid":"0007", "frames":["legacy"]})),
            record("frames", json!({"goid":7, "g_address":"0xd", "frames":[]})),
            record(
                "goroutine",
                json!({"goid":i64::MAX as u64, "frames":["max"]}),
            ),
            record(
                "goroutine",
                json!({"goid":i64::MAX.to_string(), "frames":[]}),
            ),
            record("frames", json!({"goid":u64::MAX, "frames":["overflow"]})),
            record("frames", json!({"tid":9, "frames":["thread"]})),
            record(
                "frames",
                json!({"goid":11, "g_address":"0xe", "frames":["e"]}),
            ),
            record(
                "frames",
                json!({"goid":12, "g_address":"0xf", "frames":["legacy-addressed"]}),
            ),
            EvidenceRecordItem {
                target_id: "other".into(),
                ..record("frames", json!({"goid":9, "frames":["foreign"]}))
            },
            record(
                "frames",
                json!({"goid":10, "g_address":"0x11", "frames":["other G"]}),
            ),
        ],
        ..Default::default()
    };
    let stacks = index_goroutine_stacks(&rt);
    let stack = |goid, addr| stacks[&("server", goid)].get(addr);
    assert_eq!(stack(0, Some(10)).unwrap(), &[json!("a")]);
    assert_eq!(stack(0, Some(11)).unwrap(), &[json!("b")]);
    assert_eq!(stack(0, Some(12)), None);
    assert_eq!(stack(7, Some(13)).unwrap(), &[json!("legacy")]);
    assert_eq!(stack(i64::MAX, None).unwrap(), &[json!("max")]);
    assert_eq!(stack(9, None), None);
    assert_eq!(stack(10, Some(0x10)), None);
    assert_eq!(stack(11, None), None);
    assert_eq!(stack(11, Some(14)).unwrap(), &[json!("e")]);
    assert_eq!(stack(12, None).unwrap(), &[json!("legacy-addressed")]);
    assert_eq!(stack(-1, None), None);
}

fn goroutine_catalog(path: &std::path::Path) -> Result<Connection> {
    let db = Connection::open(path.join("analysis.db"))?;
    db.execute_batch(SCHEMA_V13)?;
    db.execute_batch(
        "INSERT INTO analysis_runs(run_id,schema_version,tool_version,mode,started_at,finished_at,overall_status,view_state)
         VALUES ('run',13,'test','single','t0','t1','complete','complete');
         INSERT INTO capture_nodes(node_id,run_id,node_name,boot_id,capture_id,kernel_release,capture_policy,policy_status,overall_status,isf_path)
         VALUES ('node','run','node','boot','cap','test','full','ok','complete','test');
         INSERT INTO inputs(node_id,input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status)
         VALUES ('node','core','run','elf_core','core','test',1,'complete');
         INSERT INTO processes(node_id,process_key,lifecycle,host_pid,target_id,comm)
         VALUES ('node','p','live',1,'server','server');",
    )?;
    Ok(db)
}

#[test]
fn persists_go_frames_for_goroutines_objects_and_activity_evidence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = goroutine_catalog(dir.path())?;
    let frames: Vec<_> = [
        "runtime.gopark",
        "syscall.openat",
        "os.OpenFile",
        "main.myHandler",
    ]
    .iter()
    .enumerate()
    .map(|(index, name)| {
        json!({
            "index":index, "pc":format!("{:#x}",0x1000+index), "sp":"0x2000", "fp":"0x3000",
            "function":name, "source_file":"server.go", "source_line":10+index,
            "method":"gopclntab_pcsp", "frame_status":"valid"
        })
    })
    .collect();
    let payload = json!({"goid":7u64, "g_address":"0xc0", "frames":frames});
    let rt = TargetAnalysisResult {
        target_id: "server".into(),
        goroutines: vec![GoroutineRowRecord {
            top_func_name: Some("runtime.gopark".into()),
            frame_count: 99, // The recovered array determines the stored count.
            ..goroutine(7, Some("0xC0"))
        }],
        records: vec![record("frames", payload.clone())],
        ..Default::default()
    };
    store_runtime_target_v13(&db, &mut BlobWriter::new(), "node", "core", &rt)?;
    materialize_activities_v13(&db)?;
    let has_evidence: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM activities a JOIN activity_evidence e USING(activity_id)
         WHERE a.basis='runtime_stack_call:syscall.openat'
           AND e.source_table='runtime_objects' AND e.source_key='server:stack:7')",
        [],
        |r| r.get(0),
    )?;
    assert!(has_evidence);
    let reader = AnalysisReader::open(dir.path())?;
    let filter = QueryFilter::default();
    let gs = reader.goroutines(&filter, None, None, Some("myHandler"))?;
    assert_eq!(gs.total, 1);
    let g = &gs.items[0];
    assert_eq!((g.goid, g.frame_count), (7, 4));
    assert_eq!(g.frames, payload["frames"]);
    let hits = reader.find(&filter, "myHandler")?;
    assert!(hits
        .items
        .iter()
        .any(|h| h.entity_kind == "goroutine" && h.entity_id == "server:7"));
    let entity = reader.entity(Some("node"), "goroutine", "server:7")?;
    assert_eq!(entity.entity["frames"], g.frames);
    let objects = reader.runtime_objects(
        &filter,
        None,
        Some("frames"),
        None,
        false,
        Some("myHandler"),
        true,
    )?;
    assert_eq!(objects.total, 1);
    assert_eq!(objects.items[0].fields_json.as_ref(), Some(&payload));
    Ok(())
}

#[test]
fn same_goid_preserves_each_address_and_resolves_it_in_search_and_details() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = goroutine_catalog(dir.path())?;
    let rows = vec![
        GoroutineRowRecord {
            top_func_name: Some("main.first".into()),
            ..goroutine(0, Some("0xA"))
        },
        goroutine(0, Some("0xb")),
        goroutine(0, None),
        GoroutineRowRecord {
            top_func_name: Some("main.stale".into()),
            ..goroutine(0, Some("0x000a"))
        },
        goroutine(0, None),
        goroutine(7, Some("0xd")),
        goroutine(7, Some("0X0D")),
    ];
    let rt = TargetAnalysisResult {
        target_id: "server".into(),
        goroutines: rows,
        records: vec![
            record(
                "frames",
                json!({"goid":0,"g_address":"0xa","frames":[{"function":"main.first"},{"function":"main.onlyInStack"}]}),
            ),
            record(
                "frames",
                json!({"goid":0,"frames":[{"function":"main.ambiguous"}]}),
            ),
            record(
                "goroutine",
                json!({"goid":7,"frames":[{"function":"main.legacy"}]}),
            ),
        ],
        ..Default::default()
    };
    store_runtime_target_v13(&db, &mut BlobWriter::new(), "node", "core", &rt)?;
    let shorter_observation = TargetAnalysisResult {
        target_id: "server".into(),
        goroutines: vec![goroutine(0, Some("0xa"))],
        records: vec![record(
            "frames",
            json!({"goid":0,"g_address":"0xa","frames":[{"function":"main.shorter"}]}),
        )],
        ..Default::default()
    };
    store_runtime_target_v13(
        &db,
        &mut BlobWriter::new(),
        "node",
        "core",
        &shorter_observation,
    )?;

    let reader = AnalysisReader::open(dir.path())?;
    let filter = QueryFilter {
        limit: Some(0),
        ..Default::default()
    };
    let rows = reader.goroutines(&filter, None, None, None)?;
    assert_eq!(rows.total, 4);
    assert_eq!(
        rows.items
            .iter()
            .map(|r| (r.goid, r.g_addr.as_deref(), r.frame_count))
            .collect::<Vec<_>>(),
        [
            (0, None, 0),
            (0, Some("0xa"), 2),
            (0, Some("0xb"), 0),
            (7, Some("0xd"), 1)
        ]
    );
    assert_eq!(rows.items[1].top_func_name.as_deref(), Some("main.first"));
    assert!(reader
        .entity(Some("node"), "goroutine", "server:0")
        .is_err());
    let entity = reader.entity(Some("node"), "goroutine", "server:0@0X000A")?;
    assert_eq!(entity.entity["frames"][1]["function"], "main.onlyInStack");
    assert_eq!(
        reader
            .entity(Some("node"), "goroutine", "server:0@unknown")?
            .entity["g_addr"],
        Value::Null
    );
    assert_eq!(
        reader.entity(None, "goroutine", "7")?.entity["frames"][0]["function"],
        "main.legacy"
    );
    let hits = reader.find(&filter, "onlyInStack")?;
    let hit = hits
        .items
        .iter()
        .find(|h| h.entity_kind == "goroutine")
        .unwrap();
    assert_eq!(hit.entity_id, "server:0@0xa");
    assert_eq!(
        hit.suggested_command,
        "kkrow show entity goroutine server:0@0xa --node node"
    );
    Ok(())
}
