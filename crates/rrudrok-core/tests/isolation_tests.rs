use rrudrok_core::{control_socket::CaptureScope, isolation::*};

#[test]
fn unknown_is_not_false() {
    let unknown = Observed::<bool>::default();
    assert_eq!(unknown.value, None);
    assert_eq!(unknown.state, "unknown");
    assert_eq!(Observed::observed(false).value, Some(false));
    assert_eq!(Observed::observed(0_u64).value, Some(0));
}

#[test]
fn scope_prevents_address_collision() {
    let a = CaptureScope {
        capture_id: "a".into(),
        ..Default::default()
    };
    let b = CaptureScope {
        capture_id: "b".into(),
        ..Default::default()
    };
    assert_ne!(task_id(&a, 42, 1, Some(7)), task_id(&b, 42, 1, Some(7)));
    let mut host = HostReference {
        scope: a,
        ..Default::default()
    };
    let mut task = TaskIsolationRecord {
        scope: b,
        ..Default::default()
    };
    host.namespaces.insert(
        "pid".into(),
        Observed::observed(NamespaceIdentity {
            address: 42,
            inum: Some(1),
            ..Default::default()
        }),
    );
    task.namespaces = host.namespaces.clone();
    assert_eq!(compare_namespaces(&host, &task)[0].state, "unknown");
}

#[test]
fn missing_starttime_is_not_zero_identity() {
    let scope = CaptureScope::default();
    assert_ne!(
        task_id(&scope, 42, 1, None),
        task_id(&scope, 42, 1, Some(0))
    );
}

#[test]
fn comparison_uses_object_and_retains_inum_conflicts() {
    let mut host = HostReference::default();
    let mut task = TaskIsolationRecord::default();
    let ns = NamespaceIdentity {
        address: 42,
        inum: Some(9),
        ..Default::default()
    };
    host.namespaces
        .insert("pid".into(), Observed::observed(ns.clone()));
    task.namespaces.insert("pid".into(), Observed::observed(ns));
    assert_eq!(compare_namespaces(&host, &task)[0].state, "host_shared");
    task.namespaces
        .get_mut("pid")
        .unwrap()
        .value
        .as_mut()
        .unwrap()
        .address = 43;
    assert_eq!(compare_namespaces(&host, &task)[0].state, "distinct");
    task.namespaces
        .get_mut("pid")
        .unwrap()
        .value
        .as_mut()
        .unwrap()
        .address = 42;
    task.namespaces
        .get_mut("pid")
        .unwrap()
        .value
        .as_mut()
        .unwrap()
        .inum = Some(10);
    assert_eq!(compare_namespaces(&host, &task)[0].state, "unknown");
}

#[test]
fn missing_host_and_partial_reads_stay_unknown() {
    let host = HostReference::default();
    let mut task = TaskIsolationRecord::default();
    task.namespaces.insert(
        "user".into(),
        Observed::observed(NamespaceIdentity {
            address: 7,
            ..Default::default()
        }),
    );
    assert_eq!(compare_namespaces(&host, &task)[0].state, "unknown");
    let mut host = host;
    host.namespaces = task.namespaces.clone();
    task.namespaces.get_mut("user").unwrap().state = "inconsistent".into();
    assert_eq!(compare_namespaces(&host, &task)[0].state, "unknown");
}

#[test]
fn serialization_preserves_observation_evidence_and_zero() {
    let mut observed = Observed::observed(0_u64);
    observed.evidence.push(KernelEvidenceRef {
        input_id: "capture/kernel".into(),
        field: "task.cred.uid".into(),
        address: 4096,
        length: 4,
        state: "observed".into(),
        ..Default::default()
    });
    let bytes = serde_json::to_vec(&observed).unwrap();
    assert_eq!(
        serde_json::from_slice::<Observed<u64>>(&bytes).unwrap(),
        observed
    );
    assert_eq!(Observed::<bool>::unavailable("missing_page").value, None);
    assert_eq!(
        Observed::<bool>::unsupported("profile").state,
        "unsupported"
    );
}

#[test]
fn auxiliary_children_namespace_is_retained_but_not_compared() {
    let host = HostReference::default();
    let mut task = TaskIsolationRecord::default();
    task.namespaces.insert(
        "pid_for_children".into(),
        Observed::observed(NamespaceIdentity {
            address: 19,
            ..Default::default()
        }),
    );
    task.namespaces.insert(
        "pid".into(),
        Observed::observed(NamespaceIdentity {
            address: 20,
            ..Default::default()
        }),
    );
    let comparisons = compare_namespaces(&host, &task);
    assert_eq!(comparisons.len(), 1);
    assert_eq!(comparisons[0].namespace, "pid");
    assert_eq!(
        task.namespaces["pid_for_children"]
            .value
            .as_ref()
            .unwrap()
            .address,
        19
    );
}
