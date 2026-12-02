use rrudrok_core::capture::sha256_file;
use rrudrok_core::elf_core::load_container_core_manifest;
use serde_json::json;
use std::fs;

fn sample_core() -> Vec<u8> {
    let mut core = vec![0u8; 64];
    core[..4].copy_from_slice(b"\x7fELF");
    core[4] = 2;
    core[5] = 1;
    core[16] = 4;
    core
}

#[test]
fn external_container_core_keeps_non_pod_identity_and_verifies_hash() {
    let dir = tempfile::tempdir().unwrap();
    let core_path = dir.path().join("target.core");
    fs::write(&core_path, sample_core()).unwrap();
    let sha = sha256_file(&core_path).unwrap();
    let manifest_path = dir.path().join("container.json");
    let manifest = json!({
        "version": 1,
        "node": "node-a",
        "boot_id": "boot-a",
        "runtime": "docker",
        "container_id": "abcdef0123456789abcdef0123456789",
        "processes": [{
            "host_pid": 2754,
            "starttime_ticks": 12345,
            "core": "target.core",
            "sha256": sha,
            "cgroup": "/docker/abcdef0123456789abcdef0123456789"
        }]
    });
    fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();

    let (_, targets) = load_container_core_manifest(&manifest_path, true).unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].host_pid, 2754);
    assert!(targets[0].pod_uid.is_none());
    assert_eq!(
        targets[0].container_id.as_deref(),
        Some("abcdef0123456789abcdef0123456789")
    );
    assert!(targets[0].target_id.starts_with("container:docker:"));

    let mut wrong = manifest;
    wrong["processes"][0]["sha256"] = json!("bad");
    fs::write(&manifest_path, serde_json::to_vec(&wrong).unwrap()).unwrap();
    assert!(load_container_core_manifest(&manifest_path, true)
        .unwrap_err()
        .to_string()
        .contains("SHA256 mismatch"));
}

#[test]
fn external_container_core_rejects_missing_or_non_core_input() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("container.json");
    let value = json!({
        "version": 1,
        "node": "node-a",
        "boot_id": "boot-a",
        "runtime": "containerd",
        "container_id": "abcdef0123456789",
        "processes": [{"host_pid": 42, "core": "missing.core"}]
    });
    fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(load_container_core_manifest(&path, false).is_err());

    fs::write(dir.path().join("missing.core"), b"not an ELF Core").unwrap();
    assert!(load_container_core_manifest(&path, false)
        .unwrap_err()
        .to_string()
        .contains("ELF"));
}

#[test]
fn external_container_core_accepts_other_runtimes_without_pod_identity() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("target.core"), sample_core()).unwrap();

    for runtime in ["containerd", "podman"] {
        let manifest_path = dir.path().join(format!("{runtime}.json"));
        let manifest = json!({
            "version": 1,
            "node": "node-a",
            "boot_id": "boot-a",
            "runtime": runtime,
            "container_id": "abcdef0123456789abcdef0123456789",
            "processes": [{"host_pid": 42, "core": "target.core"}]
        });
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();

        let (_, targets) = load_container_core_manifest(&manifest_path, false).unwrap();
        assert_eq!(targets.len(), 1);
        assert!(targets[0].pod_uid.is_none());
        assert_eq!(targets[0].starttime_ticks, 0);
        assert!(targets[0]
            .target_id
            .starts_with(&format!("container:{runtime}:")));
    }
}
