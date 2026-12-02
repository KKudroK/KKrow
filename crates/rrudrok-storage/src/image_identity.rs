//! Content identities shared by an OCI image index and a runtime-reported image reference.
use serde_json::Value;
use std::collections::BTreeSet;

pub(crate) fn manifest_digest(value: &str) -> Option<&str> {
    let hash = value.strip_prefix("sha256:")?;
    (hash.len() == 64
        && hash
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
    .then_some(value)
}

pub(crate) fn index_manifests(bytes: &[u8]) -> BTreeSet<String> {
    let Ok(index) = serde_json::from_slice::<Value>(bytes) else {
        return BTreeSet::new();
    };
    if index["schemaVersion"] != 2
        || index
            .get("mediaType")
            .is_some_and(|ty| ty != "application/vnd.oci.image.index.v1+json")
    {
        return BTreeSet::new();
    }
    index["manifests"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|descriptor| {
            descriptor["size"].as_u64().is_some_and(|size| size > 0)
                && matches!(
                    descriptor["mediaType"].as_str(),
                    Some(
                        "application/vnd.oci.image.manifest.v1+json"
                            | "application/vnd.docker.distribution.manifest.v2+json"
                    )
                )
        })
        .filter_map(|d| manifest_digest(d["digest"].as_str()?).map(str::to_owned))
        .collect()
}

/// An OCI content-store path names the hash of the complete stored bytes.
pub(crate) fn blob_hash(path: &str) -> Option<&str> {
    let (_, hash) = path.rsplit_once("/blobs/sha256/")?;
    (hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(hash)
}

pub(crate) fn document(path: &str, bytes: &[u8]) -> Option<Value> {
    use sha2::{Digest, Sha256};
    if path.ends_with("/index.json") {
        let manifests = index_manifests(bytes);
        return (!manifests.is_empty()).then(|| serde_json::json!({"manifests": manifests}));
    }
    let hash = blob_hash(path)?;
    let manifest: Value = serde_json::from_slice(bytes).ok()?;
    if manifest["schemaVersion"] != 2
        || manifest.get("mediaType").is_some_and(|t| {
            !matches!(
                t.as_str(),
                Some(
                    "application/vnd.oci.image.manifest.v1+json"
                        | "application/vnd.docker.distribution.manifest.v2+json"
                )
            )
        })
        || !matches!(
            manifest["config"]["mediaType"].as_str(),
            Some(
                "application/vnd.oci.image.config.v1+json"
                    | "application/vnd.docker.container.image.v1+json"
            )
        )
        || manifest["config"]["size"].as_u64()? == 0
        || !manifest["layers"].as_array()?.iter().all(|layer| {
            layer["size"].as_u64().is_some()
                && layer["mediaType"].is_string()
                && layer["digest"].as_str().and_then(manifest_digest).is_some()
        })
        || hex::encode(Sha256::digest(bytes)) != hash
    {
        return None;
    }
    let config = manifest_digest(manifest["config"]["digest"].as_str()?)?;
    Some(serde_json::json!({"manifests": [format!("sha256:{hash}")], "config":config}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn configuration_is_linked_only_by_an_intact_content_addressed_manifest() {
        let config = format!("sha256:{}", "ab".repeat(32));
        let bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion":2,"layers":[],"config":{
                "mediaType":"application/vnd.oci.image.config.v1+json","size":19,"digest":config
            }
        }))
        .unwrap();
        let path = format!("/store/blobs/sha256/{:x}", Sha256::digest(&bytes));
        assert_eq!(document(&path, &bytes).unwrap()["config"], config);
        let mut altered = bytes.clone();
        altered.push(b' ');
        assert!(document(&path, &altered).is_none());
        assert!(document(&path, &bytes[..bytes.len() - 1]).is_none());
        assert!(document("/store/manifest.json", &bytes).is_none());
    }
}
