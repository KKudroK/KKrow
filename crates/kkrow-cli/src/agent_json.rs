//! Compact JSON shape used by the separately distributed MCP agent.
use anyhow::Result;
use kkrow_storage::reader::{AnalysisReader, PodView, QueryFilter};
use serde_json::{json, Value};
use std::collections::HashMap;

pub fn enabled() -> bool {
    std::env::var_os("KKROW_JSON_PROFILE")
        .or_else(|| std::env::var_os("RRUDROK_JSON_PROFILE"))
        .is_some_and(|profile| profile == "kk-agent" || profile == "rr-agent")
}

pub fn node_names(reader: &AnalysisReader) -> Result<HashMap<String, String>> {
    let nodes = reader.nodes(&QueryFilter {
        limit: Some(0),
        ..Default::default()
    })?;
    Ok(nodes
        .items
        .into_iter()
        .map(|n| (n.node_id, n.node_name))
        .collect())
}

pub fn pod(row: &PodView, names: &HashMap<String, String>) -> Result<Value> {
    let mut value = serde_json::to_value(row)?;
    value["node_name"] = json!(names.get(&row.node_id));
    value["target_dump_count"] = json!(row.target_count);
    Ok(value)
}
