//! Pair values at a direct call site with entry values demonstrably forwarded by
//! the called body. This establishes used inputs, never the full formal signature.

use crate::code_recon::{CallSite, CodeReport};
use serde::{Deserialize, Serialize};
use std::collections::{btree_map::Entry, BTreeMap, HashMap};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InputUse {
    pub slot: usize,
    pub pc: String,
    pub callee: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_class: Option<String>,
}

fn forwarded_inputs(calls: &[CallSite]) -> BTreeMap<usize, InputUse> {
    let mut slots: BTreeMap<usize, Option<InputUse>> = BTreeMap::new();
    for call in calls {
        let evidence = &call.evidence;
        if evidence.reachability != "reachable_in_recovered_graph"
            || evidence.signature_basis.is_none()
            || !matches!(
                evidence.target_status.as_str(),
                "resolved_name" | "resolved_slot_name"
            )
        {
            continue;
        }
        let Some(callee) = &call.target_name else {
            continue;
        };
        for arg in &evidence.arguments {
            let Some(source) = &arg.source else { continue };
            let Some(slot) = source.ordinal else { continue };
            // Only a whole, forwarded input slot establishes this use. A truncated
            // value, or one component of a group, cannot establish the same role.
            if source.kind != "abi_integer_slot"
                || arg.status != "entry_register"
                || arg.width_bits.is_some()
            {
                continue;
            }
            match slots.entry(slot) {
                Entry::Vacant(entry) => {
                    entry.insert(Some(InputUse {
                        slot,
                        pc: call.pc.clone(),
                        callee: callee.clone(),
                        role: arg.name.clone(),
                        value_class: arg.value_class.clone(),
                    }));
                }
                Entry::Occupied(mut entry) => {
                    if let Some(prior) = entry.get_mut() {
                        if prior.role != arg.name {
                            entry.insert(None);
                        } else if prior.value_class != arg.value_class {
                            prior.value_class = None;
                        }
                    }
                }
            }
        }
    }
    slots
        .into_iter()
        .filter_map(|(slot, evidence)| Some((slot, evidence?)))
        .collect()
}

pub(crate) fn resolve(report: &mut CodeReport) {
    let uses: HashMap<_, _> = report
        .functions
        .iter()
        .filter_map(|f| {
            let slots = forwarded_inputs(&f.calls);
            let go_register_order = f.dialect.as_deref() == Some("go");
            (!slots.is_empty()).then_some(((f.start, go_register_order), slots))
        })
        .collect();
    for function in &mut report.functions {
        let go_register_order = function.dialect.as_deref() == Some("go");
        for call in &mut function.calls {
            let candidates = std::mem::take(&mut call.input_candidates);
            if candidates.is_empty() || call.evidence.kind != "direct" || call.tail {
                continue;
            }
            let address = call
                .target
                .as_deref()
                .and_then(|target| target.strip_prefix("0x"))
                .and_then(|hex| u64::from_str_radix(hex, 16).ok());
            let Some(slots) = address.and_then(|pc| uses.get(&(pc, go_register_order))) else {
                continue;
            };
            for (index, mut candidate) in candidates.into_iter().enumerate() {
                let Some(proof) = slots.get(&(index + 1)) else {
                    continue;
                };
                candidate.name = if slots
                    .values()
                    .any(|other| other.slot != proof.slot && other.role == proof.role)
                {
                    format!("input_{}", proof.slot)
                } else {
                    proof.role.clone()
                };
                candidate.value_class.clone_from(&proof.value_class);
                candidate.input_use = Some(proof.clone());
                call.evidence.arguments.push(candidate);
            }
            if !call.evidence.arguments.is_empty() {
                call.evidence.signature_basis = Some("observed_callee_input_uses".into());
                call.evidence.arg_status = "partial".into();
            }
        }
    }
    report.all_calls = report
        .functions
        .iter()
        .flat_map(|f| f.calls.iter().cloned())
        .collect();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflicting_roles_truncated_values_and_unreachable_uses_do_not_name_inputs() {
        let call: CallSite = serde_json::from_value(serde_json::json!({
            "pc":"0x105", "caller":"0x100", "target":"0x220", "target_name":"read",
            "args":[], "tail":false, "kind":"direct", "target_status":"resolved_name",
            "signature_basis":"known_c_api_sysv", "reachability":"reachable_in_recovered_graph",
            "arguments":[{"name":"buf", "location":"rsi", "status":"entry_register",
                "value":"entry rdi", "origin_pcs":["0x101"], "value_class":"buffer",
                "source":{"kind":"abi_integer_slot","ordinal":1}}]
        }))
        .unwrap();
        let mut other = call.clone();
        other.evidence.arguments[0].name = "count".into();
        assert!(forwarded_inputs(&[call.clone(), other.clone(), call.clone()]).is_empty());
        other.evidence.arguments[0].width_bits = Some(32);
        assert!(forwarded_inputs(std::slice::from_ref(&other)).is_empty());
        other.evidence.arguments[0].width_bits = None;
        other.evidence.reachability = "unavailable".into();
        let slots = forwarded_inputs(&[call, other]);
        assert_eq!(slots[&1].role, "buf");
        assert_eq!(slots[&1].value_class.as_deref(), Some("buffer"));
    }
}
