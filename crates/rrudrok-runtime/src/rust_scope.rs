//! Bounded pointer observations, never proof of ownership or execution.
use crate::heap_glibc::HeapReport;
use rrudrok_core::elf_core::ElfCore;
use rrudrok_core::elf_image::ElfAnalysisContext;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashSet};

pub fn reference_graph(core: &ElfCore, heap: &HeapReport, ctx: &ElfAnalysisContext) -> Value {
    const BYTES: usize = 16 << 20;
    const EDGES: usize = 10000;
    let mut regions = Vec::new();
    for pr in &core.prstatus {
        if let Some(m) = core.find_mapping(pr.rsp) {
            regions.push((pr.rsp, m.end.saturating_sub(pr.rsp).min(64 << 10) as usize));
        }
    }
    for a in &heap.allocations {
        regions.push((a.address, a.size.min(4096)));
    }
    let mut allocs: Vec<_> = heap.allocations.iter().collect();
    allocs.sort_by_key(|a| a.address);
    let starts: HashSet<_> = ctx.functions.iter().map(|f| f.0).collect();
    let mut seen = HashSet::new();
    let mut edges = Vec::new();
    let mut scanned = 0usize;
    let mut omitted_bytes = heap
        .allocations
        .iter()
        .map(|a| a.size.saturating_sub(4096))
        .sum::<usize>();
    let mut unreadable = 0usize;
    let mut roots = BTreeSet::new();
    for (base, requested) in regions {
        let size = requested.min(BYTES.saturating_sub(scanned));
        omitted_bytes += requested - size;
        if size == 0 || edges.len() >= EDGES {
            omitted_bytes += size;
            continue;
        }
        let Some(bytes) = core.read_virt(base, size) else {
            unreadable += size;
            continue;
        };
        scanned += size;
        for (i, word) in bytes.chunks_exact(8).enumerate() {
            if edges.len() >= EDGES {
                omitted_bytes += bytes.len() - i * 8;
                break;
            }
            let target = u64::from_le_bytes(word.try_into().unwrap());
            let slot = base + (i * 8) as u64;
            if !seen.insert(slot) {
                continue;
            }
            if starts.contains(&target) {
                roots.insert(target);
                edges
                    .push(json!({"slot":slot,"target":target,"kind":"function_pointer_candidate"}));
            } else {
                let idx = allocs.partition_point(|a| a.address <= target);
                if let Some(a) = idx.checked_sub(1).map(|j| allocs[j]) {
                    if target < a.address.saturating_add(a.size as u64) {
                        edges.push(json!({"slot":slot,"target":target,"allocation":a.address,
                            "interior_offset":target-a.address,"kind":"allocation_pointer_candidate"}));
                    }
                }
            }
        }
    }
    json!({"status":"candidate","basis":"aligned_words_to_known_allocations_or_function_starts",
        "ownership_proven":false,"execution_history":false,"edges":edges,
        "function_roots":roots,"scanned_bytes":scanned,"omitted_bytes_at_least":omitted_bytes,
        "unreadable_bytes":unreadable,"exhaustive":false,
        "limits":{"bytes":BYTES,"edges":EDGES,"per_allocation_bytes":4096,"per_stack_bytes":65536}})
}

pub fn selected_functions(ctx: &ElfAnalysisContext, seeds: &[u64], limit: usize) -> HashSet<u64> {
    let mut selected = HashSet::new();
    for &pc in seeds {
        if selected.len() >= limit {
            break;
        }
        // Prefer an actual containing function range over nearest-symbol name guesses.
        if let Some(f) = ctx
            .functions
            .iter()
            .filter(|f| f.0 <= pc && pc < f.1)
            .min_by_key(|f| f.1 - f.0)
        {
            selected.insert(f.0);
        }
    }
    selected
}

/// Defined named functions in the captured application. Prefer its plain exported
/// entry points when link-time inclusion of Rust libraries yields many mangled names.
pub(crate) fn named_main_functions(ctx: &ElfAnalysisContext, main: Option<&str>) -> Vec<u64> {
    let Some(main) = main else { return Vec::new() };
    let main = main.strip_suffix(" (deleted)").unwrap_or(main);
    let mut symbols: Vec<_> = ctx
        .symbols_by_addr
        .values()
        .filter(|symbol| {
            symbol.is_func
                && !symbol.is_plt
                && !symbol.raw_name.is_empty()
                && symbol
                    .image_path
                    .strip_suffix(" (deleted)")
                    .unwrap_or(&symbol.image_path)
                    == main
        })
        .collect();
    symbols.sort_by_key(|symbol| (symbol.raw_name.starts_with('_'), symbol.addr));
    symbols.into_iter().map(|symbol| symbol.addr).collect()
}
