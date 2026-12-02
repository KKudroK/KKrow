//! Offline validation of exact ISF layouts and optional existing KernelDump input.
//! Usage: cargo run -p rrudrok-kernel --example recovery_check -- ISF [DUMP_DIR]
use anyhow::{ensure, Context, Result};
use rrudrok_core::{capture::DumpCase, isf::Isf, linux::LinuxKernel};
use rrudrok_kernel::{dcache::scan_dcache_files, page_layout::PageLayout};
use serde_json::json;
use std::{path::Path, sync::Arc};

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let isf = Arc::new(Isf::load(Path::new(
        args.get(1).context("ISF path required")?,
    ))?);
    let layout = PageLayout::new(&isf)?;
    let pointer = 256u64;
    let mut memory = vec![0u8; 4096];
    let (offset, width) = if layout.kind == "folio" {
        let f = ["_nr_pages", "_folio_nr_pages"]
            .iter()
            .find_map(|n| isf.field("folio", n))
            .context("No count field")?;
        (
            pointer + f.offset,
            isf.field_type_size(f).context("No count width")? as usize,
        )
    } else {
        let head = pointer
            + layout.page_size
            + isf
                .field_offset("page", "compound_head")
                .context("No compound_head")?;
        memory[head as usize..head as usize + 8].copy_from_slice(&(pointer | 1).to_le_bytes());
        (
            pointer
                + layout.page_size
                + isf
                    .field_offset("page", "compound_order")
                    .context("No compound_order")?,
            1,
        )
    };
    let value: u64 = if layout.kind == "folio" { 16 } else { 4 };
    memory[offset as usize..offset as usize + width].copy_from_slice(&value.to_le_bytes()[..width]);
    let read = |a: u64, n: usize| -> Result<Vec<u8>> {
        Ok(memory
            .get(a as usize..a as usize + n)
            .context("Uncollected metadata")?
            .to_vec())
    };
    ensure!(
        layout.page_count(pointer, true, &read)? == 16,
        "Wrong large page count"
    );
    ensure!(
        layout.page_count(pointer, false, &read)? == 1,
        "Wrong base page count"
    );
    ensure!(
        layout.page_count(8192, true, &read).is_err(),
        "Missing metadata was accepted"
    );
    let mut report =
        json!({"isf":args[1],"layout":layout.kind,"synthetic_large_pages":16,"synthetic_checks":3});
    if let Some(dump) = args.get(2) {
        let case = Arc::new(DumpCase::open(Path::new(dump), false)?);
        let kernel = LinuxKernel::initialize(case, isf)?;
        let files = scan_dcache_files(&kernel)?.files;
        let mut recovered = Vec::new();
        for file in &files {
            let mut segments = Vec::new();
            for ext in &file.extents {
                let bytes = kernel
                    .case
                    .read_physical(ext.phys_addr, ext.length.min(128) as usize)?;
                segments.push(json!({"file_offset":ext.file_offset,"physical_address":ext.phys_addr,"length":ext.length,"prefix_hex":hex::encode(bytes)}));
            }
            if !segments.is_empty() {
                recovered.push(json!({"path":file.path,"size":file.size_bytes,"cached_bytes":file.cached_bytes,"segments":segments,"issues":file.issues}));
            }
        }
        report["dump"] = json!(dump);
        report["file_count"] = json!(files.len());
        report["files_with_issues"] = json!(files.iter().filter(|f| !f.issues.is_empty()).count());
        report["recovered"] = json!(recovered);
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
