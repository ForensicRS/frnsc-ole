//! `cargo +nightly fuzz run ole_file`: a hostile compound file parsed (header, DIFAT, FAT,
//! mini-FAT, directory tree), then every directory entry visited and every stream read to the
//! end, its allocation counted, and the typed document view (property sets, format
//! identification) built. No input may panic, hang or allocate without bound: a timeout or an
//! out-of-memory report from libFuzzer is a finding, like a crash.
//!
//! Seed: synthetic files only (see AGENTS.md "Fuzzing").
#![no_main]

use forensic_rs::prelude::*;
use frnsc_ole::OleFile;
use libfuzzer_sys::fuzz_target;

/// More paths than any fuzz-sized file's directory holds entries (128 bytes each): a walk past
/// this never ends.
const MAX_PATHS: usize = 1_000_000;

fuzz_target!(|data: &[u8]| {
    let Ok(ole) = OleFile::parse(data.to_vec()) else {
        return;
    };
    let _ = ole.header();
    let _ = ole.root_clsid();
    let _ = ole.stream_count();
    let _ = ole.storage_count();
    for entry in ole.entries() {
        let _ = entry.macb();
        let _ = entry.clsid_string();
    }
    let _ = ole.unallocated_entries().count();
    let _ = ole.too_deep_entries().count();

    let paths: Vec<String> = ole.paths().map(|(p, _)| p.to_string()).collect();
    assert!(paths.len() < MAX_PATHS, "more paths than directory entries");
    for path in &paths {
        let _ = ole.entry(path);
        let _ = ole.children_iter(path).count();
        let _ = ole.stream_allocation(path);
        if let Ok((bytes, _allocated)) = ole.read_stream_with_allocation(path) {
            let declared = ole.entry(path).map(|e| e.stream_size).unwrap_or(0);
            assert!(
                bytes.len() as u64 <= declared,
                "stream longer than declared"
            );
        }
    }
    let _ = ole.children_of("");

    // The StructuredObject (embedding) surface.
    if let Ok(children) = ole.children() {
        for (segment, _kind) in children {
            if let Ok(mut file) = ole.open_child(&segment) {
                let _ = file.metadata();
                let mut sink = Vec::new();
                let _ = std::io::Read::read_to_end(&mut file, &mut sink);
            }
        }
    }
    let _ = ole.attributes();

    let document = ole.document();
    let _ = document.format();
    let _ = document.summary_information();
    let _ = document.msi_summary_information();
    let _ = document.document_summary_information();
    let _ = document.user_defined_properties();
    let _ = document.warnings();
});
