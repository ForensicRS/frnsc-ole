//! `cargo +nightly fuzz run ole_filesystem`: a hostile compound file mounted as a
//! `forensic_rs::FileSystem` and walked to the end: every storage listed, every stream opened
//! and read, every path's metadata and `PathAttributes` taken, plus the name-anomaly report.
//! A timeout or an out-of-memory report from libFuzzer is a finding, like a crash.
//!
//! Seed: synthetic files only (see AGENTS.md "Fuzzing").
#![no_main]

use std::io::Read;

use forensic_rs::core::fs::walk::WalkOptions;
use forensic_rs::prelude::*;
use frnsc_ole::{OleFile, OleFileSystem};
use libfuzzer_sys::fuzz_target;

/// More walk entries than any fuzz-sized file's directory holds: a walk past this never ends.
const MAX_CALLS: usize = 1_000_000;

fuzz_target!(|data: &[u8]| {
    let Ok(ole) = OleFile::parse(data.to_vec()) else {
        return;
    };
    let fs = OleFileSystem::new(ole);
    let _ = fs.name_anomalies().count();
    let attrs = fs.as_attributes();
    if let Some(attrs) = attrs {
        let _ = attrs.attributes(FPath::new(""));
    }
    let mut walk = fs.walk(FPath::new(""), &WalkOptions::default());
    for _ in 0..MAX_CALLS {
        let Some(entry) = walk.next() else {
            return;
        };
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path.as_path();
        let _ = fs.metadata(path);
        if let Some(attrs) = attrs {
            let _ = attrs.attributes(path);
        }
        if entry.file_type == VFileType::Directory {
            if let Ok(children) = fs.read_dir(path) {
                let _ = children.count();
            }
        } else if let Ok(mut file) = fs.open(path) {
            let _ = file.metadata();
            let mut sink = Vec::new();
            let _ = file.read_to_end(&mut sink);
        }
    }
    panic!("the walk did not end after {MAX_CALLS} entries");
});
