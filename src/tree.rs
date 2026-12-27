//! Resolves the directory entries' child/left-sibling/right-sibling links (a red-black tree per
//! storage, per [MS-CFB] 2.6.4) into full `"Storage/Stream"` paths.
//!
//! Walked iteratively with an explicit stack rather than recursively: the directory can hold as
//! many entries as the file is large, and a corrupt or adversarial file could otherwise drive a
//! deep enough sibling chain to overflow the call stack. The same explicit `visited` set that
//! guards recursion depth also catches a cyclic or overlapping (non-tree-shaped) child/sibling
//! graph — a real, well-formed CFBF file never revisits a directory entry, so a revisit is
//! always corruption or an adversarial re-target.
//!
//! A full path repeats the name of every storage above its entry, so without a limit a chain of
//! nested storages costs memory and time with the square of the file's size.
//! [`MAX_STORAGE_DEPTH`] is that limit: what lies deeper is walked (and checked) all the same,
//! but gets no path and is listed in [`Paths::too_deep`].

use std::collections::{BTreeMap, HashSet};
use std::rc::Rc;

use forensic_rs::ensure_format;
use forensic_rs::prelude::*;

use crate::consts::NOSTREAM;
use crate::directory::{DirectoryEntry, ObjectType};

/// The most storages an entry may have above it, the root not counted, and still get a path.
pub const MAX_STORAGE_DEPTH: usize = 32;

/// What [`build_paths`] resolves a directory into.
#[derive(Debug, Default)]
pub struct Paths {
    /// Full path to index in the directory entries.
    pub by_path: BTreeMap<String, usize>,
    /// The streams and storages under more than [`MAX_STORAGE_DEPTH`] storages, by index, in
    /// directory order.
    pub too_deep: Vec<usize>,
}

/// Maps every reachable stream's or storage's full path to its index in `entries`. The root
/// storage itself is never a key (it has no name of its own within the container); everything
/// nested under it down to [`MAX_STORAGE_DEPTH`], streams and storages alike, is. Callers that want streams only should
/// filter by [`DirectoryEntry::is_stream`] (see [`crate::ole::OleFile::stream_names`]).
pub fn build_paths(entries: &[DirectoryEntry]) -> ForensicResult<Paths> {
    let mut paths = Paths::default();
    if entries.is_empty() {
        return Ok(paths);
    }
    ensure_format!(
        matches!(entries[0].object_type, ObjectType::RootStorage),
        "ole_directory",
        "the first directory entry must be the root storage"
    );

    let mut visited = HashSet::new();
    visited.insert(0u32);
    // (node id to visit, path of the storage that owns it, storages above the node). The path
    // is shared: a copy for each pending sibling would be quadratic again.
    let mut stack = vec![(entries[0].child_id, Rc::<str>::from(""), 0usize)];

    while let Some((node, parent_path, depth)) = stack.pop() {
        if node == NOSTREAM {
            continue;
        }
        let idx = node as usize;
        if idx >= entries.len() {
            return Err(ForensicError::invalid_format(
                "ole_directory",
                format!("directory entry references out-of-range id {node}"),
            ));
        }
        if !visited.insert(node) {
            return Err(ForensicError::invalid_format(
                "ole_directory",
                format!(
                    "directory entry {node} is reachable more than once (cyclic or overlapping tree)"
                ),
            ));
        }

        let entry = &entries[idx];
        stack.push((entry.left_sibling_id, parent_path.clone(), depth));
        stack.push((entry.right_sibling_id, parent_path.clone(), depth));

        let is_storage = match entry.object_type {
            ObjectType::Stream => false,
            ObjectType::Storage => true,
            _ => continue,
        };
        // Too deep: nothing is built, but a storage's children are still walked.
        let path = (depth <= MAX_STORAGE_DEPTH).then(|| join(&parent_path, &entry.name));
        if is_storage {
            // Storages get a path entry too (so they can be enumerated and opened as
            // zero-length "directory" children), *and* their own children are still
            // walked, keyed under this storage's path as the new parent.
            let below = Rc::from(path.as_deref().unwrap_or_default());
            stack.push((entry.child_id, below, depth + 1));
        }
        match path {
            Some(path) => {
                paths.by_path.insert(path, idx);
            }
            None => paths.too_deep.push(idx),
        }
    }

    paths.too_deep.sort_unstable();
    Ok(paths)
}

/// `parent/name`, or `name` in the root, with no spare capacity.
fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        return name.to_owned();
    }
    let mut path = String::with_capacity(parent.len() + 1 + name.len());
    path.push_str(parent);
    path.push('/');
    path.push_str(name);
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        name: &str,
        object_type: ObjectType,
        left: u32,
        right: u32,
        child: u32,
    ) -> DirectoryEntry {
        DirectoryEntry {
            name: name.to_string(),
            object_type,
            left_sibling_id: left,
            right_sibling_id: right,
            child_id: child,
            clsid: [0; 16],
            start_sector: 0,
            stream_size: 0,
            created: None,
            modified: None,
        }
    }

    #[test]
    fn builds_paths_for_a_stream_nested_in_a_storage() {
        // 0: Root Entry -> child 1
        // 1: "Storage"   -> child 2
        // 2: "Stream"
        let entries = vec![
            entry("Root Entry", ObjectType::RootStorage, NOSTREAM, NOSTREAM, 1),
            entry("Storage", ObjectType::Storage, NOSTREAM, NOSTREAM, 2),
            entry("Stream", ObjectType::Stream, NOSTREAM, NOSTREAM, NOSTREAM),
        ];
        let paths = build_paths(&entries).unwrap();
        assert_eq!(paths.by_path.get("Storage/Stream"), Some(&2));
    }

    #[test]
    fn a_storage_gets_its_own_path_entry_as_well_as_its_children() {
        // Same layout as above -- the storage itself must now also be addressable.
        let entries = vec![
            entry("Root Entry", ObjectType::RootStorage, NOSTREAM, NOSTREAM, 1),
            entry("Storage", ObjectType::Storage, NOSTREAM, NOSTREAM, 2),
            entry("Stream", ObjectType::Stream, NOSTREAM, NOSTREAM, NOSTREAM),
        ];
        let paths = build_paths(&entries).unwrap();
        assert_eq!(paths.by_path.get("Storage"), Some(&1));
        assert_eq!(paths.by_path.get("Storage/Stream"), Some(&2));
    }

    #[test]
    fn a_self_referencing_child_does_not_infinite_loop() {
        let entries = vec![
            entry("Root Entry", ObjectType::RootStorage, NOSTREAM, NOSTREAM, 1),
            entry("Storage", ObjectType::Storage, NOSTREAM, NOSTREAM, 1), // points to itself
        ];
        assert!(build_paths(&entries).is_err());
    }

    #[test]
    fn an_out_of_range_child_id_is_rejected() {
        let entries = vec![entry(
            "Root Entry",
            ObjectType::RootStorage,
            NOSTREAM,
            NOSTREAM,
            99,
        )];
        assert!(build_paths(&entries).is_err());
    }

    #[test]
    fn a_cycle_below_the_depth_cap_is_still_rejected() {
        // 40 storages nested in each other, the last pointing back at the one above it.
        let mut entries = vec![entry(
            "Root Entry",
            ObjectType::RootStorage,
            NOSTREAM,
            NOSTREAM,
            1,
        )];
        for id in 1..=40 {
            let child = if id < 40 { id + 1 } else { 39 };
            entries.push(entry("s", ObjectType::Storage, NOSTREAM, NOSTREAM, child));
        }
        assert!(build_paths(&entries).is_err());
    }

    #[test]
    fn a_path_takes_no_more_memory_than_its_text() {
        let entries = vec![
            entry("Root Entry", ObjectType::RootStorage, NOSTREAM, NOSTREAM, 1),
            entry("Storage", ObjectType::Storage, NOSTREAM, NOSTREAM, 2),
            entry("Stream", ObjectType::Stream, NOSTREAM, NOSTREAM, NOSTREAM),
        ];
        let paths = build_paths(&entries).unwrap();
        assert!(paths.by_path.keys().all(|p| p.capacity() == p.len()));
    }

    #[test]
    fn a_sibling_chain_resolves_without_recursing() {
        // Root -> child 1; 1's right sibling is 2, 2's right sibling is 3, ... a long chain.
        let mut entries = vec![entry(
            "Root Entry",
            ObjectType::RootStorage,
            NOSTREAM,
            NOSTREAM,
            1,
        )];
        let count = 10_000;
        for i in 0..count {
            let right = if i + 1 < count {
                (i + 2) as u32
            } else {
                NOSTREAM
            };
            entries.push(entry(
                &format!("s{i}"),
                ObjectType::Stream,
                NOSTREAM,
                right,
                NOSTREAM,
            ));
        }
        let paths = build_paths(&entries).unwrap();
        assert_eq!(paths.by_path.len(), count);
    }
}
