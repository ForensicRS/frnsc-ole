//! A generic, cycle-safe walker over a FAT-style sector chain.
//!
//! Both the regular FAT (chaining whole sectors) and the mini-FAT (chaining 64-byte mini
//! sectors inside the mini stream) are "follow an index until you see `ENDOFCHAIN`" structures.
//! [`follow_chain`] implements that walk once, shared by [`crate::fat`] and [`crate::minifat`],
//! guarded against exactly the kind of adversarial/corrupt input a forensic tool must expect:
//! a chain that loops back on itself, or one that runs longer than the table backing it, ends
//! this walk with a [`ForensicError`] instead of hanging or panicking.

use std::collections::HashSet;

use forensic_rs::ensure_buffer_range;
use forensic_rs::prelude::*;

use crate::consts::ENDOFCHAIN;

/// Follows the chain starting at `start` through `table` (a FAT or mini-FAT), concatenating
/// whatever `read_unit` returns for each visited index, and stopping after `max_units` units
/// (`usize::MAX` for the whole chain).
///
/// `max_units` is what keeps a stream's read proportional to its declared size: several
/// directory entries may share one long chain, and reading it whole for each of them would cost
/// entries x chain length.
///
/// `start >= ENDOFCHAIN` (any of the reserved markers) means "empty stream" and returns
/// `Ok(Vec::new())` immediately, matching how a zero-length stream's `start_sector` is encoded.
pub fn follow_chain<'a>(
    table: &[u32],
    start: u32,
    max_units: usize,
    mut read_unit: impl FnMut(u32) -> ForensicResult<&'a [u8]>,
) -> ForensicResult<Vec<u8>> {
    if start >= ENDOFCHAIN || max_units == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    let mut current = start;
    loop {
        if !visited.insert(current) {
            return Err(ForensicError::invalid_format(
                "ole_sector_chain",
                format!("cyclic sector chain detected at sector {current}"),
            ));
        }
        out.extend_from_slice(read_unit(current)?);
        if visited.len() >= max_units {
            break;
        }
        let idx = current as usize;
        ensure_buffer_range!(table, idx, idx + 1);
        let next = table[idx];
        if next >= ENDOFCHAIN {
            break;
        }
        current = next;
    }
    Ok(out)
}

/// The length of the chain starting at every index of a FAT or mini-FAT, computed once in
/// O(table) -- what lets [`crate::ole::OleFile`] report a stream's real on-disk allocation
/// without walking its chain (`FileSystem::metadata()` asks once per entry during a directory
/// walk, and entries sharing one long chain would otherwise cost entries x chain length).
///
/// A chain that loops back on itself or leaves the table has no length: [`Self::get`] reports it
/// as an error, as walking it would.
pub struct ChainLengths(Vec<u32>);

/// Not yet computed.
const UNKNOWN: u32 = 0;
/// On the path being resolved right now (meeting it again means a cycle).
const IN_PROGRESS: u32 = u32::MAX - 1;
/// Cyclic, or leaves the table.
const BROKEN: u32 = u32::MAX;

impl ChainLengths {
    pub fn new(table: &[u32]) -> Self {
        // Lengths are >= 1, so 0 can mean "unknown". A table never holds u32::MAX - 1 entries
        // (it is read from a file far smaller than 16 GiB), so the markers can't be lengths.
        let mut lens = vec![UNKNOWN; table.len()];
        let mut path = Vec::new();
        for first in 0..table.len() {
            let mut current = first;
            // Walk forward until a resolved index, the end of the chain, or trouble.
            let base = loop {
                match lens[current] {
                    UNKNOWN => {}
                    IN_PROGRESS => break BROKEN, // back on this very path: a cycle
                    done => break done,
                }
                lens[current] = IN_PROGRESS;
                path.push(current);
                let next = table[current];
                if next >= ENDOFCHAIN {
                    break 0;
                }
                if next as usize >= table.len() {
                    break BROKEN;
                }
                current = next as usize;
            };
            let mut len = base;
            while let Some(idx) = path.pop() {
                if len != BROKEN {
                    len += 1;
                }
                lens[idx] = len;
            }
        }
        Self(lens)
    }

    /// How many units the chain starting at `start` holds.
    pub fn get(&self, start: u32) -> ForensicResult<u64> {
        if start >= ENDOFCHAIN {
            return Ok(0);
        }
        match self.0.get(start as usize) {
            None => Err(ForensicError::invalid_format(
                "ole_sector_chain",
                format!("sector chain starts past the end of its table at {start}"),
            )),
            Some(&BROKEN) => Err(ForensicError::invalid_format(
                "ole_sector_chain",
                format!("sector chain from {start} is cyclic or leaves its table"),
            )),
            Some(&len) => Ok(u64::from(len)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_a_simple_chain() {
        // sector 0 -> sector 2 -> ENDOFCHAIN
        let table = vec![2u32, ENDOFCHAIN, ENDOFCHAIN];
        let units: [&[u8]; 3] = [b"AA", b"BB", b"CC"];
        let out = follow_chain(&table, 0, usize::MAX, |s| Ok(units[s as usize])).unwrap();
        assert_eq!(out, b"AACC");
    }

    #[test]
    fn empty_stream_start_returns_empty_output() {
        let table: Vec<u32> = vec![];
        let out = follow_chain(&table, ENDOFCHAIN, usize::MAX, |_| Ok(&b""[..])).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn detects_a_self_referencing_cycle_instead_of_hanging() {
        let table = vec![0u32]; // sector 0 points to itself
        let result = follow_chain(&table, 0, usize::MAX, |_| Ok(&b"x"[..]));
        assert!(result.is_err());
    }

    #[test]
    fn detects_a_longer_cycle_instead_of_hanging() {
        // 0 -> 1 -> 0 -> ...
        let table = vec![1u32, 0u32];
        let result = follow_chain(&table, 0, usize::MAX, |_| Ok(&b"x"[..]));
        assert!(result.is_err());
    }

    #[test]
    fn rejects_a_sector_number_past_the_end_of_the_table() {
        let table = vec![5u32];
        let result = follow_chain(&table, 0, usize::MAX, |_| Ok(&b"x"[..]));
        assert!(result.is_err());
    }

    #[test]
    fn follow_chain_stops_after_max_units() {
        let table = vec![1u32, 2u32, ENDOFCHAIN];
        let units: [&[u8]; 3] = [b"AA", b"BB", b"CC"];
        let mut reads = 0;
        let out = follow_chain(&table, 0, 2, |s| {
            reads += 1;
            Ok(units[s as usize])
        })
        .unwrap();
        assert_eq!(out, b"AABB");
        assert_eq!(reads, 2);
    }

    #[test]
    fn chain_lengths_resolve_every_start_including_shared_tails() {
        // 0 -> 1 -> 2 -> end; 3 -> 1 (joins the same tail); 4 -> 4 (cycle); 5 -> 99 (out).
        let table = vec![1u32, 2, ENDOFCHAIN, 1, 4, 99];
        let lens = ChainLengths::new(&table);
        assert_eq!(lens.get(0).unwrap(), 3);
        assert_eq!(lens.get(1).unwrap(), 2);
        assert_eq!(lens.get(3).unwrap(), 3);
        assert!(lens.get(4).is_err());
        assert!(lens.get(5).is_err());
        assert!(lens.get(6).is_err());
    }

    #[test]
    fn chain_lengths_mark_every_entry_leading_into_a_cycle() {
        // 0 -> 1 -> 2 -> 1
        let table = vec![1u32, 2, 1];
        let lens = ChainLengths::new(&table);
        for start in 0..3 {
            assert!(lens.get(start).is_err(), "start {start}");
        }
    }

    #[test]
    fn chain_lengths_counts_units_without_reading_them() {
        let table = vec![2u32, ENDOFCHAIN, ENDOFCHAIN];
        assert_eq!(ChainLengths::new(&table).get(0).unwrap(), 2);
    }

    #[test]
    fn chain_lengths_agrees_with_follow_chain_on_length() {
        let table = vec![1u32, 2u32, ENDOFCHAIN];
        let units: [&[u8]; 3] = [b"AA", b"BB", b"CC"];
        let followed = follow_chain(&table, 0, usize::MAX, |s| Ok(units[s as usize])).unwrap();
        let counted = ChainLengths::new(&table).get(0).unwrap();
        assert_eq!(followed.len() as u64, counted * 2); // 2 bytes per unit here
    }

    #[test]
    fn chain_lengths_empty_start_is_zero() {
        assert_eq!(ChainLengths::new(&[]).get(ENDOFCHAIN).unwrap(), 0);
    }

    #[test]
    fn chain_lengths_detects_a_cycle_instead_of_hanging() {
        let table = vec![0u32];
        assert!(ChainLengths::new(&table).get(0).is_err());
    }

    #[test]
    fn chain_lengths_rejects_a_sector_number_past_the_end_of_the_table() {
        let table = vec![5u32];
        assert!(ChainLengths::new(&table).get(0).is_err());
    }
}
