//! Authenticated volumes (format 6). A tree of keyed tags covers every block
//! from the bitmap on: a leaf holds the tags of 32 blocks, each node above
//! the tags of 32 nodes below, and the superblock the tag of the top node
//! under a tag of its own. A block changed, moved or put back to an older
//! version no longer matches its tag, so reading it fails. Each commit
//! rewrites the changed path and the superblock in the same transaction, and
//! the superblock carries a generation and a digest of that transaction, so
//! only the transaction that follows the superblock in force is replayed.
//! A tag of zeros marks a block never written, which reads as zeros.

use alloc::collections::btree_map::Entry;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use adkos_crypto::blake2b;

use super::{BLOCK, Device, Error, Fs, Result, field, long};

pub(crate) const TAG: usize = 16;
const PER_NODE: usize = BLOCK / TAG;
pub(crate) const ARITY: u64 = PER_NODE as u64;
pub(crate) const SEALED_MAGIC: [u8; 8] = *b"adkfs\0\0\x06";
const ROOT_AT: usize = 48;
/// The superblock bytes that hold the volume's geometry: its block count,
/// inode count and journal size.
const GEOMETRY: core::ops::Range<usize> = 8..28;
const GENERATION_AT: usize = ROOT_AT + TAG;
const EPOCH_AT: usize = GENERATION_AT + 8;
const DIGEST_AT: usize = EPOCH_AT + 8;
const SEAL_AT: usize = BLOCK - TAG;
const ZERO: [u8; TAG] = [0; TAG];
/// Verified tree nodes kept; the cache starts over when it fills.
const VERIFIED: usize = 512;
pub(crate) const KEY: usize = 32;

pub(crate) struct Seal {
    key: [u8; KEY],
    /// First block and node count of each level, from the leaves up.
    levels: Vec<(u64, u64)>,
    verified: BTreeMap<u64, [u8; BLOCK]>,
    /// Tree nodes that the pending blocks will change.
    pub(crate) dirty: BTreeSet<u64>,
    /// The superblock in force.
    pub(crate) first: [u8; BLOCK],
}

impl core::fmt::Debug for Seal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Seal")
            .field("levels", &self.levels)
            .finish_non_exhaustive()
    }
}

impl Seal {
    /// The tree for a volume of `blocks` whose nodes start at `start`.
    pub(crate) fn new(key: [u8; KEY], start: u64, blocks: u64) -> Self {
        let mut levels = Vec::new();
        let (mut at, mut nodes) = (start, blocks.div_ceil(ARITY).max(1));
        loop {
            levels.push((at, nodes));
            at = at.saturating_add(nodes);
            if nodes == 1 {
                break;
            }
            nodes = nodes.div_ceil(ARITY);
        }
        Self {
            key,
            levels,
            verified: BTreeMap::new(),
            dirty: BTreeSet::new(),
            first: [0; BLOCK],
        }
    }

    pub(crate) fn blocks(&self) -> u64 {
        self.levels.iter().map(|&(_, nodes)| nodes).sum()
    }

    pub(crate) fn depth(&self) -> usize {
        self.levels.len()
    }

    /// The tree nodes on the way from `block` to the root.
    pub(crate) fn path(&self, block: u64) -> impl Iterator<Item = u64> + '_ {
        let mut index = block / ARITY;
        self.levels.iter().map(move |&(at, _)| {
            let node = at.saturating_add(index);
            index /= ARITY;
            node
        })
    }

    fn tag(&self, block: u64, data: &[u8; BLOCK]) -> [u8; TAG] {
        if *data == [0; BLOCK] {
            return ZERO;
        }
        let mut out = [0; TAG];
        blake2b(
            &mut out,
            &[&self.key, b"adkfs tag", &block.to_le_bytes(), data],
        );
        if out == ZERO {
            out[0] = 1;
        }
        out
    }

    fn super_tag(&self, first: &[u8; BLOCK]) -> [u8; TAG] {
        let mut out = [0; TAG];
        blake2b(&mut out, &[&self.key, b"adkfs super", &first[..SEAL_AT]]);
        out
    }

    /// Whether `first` is a superblock of this volume under this key.
    pub(crate) fn genuine(&self, first: &[u8; BLOCK]) -> bool {
        first[..8] == SEALED_MAGIC && first[SEAL_AT..] == self.super_tag(first)
    }

    pub(crate) fn generation(first: &[u8; BLOCK]) -> u64 {
        long::<GENERATION_AT, _>(first)
    }

    pub(crate) fn epoch(&self) -> u64 {
        long::<EPOCH_AT, _>(&self.first)
    }

    fn remember(&mut self, node: u64, data: &[u8; BLOCK]) {
        if self.verified.len() >= VERIFIED {
            self.verified.clear();
        }
        self.verified.insert(node, *data);
    }

    pub(crate) fn forget(&mut self) {
        self.verified.clear();
    }
}

fn digest<'a>(blocks: impl Iterator<Item = (u64, &'a [u8; BLOCK])>) -> [u8; TAG] {
    let blocks: Vec<(u64, &[u8; BLOCK])> = blocks.collect();
    let targets: Vec<[u8; 8]> = blocks.iter().map(|(at, _)| at.to_le_bytes()).collect();
    let mut parts: Vec<&[u8]> = alloc::vec![b"adkfs digest"];
    for ((_, data), target) in blocks.iter().zip(&targets) {
        parts.push(target);
        parts.push(&data[..]);
    }
    let mut out = [0; TAG];
    blake2b(&mut out, &parts);
    out
}

/// The tag of `index` in its node.
#[expect(
    clippy::indexing_slicing,
    reason = "the remainder is below ARITY, the tags a node holds"
)]
fn slot(node: &[u8; BLOCK], index: u64) -> [u8; TAG] {
    node.as_chunks().0[(index % ARITY) as usize]
}

#[expect(
    clippy::indexing_slicing,
    reason = "the remainder is below ARITY, the tags a node holds"
)]
fn slot_mut(node: &mut [u8; BLOCK], index: u64) -> &mut [u8; TAG] {
    &mut node.as_chunks_mut().0[(index % ARITY) as usize]
}

impl<D: Device> Fs<D> {
    pub(crate) fn sealed(&self) -> bool {
        self.seal.is_some()
    }

    /// The first block of the tree, right after the inode table.
    pub(crate) fn tree_start(&self) -> u64 {
        self.bitmap_start()
            .saturating_add(self.bitmap_blocks())
            .saturating_add(u64::from(self.inodes / super::INODES_PER_BLOCK))
    }

    fn tree_blocks(&self) -> u64 {
        self.seal.as_ref().map_or(0, Seal::blocks)
    }

    pub(crate) fn tree_end(&self) -> u64 {
        self.tree_start().saturating_add(self.tree_blocks())
    }

    /// Whether a tag guards `block`: the bitmap, the inodes and the data.
    pub(crate) fn covered(&self, block: u64) -> bool {
        self.sealed()
            && block >= self.bitmap_start()
            && !(self.tree_start()..self.tree_end()).contains(&block)
    }

    /// Checks `data`, read from `block`, against its tag; a block never
    /// written reads as zeros.
    pub(crate) fn verify(&mut self, block: u64, data: &mut [u8; BLOCK]) -> Result<()> {
        let leaf = self.tree_node(0, block / ARITY)?;
        let expected = slot(&leaf, block);
        let Some(seal) = &self.seal else {
            return Ok(());
        };
        if expected == ZERO {
            *data = [0; BLOCK];
            Ok(())
        } else if seal.tag(block, data) == expected {
            Ok(())
        } else {
            Err(Error::Corrupt)
        }
    }

    /// Node `index` of `level`, checked against the node above it, or the
    /// superblock for the top one.
    fn tree_node(&mut self, level: usize, index: u64) -> Result<[u8; BLOCK]> {
        let seal = self.seal.as_ref().ok_or(Error::Corrupt)?;
        let &(start, nodes) = seal.levels.get(level).ok_or(Error::Corrupt)?;
        if index >= nodes {
            return Err(Error::Corrupt);
        }
        let at = start.saturating_add(index);
        if let Some(found) = seal.verified.get(&at) {
            return Ok(*found);
        }
        let above = level.saturating_add(1);
        let expected = if above == seal.levels.len() {
            field::<ROOT_AT, TAG, _>(&seal.first)
        } else {
            slot(&self.tree_node(above, index / ARITY)?, index)
        };
        let mut data = [0; BLOCK];
        if expected != ZERO {
            self.raw_get(at, &mut data)?;
        }
        let seal = self.seal.as_mut().ok_or(Error::Corrupt)?;
        if seal.tag(at, &data) != expected {
            return Err(Error::Corrupt);
        }
        seal.remember(at, &data);
        Ok(data)
    }

    /// Records the tree nodes a new pending `block` will change; false when
    /// they would not fit in the transaction.
    pub(crate) fn reserve_path(&mut self, block: u64) -> bool {
        let covered = self.covered(block);
        let used = self.journaled_blocks();
        let capacity = self.capacity();
        let Some(seal) = self.seal.as_mut() else {
            return used < capacity;
        };
        let path: Vec<u64> = if covered {
            seal.path(block)
                .filter(|node| !seal.dirty.contains(node))
                .collect()
        } else {
            Vec::new()
        };
        if used.saturating_add(1).saturating_add(path.len()) > capacity {
            return false;
        }
        seal.dirty.extend(path);
        true
    }

    /// Blocks the transaction will write, counting the tree and superblock.
    pub(crate) fn journaled_blocks(&self) -> usize {
        self.pending
            .len()
            .saturating_add(self.seal.as_ref().map_or(0, |seal| {
                seal.dirty
                    .len()
                    .saturating_add(usize::from(!self.pending.contains_key(&0)))
            }))
    }

    /// Whether a sealed transaction has room for its metadata twice over, so every
    /// step, the cleanup of orphans included, can make progress.
    pub(crate) fn journal_fits_tree(&self) -> bool {
        !self.sealed() || self.capacity() >= self.reserve().saturating_mul(2)
    }

    /// Room kept for metadata blocks, each with its path through the tree.
    pub(crate) fn reserve(&self) -> usize {
        super::RESERVE.saturating_mul(self.seal.as_ref().map_or(0, Seal::depth).saturating_add(1))
    }

    /// Data blocks one transaction can take after the metadata it needs.
    pub(crate) fn data_room(&self) -> usize {
        let room = self.capacity().saturating_sub(self.reserve());
        match &self.seal {
            None => room,
            Some(seal) => {
                let room = room.saturating_sub(seal.depth().saturating_mul(2).saturating_add(1));
                (room.saturating_mul(PER_NODE) / (PER_NODE + 1)).saturating_sub(1)
            }
        }
    }

    /// Adds to the pending blocks the tree nodes they change and the
    /// superblock that seals them.
    pub(crate) fn seal_pending(&mut self) -> Result<()> {
        if self.seal.is_none() {
            return Ok(());
        }
        let mut below: Vec<(u64, u64)> = self
            .pending
            .keys()
            .copied()
            .filter(|&block| self.covered(block))
            .map(|block| (block, block))
            .collect();
        let seal = self.seal.as_ref().ok_or(Error::Corrupt)?;
        let mut root = field::<ROOT_AT, TAG, _>(&seal.first);
        let starts: Vec<u64> = seal.levels.iter().map(|&(start, _)| start).collect();
        let mut changed: BTreeMap<u64, [u8; BLOCK]> = BTreeMap::new();
        for (level, &start) in starts.iter().enumerate() {
            if below.is_empty() {
                break;
            }
            let mut nodes: BTreeMap<u64, [u8; BLOCK]> = BTreeMap::new();
            for &(index, at) in &below {
                let data = *changed
                    .get(&at)
                    .or_else(|| self.pending.get(&at))
                    .ok_or(Error::Corrupt)?;
                let tag = self.seal.as_ref().ok_or(Error::Corrupt)?.tag(at, &data);
                let node = index / ARITY;
                if let Entry::Vacant(vacant) = nodes.entry(node) {
                    vacant.insert(self.tree_node(level, node)?);
                }
                if let Some(content) = nodes.get_mut(&node) {
                    *slot_mut(content, index) = tag;
                }
            }
            below = nodes
                .keys()
                .map(|&node| (node, start.saturating_add(node)))
                .collect();
            changed.extend(
                nodes
                    .into_iter()
                    .map(|(node, content)| (start.saturating_add(node), content)),
            );
            if level.saturating_add(1) == starts.len() {
                let data = changed.get(&start).ok_or(Error::Corrupt)?;
                root = self.seal.as_ref().ok_or(Error::Corrupt)?.tag(start, data);
            }
        }
        for (at, content) in changed {
            self.pending.insert(at, content);
        }
        let seal = self.seal.as_ref().ok_or(Error::Corrupt)?;
        let mut first = self.pending.get(&0).copied().unwrap_or(seal.first);
        first[..8].copy_from_slice(&SEALED_MAGIC);
        first[ROOT_AT..ROOT_AT + TAG].copy_from_slice(&root);
        let generation = Seal::generation(&seal.first).wrapping_add(1);
        first[GENERATION_AT..GENERATION_AT + 8].copy_from_slice(&generation.to_le_bytes());
        let sum = digest(
            self.pending
                .iter()
                .filter(|&(&at, _)| at != 0)
                .map(|(&at, data)| (at, data)),
        );
        first[DIGEST_AT..DIGEST_AT + TAG].copy_from_slice(&sum);
        let tag = seal.super_tag(&first);
        first[SEAL_AT..].copy_from_slice(&tag);
        self.pending.insert(0, first);
        Ok(())
    }

    /// Takes the sealed blocks as the new state once they are written.
    pub(crate) fn sealed_written(&mut self, written: &BTreeMap<u64, [u8; BLOCK]>) {
        let tree = self.tree_start()..self.tree_end();
        if let Some(seal) = self.seal.as_mut() {
            seal.dirty.clear();
            if let Some(first) = written.get(&0) {
                seal.first = *first;
            }
            for (&at, data) in written {
                if tree.contains(&at) {
                    seal.remember(at, data);
                }
            }
        }
    }

    /// Whether a journaled transaction may be replayed on a sealed volume:
    /// it carries a genuine superblock that follows the one in force, or is
    /// the one in force when its own homes already landed, and the digest
    /// in it matches every other block.
    ///
    /// A commit journals its blocks in order, each once, the superblock first;
    /// anything else did not come from a commit. The geometry in the journaled
    /// superblock must match the one read at mount, which may come from a
    /// damaged block 0, before anything is written back.
    pub(crate) fn replayable(&self, blocks: &[(u64, [u8; BLOCK])], current: bool) -> bool {
        let Some(seal) = &self.seal else {
            return true;
        };
        let ordered = blocks.is_sorted_by(|before, after| before.0 < after.0);
        let Some((0, first)) = blocks.first().filter(|_| ordered) else {
            return false;
        };
        let same = first[GEOMETRY] == seal.first[GEOMETRY];
        let sum = digest(
            blocks
                .iter()
                .filter(|(at, _)| *at != 0)
                .map(|(at, data)| (*at, data)),
        );
        let follows = !current
            || Seal::generation(first) == Seal::generation(&seal.first).wrapping_add(1)
            || *first == seal.first;
        seal.genuine(first) && first[DIGEST_AT..DIGEST_AT + TAG] == sum && follows && same
    }

    /// The boot epoch recorded in the superblock.
    #[must_use]
    pub fn epoch(&self) -> Option<u64> {
        self.seal.as_ref().map(Seal::epoch)
    }

    /// Records `epoch` in the superblock of a sealed volume.
    pub fn set_epoch(&mut self, epoch: u64) -> Result<()> {
        if !self.sealed() {
            return Err(Error::Denied);
        }
        self.transaction(|fs| {
            let mut first = [0; BLOCK];
            fs.get(0, &mut first)?;
            first[EPOCH_AT..EPOCH_AT + 8].copy_from_slice(&epoch.to_le_bytes());
            fs.put(0, &first)
        })
    }
}
