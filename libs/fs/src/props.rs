//! Property tests: random sequences of operations against a model of the tree,
//! and the same sequences cut off by a power failure at a random write. Each run
//! is small; `PROPTEST_CASES` widens it, and the nightly run sets it high. Miri
//! would take hours over them and runs the unit tests instead.
#![cfg(not(miri))]

extern crate std;

use std::collections::{BTreeMap, BTreeSet};
use std::string::String;
use std::vec::Vec;
use std::{format, vec};

use proptest::prelude::*;

use super::{BLOCK, BLOCK_BYTES, Device, Error, Fs, Kind, ORPHAN, ROOT, chain_extents, long};

const BLOCKS: usize = 2048;
const NAMES: [&str; 3] = ["a", "b", "c"];

/// A disk with a volatile write cache that loses power after `writes_left`
/// writes and flushes, counted together in `writes`, so also inside a flush.
/// Writes since the last flush sit in the cache; at the power loss each of them
/// lands or not, as `lands` picks (0 none, `u64::MAX` all, any other
/// value seeds an independent choice per write), and the write in flight lands,
/// if at all, only its first `torn` bytes. Nothing written before a flush is
/// lost once the flush returns.
#[derive(Clone)]
struct Disk {
    blocks: Vec<[u8; BLOCK]>,
    cache: Vec<(usize, [u8; BLOCK])>,
    writes_left: Option<usize>,
    torn: usize,
    lands: u64,
    down: bool,
    writes: usize,
    sealed: bool,
}

impl Disk {
    fn lose_power(&mut self) {
        for (index, (block, data)) in core::mem::take(&mut self.cache).into_iter().enumerate() {
            if self.landed(index) {
                self.blocks[block] = data;
            }
        }
        self.down = true;
    }

    fn landed(&self, index: usize) -> bool {
        match self.lands {
            0 => false,
            u64::MAX => true,
            seed => {
                let mut mixed = (seed ^ index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                mixed ^= mixed >> 31;
                mixed = mixed.wrapping_mul(0xbf58_476d_1ce4_e5b9);
                (mixed ^ mixed >> 29) & 1 == 1
            }
        }
    }

    /// Power is back: the next mount sees what reached the platters.
    fn restore(&mut self) {
        self.writes_left = None;
        self.down = false;
    }
}

impl Device for &mut Disk {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        let Ok(block) = usize::try_from(block) else {
            return false;
        };
        let cached = self.cache.iter().rev().find(|(at, _)| *at == block);
        match cached
            .map(|(_, data)| data)
            .or_else(|| self.blocks.get(block))
        {
            Some(stored) => {
                *data = *stored;
                true
            }
            None => false,
        }
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        self.writes = self.writes.checked_add(1).unwrap();
        let block = usize::try_from(block).unwrap_or(usize::MAX);
        if self.down || block >= self.blocks.len() {
            return false;
        }
        match &mut self.writes_left {
            Some(0) => {
                let mut torn = self.blocks[block];
                torn[..self.torn].copy_from_slice(&data[..self.torn]);
                self.cache.push((block, torn));
                self.lose_power();
                false
            }
            Some(left) => {
                *left = left.checked_sub(1).unwrap();
                self.cache.push((block, *data));
                true
            }
            None => {
                self.cache.push((block, *data));
                true
            }
        }
    }

    fn flush(&mut self) -> bool {
        self.writes = self.writes.checked_add(1).unwrap();
        if self.down {
            return false;
        }
        match &mut self.writes_left {
            Some(0) => {
                self.lose_power();
                return false;
            }
            Some(left) => *left = left.checked_sub(1).unwrap(),
            None => {}
        }
        for (block, data) in core::mem::take(&mut self.cache) {
            self.blocks[block] = data;
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    File(Vec<u8>),
    Directory,
}

/// The tree a volume should hold: every path below the root and what it is.
type Tree = BTreeMap<String, Node>;

#[derive(Debug, Clone)]
enum Op {
    Create(String, Kind),
    Set(String, Data),
    WriteAt(String, u64, Data),
    Remove(String),
    Rename(String, String),
    Remount,
}

/// File contents: `len` bytes of a pattern picked by `seed`.
#[derive(Debug, Clone, Copy)]
struct Data {
    len: usize,
    seed: u8,
}

impl Data {
    fn bytes(self) -> Vec<u8> {
        (0..self.len)
            .map(|at| (at / 7).to_le_bytes()[0] ^ self.seed.wrapping_mul(31))
            .collect()
    }
}

fn path() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(&NAMES[..]), 1..=2)
        .prop_map(|parts| format!("/{}", parts.join("/")))
}

/// Mostly a few blocks, sometimes more than one transaction holds.
fn data() -> impl Strategy<Value = Data> {
    let len = prop_oneof![
        4 => 0..3 * BLOCK,
        2 => 0..40 * BLOCK,
        1 => 100 * BLOCK..300 * BLOCK,
    ];
    (len, any::<u8>()).prop_map(|(len, seed)| Data { len, seed })
}

fn op() -> impl Strategy<Value = Op> {
    let kind = prop_oneof![Just(Kind::File), Just(Kind::Directory)];
    prop_oneof![
        3 => (path(), kind).prop_map(|(path, kind)| Op::Create(path, kind)),
        3 => (path(), data()).prop_map(|(path, data)| Op::Set(path, data)),
        2 => (path(), 0..4 * BLOCK_BYTES, data())
            .prop_map(|(path, offset, data)| Op::WriteAt(path, offset, data)),
        2 => path().prop_map(Op::Remove),
        2 => (path(), path()).prop_map(|(from, to)| Op::Rename(from, to)),
        1 => Just(Op::Remount),
    ]
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

/// The error a lookup of `path` fails with, if it does.
fn missing(tree: &Tree, path: &str) -> Option<Error> {
    let mut walked = String::new();
    for part in path.split('/').filter(|part| !part.is_empty()) {
        match tree.get(&walked) {
            Some(Node::File(_)) => return Some(Error::NotDirectory),
            None if !walked.is_empty() => return Some(Error::NotFound),
            _ => {}
        }
        walked = format!("{walked}/{part}");
    }
    (!tree.contains_key(&walked)).then_some(Error::NotFound)
}

/// The error resolving the directory that holds `path` fails with, if it does.
fn no_parent(tree: &Tree, path: &str) -> Option<Error> {
    let parent = parent(path);
    if parent.is_empty() {
        return None;
    }
    missing(tree, parent).or(match tree.get(parent) {
        Some(Node::File(_)) => Some(Error::NotDirectory),
        _ => None,
    })
}

fn file<'t>(tree: &'t Tree, path: &str) -> Result<&'t Vec<u8>, Error> {
    if let Some(error) = missing(tree, path) {
        return Err(error);
    }
    match &tree[path] {
        Node::File(data) => Ok(data),
        Node::Directory => Err(Error::IsDirectory),
    }
}

fn below(path: &str, inside: &str) -> bool {
    inside.len() > path.len() && inside.starts_with(path) && inside.as_bytes()[path.len()] == b'/'
}

/// What `op` does to `tree`, or the error it fails with and leaves `tree` as it was.
fn apply(tree: &mut Tree, op: &Op) -> Result<(), Error> {
    match op {
        Op::Create(path, kind) => {
            if let Some(error) = no_parent(tree, path) {
                return Err(error);
            }
            if tree.contains_key(path) {
                return Err(Error::Exists);
            }
            let node = match kind {
                Kind::File => Node::File(Vec::new()),
                Kind::Directory => Node::Directory,
            };
            tree.insert(path.clone(), node);
        }
        Op::Set(path, data) => {
            file(tree, path)?;
            tree.insert(path.clone(), Node::File(data.bytes()));
        }
        Op::WriteAt(path, offset, data) => {
            let mut contents = file(tree, path)?.clone();
            write_at(&mut contents, *offset, &data.bytes());
            tree.insert(path.clone(), Node::File(contents));
        }
        Op::Remove(path) => {
            if let Some(error) = no_parent(tree, path).or_else(|| missing(tree, path)) {
                return Err(error);
            }
            if tree.keys().any(|inside| below(path, inside)) {
                return Err(Error::NotEmpty);
            }
            tree.remove(path);
        }
        Op::Rename(from, to) => return rename(tree, from, to),
        Op::Remount => {}
    }
    Ok(())
}

fn rename(tree: &mut Tree, from: &str, to: &str) -> Result<(), Error> {
    if let Some(error) = no_parent(tree, from)
        .or_else(|| no_parent(tree, to))
        .or_else(|| missing(tree, from))
    {
        return Err(error);
    }
    if from == to {
        return Ok(());
    }
    let moved = tree[from].clone();
    if moved == Node::Directory && below(from, to) {
        return Err(Error::BadName);
    }
    if let Some(replaced) = tree.get(to)
        && (*replaced == Node::Directory || moved == Node::Directory)
    {
        return Err(Error::Exists);
    }
    let inside: Vec<String> = tree
        .keys()
        .filter(|path| *path == from || below(from, path))
        .cloned()
        .collect();
    for path in inside {
        let node = tree.remove(&path).unwrap_or(Node::Directory);
        tree.insert(format!("{to}{}", &path[from.len()..]), node);
    }
    Ok(())
}

/// Writes `data` at `offset`, padding with zeros. Writing nothing changes
/// nothing, even past the end.
fn write_at(contents: &mut Vec<u8>, offset: u64, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let offset = usize::try_from(offset).unwrap();
    let end = offset.checked_add(data.len()).unwrap();
    if contents.len() < end {
        contents.resize(end, 0);
    }
    contents[offset..end].copy_from_slice(data);
}

/// What `op` may leave if it fails partway, by power loss or a full volume:
/// the tree before it, the tree after it, or, for `write_at`, which commits
/// piece by piece, any prefix of its data written.
fn allowed(before: &Tree, op: &Op, found: &Tree) -> bool {
    let mut after = before.clone();
    if found == before || (apply(&mut after, op).is_ok() && *found == after) {
        return true;
    }
    let Op::WriteAt(path, offset, data) = op else {
        return false;
    };
    let (Ok(old), Some(Node::File(new))) = (file(before, path), found.get(path)) else {
        return false;
    };
    let mut others = found.clone();
    others.insert(path.clone(), Node::File(old.clone()));
    let bytes = data.bytes();
    others == *before
        && (0..=bytes.len()).any(|written| {
            let mut contents = old.clone();
            write_at(&mut contents, *offset, &bytes[..written]);
            contents == *new
        })
}

/// Every path in the volume and what it holds.
fn read_tree<D: Device>(fs: &mut Fs<D>) -> Tree {
    let mut tree = Tree::new();
    let mut directories = vec![String::new()];
    while let Some(directory) = directories.pop() {
        let (inode, _, _) = fs.lookup(&directory).unwrap();
        let mut entries = Vec::new();
        fs.list(inode, |entry| {
            entries.push((format!("{directory}/{}", entry.name), entry.kind));
        })
        .unwrap();
        for (path, kind) in entries {
            if kind == Kind::Directory {
                tree.insert(path.clone(), Node::Directory);
                directories.push(path);
            } else {
                let (inode, _, size) = fs.lookup(&path).unwrap();
                let mut data = vec![0; usize::try_from(size).unwrap()];
                assert_eq!(fs.read(inode, 0, &mut data).unwrap(), data.len());
                tree.insert(path, Node::File(data));
            }
        }
    }
    tree
}

impl<D: Device> Fs<D> {
    /// Checks that every block in use belongs to exactly one live inode, its
    /// extent chain or the metadata, and that no orphan is left.
    fn check(&mut self) {
        let mut owned = BTreeSet::new();
        let mut claim = |start: u64, len: u64| {
            for block in start..start.checked_add(len).unwrap() {
                assert!(owned.insert(block), "block {block} is claimed twice");
            }
        };
        claim(0, self.data_start());
        for inode in ROOT..self.inodes {
            let node = self.load(inode).unwrap();
            assert_ne!(node.kind, ORPHAN, "inode {inode} is still an orphan");
            if node.kind().is_none() {
                continue;
            }
            for extent in node.extents {
                claim(extent.start, u64::from(extent.len));
            }
            let mut chain = node.chain;
            while chain != 0 {
                claim(chain, 1);
                let data = self.chain(chain).unwrap();
                for extent in chain_extents(&data) {
                    claim(extent.start, u64::from(extent.len));
                }
                chain = long::<0, _>(&data);
            }
        }
        for block in 0..self.blocks {
            assert_eq!(
                self.used(block).unwrap(),
                owned.contains(&block),
                "block {block} is marked wrongly"
            );
        }
    }
}

fn run<D: Device>(fs: &mut Fs<D>, op: &Op) -> Result<(), Error> {
    match op {
        Op::Create(path, kind) => fs.create(path, *kind).map(drop),
        Op::Set(path, data) => fs.lookup(path).and_then(|(inode, kind, _)| {
            if kind == Kind::Directory {
                return Err(Error::IsDirectory);
            }
            fs.write(inode, &data.bytes())
        }),
        Op::WriteAt(path, offset, data) => fs
            .lookup(path)
            .and_then(|(inode, _, _)| fs.write_at(inode, *offset, &data.bytes())),
        Op::Remove(path) => fs.remove(path),
        Op::Rename(from, to) => fs.rename(from, to),
        Op::Remount => Ok(()),
    }
}

const SEAL: [u8; 32] = [0x5a; 32];

fn mount(disk: &mut Disk) -> Result<Fs<&mut Disk>, Error> {
    if disk.sealed {
        Fs::mount_sealed(disk, SEAL)
    } else {
        Fs::mount(disk)
    }
}

fn format(disk: &mut Disk) -> Result<Fs<&mut Disk>, Error> {
    if disk.sealed {
        Fs::format_sealed(disk, BLOCKS as u64, [3; 16], SEAL)
    } else {
        Fs::format(disk, BLOCKS as u64)
    }
}

fn blank(sealed: bool) -> Disk {
    Disk {
        sealed,
        blocks: vec![[0xee; BLOCK]; BLOCKS],
        cache: Vec::new(),
        writes_left: None,
        torn: 0,
        lands: 0,
        down: false,
        writes: 0,
    }
}

fn formatted(sealed: bool) -> Disk {
    let mut disk = blank(sealed);
    format(&mut disk).unwrap();
    disk
}

fn lands() -> impl Strategy<Value = u64> {
    prop_oneof![1 => Just(u64::MAX), 1 => Just(0), 2 => any::<u64>()]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// A cut format leaves the disk as it was at block 0, so it can be formatted
    /// again, or a whole empty volume.
    #[test]
    fn a_power_cut_while_formatting_leaves_no_volume_or_an_empty_one(
        sealed: bool,
        cut: prop::sample::Index,
        near_the_end: bool,
        lands in lands(),
    ) {
        let total = formatted(sealed).writes;
        let mut disk = blank(sealed);
        disk.writes_left = Some(if near_the_end {
            total.checked_sub(1).and_then(|last| last.checked_sub(cut.index(3))).unwrap()
        } else {
            cut.index(total.checked_add(1).unwrap())
        });
        disk.lands = lands;
        drop(format(&mut disk));
        disk.lose_power();
        disk.restore();
        let untouched = disk.blocks[0] == blank(sealed).blocks[0];
        match mount(&mut disk) {
            Ok(mut fs) => {
                prop_assert_eq!(read_tree(&mut fs), Tree::new());
                fs.check();
                prop_assert!(fs.create("/after", Kind::File).is_ok());
            }
            Err(_) => prop_assert!(untouched),
        }
    }

    #[test]
    fn operations_follow_the_model(
        sealed: bool,
        ops in prop::collection::vec(op(), 1..40),
    ) {
        let mut disk = formatted(sealed);
        let mut tree = Tree::new();
        let mut fs = mount(&mut disk).unwrap();
        for op in &ops {
            if matches!(op, Op::Remount) {
                drop(fs);
                fs = mount(&mut disk).unwrap();
                prop_assert!(!fs.recovered());
            }
            let before = tree.clone();
            let expected = apply(&mut tree, op);
            let result = run(&mut fs, op);
            let found = read_tree(&mut fs);
            if result == Err(Error::Full) {
                prop_assert!(allowed(&before, op, &found), "{op:?} left {found:?}");
                tree = found;
            } else {
                prop_assert_eq!(result, expected, "{:?}", op);
                prop_assert_eq!(&found, &tree);
            }
            fs.check();
        }
        drop(fs);
        let mut fs = mount(&mut disk).unwrap();
        prop_assert_eq!(read_tree(&mut fs), tree);
        fs.check();
    }

    #[test]
    fn a_power_cut_keeps_whole_operations(
        sealed: bool,
        ops in prop::collection::vec(op(), 1..20),
        cut: prop::sample::Index,
        torn in prop_oneof![3 => Just(0), 1 => 1..BLOCK],
        lands in lands(),
        recovery_cut: prop::sample::Index,
        recovery_lands in lands(),
    ) {
        let mut disk = formatted(sealed);
        let mut dry = disk.clone();
        let mut fs = mount(&mut dry).unwrap();
        for op in &ops {
            if matches!(op, Op::Remount) {
                drop(fs);
                fs = mount(&mut dry).unwrap();
            }
            let _ = run(&mut fs, op);
        }
        drop(fs);
        disk.writes_left = Some(cut.index(dry.writes.checked_sub(disk.writes).unwrap().checked_add(1).unwrap()));
        disk.torn = torn;
        disk.lands = lands;
        let mut tree = Tree::new();
        let mut cut_in = None;
        let mut fs = mount(&mut disk).unwrap();
        for op in &ops {
            let before = tree.clone();
            if matches!(op, Op::Remount) {
                drop(fs);
                fs = mount(&mut disk).unwrap();
            }
            match (run(&mut fs, op), apply(&mut tree, op)) {
                (Err(Error::Device), _) => {
                    cut_in = Some((before, op));
                    break;
                }
                (Err(Error::Full), _) => {
                    tree = read_tree(&mut fs);
                    prop_assert!(allowed(&before, op, &tree));
                }
                (result, expected) => prop_assert_eq!(result, expected, "{:?}", op),
            }
        }
        drop(fs);
        disk.lose_power();
        disk.restore();
        let mut dry = disk.clone();
        dry.writes = 0;
        drop(mount(&mut dry).unwrap());
        disk.writes_left = Some(recovery_cut.index(dry.writes.checked_add(1).unwrap()));
        disk.lands = recovery_lands;
        disk.torn = 0;
        drop(mount(&mut disk));
        disk.lose_power();
        disk.restore();
        let mut fs = mount(&mut disk).unwrap();
        let found = read_tree(&mut fs);
        if let Some((before, op)) = cut_in {
            prop_assert!(allowed(&before, op, &found), "cut in {op:?} left {found:?}");
        } else {
            prop_assert_eq!(found, tree);
        }
        fs.check();
        prop_assert!(fs.create("/after", Kind::File).is_ok());
    }
}
