extern crate std;

use std::string::String;
use std::vec::Vec;

use super::{BLOCK, Device, Entry, Error, Fs, Kind, MAX_FILE};

#[derive(Default, Clone)]
struct Disk {
    blocks: Vec<[u8; BLOCK]>,
    broken: bool,
    writes_left: Option<usize>,
}

impl Device for &mut Disk {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        let found = self
            .blocks
            .get(usize::try_from(block).unwrap_or(usize::MAX))
            .filter(|_| !self.broken);
        found
            .inspect(|stored| data.copy_from_slice(&stored[..]))
            .is_some()
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        if let Some(left) = self.writes_left.as_mut() {
            if *left == 0 {
                return false;
            }
            *left = left.checked_sub(1).unwrap();
        }
        let broken = self.broken;
        self.blocks
            .get_mut(usize::try_from(block).unwrap_or(usize::MAX))
            .filter(|_| !broken)
            .map(|stored| *stored = *data)
            .is_some()
    }

    fn flush(&mut self) -> bool {
        !self.broken
    }
}

fn disk(blocks: usize) -> Disk {
    Disk {
        blocks: std::vec![[0xee; BLOCK]; blocks],
        broken: false,
        writes_left: None,
    }
}

/// Miri runs every block operation thousands of times slower, so the sizes and
/// loop counts that only add volume shrink under it.
const fn scaled(full: usize, miri: usize) -> usize {
    if cfg!(miri) { miri } else { full }
}

fn names(fs: &mut Fs<&mut Disk>, path: &str) -> Vec<(String, Kind, u64)> {
    let (inode, _, _) = fs.lookup(path).unwrap();
    let mut found = Vec::new();
    fs.list(inode, |Entry { name, kind, size }| {
        found.push((name.into(), kind, size));
    })
    .unwrap();
    found
}

#[test]
fn files_and_directories_survive_a_remount() {
    let (blocks, len) = (scaled(8192, 1024), scaled(3 << 20, 64 << 10));
    let mut disk = disk(blocks);
    let mut fs = Fs::format(&mut disk, blocks as u64).unwrap();
    fs.create("/notes", Kind::Directory).unwrap();
    let file = fs.create("/notes/todo.txt", Kind::File).unwrap();
    fs.write(file, b"write the file system").unwrap();
    let big = fs.create("/big", Kind::File).unwrap();
    let data: Vec<u8> = (0..251).cycle().take(len).collect();
    fs.write(big, &data).unwrap();
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert!(!fs.recovered());
    assert_eq!(
        names(&mut fs, "/"),
        [
            ("notes".into(), Kind::Directory, 512),
            ("big".into(), Kind::File, len as u64)
        ]
    );
    let (inode, kind, size) = fs.lookup("notes/todo.txt").unwrap();
    assert_eq!((kind, size), (Kind::File, 21));
    let mut text = [0; 64];
    assert_eq!(fs.read(inode, 6, &mut text).unwrap(), 15);
    assert_eq!(&text[..15], b"the file system");
    let mut back = std::vec![0; len + 10];
    assert_eq!(fs.read(big, 0, &mut back).unwrap(), len);
    assert_eq!(back[..len], data[..]);
    assert_eq!(fs.write_at(big, MAX_FILE, b"x"), Err(Error::TooLarge));
}

const CHUNK: usize = 64 * 1024;

#[test]
fn removing_frees_blocks_and_slots() {
    let mut disk = disk(1024);
    let mut fs = Fs::format(&mut disk, 1024).unwrap();
    for round in (0..20u8).take(scaled(20, 3)) {
        let file = fs.create("/a", Kind::File).unwrap();
        fs.write(file, &std::vec![round; 40 * BLOCK]).unwrap();
        fs.remove("/a").unwrap();
    }
    fs.create("/b", Kind::File).unwrap();
    assert_eq!(names(&mut fs, "/"), [("b".into(), Kind::File, 0)]);
    let file = fs.create("/c", Kind::File).unwrap();
    fs.write(file, &std::vec![1; 400 * BLOCK]).unwrap();
    let mut offset = 0;
    let full = loop {
        match fs.write_at(file, offset, &std::vec![1; 100 * BLOCK]) {
            Ok(()) => offset += 100 * 512,
            Err(error) => break error,
        }
    };
    assert_eq!(full, Error::Full);
    fs.remove("/c").unwrap();
    let file = fs.create("/d", Kind::File).unwrap();
    fs.write(file, &std::vec![2; 100 * BLOCK]).unwrap();
}

fn state(disk: &mut Disk) -> (Vec<(String, Kind, u64)>, Vec<u8>, bool) {
    disk.writes_left = None;
    let mut fs = Fs::mount(disk).unwrap();
    let listed = names(&mut fs, "/");
    let mut data = Vec::new();
    if let Ok((inode, _, size)) = fs.lookup("/log") {
        data.resize(usize::try_from(size).unwrap(), 0);
        fs.read(inode, 0, &mut data).unwrap();
    }
    (listed, data, fs.recovered())
}

#[test]
fn every_crash_point_leaves_the_old_or_the_new_state() {
    let mut base = disk(1024);
    let mut fs = Fs::format(&mut base, 1024).unwrap();
    let log = fs.create("/log", Kind::File).unwrap();
    fs.write(log, &[7; 3000]).unwrap();
    let before = state(&mut base);
    for budget in 0.. {
        let mut disk = Disk {
            blocks: base.blocks.clone(),
            broken: false,
            writes_left: Some(budget),
        };
        let mut fs = Fs::mount(&mut disk).unwrap();
        let done = fs.write_at(log, 2000, &[9; 2500]).is_ok() && fs.remove("/log").is_ok();
        let mut later = fs.write_at(0, 0, b"x").map(drop);
        if done {
            assert_eq!(later, Err(Error::IsDirectory));
            assert!(budget > 10);
            break;
        }
        later = later.or(Err(Error::Device));
        assert_eq!(later, Err(Error::Device));
        let (listed, data, _) = state(&mut disk);
        let mut middle = std::vec![7; 2000];
        middle.extend([9; 2500]);
        let valid = (listed.clone(), data.clone()) == (before.0.clone(), before.1.clone())
            || (listed.len() == 1 && data == middle)
            || listed.is_empty();
        assert!(
            valid,
            "budget {budget} left {listed:?} with {} bytes",
            data.len()
        );
    }
}

#[test]
fn a_damaged_journal_is_ignored_and_a_full_one_is_replayed() {
    let mut base = disk(1024);
    let mut fs = Fs::format(&mut base, 1024).unwrap();
    let log = fs.create("/log", Kind::File).unwrap();
    fs.write(log, &[7; 600]).unwrap();
    let journal_writes = 3 + 4;
    let mut disk = Disk {
        blocks: base.blocks.clone(),
        broken: false,
        writes_left: Some(journal_writes),
    };
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert_eq!(fs.write_at(log, 0, &[8; 600]), Err(Error::Device));
    let mut damaged = Disk {
        blocks: disk.blocks.clone(),
        broken: false,
        writes_left: None,
    };
    damaged.blocks[5][0] ^= 1;
    let (_, data, recovered) = state(&mut damaged);
    assert_eq!((data, recovered), (std::vec![7; 600], false));
    let (_, data, recovered) = state(&mut disk);
    assert_eq!((data, recovered), (std::vec![8; 600], true));
    assert!(!state(&mut disk).2);
}

#[test]
fn bad_requests_are_refused() {
    let mut disk = disk(256);
    let mut fs = Fs::format(&mut disk, 256).unwrap();
    fs.create("/dir", Kind::Directory).unwrap();
    let file = fs.create("/dir/file", Kind::File).unwrap();
    let cases = [
        fs.create("/dir", Kind::File).map(drop),
        fs.create("/dir/file/x", Kind::File).map(drop),
        fs.create("/missing/x", Kind::File).map(drop),
        fs.create("/bad name", Kind::File).map(drop),
        fs.create("/", Kind::Directory).map(drop),
        fs.create(&"n".repeat(256), Kind::File).map(drop),
        fs.create("/dir/..", Kind::File).map(drop),
        fs.remove("/dir"),
        fs.remove("/nothing"),
        fs.lookup("/dir/file/x").map(drop),
        fs.write(0, b"x"),
        fs.list(file, |_| ()),
    ];
    assert_eq!(
        cases,
        [
            Err(Error::Exists),
            Err(Error::NotDirectory),
            Err(Error::NotFound),
            Err(Error::BadName),
            Err(Error::BadName),
            Err(Error::BadName),
            Err(Error::BadName),
            Err(Error::NotEmpty),
            Err(Error::NotFound),
            Err(Error::NotDirectory),
            Err(Error::IsDirectory),
            Err(Error::NotDirectory),
        ]
    );
    assert_eq!(Fs::format(&mut disk, 4).map(drop), Err(Error::Full));
    let mut blank = super::tests::disk(16);
    assert_eq!(Fs::mount(&mut blank).map(drop), Err(Error::Corrupt));
    blank.broken = true;
    assert_eq!(Fs::mount(&mut blank).map(drop), Err(Error::Device));
}

impl<D: Device> Fs<D> {
    fn free(&mut self) -> u64 {
        (0..self.blocks)
            .filter(|&block| !self.used(block).unwrap())
            .count() as u64
    }
}

fn fill(fs: &mut Fs<&mut Disk>, file: u32, data: &[u8]) {
    for (index, chunk) in data.chunks(CHUNK).enumerate() {
        fs.write_at(
            file,
            u64::try_from(index.checked_mul(CHUNK).unwrap()).unwrap(),
            chunk,
        )
        .unwrap();
    }
}

fn content(fs: &mut Fs<&mut Disk>, path: &str) -> Vec<u8> {
    let (inode, _, size) = fs.lookup(path).unwrap();
    let mut data = std::vec![0; usize::try_from(size).unwrap()];
    assert_eq!(fs.read(inode, 0, &mut data).unwrap(), data.len());
    data
}

#[test]
fn large_files_use_few_extents_and_free_everything() {
    let blocks = scaled(24576, 1024);
    let mut disk = disk(blocks);
    let mut fs = Fs::format(&mut disk, blocks as u64).unwrap();
    let big = fs.create("/big", Kind::File).unwrap();
    let empty = fs.free();
    let data: Vec<u8> = (0..253).cycle().take(scaled(10 << 20, 256 << 10)).collect();
    fill(&mut fs, big, &data);
    let node = fs.load(big).unwrap();
    assert_eq!((node.chain, node.extents[1].len), (0, 0));
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert_eq!(content(&mut fs, "/big"), data);
    fs.write(big, b"short").unwrap();
    assert_eq!(content(&mut fs, "/big"), b"short");
    fs.remove("/big").unwrap();
    assert_eq!(fs.free(), empty);
}

#[test]
fn fragmented_files_chain_their_extents() {
    let mut disk = disk(4096);
    let mut fs = Fs::format(&mut disk, 4096).unwrap();
    let a = fs.create("/a", Kind::File).unwrap();
    let b = fs.create("/b", Kind::File).unwrap();
    let empty = fs.free();
    let count = scaled(300, 30) as u64;
    for index in 0..count {
        let byte = u8::try_from(index % 251).unwrap();
        fs.write_at(a, index * 512, &[byte; BLOCK]).unwrap();
        fs.write_at(b, index * 512, &[!byte; BLOCK]).unwrap();
    }
    assert_ne!(fs.load(a).unwrap().chain, 0);
    let mut fs = Fs::mount(&mut disk).unwrap();
    let expected: Vec<u8> = (0..count)
        .flat_map(|index| [u8::try_from(index % 251).unwrap(); BLOCK])
        .collect();
    assert_eq!(content(&mut fs, "/a"), expected);
    fs.remove("/a").unwrap();
    let inverted: Vec<u8> = expected.iter().map(|byte| !byte).collect();
    assert_eq!(content(&mut fs, "/b"), inverted);
    fs.remove("/b").unwrap();
    assert_eq!(fs.free(), empty);
}

#[test]
fn a_crash_while_removing_a_large_file_leaks_nothing() {
    let blocks = scaled(16384, 2048);
    let mut base = disk(blocks);
    let mut fs = Fs::format(&mut base, blocks as u64).unwrap();
    let file = fs.create("/log", Kind::File).unwrap();
    let empty = fs.free();
    let data: Vec<u8> = (0..241).cycle().take(scaled(5 << 20, 256 << 10)).collect();
    fill(&mut fs, file, &data);
    for budget in 0.. {
        let mut disk = Disk {
            blocks: base.blocks.clone(),
            broken: false,
            writes_left: Some(budget),
        };
        let done = Fs::mount(&mut disk).unwrap().remove("/log").is_ok();
        disk.writes_left = None;
        let mut fs = Fs::mount(&mut disk).unwrap();
        if fs.lookup("/log").is_ok() {
            assert_eq!(content(&mut fs, "/log"), data);
        } else {
            assert_eq!(fs.free(), empty, "budget {budget}");
        }
        if done {
            break;
        }
    }
}

#[test]
fn large_directories_find_long_names() {
    let (blocks, count) = (scaled(16384, 2048), scaled(600, 60));
    let mut disk = disk(blocks);
    let mut fs = Fs::format(&mut disk, blocks as u64).unwrap();
    fs.create("/dir", Kind::Directory).unwrap();
    let name = |index: usize| std::format!("{index:04}-{}-ñ", "x".repeat(200 + index % 40));
    for index in 0..count {
        fs.create(&std::format!("/dir/{}", name(index)), Kind::File)
            .unwrap();
    }
    assert_eq!(
        fs.create(&std::format!("/dir/{}", name(7)), Kind::File),
        Err(Error::Exists)
    );
    for index in (0..count).step_by(2) {
        fs.remove(&std::format!("/dir/{}", name(index))).unwrap();
    }
    let mut fs = Fs::mount(&mut disk).unwrap();
    let listed = names(&mut fs, "/dir");
    let mut distinct: Vec<&str> = listed.iter().map(|(name, _, _)| name.as_str()).collect();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!((listed.len(), distinct.len()), (count / 2, count / 2));
    for index in 0..count {
        let found = fs.lookup(&std::format!("/dir/{}", name(index)));
        assert_eq!(found.is_ok(), index % 2 == 1, "{index}");
    }
    assert!(
        listed
            .iter()
            .all(|(name, kind, _)| name.len() > 200 && *kind == Kind::File)
    );
    let longest = "n".repeat(255);
    fs.create(&std::format!("/dir/{longest}"), Kind::Directory)
        .unwrap();
    fs.lookup(&std::format!("/dir/{longest}")).unwrap();
}

#[test]
fn rename_moves_and_replaces_in_one_step() {
    let mut disk = disk(8192);
    let mut fs = Fs::format(&mut disk, 8192).unwrap();
    fs.create("/a", Kind::Directory).unwrap();
    fs.create("/a/sub", Kind::Directory).unwrap();
    fs.create("/b", Kind::Directory).unwrap();
    let one = fs.create("/a/one", Kind::File).unwrap();
    fs.write(one, b"first").unwrap();
    let two = fs.create("/b/two", Kind::File).unwrap();
    fs.write(two, &std::vec![2; 300 * BLOCK]).unwrap();
    let empty = fs.free() + 300;
    let cases = [
        fs.rename("/a/missing", "/b/x"),
        fs.rename("/a", "/a/sub/a"),
        fs.rename("/a/sub", "/b"),
        fs.rename("/a/one", "/b"),
        fs.rename("/a/one", "/nowhere/one"),
        fs.rename("/a/one", "/b/bad name"),
    ];
    assert_eq!(
        cases,
        [
            Err(Error::NotFound),
            Err(Error::BadName),
            Err(Error::Exists),
            Err(Error::Exists),
            Err(Error::NotFound),
            Err(Error::BadName),
        ]
    );
    fs.rename("/a/one", "/a/one").unwrap();
    fs.rename("/a/one", "/a/uno").unwrap();
    fs.rename("/a/uno", "/b/two").unwrap();
    fs.rename("/a/sub", "/b/sub").unwrap();
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert_eq!(content(&mut fs, "/b/two"), b"first");
    assert_eq!(fs.lookup("/b/two").unwrap().0, one);
    assert_eq!(names(&mut fs, "/a"), []);
    assert_eq!(fs.lookup("/b/sub").unwrap().1, Kind::Directory);
    assert_eq!(fs.free(), empty);
}

#[test]
fn a_crash_while_replacing_a_large_file_keeps_one_version() {
    let (blocks, old_blocks, new_blocks) = (scaled(4096, 512), scaled(200, 20), scaled(700, 70));
    let mut base = disk(blocks);
    let mut fs = Fs::format(&mut base, blocks as u64).unwrap();
    let file = fs.create("/log", Kind::File).unwrap();
    let empty = fs.free();
    let old: Vec<u8> = (0..241).cycle().take(old_blocks * BLOCK).collect();
    let new: Vec<u8> = (0..239).cycle().take(new_blocks * BLOCK + 7).collect();
    fs.write(file, &old).unwrap();
    let mut transactions = 0;
    for budget in (0..).step_by(7) {
        let mut disk = Disk {
            blocks: base.blocks.clone(),
            broken: false,
            writes_left: Some(budget),
        };
        let done = Fs::mount(&mut disk).unwrap().write(file, &new).is_ok();
        disk.writes_left = None;
        let mut fs = Fs::mount(&mut disk).unwrap();
        let data = content(&mut fs, "/log");
        let used = empty - fs.free();
        if data == new {
            assert_eq!(used, new_blocks as u64 + 1, "budget {budget}");
            transactions += 1;
        } else {
            assert!(
                data == old && used == old_blocks as u64,
                "budget {budget} used {used}"
            );
        }
        if done {
            break;
        }
    }
    assert!(transactions >= 1);
}

/// Stores blocks that repeat one 64-bit word as that word, so a 1 GiB file fits in
/// little memory.
#[derive(Default)]
struct Sparse(std::collections::HashMap<u64, Result<u64, std::boxed::Box<[u8; BLOCK]>>>);

impl Device for &mut Sparse {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        match self.0.get(&block) {
            None => data.fill(0),
            Some(Ok(word)) => pattern(*word, data),
            Some(Err(raw)) => *data = **raw,
        }
        true
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let word = u64::from_le_bytes(data[..8].try_into().unwrap());
        let stored = if data.chunks(8).all(|chunk| chunk == word.to_le_bytes()) {
            Ok(word)
        } else {
            Err(std::boxed::Box::new(*data))
        };
        self.0.insert(block, stored);
        true
    }

    fn flush(&mut self) -> bool {
        true
    }
}

fn pattern(word: u64, data: &mut [u8]) {
    for chunk in data.chunks_mut(8) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
}

#[test]
#[cfg_attr(miri, ignore = "a gibibyte of blocks takes hours under Miri")]
fn a_one_gibibyte_file_is_written_read_renamed_and_freed() {
    const SIZE: u64 = 1 << 30;
    const PART: usize = 4 << 20;
    let blocks = (SIZE / BLOCK as u64) * 9 / 8;
    let mut disk = Sparse::default();
    let mut fs = Fs::format(&mut disk, blocks).unwrap();
    fs.create("/data", Kind::Directory).unwrap();
    let file = fs.create("/data/big", Kind::File).unwrap();
    let empty = fs.free();
    let mut part = std::vec![0; PART];
    for offset in (0..SIZE).step_by(PART) {
        pattern(offset / BLOCK as u64 + 1, &mut part[..BLOCK]);
        for at in (0..PART).step_by(BLOCK) {
            let word = (offset + at as u64) / BLOCK as u64 + 1;
            pattern(word, &mut part[at..at + BLOCK]);
        }
        fs.write_at(file, offset, &part).unwrap();
    }
    let mut fs = Fs::mount(&mut disk).unwrap();
    fs.rename("/data/big", "/big").unwrap();
    let (inode, _, size) = fs.lookup("/big").unwrap();
    assert_eq!((inode, size), (file, SIZE));
    for offset in (0..SIZE).step_by(PART) {
        assert_eq!(fs.read(file, offset, &mut part).unwrap(), PART);
        for (at, block) in part.chunks(BLOCK).enumerate() {
            let word = offset / BLOCK as u64 + at as u64 + 1;
            assert!(block.chunks(8).all(|chunk| chunk == word.to_le_bytes()));
        }
    }
    assert_eq!(fs.free(), empty - SIZE / BLOCK as u64 - fs.chains(file));
    fs.write(file, b"small again").unwrap();
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert_eq!(fs.free(), empty - 1);
    fs.remove("/big").unwrap();
    assert_eq!(fs.free(), empty);
}

impl<D: Device> Fs<D> {
    fn chains(&mut self, inode: u32) -> u64 {
        let mut chain = self.load(inode).unwrap().chain;
        let mut found = 0;
        while chain != 0 {
            found = u64::checked_add(found, 1).unwrap();
            chain = super::long::<0, _>(&self.chain(chain).unwrap());
        }
        found
    }
}

#[derive(Default)]
struct Paged {
    disk: Disk,
    pages: usize,
    reads: usize,
    refuse: bool,
}

impl Device for Paged {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        self.reads = self.reads.checked_add(1).unwrap();
        (&mut self.disk).read(block, data)
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        (&mut self.disk).write(block, data)
    }

    fn read_blocks(&mut self, block: u64, data: &mut [[u8; BLOCK]]) -> bool {
        self.pages = self.pages.checked_add(1).unwrap();
        !self.refuse && (&mut self.disk).read_blocks(block, data)
    }

    fn flush(&mut self) -> bool {
        (&mut self.disk).flush()
    }
}

#[test]
fn the_cache_reads_whole_pages_and_follows_writes() {
    let mut disk = disk(8195);
    disk.blocks[8194] = [7; BLOCK];
    Fs::format(&mut disk, 8195).unwrap();
    let mut fs = Fs::mount(Paged {
        disk,
        ..Paged::default()
    })
    .unwrap();
    let reads = fs.device.reads;
    let mut data = [0; BLOCK];
    let before = fs.device.pages;
    fs.get(8194, &mut data).unwrap();
    assert_eq!((data, fs.device.pages), ([7; BLOCK], before + 1));
    fs.get(8192, &mut data).unwrap();
    assert_eq!(fs.device.pages, before + 1);
    assert_eq!(fs.get(8195, &mut data), Err(Error::Device));
    fs.raw_put(8193, &[9; BLOCK]).unwrap();
    fs.get(8193, &mut data).unwrap();
    assert_eq!((data, fs.device.pages), ([9; BLOCK], before + 1));
    fs.device.disk.writes_left = Some(0);
    assert_eq!(fs.raw_put(8193, &[5; BLOCK]), Err(Error::Device));
    fs.get(8193, &mut data).unwrap();
    assert_eq!((data, fs.device.pages), ([9; BLOCK], before + 2));
    fs.device.disk.writes_left = None;
    fs.device.refuse = true;
    fs.raw_put(8192, &[3; BLOCK]).unwrap();
    fs.get(8192 - 8 * 64, &mut data).unwrap();
    fs.get(8192, &mut data).unwrap();
    assert_eq!((data, fs.device.reads), ([3; BLOCK], reads + 2));
    fs.device.disk.broken = true;
    assert_eq!(fs.get(8192, &mut data), Err(Error::Device));
}

#[test]
fn directory_names_hash_with_siphash_2_4_under_the_volume_key() {
    let key = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];
    let message: String = (0..15u8).map(char::from).collect();
    assert_eq!(super::hash(key, ""), 0x726f_db47_dd0e_0e31);
    assert_eq!(super::hash(key, &message), 0xa129_ca61_49be_45e5);
    assert_ne!(super::hash(key, "a"), super::hash([0, 0], "a"));
}

#[test]
fn a_keyed_volume_finds_its_names_after_a_remount() {
    let (blocks, count) = (scaled(16384, 2048), scaled(600, 60));
    let mut disk = disk(blocks);
    let key = *b"0123456789abcdef";
    let mut fs = Fs::format_with_key(&mut disk, blocks as u64, key).unwrap();
    fs.create("/d", Kind::Directory).unwrap();
    for n in 0..count {
        fs.create(&std::format!("/d/{n}"), Kind::File).unwrap();
    }
    let mut fs = Fs::mount(&mut disk).unwrap();
    for n in 0..count {
        assert!(fs.lookup(&std::format!("/d/{n}")).is_ok());
    }
    assert_eq!(names(&mut fs, "/d").len(), count);
}

#[test]
fn format_4_volumes_keep_their_unkeyed_hash() {
    let mut disk = disk(4096);
    drop(Fs::format_with_key(&mut disk, 4096, [7; 16]).unwrap());
    disk.blocks[0][7] = 4;
    disk.blocks[0][32..48].fill(0);
    let count = 120;
    {
        let mut fs = Fs::mount(&mut disk).unwrap();
        fs.create("/d", Kind::Directory).unwrap();
        for at in 0..count {
            let file = fs.create(&std::format!("/d/n{at}"), Kind::File).unwrap();
            fs.write(file, &[u8::try_from(at % 251).unwrap()]).unwrap();
        }
    }
    assert_eq!(disk.blocks[0][..8], *b"adkfs\0\0\x04");
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert_eq!(names(&mut fs, "/d").len(), count);
    for at in 0..count {
        let (inode, _, size) = fs.lookup(&std::format!("/d/n{at}")).unwrap();
        let mut byte = [0];
        assert_eq!(size, 1);
        fs.read(inode, 0, &mut byte).unwrap();
        assert_eq!(byte[0], u8::try_from(at % 251).unwrap());
    }
    fs.remove("/d/n0").unwrap();
    assert_eq!(fs.lookup("/d/n0").map(drop), Err(Error::NotFound));
    drop(fs);
    assert_eq!(super::unkeyed("a"), 0xaf63_dc4c_8601_ec8c);
    disk.blocks[0][7] = 5;
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert!((1..count).any(|at| fs.lookup(&std::format!("/d/n{at}")).is_err()));
    drop(fs);
    disk.blocks[0][7] = 3;
    assert_eq!(Fs::mount(&mut disk).map(drop), Err(Error::Corrupt));
}

const SEAL: [u8; 32] = [0x5a; 32];

fn counting() -> Vec<u8> {
    (0..3000u32).map(|at| (at % 251) as u8).collect()
}

/// A sealed volume of 1024 blocks holding `/f`, 3000 bytes that differ
/// from block to block.
fn sealed_volume() -> (Disk, u64) {
    let mut disk = disk(1024);
    let mut fs = Fs::format_sealed(&mut disk, 1024, [1; 16], SEAL).unwrap();
    let file = fs.create("/f", Kind::File).unwrap();
    fs.write(file, &counting()).unwrap();
    let block = fs.load(file).unwrap().extents[0].start;
    drop(fs);
    (disk, block)
}

fn read_f(disk: &mut Disk) -> Result<Vec<u8>, Error> {
    let mut fs = Fs::mount_sealed(disk, SEAL)?;
    let (file, _, size) = fs.lookup("/f")?;
    let mut data = std::vec![0; usize::try_from(size).unwrap()];
    fs.read(file, 0, &mut data)?;
    Ok(data)
}

#[test]
fn a_sealed_volume_keeps_its_files_and_needs_its_key() {
    let (mut disk, _) = sealed_volume();
    assert_eq!(read_f(&mut disk).unwrap(), counting());
    assert_eq!(Fs::mount(&mut disk).err(), Some(Error::Denied));
    assert_eq!(
        Fs::mount_sealed(&mut disk, [0x5b; 32]).err(),
        Some(Error::Corrupt)
    );
    let mut fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    assert_eq!(fs.epoch(), Some(0));
    fs.set_epoch(9).unwrap();
    drop(fs);
    assert_eq!(Fs::mount_sealed(&mut disk, SEAL).unwrap().epoch(), Some(9));
}

#[test]
fn a_changed_block_fails_to_read() {
    let (mut disk, block) = sealed_volume();
    disk.blocks[usize::try_from(block).unwrap()][100] ^= 1;
    assert_eq!(read_f(&mut disk), Err(Error::Corrupt));
}

#[test]
fn a_moved_block_fails_to_read() {
    let (mut disk, block) = sealed_volume();
    let at = usize::try_from(block).unwrap();
    disk.blocks.swap(at, at + 1);
    assert_eq!(read_f(&mut disk), Err(Error::Corrupt));
}

#[test]
fn an_older_block_or_tree_node_fails_to_read() {
    let (mut disk, block) = sealed_volume();
    let before = disk.blocks.clone();
    let mut fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    let (file, _, _) = fs.lookup("/f").unwrap();
    fs.write_at(file, 0, &[8; 3000]).unwrap();
    let tree = usize::try_from(fs.tree_start()).unwrap()..usize::try_from(fs.tree_end()).unwrap();
    drop(fs);
    let changed: Vec<usize> = (1..disk.blocks.len())
        .filter(|&at| disk.blocks[at] != before[at])
        .collect();
    assert!(changed.contains(&usize::try_from(block).unwrap()));
    for at in changed {
        let mut old = disk.clone();
        old.blocks[at] = before[at];
        let read = read_f(&mut old);
        assert!(
            read == Err(Error::Corrupt) || read.as_deref() == Ok(&[8; 3000][..]),
            "block {at} put back gave {read:?}"
        );
        let on_read_path = at == usize::try_from(block).unwrap() || tree.contains(&at);
        if on_read_path {
            assert_eq!(read, Err(Error::Corrupt), "block {at} put back");
        }
    }
}

#[test]
fn a_whole_older_volume_mounts_until_the_epoch_catches_it() {
    let (mut disk, _) = sealed_volume();
    let before = disk.clone();
    let mut fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    fs.set_epoch(2).unwrap();
    drop(fs);
    let mut old = before;
    assert_eq!(Fs::mount_sealed(&mut old, SEAL).unwrap().epoch(), Some(0));
}

#[test]
fn a_volume_of_format_5_is_refused_with_a_seal_key() {
    let mut disk = disk(4096);
    let mut fs = Fs::format_with_key(&mut disk, 4096, [1; 16]).unwrap();
    fs.create("/old", Kind::File).unwrap();
    drop(fs);
    let before = disk.blocks.clone();
    assert_eq!(Fs::mount_sealed(&mut disk, SEAL).err(), Some(Error::Denied));
    assert_eq!(disk.blocks, before);
    assert!(Fs::mount(&mut disk).unwrap().lookup("/old").is_ok());
}

#[test]
fn every_crash_point_of_a_sealed_commit_leaves_the_old_or_the_new_file() {
    let (base, _) = sealed_volume();
    let mut dry = base.clone();
    dry.writes_left = Some(usize::MAX);
    let mut fs = Fs::mount_sealed(&mut dry, SEAL).unwrap();
    let (file, _, _) = fs.lookup("/f").unwrap();
    fs.write_at(file, 0, &[8; 3000]).unwrap();
    drop(fs);
    let total = usize::MAX - dry.writes_left.unwrap();
    for budget in (0..=total).step_by(scaled(1, 5)) {
        let mut disk = base.clone();
        disk.writes_left = Some(budget);
        if let Ok(mut fs) = Fs::mount_sealed(&mut disk, SEAL) {
            let (file, _, _) = fs.lookup("/f").unwrap();
            let _ = fs.write_at(file, 0, &[8; 3000]);
        }
        disk.writes_left = None;
        let data = read_f(&mut disk).unwrap();
        assert!(
            data == counting() || data == [8; 3000],
            "cut after {budget} writes"
        );
    }
}

fn write_f(disk: &mut Disk, byte: u8) {
    let mut fs = Fs::mount_sealed(disk, SEAL).unwrap();
    let (file, _, _) = fs.lookup("/f").unwrap();
    let _ = fs.write_at(file, 0, &[byte; 3000]);
}

/// A sealed volume whose last commit, writing `/f` full of 8s, lost power
/// just before clearing its journal.
fn uncleared_journal() -> Disk {
    let (base, _) = sealed_volume();
    let mut dry = base.clone();
    dry.writes_left = Some(usize::MAX);
    write_f(&mut dry, 8);
    let total = usize::MAX.checked_sub(dry.writes_left.unwrap()).unwrap();
    let mut disk = base;
    disk.writes_left = Some(total.checked_sub(1).unwrap());
    write_f(&mut disk, 8);
    disk.writes_left = None;
    disk
}

#[test]
fn an_older_journal_put_back_is_not_replayed() {
    let mut disk = uncleared_journal();
    let journal: Vec<[u8; BLOCK]> = disk.blocks[1..129].to_vec();
    assert_eq!(read_f(&mut disk).unwrap(), [8; 3000]);
    write_f(&mut disk, 9);
    disk.blocks[1..129].copy_from_slice(&journal);
    assert_eq!(read_f(&mut disk).unwrap(), [9; 3000]);
}

#[test]
fn a_replayed_mount_takes_its_name_key_from_the_genuine_superblock() {
    let mut disk = uncleared_journal();
    let genuine = Fs::mount_sealed(&mut disk.clone(), SEAL).unwrap().key;
    disk.blocks[0][super::KEY..super::KEY + 16].fill(0xee);
    let fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    assert!(fs.recovered());
    assert_eq!(fs.key, genuine);
}

#[test]
fn a_journal_with_a_second_superblock_is_not_replayed() {
    let mut disk = uncleared_journal();
    let mut descriptor = [0; super::DESCRIPTOR];
    for (part, block) in descriptor.chunks_exact_mut(BLOCK).zip(&disk.blocks[1..]) {
        part.copy_from_slice(block);
    }
    let count = super::word::<16, _>(&descriptor) as usize;
    let at = super::DESCRIPTOR_HEADER + 8 * count;
    descriptor[at..at + 8].fill(0);
    descriptor[16..20].copy_from_slice(&u32::try_from(count + 1).unwrap().to_le_bytes());
    let data = 1 + usize::try_from(super::DESCRIPTORS).unwrap();
    disk.blocks[data + count] = [0x77; BLOCK];
    descriptor[20..24].fill(0);
    let sum = super::checksum(&descriptor, disk.blocks[data..=data + count].iter());
    descriptor[20..24].copy_from_slice(&sum.to_le_bytes());
    for (part, block) in descriptor.chunks_exact(BLOCK).zip(&mut disk.blocks[1..]) {
        block.copy_from_slice(part);
    }
    let fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    assert!(!fs.recovered());
    drop(fs);
    assert_ne!(disk.blocks[0], [0x77; BLOCK]);
}

/// Checking a block reads its leaf, which can take the block's cache line;
/// the cache must still hold the tree nodes the disk holds. Data never
/// written reads as zeros whatever the disk holds, so only tree nodes are
/// compared.
#[test]
fn checking_a_block_keeps_the_cache_true_to_the_disk() {
    let mut disk = disk(2048);
    let content: Vec<u8> = (0..4000u32).map(|at| (at % 253) as u8).collect();
    let mut fs = Fs::format_sealed(&mut disk, 2048, [1; 16], SEAL).unwrap();
    let file = fs.create("/f", Kind::File).unwrap();
    let shares_a_line_with_its_leaf = 824;
    fs.cursor = shares_a_line_with_its_leaf;
    fs.write(file, &content).unwrap();
    assert_eq!(
        fs.load(file).unwrap().extents[0].start,
        shares_a_line_with_its_leaf
    );
    drop(fs);
    let mut fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    for _ in 0..2 {
        let mut data = std::vec![0; content.len()];
        fs.read(file, 0, &mut data).unwrap();
        assert_eq!(data, content);
    }
    let line = |block: u64| block / 8 % 64;
    let leaves = fs.tree_start();
    let block = (fs.data_start()..2048)
        .find(|&block| line(block) == line(leaves + block / 32))
        .unwrap();
    fs.seal.as_mut().unwrap().forget();
    fs.cache[usize::try_from(line(block)).unwrap()].first = u64::MAX;
    let mut data = [0; BLOCK];
    fs.get(block, &mut data).unwrap();
    let tree = usize::try_from(fs.tree_start()).unwrap()..usize::try_from(fs.tree_end()).unwrap();
    for page in &fs.cache {
        let Ok(first) = usize::try_from(page.first) else {
            continue;
        };
        for (at, block) in page.blocks.iter().enumerate() {
            if !tree.contains(&(first + at)) {
                continue;
            }
            assert!(
                *block == fs.device.blocks[first + at],
                "block {}",
                first + at
            );
        }
    }
}

#[test]
fn a_sealed_volume_too_small_for_its_tree_is_refused() {
    let mut disk = disk(96);
    assert_eq!(
        Fs::format_sealed(&mut disk, 96, [1; 16], SEAL).err(),
        Some(Error::Full)
    );
}

#[test]
fn a_damaged_geometry_stops_replay_before_it_writes() {
    let mut disk = uncleared_journal();
    disk.blocks[0][20] ^= 1;
    let before = disk.blocks.clone();
    assert_eq!(
        Fs::mount_sealed(&mut disk, SEAL).err(),
        Some(Error::Corrupt)
    );
    assert_eq!(disk.blocks, before);
}

#[test]
fn a_commit_refused_by_a_damaged_tree_leaves_no_trace_in_reads() {
    let (mut disk, block) = sealed_volume();
    let mut fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    let (file, _, _) = fs.lookup("/f").unwrap();
    let leaf = usize::try_from(fs.tree_start() + block / 32).unwrap();
    fs.device.blocks[leaf][0] ^= 1;
    fs.seal.as_mut().unwrap().forget();
    for page in &mut fs.cache {
        page.first = u64::MAX;
    }
    assert!(fs.write_at(file, 0, &[8; BLOCK]).is_err());
    let mut data = [0; BLOCK];
    assert!(fs.read(file, 0, &mut data).is_err() || data != [8; BLOCK]);
}

fn directory_with(names: &[String]) -> (Disk, u32) {
    let mut disk = disk(scaled(4096, 1024));
    let blocks = disk.blocks.len() as u64;
    let mut fs = Fs::format(&mut disk, blocks).unwrap();
    let directory = fs.create("/dir", Kind::Directory).unwrap();
    for name in names {
        fs.create(&std::format!("/dir/{name}"), Kind::File).unwrap();
    }
    (disk, directory)
}

fn listed_names(disk: Disk) -> Result<Vec<String>, Error> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut disk = disk;
        let mut fs = Fs::mount(&mut disk).unwrap();
        let (directory, _, _) = fs.lookup("/dir").unwrap();
        let mut found = Vec::new();
        let listed = fs.list(directory, |entry| found.push(String::from(entry.name)));
        found.sort();
        sender.send(listed.map(|()| found)).unwrap();
    });
    receiver
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("listing finishes")
}

#[test]
fn a_directory_claiming_a_huge_size_lists_quickly() {
    let names = [String::from("a"), String::from("b")];
    let (mut disk, directory) = directory_with(&names);
    let fs = Fs::mount(&mut disk).unwrap();
    let block = usize::try_from(fs.inode_block(directory)).unwrap();
    let size = (directory % super::INODES_PER_BLOCK) as usize * super::INODE + 8;
    fs.device.blocks[block][size..size + 8].copy_from_slice(&MAX_FILE.to_le_bytes());
    assert_eq!(listed_names(disk), Ok(names.to_vec()));
}

#[test]
fn a_directory_mapping_a_block_twice_is_corrupt() {
    let names: Vec<String> = (0..8)
        .map(|at| std::format!("{at}{}", "n".repeat(200)))
        .collect();
    let (mut disk, directory) = directory_with(&names);
    let mut fs = Fs::mount(&mut disk).unwrap();
    let mut node = fs.load(directory).unwrap();
    assert_eq!(node.extents[1].len, 0);
    node.extents[1] = node.extents[0];
    fs.transaction(|fs| fs.store(directory, &mut node)).unwrap();
    assert_eq!(listed_names(disk), Err(Error::Corrupt));
}

/// An inner node whose 16 children are the blocks from `first` on.
fn inner(first: u32) -> [u8; BLOCK] {
    let mut node = [0; BLOCK];
    node[0] = super::INNER;
    let children = node[super::NODE_HEADER..].as_chunks_mut().0;
    for (slot, child) in children.iter_mut().zip(first..).take(super::FANOUT) {
        *slot = child.to_le_bytes();
    }
    node
}

/// A directory whose trie fills four levels, 69,905 nodes, each block mapped by
/// its own extent, as on a fragmented disk, so its extents need 2,913 chain blocks.
#[test]
#[cfg_attr(miri, ignore = "seventy thousand nodes take hours under Miri")]
fn a_directory_of_many_extents_lists_in_linear_time() {
    let inner_nodes = 1 + 16 + 256 + 4096;
    let nodes = inner_nodes + 65536;
    let chains = (nodes - super::INLINE).div_ceil(super::PER_CHAIN);
    let mut disk = disk(nodes + chains + 4096);
    let blocks = disk.blocks.len() as u64;
    let mut fs = Fs::format(&mut disk, blocks).unwrap();
    let directory = fs.create("/dir", Kind::Directory).unwrap();
    let base = fs.data_start() + 1024;
    let extent = |index: usize| super::Extent {
        logical: index as u64,
        start: base + index as u64,
        len: 1,
    };
    for index in 0..nodes {
        fs.device.blocks[usize::try_from(base).unwrap() + index] = if index < inner_nodes {
            inner(u32::try_from(16 * index + 1).unwrap())
        } else {
            super::leaf(&[]).unwrap()
        };
    }
    let mut node = fs.load(directory).unwrap();
    node.size = (nodes * BLOCK) as u64;
    node.extents = core::array::from_fn(extent);
    let mut chain = 0_u64;
    for (at, run) in (super::INLINE..nodes)
        .collect::<Vec<_>>()
        .chunks(super::PER_CHAIN)
        .enumerate()
    {
        let mut data = [0; BLOCK];
        data[..8].copy_from_slice(&chain.to_le_bytes());
        super::set_count(&mut data, run.len());
        for (slot, &index) in run.iter().enumerate() {
            data[super::CHAIN_HEADER + slot * super::EXTENT..][..super::EXTENT]
                .copy_from_slice(&extent(index).bytes());
        }
        chain = base + (nodes + at) as u64;
        fs.device.blocks[usize::try_from(chain).unwrap()] = data;
    }
    node.chain = chain;
    fs.transaction(|fs| fs.store(directory, &mut node)).unwrap();
    assert_eq!(listed_names(disk), Ok(Vec::new()));
}

/// A disk that reads zeros past the blocks it stores, up to `.1`, as a thin disk does.
struct Thin(Disk, u64);

impl Device for &mut Thin {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        let stored = (&mut self.0).read(block, data);
        if !stored && block < self.1 {
            data.fill(0);
        }
        block < self.1
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        (&mut self.0).write(block, data)
    }

    fn flush(&mut self) -> bool {
        true
    }
}

/// A volume of 2^28 blocks (2^20 under Miri) whose root maps its blocks through one chain block
/// that names itself as the next, stored up to that block.
fn looping_chain() -> Thin {
    let claimed = scaled(1 << 28, 1 << 20) as u64;
    let journal = super::DESCRIPTORS + super::MIN_TRANSACTION;
    let inodes = super::JOURNAL_START
        .checked_add(journal)
        .and_then(|end| end.checked_add(claimed.div_ceil(super::BITS)))
        .unwrap();
    let chain = inodes.checked_add(1).unwrap();
    let mut disk = disk(usize::try_from(chain).unwrap().checked_add(1).unwrap());
    disk.blocks.fill([0; BLOCK]);
    let first = &mut disk.blocks[0];
    first[..8].copy_from_slice(&super::MAGIC);
    first[8..16].copy_from_slice(&claimed.to_le_bytes());
    first[16..20].copy_from_slice(&super::INODES_PER_BLOCK.to_le_bytes());
    first[20..28].copy_from_slice(&journal.to_le_bytes());
    let root = &mut disk.blocks[usize::try_from(inodes).unwrap()];
    root[0] = Kind::Directory as u8;
    root[8..16].copy_from_slice(&(BLOCK as u64).to_le_bytes());
    root[16..24].copy_from_slice(&chain.to_le_bytes());
    let mut looped = [0; BLOCK];
    looped[..8].copy_from_slice(&chain.to_le_bytes());
    super::set_count(&mut looped, 1);
    let extent = super::Extent {
        logical: 1,
        start: chain,
        len: 1,
    };
    looped[super::CHAIN_HEADER..][..super::EXTENT].copy_from_slice(&extent.bytes());
    disk.blocks[usize::try_from(chain).unwrap()] = looped;
    Thin(disk, claimed)
}

#[test]
fn a_volume_claiming_more_blocks_than_its_disk_is_corrupt() {
    let Thin(mut disk, _) = looping_chain();
    assert!(matches!(Fs::mount(&mut disk), Err(Error::Corrupt)));
}

#[test]
fn a_chain_that_loops_is_corrupt_at_once() {
    for operation in ["find", "list"] {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut disk = looping_chain();
            let mut fs = Fs::mount(&mut disk).unwrap();
            let result = if operation == "find" {
                fs.lookup("/x").map(|_| ())
            } else {
                fs.list(super::ROOT, |_| ())
            };
            sender.send(result).unwrap();
        });
        let result = receiver.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(result, Ok(Err(Error::Corrupt)), "{operation}");
    }
}

/// A volume whose `/f` held 8s at epoch 0, with the journal of that commit
/// kept aside, then 9s at epoch 1, as after the next boot.
fn rolled_forward() -> (Disk, Vec<[u8; BLOCK]>) {
    let mut disk = uncleared_journal();
    let journal = disk.blocks[1..129].to_vec();
    let mut fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    fs.set_epoch(1).unwrap();
    drop(fs);
    write_f(&mut disk, 9);
    assert_eq!(
        replayed_epoch_f(&mut disk),
        (false, Some(1), [9; 3000].to_vec())
    );
    (disk, journal)
}

/// Whether the mount replayed the journal, the epoch it reads and `/f`.
fn replayed_epoch_f(disk: &mut Disk) -> (bool, Option<u64>, Vec<u8>) {
    let recovered = Fs::mount_sealed(&mut disk.clone(), SEAL)
        .unwrap()
        .recovered();
    let epoch = Fs::mount_sealed(&mut disk.clone(), SEAL).unwrap().epoch();
    (recovered, epoch, read_f(disk).unwrap())
}

#[test]
fn an_older_journal_behind_a_damaged_superblock_brings_back_its_epoch() {
    let (mut disk, journal) = rolled_forward();
    disk.blocks[1..129].copy_from_slice(&journal);
    disk.blocks[0][100] ^= 1;
    assert_eq!(
        replayed_epoch_f(&mut disk),
        (true, Some(0), [8; 3000].to_vec())
    );
}

#[test]
fn an_older_journal_copied_home_by_hand_brings_back_its_epoch() {
    let (mut disk, journal) = rolled_forward();
    let mut descriptor = [0; super::DESCRIPTOR];
    for (part, block) in descriptor.chunks_exact_mut(BLOCK).zip(&journal) {
        part.copy_from_slice(block);
    }
    let copies = usize::try_from(super::DESCRIPTORS).unwrap();
    let count = super::word::<16, _>(&descriptor) as usize;
    for (index, home) in super::homes(&descriptor)[..count].iter().enumerate() {
        let home = u64::from_le_bytes(*home);
        disk.blocks[usize::try_from(home).unwrap()] = journal[copies + index];
    }
    assert_eq!(
        replayed_epoch_f(&mut disk),
        (false, Some(0), [8; 3000].to_vec())
    );
}

#[test]
fn a_damaged_superblock_and_journal_stop_the_mount_before_it_writes() {
    let mut disk = uncleared_journal();
    let data = 1 + usize::try_from(super::DESCRIPTORS).unwrap();
    disk.blocks[data + 1][7] ^= 1;
    disk.blocks[0][100] ^= 1;
    let before = disk.blocks.clone();
    assert_eq!(
        Fs::mount_sealed(&mut disk, SEAL).err(),
        Some(Error::Corrupt)
    );
    assert_eq!(disk.blocks, before);
}
