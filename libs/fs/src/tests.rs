extern crate std;

use std::string::String;
use std::vec::Vec;

use super::{BLOCK, Device, Entry, Error, Fs, Kind, MAX_FILE};

#[derive(Default)]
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
            *left -= 1;
        }
        let broken = self.broken;
        self.blocks
            .get_mut(usize::try_from(block).unwrap_or(usize::MAX))
            .filter(|_| !broken)
            .map(|stored| *stored = *data)
            .is_some()
    }
}

fn disk(blocks: usize) -> Disk {
    Disk {
        blocks: std::vec![[0xee; BLOCK]; blocks],
        broken: false,
        writes_left: None,
    }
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
    let mut disk = disk(8192);
    let mut fs = Fs::format(&mut disk, 8192).unwrap();
    fs.create("/notes", Kind::Directory).unwrap();
    let file = fs.create("/notes/todo.txt", Kind::File).unwrap();
    fs.write(file, b"write the file system").unwrap();
    let big = fs.create("/big", Kind::File).unwrap();
    let data: Vec<u8> = (0..251).cycle().take(3 << 20).collect();
    assert_eq!(fs.write(big, &data), Err(Error::TooLarge));
    for (index, chunk) in data.chunks(CHUNK).enumerate() {
        let offset = u64::try_from(index * CHUNK).unwrap();
        fs.write_at(big, offset, chunk).unwrap();
    }
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert!(!fs.recovered());
    assert_eq!(
        names(&mut fs, "/"),
        [
            ("notes".into(), Kind::Directory, 32),
            ("big".into(), Kind::File, 3 << 20)
        ]
    );
    let (inode, kind, size) = fs.lookup("notes/todo.txt").unwrap();
    assert_eq!((kind, size), (Kind::File, 21));
    let mut text = [0; 64];
    assert_eq!(fs.read(inode, 6, &mut text).unwrap(), 15);
    assert_eq!(&text[..15], b"the file system");
    let mut back = std::vec![0; (3 << 20) + 10];
    assert_eq!(fs.read(big, 0, &mut back).unwrap(), 3 << 20);
    assert_eq!(back[..3 << 20], data[..]);
    assert_eq!(fs.write_at(big, MAX_FILE, b"x"), Err(Error::TooLarge));
}

const CHUNK: usize = 64 * 1024;

#[test]
fn removing_frees_blocks_and_slots() {
    let mut disk = disk(1024);
    let mut fs = Fs::format(&mut disk, 1024).unwrap();
    for round in 0..20 {
        let file = fs.create("/a", Kind::File).unwrap();
        fs.write(file, &std::vec![round; 40 * BLOCK]).unwrap();
        fs.remove("/a").unwrap();
    }
    fs.create("/b", Kind::File).unwrap();
    assert_eq!(names(&mut fs, "/"), [("b".into(), Kind::File, 0)]);
    let file = fs.create("/c", Kind::File).unwrap();
    assert_eq!(
        fs.write(file, &std::vec![1; 400 * BLOCK]),
        Err(Error::TooLarge)
    );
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
    let journal_writes = 3 + 2;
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
    damaged.blocks[3][0] ^= 1;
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
        fs.create(&"n".repeat(28), Kind::File).map(drop),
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
        fs.write_at(file, u64::try_from(index * CHUNK).unwrap(), chunk)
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
    let mut disk = disk(24576);
    let mut fs = Fs::format(&mut disk, 24576).unwrap();
    let big = fs.create("/big", Kind::File).unwrap();
    let empty = fs.free();
    let data: Vec<u8> = (0..253).cycle().take(10 << 20).collect();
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
    for index in 0..300u64 {
        let byte = u8::try_from(index % 251).unwrap();
        fs.write_at(a, index * 512, &[byte; BLOCK]).unwrap();
        fs.write_at(b, index * 512, &[!byte; BLOCK]).unwrap();
    }
    assert_ne!(fs.load(a).unwrap().chain, 0);
    let mut fs = Fs::mount(&mut disk).unwrap();
    let expected: Vec<u8> = (0..300u64)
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
    let mut base = disk(16384);
    let mut fs = Fs::format(&mut base, 16384).unwrap();
    let file = fs.create("/log", Kind::File).unwrap();
    let empty = fs.free();
    let data: Vec<u8> = (0..241).cycle().take(5 << 20).collect();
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
