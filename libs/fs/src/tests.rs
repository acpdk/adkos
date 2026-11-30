extern crate std;

use std::string::String;
use std::vec::Vec;

use super::{BLOCK, Device, Entry, Error, Fs, Kind, MAX_FILE};

#[derive(Default)]
struct Disk {
    blocks: Vec<[u8; BLOCK]>,
    broken: bool,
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
    }
}

fn names(fs: &mut Fs<&mut Disk>, path: &str) -> Vec<(String, Kind, u32)> {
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
    let mut disk = disk(2048);
    let mut fs = Fs::format(&mut disk, 2048).unwrap();
    fs.create("/notes", Kind::Directory).unwrap();
    let file = fs.create("/notes/todo.txt", Kind::File).unwrap();
    fs.write(file, b"write the file system").unwrap();
    let big = fs.create("/big", Kind::File).unwrap();
    let data: Vec<u8> = (0..251).cycle().take(MAX_FILE).collect();
    fs.write(big, &data).unwrap();
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert_eq!(
        names(&mut fs, "/"),
        [
            ("notes".into(), Kind::Directory, 32),
            ("big".into(), Kind::File, u32::try_from(MAX_FILE).unwrap())
        ]
    );
    let (inode, kind, size) = fs.lookup("notes/todo.txt").unwrap();
    assert_eq!((kind, size), (Kind::File, 21));
    let mut text = [0; 64];
    assert_eq!(fs.read(inode, 6, &mut text).unwrap(), 15);
    assert_eq!(&text[..15], b"the file system");
    let mut back = std::vec![0; MAX_FILE + 10];
    assert_eq!(fs.read(big, 0, &mut back).unwrap(), MAX_FILE);
    assert_eq!(back[..MAX_FILE], data[..]);
}

#[test]
fn removing_frees_blocks_and_slots() {
    let mut disk = disk(128);
    let mut fs = Fs::format(&mut disk, 128).unwrap();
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
    assert_eq!(fs.write(file, &std::vec![1; 140 * BLOCK]), Err(Error::Full));
    fs.remove("/c").unwrap();
    let file = fs.create("/d", Kind::File).unwrap();
    fs.write(file, &std::vec![2; 100 * BLOCK]).unwrap();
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
