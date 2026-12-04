//! Any bytes as an adkfs disk image: mount it, sealed with a fixed key when
//! it asks for one, and walk every directory.
#![no_main]

use adkos_fs::{BLOCK, Device, Error, Fs, Kind};
use libfuzzer_sys::fuzz_target;

struct Image(Vec<[u8; BLOCK]>);

impl Device for &mut Image {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        usize::try_from(block)
            .ok()
            .and_then(|block| self.0.get(block))
            .map(|stored| data.copy_from_slice(stored))
            .is_some()
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        usize::try_from(block)
            .ok()
            .and_then(|block| self.0.get_mut(block))
            .map(|stored| stored.copy_from_slice(data))
            .is_some()
    }

    fn flush(&mut self) -> bool {
        true
    }
}

fuzz_target!(|data: &[u8]| {
    let mut image = Image(
        data.chunks(BLOCK)
            .take(4096)
            .map(|chunk| {
                let mut block = [0; BLOCK];
                block[..chunk.len()].copy_from_slice(chunk);
                block
            })
            .collect(),
    );
    let mounted = match Fs::mount(&mut image) {
        Err(Error::Denied) => Fs::mount_sealed(&mut image, [0x5a; 32]),
        other => other,
    };
    let Ok(mut fs) = mounted else {
        return;
    };
    let mut pending = vec![String::from("/")];
    let mut visited = 0;
    while let Some(path) = pending.pop() {
        visited += 1;
        if visited > 256 {
            break;
        }
        let Ok((inode, kind, _)) = fs.lookup(&path) else {
            continue;
        };
        if kind == Kind::File {
            let mut buffer = [0; 4096];
            let _ = fs.read(inode, 0, &mut buffer);
            continue;
        }
        let mut names = Vec::new();
        let _ = fs.list(inode, |entry| names.push(String::from(entry.name)));
        for name in names {
            pending.push(format!("{}/{name}", path.trim_end_matches('/')));
        }
    }
});
