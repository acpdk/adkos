#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::Write;

use adkos_fs::{BLOCK, Device, Error, Fs, Kind};
use adkos_user::{
    FOREVER, Header, MAX_MESSAGE, Text, block, call_message, file, send_message, wait_any,
    wait_message, write,
};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const SHELL: u64 = 1;
const FIRST_DISK: u64 = 2;
const MAX_DISKS: u64 = 4;
const SCRATCH: &[u8] = b"adkos-scratch";
const BODY: usize = MAX_MESSAGE - 12;
const PRIVATE: &str = "users";

struct Disk(u64);

impl Disk {
    fn call(&self, method: u32, payload: &[u8], answer: &mut [u8]) -> bool {
        let mut reply = [0; MAX_MESSAGE];
        let header = Header {
            protocol: block::PROTOCOL,
            method,
        };
        match call_message(self.0, header, payload, &mut reply) {
            Ok((block::DONE, bytes)) if bytes.len() == answer.len() => {
                answer.copy_from_slice(bytes);
                true
            }
            _ => false,
        }
    }

    fn sectors(&self) -> Option<u64> {
        let mut size = [0; 8];
        self.call(block::SIZE, &[], &mut size)
            .then(|| u64::from_le_bytes(size))
    }
}

impl Device for Disk {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        self.call(block::READ, &block.to_le_bytes(), data)
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let mut request = [0; 8 + BLOCK];
        request[..8].copy_from_slice(&block.to_le_bytes());
        request[8..].copy_from_slice(data);
        self.call(block::WRITE, &request, &mut [])
    }
}

type Reply = Text<BODY>;

fn main(disks: u64) -> u64 {
    let clients = [SHELL, FIRST_DISK + disks];
    for index in 0..disks.min(MAX_DISKS) {
        let mut disk = Disk(FIRST_DISK + index);
        let mut first = [0; BLOCK];
        let (Some(sectors), true) = (disk.sectors(), disk.read(0, &mut first)) else {
            continue;
        };
        let formatted = first.starts_with(SCRATCH);
        let mounted = if formatted {
            Fs::format(disk, sectors)
        } else {
            Fs::mount(disk)
        };
        if let Ok(fs) = mounted {
            let mut line = Text::<96>::new();
            let formatted = if formatted { "yes" } else { "no" };
            let blocks = fs.blocks();
            let recovered = if fs.recovered() { "yes" } else { "no" };
            if write!(
                line,
                "files ok disk={index} recovered={recovered} blocks={blocks} formatted={formatted}"
            )
            .is_err()
                || write(CONSOLE, line.as_bytes()).is_err()
            {
                return 1;
            }
            return serve(fs, clients);
        }
    }
    if write(CONSOLE, b"files found no file system").is_err() {
        return 1;
    }
    0
}

fn serve(mut fs: Fs<Disk>, clients: [u64; 2]) -> u64 {
    let mut request = [0; MAX_MESSAGE];
    let mut reply = Reply::new();
    loop {
        let Some(&client) = wait_any(&clients, FOREVER)
            .ok()
            .and_then(|ready| clients.get(ready))
        else {
            return 0;
        };
        let (method, payload) = match wait_message(client, &mut request) {
            Ok((header, payload, None)) if header.protocol == file::PROTOCOL => {
                (header.method, payload)
            }
            _ => return 0,
        };
        let (path, data) = payload
            .iter()
            .position(|&byte| byte == 0)
            .map_or((payload, &[][..]), |at| {
                (&payload[..at], &payload[at + 1..])
            });
        reply.len = 0;
        let result = core::str::from_utf8(path)
            .map_err(|_| Error::BadName)
            .and_then(|path| {
                let private = path.split('/').find(|part| !part.is_empty()) == Some(PRIVATE);
                if private == (client == clients[1]) {
                    handle(&mut fs, method, path, data, &mut reply)
                } else {
                    Err(Error::Denied)
                }
            });
        let answer = match result {
            Ok(()) => file::DONE,
            Err(error) => {
                reply.len = 0;
                let _ = write!(reply, "{error:?}");
                file::FAILED
            }
        };
        let header = Header {
            protocol: file::PROTOCOL,
            method: answer,
        };
        if send_message(client, header, reply.as_bytes(), None).is_err() {
            return 0;
        }
    }
}

fn handle(
    fs: &mut Fs<Disk>,
    method: u32,
    path: &str,
    data: &[u8],
    out: &mut Reply,
) -> Result<(), Error> {
    let kind_name = |kind| {
        if kind == Kind::Directory {
            "dir"
        } else {
            "file"
        }
    };
    match method {
        file::LIST => {
            let (inode, kind, size) = fs.lookup(path)?;
            if kind == Kind::File {
                let name = path.rsplit('/').next().unwrap_or(path);
                return writeln!(out, "name={name} kind=file size={size}")
                    .map_err(|_| Error::TooLarge);
            }
            let mut fits = true;
            fs.list(inode, |entry| {
                fits &= writeln!(
                    out,
                    "name={} kind={} size={}",
                    entry.name,
                    kind_name(entry.kind),
                    entry.size
                )
                .is_ok();
            })?;
            if fits { Ok(()) } else { Err(Error::TooLarge) }
        }
        file::GET => {
            let (inode, kind, size) = fs.lookup(path)?;
            if kind == Kind::Directory {
                return Err(Error::IsDirectory);
            }
            let offset = match data {
                [] => 0,
                [a, b, c, d] => u32::from_le_bytes([*a, *b, *c, *d]),
                _ => return Err(Error::BadName),
            };
            if offset > size {
                return Err(Error::TooLarge);
            }
            out.len = fs.read(inode, offset, &mut out.bytes)?;
            Ok(())
        }
        file::NEW => fs.create(path, Kind::File).map(drop),
        file::NEW_DIRECTORY => fs.create(path, Kind::Directory).map(drop),
        file::SET => {
            let inode = match fs.lookup(path) {
                Ok((inode, _, _)) => inode,
                Err(Error::NotFound) => fs.create(path, Kind::File)?,
                Err(error) => return Err(error),
            };
            fs.write(inode, data)
        }
        file::REMOVE => fs.remove(path),
        _ => Err(Error::BadName),
    }
}
