#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{Error, Header, MAX_MESSAGE, call_message, sleep, socket, write};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const NET: u64 = 1;
const PORT: u16 = 7;
const CONNECTIONS: usize = 4;
const PAUSE: u64 = 10;

fn call<'a>(
    method: u32,
    payload: &[u8],
    reply: &'a mut [u8; MAX_MESSAGE],
) -> Result<&'a [u8], Error> {
    let header = Header {
        protocol: socket::PROTOCOL,
        method,
    };
    match call_message(NET, header, payload, reply)? {
        (socket::DONE, answer) => Ok(answer),
        _ => Err(Error::NotFound),
    }
}

fn with_id(id: u16, data: &[u8], request: &mut [u8; MAX_MESSAGE]) -> usize {
    request[..2].copy_from_slice(&id.to_le_bytes());
    request[2..2 + data.len()].copy_from_slice(data);
    2 + data.len()
}

fn echo(id: u16, reply: &mut [u8; MAX_MESSAGE]) -> Result<Option<usize>, Error> {
    let mut data = [0; MAX_MESSAGE];
    let len = match call(socket::READ, &id.to_le_bytes(), reply) {
        Ok(bytes) => {
            data[..bytes.len()].copy_from_slice(bytes);
            bytes.len()
        }
        Err(Error::NotFound) => {
            call(socket::CLOSE, &id.to_le_bytes(), reply)?;
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let mut sent = 0;
    let mut request = [0; MAX_MESSAGE];
    while sent < len {
        let size = with_id(id, &data[sent..len], &mut request);
        match call(socket::WRITE, &request[..size], reply) {
            Ok(&[low, high]) => sent += usize::from(u16::from_le_bytes([low, high])),
            Ok(_) => return Err(Error::BadAddress),
            Err(Error::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        }
        if sent < len {
            sleep(1);
        }
    }
    Ok(Some(len))
}

fn run() -> Result<(), Error> {
    let mut reply = [0; MAX_MESSAGE];
    call(socket::LISTEN, &PORT.to_le_bytes(), &mut reply)?;
    call(socket::BIND, &PORT.to_le_bytes(), &mut reply)?;
    write(CONSOLE, b"echo listening on tcp and udp port 7")?;
    let mut open = [None; CONNECTIONS];
    let mut request = [0; MAX_MESSAGE];
    loop {
        let mut busy = false;
        if let Ok(&[low, high, ..]) = call(socket::ACCEPT, &PORT.to_le_bytes(), &mut reply)
            && let Some(slot) = open.iter_mut().find(|slot| slot.is_none())
        {
            *slot = Some(u16::from_le_bytes([low, high]));
            busy = true;
        }
        let datagram = call(socket::RECEIVE_FROM, &PORT.to_le_bytes(), &mut reply)?;
        if datagram.len() >= 6 {
            busy = true;
            let size = with_id(PORT, datagram, &mut request);
            for _ in 0..4 {
                if call(socket::SEND_TO, &request[..size], &mut reply).is_ok() {
                    break;
                }
                sleep(1);
            }
        }
        for slot in &mut open {
            if let Some(id) = *slot {
                match echo(id, &mut reply)? {
                    Some(0) => {}
                    Some(_) => busy = true,
                    None => *slot = None,
                }
            }
        }
        if !busy {
            sleep(PAUSE);
        }
    }
}

fn main(_: u64) -> u64 {
    match run() {
        Ok(()) => 0,
        Err(_) => 1,
    }
}
