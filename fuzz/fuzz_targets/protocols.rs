//! Every request and event of every protocol, built from the input by the
//! code the IDL generates, at levels 0 to 2: each must encode, decode back
//! and encode again to the same bytes and handles.
#![no_main]

use adkos_proto::{
    account, audio, block, clock, compute, device, echo, file, input, lane, power_source, screen,
    sensor, serial, socket, volume,
};
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{Header, MAX_HANDLES, MAX_MESSAGE};
use libfuzzer_sys::fuzz_target;

macro_rules! requests {
    ($source:expr, $level:expr, $chosen:expr, $($module:ident),*) => {{
        let mut index = 0;
        $(
            if index == $chosen && $level >= $module::SINCE {
                let request = $module::Request::arbitrary($source, $level);
                let mut first = [0; MAX_MESSAGE];
                let mut handles = [0; MAX_HANDLES];
                let (len, count) = request
                    .encode(7, $level, &mut first, &mut handles)
                    .expect("a generated request encodes");
                let (header, body) = Header::decode(&first[..len]).expect("its header decodes");
                let decoded = $module::Request::decode(&header, body, &handles[..count], $level)
                    .expect("an encoded request decodes");
                let mut again = [0; MAX_MESSAGE];
                let mut sent = [0; MAX_HANDLES];
                let encoded = decoded.encode(7, $level, &mut again, &mut sent);
                assert_eq!(encoded, Ok((len, count)));
                assert_eq!(first[..len], again[..len]);
                assert_eq!(handles[..count], sent[..count]);
            }
            index += 1;
        )*
        index
    }};
}

macro_rules! events {
    ($source:expr, $level:expr, $chosen:expr, $($module:ident),*) => {{
        let mut index = 0;
        $(
            if index == $chosen && $level >= $module::SINCE {
                let event = $module::Event::arbitrary($source, $level);
                let mut first = [0; MAX_MESSAGE];
                let mut handles = [0; MAX_HANDLES];
                let (len, count) = event
                    .encode($level, &mut first, &mut handles)
                    .expect("a generated event encodes");
                let (header, body) = Header::decode(&first[..len]).expect("its header decodes");
                let decoded = $module::Event::decode(&header, body, &handles[..count], $level)
                    .expect("an encoded event decodes");
                let mut again = [0; MAX_MESSAGE];
                let mut sent = [0; MAX_HANDLES];
                let encoded = decoded.encode($level, &mut again, &mut sent);
                assert_eq!(encoded, Ok((len, count)));
                assert_eq!(first[..len], again[..len]);
                assert_eq!(handles[..count], sent[..count]);
            }
            index += 1;
        )*
        index
    }};
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let level = u32::try_from(source.below(3)).unwrap_or(0);
    let chosen = source.below(32);
    let requests = requests!(
        &mut source,
        level,
        chosen,
        account,
        audio,
        block,
        clock,
        compute,
        device,
        echo,
        file,
        lane,
        power_source,
        screen,
        sensor,
        serial,
        socket,
        volume
    );
    if let Some(chosen) = chosen.checked_sub(requests) {
        events!(
            &mut source,
            level,
            chosen,
            audio,
            clock,
            compute,
            device,
            input,
            power_source,
            sensor,
            serial
        );
    }
});
