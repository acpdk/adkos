#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

adkos_user::entry!(main);

fn main(start: u64) -> u64 {
    match adkos_user::number(start).unwrap_or(start) {
        1 => adkos_user::read_kernel(),
        2 => {
            adkos_user::privileged();
            2
        }
        3 => {
            adkos_user::write_code();
            3
        }
        _ => 1,
    }
}
