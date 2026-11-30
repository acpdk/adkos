#![no_std]
#![no_main]
#![forbid(unsafe_code)]

adkos_user::entry!(main);

fn main(argument: u64) -> u64 {
    match argument {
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
