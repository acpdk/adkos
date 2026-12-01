use super::*;

const CHEAP: Cost = Cost {
    memory_kib: 64,
    passes: 1,
};
const MACHINE: [u8; 32] = [3; 32];

fn random<const N: usize>(seed: u8) -> [u8; N] {
    core::array::from_fn(|at| seed.wrapping_add(u8::try_from(at % 256).unwrap_or(0)))
}

#[test]
fn the_user_key_needs_the_password_the_machine_secret_and_the_name() {
    let key = random::<KEY>(40);
    let record = wrap("ana", b"secret", &MACHINE, &random(1), &key, CHEAP).unwrap();
    let changed = wrap("ana", b"new one", &MACHINE, &random(2), &key, CHEAP).unwrap();
    assert_eq!(
        unlock("ana", b"new one", &MACHINE, &changed, CHEAP),
        Some(key)
    );
    assert_eq!(unlock("ana", b"secret", &MACHINE, &changed, CHEAP), None);
    assert_eq!(
        unlock("ana", b"secret", &MACHINE, &record, CHEAP),
        Some(key)
    );
    assert_eq!(unlock("ana", b"secreT", &MACHINE, &record, CHEAP), None);
    assert_eq!(unlock("ana", b"secret", &[4; 32], &record, CHEAP), None);
    assert_eq!(unlock("bob", b"secret", &MACHINE, &record, CHEAP), None);
    assert_eq!(
        unlock("ana", b"secret", &MACHINE, &record[1..], CHEAP),
        None
    );
    let mut tampered = record;
    tampered[SALT + NONCE] ^= 1;
    assert_eq!(unlock("ana", b"secret", &MACHINE, &tampered, CHEAP), None);
    assert!(
        !record
            .windows(8)
            .any(|window| key.windows(8).any(|part| part == window))
    );
}

#[test]
fn files_have_their_own_key_and_detect_tampering_or_renaming() {
    let user = random::<KEY>(9);
    let sealed = seal_file(&user, "notes", &random(5), b"hello world");
    assert_eq!(sealed.len(), OVERHEAD + 11);
    assert!(!sealed.windows(5).any(|window| window == b"hello"));
    assert_eq!(open_file(&user, "notes", &sealed).unwrap(), b"hello world");
    assert_eq!(open_file(&user, "other", &sealed), None);
    assert_eq!(open_file(&random(10), "notes", &sealed), None);
    let mut tampered = sealed.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(open_file(&user, "notes", &tampered), None);
    assert_eq!(open_file(&user, "notes", &sealed[..OVERHEAD - 1]), None);
    let empty = seal_file(&user, "empty", &random(6), b"");
    assert_eq!(open_file(&user, "empty", &empty).unwrap(), b"");
    assert_ne!(
        seal_file(&user, "notes", &random(7), b"hello world"),
        sealed
    );
}
