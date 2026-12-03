use super::*;

/// The smallest memory Argon2id takes under Miri, which runs it far slower.
const CHEAP: Cost = Cost {
    memory_kib: if cfg!(miri) { 8 } else { 64 },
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

#[test]
fn classes_have_their_own_keys_and_recovery_codes_are_grouped_hex() {
    let user = random::<KEY>(9);
    let (unlocked, kept) = (
        class_key(&user, UNLOCKED),
        class_key(&user, AFTER_FIRST_UNLOCK),
    );
    assert_ne!(unlocked, kept);
    assert_ne!(unlocked, user);
    let sealed = seal_file(&kept, "notes", &random(5), b"sync token");
    assert_eq!(open_file(&unlocked, "notes", &sealed), None);
    assert_eq!(
        open_file(&kept, "notes", &sealed).as_deref(),
        Some(&b"sync token"[..])
    );
    let code = recovery_code(&[0xab; RECOVERY]);
    assert_eq!(&code[..10], b"abab-abab-");
    assert_eq!(code.len(), 49);
    assert!(
        code.split(|&byte| byte == b'-')
            .all(|group| group.len() == 4)
    );
}
