use super::{DOMAIN, ENTRY, FINGERPRINT, List};

const LONGEST: usize = 96;

#[kani::proof]
#[kani::unwind(98)]
fn key_lists_from_disk_never_overrun() {
    let bytes: [u8; LONGEST] = kani::any();
    let len = kani::any_where(|len: &usize| *len <= LONGEST);
    if let Some((list, used)) = List::parse(&bytes[..len]) {
        assert!(used <= len);
        assert_eq!(list.entries.len() % ENTRY, 0);
        assert_eq!(list.revoked.len() % FINGERPRINT, 0);
        assert_eq!(
            used,
            DOMAIN.len() + 4 + 2 + list.entries.len() + list.revoked.len()
        );
    }
}
