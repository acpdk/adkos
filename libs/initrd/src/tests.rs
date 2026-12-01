extern crate std;

use std::vec::Vec;

use super::*;

fn collect(archive: &[u8]) -> Result<Vec<File<'_>>, Error> {
    files(archive).collect()
}

#[test]
fn archives_round_trip() {
    let archive = archive(&[("hello", b"hi"), ("empty", b""), ("big", &[7; 1500])]);
    assert_eq!(archive.len() % BLOCK, 0);
    let found = collect(&archive).unwrap();
    assert_eq!(found.len(), 3);
    assert_eq!(
        found[0],
        File {
            name: "hello",
            data: b"hi"
        }
    );
    assert_eq!(found[1].data, b"");
    assert_eq!(found[2].data, &[7; 1500]);
}

#[test]
fn empty_input_has_no_files() {
    assert!(collect(&[]).unwrap().is_empty());
    assert!(collect(&archive(&[])).unwrap().is_empty());
}

#[test]
fn damaged_archives_are_rejected() {
    let good = archive(&[("hello", b"hi")]);
    let mut corrupt = good.clone();
    corrupt[0] = b'j';
    assert_eq!(collect(&corrupt), Err(Error::BadChecksum));
    let mut foreign = good.clone();
    foreign[MAGIC] = b'x';
    assert_eq!(collect(&foreign), Err(Error::NotUstar));
    assert_eq!(collect(&good[..=BLOCK]), Err(Error::Truncated));
    assert_eq!(collect(&good[..100]).unwrap(), []);
}

#[test]
fn oversized_lengths_do_not_overflow() {
    let mut header = archive(&[("hello", b"hi")]);
    octal(&mut header[SIZE..SIZE + 12], 0o77_777_777_777);
    header[CHECKSUM..CHECKSUM + 8].fill(b' ');
    let sum = checksum(&header[..BLOCK]);
    octal(&mut header[CHECKSUM..CHECKSUM + 7], sum);
    assert_eq!(collect(&header), Err(Error::Truncated));
}

#[test]
fn directories_are_skipped() {
    let mut archive = archive(&[("dir/", b""), ("dir/file", b"x")]);
    archive[KIND] = b'5';
    archive[CHECKSUM..CHECKSUM + 8].fill(b' ');
    let sum = checksum(&archive[..BLOCK]);
    octal(&mut archive[CHECKSUM..CHECKSUM + 7], sum);
    assert_eq!(
        collect(&archive).unwrap(),
        [File {
            name: "dir/file",
            data: b"x"
        }]
    );
}

fn reseal(header: &mut [u8]) {
    header[CHECKSUM..CHECKSUM + 8].fill(b' ');
    let sum = checksum(&header[..BLOCK]);
    octal(&mut header[CHECKSUM..CHECKSUM + 7], sum);
}

#[test]
fn sizes_are_octal_only() {
    let mut archive = archive(&[("hello", b"hi")]);
    archive[SIZE..SIZE + 12].copy_from_slice(b"00000000008\0");
    reseal(&mut archive);
    assert_eq!(collect(&archive), Err(Error::BadNumber));
}

#[test]
fn the_checksum_is_the_byte_sum_with_its_field_as_spaces() {
    let mut header = [0; BLOCK];
    assert_eq!(checksum(&header), 8 * u64::from(b' '));
    header[0] = b'a';
    header[CHECKSUM] = 0xff;
    assert_eq!(checksum(&header), 8 * u64::from(b' ') + u64::from(b'a'));
}

#[test]
fn long_names_are_cut_to_fit_with_a_terminator_and_archives_end_with_two_blocks() {
    let long = "n".repeat(NAME + 20);
    let built = archive(&[(&long, b"x")]);
    assert_eq!(built[NAME - 1], 0);
    assert_eq!(collect(&built).unwrap()[0].name.len(), NAME - 1);
    assert_eq!(built.len(), 4 * BLOCK);
    assert_eq!(archive(&[]), [0; 2 * BLOCK]);
}
