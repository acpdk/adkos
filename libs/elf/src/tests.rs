extern crate std;

use std::vec::Vec;

use super::*;

const CODE: u32 = 1 | 4;
const DATA: u32 = 2 | 4;
const PAYLOAD_OFFSET: usize = 0x100;

struct ProgramHeader {
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    file_size: u64,
    memory_size: u64,
}

fn load(flags: u32, offset: u64, address: u64, file_size: u64, memory_size: u64) -> ProgramHeader {
    ProgramHeader {
        kind: SEGMENT_LOAD,
        flags,
        offset,
        address,
        file_size,
        memory_size,
    }
}

fn image(entry: u64, headers: &[ProgramHeader], payload: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&MAGIC);
    bytes.extend_from_slice(&[CLASS_64, LITTLE_ENDIAN, CURRENT_VERSION]);
    bytes.resize(16, 0);
    bytes.extend_from_slice(&TYPE_EXECUTABLE.to_le_bytes());
    bytes.extend_from_slice(&(Machine::X86_64 as u16).to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&entry.to_le_bytes());
    bytes.extend_from_slice(&(HEADER_SIZE as u64).to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&u16::try_from(HEADER_SIZE).unwrap().to_le_bytes());
    bytes.extend_from_slice(&u16::try_from(PROGRAM_HEADER_SIZE).unwrap().to_le_bytes());
    bytes.extend_from_slice(&u16::try_from(headers.len()).unwrap().to_le_bytes());
    bytes.resize(HEADER_SIZE, 0);
    for header in headers {
        bytes.extend_from_slice(&header.kind.to_le_bytes());
        bytes.extend_from_slice(&header.flags.to_le_bytes());
        bytes.extend_from_slice(&header.offset.to_le_bytes());
        bytes.extend_from_slice(&header.address.to_le_bytes());
        bytes.extend_from_slice(&header.address.to_le_bytes());
        bytes.extend_from_slice(&header.file_size.to_le_bytes());
        bytes.extend_from_slice(&header.memory_size.to_le_bytes());
        bytes.extend_from_slice(&0x1000u64.to_le_bytes());
    }
    assert!(
        bytes.len() <= PAYLOAD_OFFSET,
        "fixtures support a few program headers only"
    );
    bytes.resize(PAYLOAD_OFFSET, 0);
    bytes.extend((0..payload).map(|index| u8::try_from(index % 251).unwrap()));
    bytes
}

fn kernel_like() -> Vec<u8> {
    image(
        0x20_0010,
        &[
            load(CODE, 0x100, 0x20_0000, 0x40, 0x40),
            load(DATA, 0x140, 0x20_1000, 0x20, 0x2000),
        ],
        0x200,
    )
}

#[test]
fn parses_entry_and_loadable_segments() {
    let bytes = kernel_like();
    let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
    assert_eq!(executable.entry(), 0x20_0010);
    let segments: Vec<_> = executable.segments().collect();
    assert_eq!(segments.len(), 2);
    assert_eq!(segments[0].address, 0x20_0000);
    assert_eq!(segments[0].data, &bytes[0x100..0x140]);
    assert!(segments[0].executable);
    assert_eq!(segments[1].data.len(), 0x20);
    assert_eq!(segments[1].memory_size, 0x2000);
    assert!(!segments[1].executable);
    assert!(segments[1].writable && !segments[0].writable);
}

#[test]
fn span_covers_all_segments_including_zero_fill() {
    let bytes = kernel_like();
    let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
    assert_eq!(executable.span(), (0x20_0000, 0x20_3000));
}

#[test]
fn skips_segments_that_are_not_loadable() {
    let mut note = load(0, 0x100, 0, 0x10, 0x10);
    note.kind = 4;
    let bytes = image(
        0x1000,
        &[note, load(CODE, 0x100, 0x1000, 0x10, 0x10)],
        0x100,
    );
    let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
    assert_eq!(executable.segments().count(), 1);
}

#[test]
fn rejects_files_that_are_not_elf() {
    let mut bytes = kernel_like();
    bytes[0] = b'M';
    assert_eq!(
        Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
        Error::NotElf
    );
    assert_eq!(
        Executable::parse(b"\x7fELF", Machine::X86_64).unwrap_err(),
        Error::Truncated
    );
}

#[test]
fn rejects_32_bit_and_big_endian_images() {
    for (index, value) in [(4, 1), (5, 2)] {
        let mut bytes = kernel_like();
        bytes[index] = value;
        assert_eq!(
            Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
            Error::Unsupported
        );
    }
}

#[test]
fn rejects_object_files_and_other_machines() {
    let mut shared = kernel_like();
    shared[16] = 1;
    assert_eq!(
        Executable::parse(&shared, Machine::X86_64).unwrap_err(),
        Error::NotExecutable
    );
    let mut aarch64 = kernel_like();
    aarch64[18] = 183;
    assert_eq!(
        Executable::parse(&aarch64, Machine::X86_64).unwrap_err(),
        Error::WrongMachine
    );
}

#[test]
fn rejects_segments_reaching_past_the_file() {
    let bytes = image(0x1000, &[load(CODE, 0x100, 0x1000, 0x1000, 0x1000)], 0x10);
    assert_eq!(
        Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
        Error::SegmentOutsideFile
    );
}

#[test]
fn rejects_segments_larger_on_file_than_in_memory_or_wrapping_around() {
    let larger = image(0x1000, &[load(CODE, 0x100, 0x1000, 0x20, 0x10)], 0x20);
    assert_eq!(
        Executable::parse(&larger, Machine::X86_64).unwrap_err(),
        Error::SegmentOverflow
    );
    let wrapping = image(0x1000, &[load(CODE, 0x100, u64::MAX - 8, 0x10, 0x10)], 0x20);
    assert_eq!(
        Executable::parse(&wrapping, Machine::X86_64).unwrap_err(),
        Error::SegmentOverflow
    );
}

#[test]
fn rejects_overlapping_segments() {
    let bytes = image(
        0x1000,
        &[
            load(CODE, 0x100, 0x1000, 0x10, 0x1000),
            load(DATA, 0x100, 0x1800, 0x10, 0x10),
        ],
        0x20,
    );
    assert_eq!(
        Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
        Error::SegmentsOverlap
    );
}

#[test]
fn rejects_entry_points_outside_executable_code() {
    let in_data = image(
        0x2000,
        &[
            load(CODE, 0x100, 0x1000, 0x10, 0x10),
            load(DATA, 0x100, 0x2000, 0x10, 0x10),
        ],
        0x20,
    );
    assert_eq!(
        Executable::parse(&in_data, Machine::X86_64).unwrap_err(),
        Error::EntryOutsideCode
    );
    let without_segments = image(0x1000, &[], 0);
    assert_eq!(
        Executable::parse(&without_segments, Machine::X86_64).unwrap_err(),
        Error::NoLoadableSegment
    );
}

#[test]
fn rejects_program_header_tables_past_the_end_of_the_file() {
    let mut bytes = kernel_like();
    bytes[56] = 200;
    assert_eq!(
        Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
        Error::Truncated
    );
}

#[test]
fn rejects_segments_that_are_both_writable_and_executable() {
    let bytes = image(0x1000, &[load(1 | 2 | 4, 0x100, 0x1000, 0x10, 0x10)], 0x20);
    assert_eq!(
        Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
        Error::WritableCode
    );
}

fn position_independent(kind: u64, target: u64) -> Vec<u8> {
    let mut bytes = image(
        0x10,
        &[
            load(CODE, 0x100, 0, 0x40, 0x40),
            load(DATA, 0x140, 0x1000, 0x60, 0x100),
            ProgramHeader {
                kind: SEGMENT_DYNAMIC,
                flags: 4,
                offset: 0x140,
                address: 0x1000,
                file_size: 0x40,
                memory_size: 0x40,
            },
        ],
        0xa0,
    );
    bytes[16] = 3;
    let words = [
        TAG_RELOCATIONS,
        0x1040,
        TAG_RELOCATIONS_SIZE,
        24,
        TAG_RELOCATION_ENTRY,
        24,
        TAG_END,
        0,
        target,
        kind,
        0x10,
    ];
    for (index, word) in words.iter().enumerate() {
        let at = 0x140 + index * 8;
        bytes[at..at + 8].copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

#[test]
fn reads_relative_relocations_of_position_independent_executables() {
    let bytes = position_independent(RELOCATION_RELATIVE, 0x1080);
    let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
    assert!(executable.relocatable());
    assert_eq!(
        executable.relocations().collect::<Vec<_>>(),
        [(0x1080, 0x10)]
    );
    assert!(
        !Executable::parse(&kernel_like(), Machine::X86_64)
            .unwrap()
            .relocatable()
    );
}

#[test]
fn rejects_other_relocations_and_targets_outside_writable_segments() {
    for (kind, target) in [
        (1, 0x1080),
        (RELOCATION_RELATIVE, 0x10),
        (RELOCATION_RELATIVE, 0x10fc),
    ] {
        assert_eq!(
            Executable::parse(&position_independent(kind, target), Machine::X86_64).unwrap_err(),
            Error::UnsupportedRelocation
        );
    }
}

#[test]
fn finds_the_range_made_read_only_after_relocation() {
    let bytes = position_independent(RELOCATION_RELATIVE, 0x1080);
    let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
    assert_eq!(executable.read_only_after_relocation(), None);
    let mut bytes = image(
        0x10,
        &[
            load(CODE, 0x100, 0, 0x40, 0x40),
            ProgramHeader {
                kind: super::SEGMENT_READ_ONLY_AFTER_RELOCATION,
                flags: 4,
                offset: 0x100,
                address: 0x2000,
                file_size: 0x10,
                memory_size: 0x30,
            },
        ],
        0x60,
    );
    bytes[16] = 3;
    let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
    assert_eq!(
        executable.read_only_after_relocation(),
        Some((0x2000, 0x2030))
    );
}

#[test]
fn adjacent_segments_do_not_overlap_in_either_order() {
    let code = || load(CODE, 0x100, 0x1000, 0x10, 0x1000);
    let data = || load(DATA, 0x100, 0x2000, 0x10, 0x10);
    for headers in [[code(), data()], [data(), code()]] {
        assert!(Executable::parse(&image(0x1000, &headers, 0x20), Machine::X86_64).is_ok());
    }
}

#[test]
fn an_entry_point_just_past_the_code_is_rejected() {
    let bytes = image(0x1010, &[load(CODE, 0x100, 0x1000, 0x10, 0x10)], 0x20);
    assert_eq!(
        Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
        Error::EntryOutsideCode
    );
}

#[test]
fn the_dynamic_table_ends_at_its_end_tag_and_checks_the_entry_size() {
    let mut ended = position_independent(RELOCATION_RELATIVE, 0x1080);
    ended[0x140..0x148].copy_from_slice(&TAG_END.to_le_bytes());
    let executable = Executable::parse(&ended, Machine::X86_64).unwrap();
    assert_eq!(executable.relocations().count(), 0);
    let mut narrow = position_independent(RELOCATION_RELATIVE, 0x1080);
    narrow[0x168..0x170].copy_from_slice(&16u64.to_le_bytes());
    assert_eq!(
        Executable::parse(&narrow, Machine::X86_64).unwrap_err(),
        Error::UnsupportedRelocation
    );
}
