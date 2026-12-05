extern crate std;

use std::cell::Cell;
use std::vec::Vec;

use super::{FakePlatform, pci, process};

fn function(bus: u8, device: u8, function: u8) -> process::Pci {
    process::Pci {
        bus,
        device,
        function,
        vendor: 0,
        id: 0,
        class: 0,
    }
}

fn at(pci: &process::Pci, offset: u32) -> u32 {
    0x8000_0000
        | u32::from(pci.bus) << 16
        | u32::from(pci.device) << 11
        | u32::from(pci.function) << 8
        | offset
}

fn config_space(registers: &[(process::Pci, u32, u32, u32)]) -> FakePlatform {
    let mut platform = FakePlatform::new();
    for (pci, offset, value, mask) in registers {
        platform.config.insert(at(pci, *offset), *value);
        platform.masks.insert(at(pci, *offset), *mask);
    }
    platform
}

#[test]
fn enumerate_lists_functions_and_only_probes_multifunction_devices() {
    let (single, multi, second, hidden, far) = (
        function(0, 0, 0),
        function(0, 2, 0),
        function(0, 2, 1),
        function(0, 0, 1),
        function(7, 31, 0),
    );
    let mut platform = config_space(&[
        (single, 0x00, 0x1237_8086, 0),
        (single, 0x08, 0x0600_0002, 0),
        (single, 0x0c, 0, 0),
        (hidden, 0x00, 0x7000_8086, 0),
        (multi, 0x00, 0x2922_8086, 0),
        (multi, 0x08, 0x0106_0102, 0),
        (multi, 0x0c, 0x0080_0000, 0),
        (second, 0x00, 0x2930_8086, 0),
        (second, 0x08, 0x0c05_0000, 0),
        (far, 0x00, 0x1000_1af4, 0),
        (far, 0x08, 0x0200_0000, 0),
        (far, 0x0c, 0, 0),
    ]);
    let found: Vec<_> = pci::enumerate(&mut platform, false)
        .into_iter()
        .map(|pci| {
            (
                pci.bus,
                pci.device,
                pci.function,
                pci.vendor,
                pci.id,
                pci.class,
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            (0, 0, 0, 0x8086, 0x1237, 0x0600),
            (0, 2, 0, 0x8086, 0x2922, 0x0106),
            (0, 2, 1, 0x8086, 0x2930, 0x0c05),
            (7, 31, 0, 0x1af4, 0x1000, 0x0200),
        ]
    );
}

#[test]
fn bus_master_sets_or_clears_only_its_bit() {
    let pci = function(1, 2, 3);
    for (on, expected) in [(true, 0x0000_0006), (false, 0x0000_0002)] {
        let written = Cell::new((0, 0));
        pci::bus_master(
            &pci,
            on,
            |address| {
                assert_eq!(address, at(&pci, 0x04));
                0x0010_0006
            },
            |address, value| written.set((address, value)),
        );
        assert_eq!(written.get(), (at(&pci, 0x04), expected));
    }
}

#[test]
fn size_io_sizes_the_port_range_and_refuses_chipset_ports_odd_sizes_or_wrapping() {
    let pci = function(0, 3, 0);
    let mut platform = config_space(&[
        (pci, 0x04, 0x0010_0001, 0),
        (pci, 0x10, 0xc041, 0xffff_ffe1),
    ]);
    assert_eq!(pci::size_io(&mut platform, &pci), Some((0xc040, 0x20)));
    assert_eq!(platform.config[&at(&pci, 0x10)], 0xc041);
    assert_eq!(platform.config[&at(&pci, 0x04)], 0);
    pci::decode_io(&mut platform, &pci);
    assert_eq!(platform.config[&at(&pci, 0x04)], 0x0000_0001);
    for (bar, mask, claimed) in [
        (0x1001, 0xffff_ffe1, (0x1000, 0x20)),
        (0xffe1, 0xffff_ffe1, (0xffe0, 0x20)),
    ] {
        let mut platform = config_space(&[(pci, 0x04, 0, 0), (pci, 0x10, bar, mask)]);
        assert_eq!(pci::size_io(&mut platform, &pci), Some(claimed), "{bar:#x}");
    }
    for (bar, mask) in [
        (0xfebd_0000, 0xffff_f000),
        (0x1_0001, 0xffff_ffe1),
        (0xc001, 0x0000_0001),
        (0x0cf9, 0xffff_fff9),
        (0x0fe1, 0xffff_ffe1),
        (0xfff1, 0xffff_ffe1),
        (0xc001, 0xffff_ffa1),
    ] {
        let mut platform = config_space(&[(pci, 0x04, 1, 0), (pci, 0x10, bar, mask)]);
        assert_eq!(pci::size_io(&mut platform, &pci), None, "{bar:#x}");
        let decoding = u32::from(bar & 1 == 0);
        assert_eq!(platform.config[&at(&pci, 0x04)], decoding, "{bar:#x}");
    }
}

#[test]
fn size_memory_rejects_odd_sizes_and_bars_out_of_range() {
    let pci = function(0, 4, 0);
    let mut odd = config_space(&[
        (pci, 0x04, 0x0000_0003, 0),
        (pci, 0x10, 0xfebd_0000, 0xffff_a000),
    ]);
    assert_eq!(pci::size_memory(&mut odd, &pci, 0x10), None);
    assert_eq!(odd.config[&at(&pci, 0x04)], 0x0000_0003);
    let mut early = config_space(&[(pci, 0x0c, 0xfebd_0000, 0xffff_f000)]);
    assert_eq!(pci::size_memory(&mut early, &pci, 0x0c), None);
    let mut last = config_space(&[(pci, 0x04, 0, 0), (pci, 0x24, 0xfebd_0004, 0xffff_f004)]);
    assert_eq!(
        pci::size_memory(&mut last, &pci, 0x24),
        Some((0xfebd_0000, 0x1000))
    );
    assert_eq!(last.config[&at(&pci, 0x04)], 0);
}

#[test]
fn message_capability_walks_the_list_and_gives_up() {
    let pci = function(0, 5, 0);
    let walk = |registers: &[(u32, u32)]| {
        let registers: Vec<_> = registers
            .iter()
            .map(|&(offset, value)| (pci, offset, value, 0))
            .collect();
        let mut platform = config_space(&registers);
        pci::message_capability(&mut platform, &pci)
    };
    let found = [
        (0x04, 0x0010_0000),
        (0x34, 0x43),
        (0x40, 0x5009),
        (0x50, 0x0005),
    ];
    assert_eq!(walk(&found), Some(0x50));
    assert_eq!(walk(&[(0x04, 0), (0x34, 0x40), (0x40, 0x0005)]), None);
    assert_eq!(walk(&[(0x04, 0x0010_0000), (0x34, 0x3c)]), None);
    assert_eq!(
        walk(&[(0x04, 0x0010_0000), (0x34, 0x40), (0x40, 0x0009)]),
        None
    );
    assert_eq!(
        walk(&[(0x04, 0x0010_0000), (0x34, 0x40), (0x40, 0x4009)]),
        None
    );
}

#[test]
fn message_interrupts_need_a_memory_table() {
    let pci = function(0, 6, 0);
    let walk = |registers: &[(u32, u32)]| {
        let mut all = Vec::from([(pci, 0x04, 0x0010_0000, 0), (pci, 0x34, 0x40, 0)]);
        all.extend(
            registers
                .iter()
                .map(|&(offset, value)| (pci, offset, value, 0)),
        );
        let mut platform = config_space(&all);
        let result = pci::message_interrupts(&mut platform, &pci);
        (result, platform.config[&at(&pci, 0x04)])
    };
    let narrow = walk(&[(0x40, 0x0011), (0x44, 0x2001), (0x14, 0xfebd_1000)]);
    assert_eq!(narrow, (Some((0x40, 0xfebd_3000)), 0x0000_0002));
    let wide = walk(&[
        (0x40, 0x0011),
        (0x44, 0x2000),
        (0x10, 0xfebd_1004),
        (0x14, 1),
    ]);
    assert_eq!(wide, (Some((0x40, 0x1_febd_3000)), 0x0000_0002));
    for registers in [
        &[(0x40, 0x0011), (0x44, 0x0006)][..],
        &[(0x40, 0x0011), (0x44, 0x0000), (0x10, 0xc001)],
        &[(0x40, 0x0011), (0x44, 0x0000), (0x10, 0)],
        &[(0x40, 0x0009)],
        &[(0x40, 0x4009)],
    ] {
        assert_eq!(walk(registers), (None, 0x0010_0000), "{registers:x?}");
    }
    let mut none = config_space(&[(pci, 0x04, 0, 0)]);
    assert_eq!(pci::message_interrupts(&mut none, &pci), None);
}

#[test]
fn a_narrow_message_capability_puts_the_data_at_eight() {
    let pci = function(0, 7, 0);
    let mut platform = config_space(&[
        (pci, 0x04, 0x0010_0007, 0),
        (pci, 0x50, 0x0070_0005, 0),
        (pci, 0x54, 0, 0),
        (pci, 0x58, 0, 0),
        (pci, 0x5c, 0, 0),
    ]);
    pci::enable_message(&mut platform, &pci, 0x50, 0x1_fee0_0000, 33);
    assert_eq!(
        [0x50, 0x54, 0x58, 0x5c, 0x04].map(|offset| platform.config[&at(&pci, offset)]),
        [0x0001_0005, 0xfee0_0000, 33, 0, 0x0000_0407]
    );
}

#[test]
fn finishing_message_interrupts_unmasks_or_turns_them_off() {
    let pci = function(0, 8, 0);
    for (enabled, expected) in [(true, 0x8000_0011), (false, 0x0000_0011)] {
        let mut platform = config_space(&[(pci, 0x60, 0xc000_0011, 0)]);
        pci::finish_message_interrupts(&mut platform, &pci, 0x60, enabled);
        assert_eq!(platform.config[&at(&pci, 0x60)], expected);
    }
}

#[test]
fn a_capability_that_runs_past_config_space_is_not_used() {
    let pci = function(0, 4, 0);
    let walk = |last: u32, capability: u32| {
        let mut platform = config_space(&[
            (pci, 0x04, 0x0010_0000, 0),
            (pci, 0x34, 0x40, 0),
            (pci, 0x40, 0x0001 | last << 8, 0),
            (pci, last, capability, 0),
            (pci, last + 4, 0, 0),
            (pci, 0x10, 0xfebd_1000, 0),
        ]);
        (
            pci::message_interrupts(&mut platform, &pci),
            pci::message_capability(&mut platform, &pci),
        )
    };
    assert_eq!(walk(0xfc, 0x0011), (None, None));
    assert_eq!(walk(0xf4, 0x0011), (Some((0xf4, 0xfebd_1000)), None));
    assert_eq!(walk(0xf8, 0x0005), (None, None));
    assert_eq!(walk(0xf4, 0x0005), (None, Some(0xf4)));
    assert_eq!(walk(0xf4, 0x0080_0005), (None, None));
    assert_eq!(walk(0xf0, 0x0080_0005), (None, Some(0xf0)));
}

#[test]
fn bus_mastering_stops_on_endpoints_except_the_iommu_usb_and_a_shown_display() {
    let (disk, bridge, iommu, display, idle, usb, probe) = (
        function(0, 1, 0),
        function(0, 2, 0),
        function(0, 3, 0),
        function(0, 4, 0),
        function(0, 5, 0),
        function(0, 6, 0),
        function(0, 7, 0),
    );
    let device = |pci, id: u32, class: u32, header: u32, command: u32| {
        [
            (pci, 0x00, id, 0),
            (pci, 0x08, class << 16, 0),
            (pci, 0x0c, header << 16, 0),
            (pci, 0x04, 0x0010_0000 | command, 0),
        ]
    };
    let virtio = 0x0001_1af4;
    let registers = [
        device(disk, virtio, 0x0108, 0, 0x0006),
        device(bridge, virtio, 0x0604, 1, 0x0006),
        device(iommu, virtio, 0x0806, 0, 0x0006),
        device(display, virtio, 0x0300, 0, 0x0007),
        device(idle, virtio, 0x0200, 0, 0x0001),
        device(usb, virtio, 0x0c03, 0, 0x0006),
        device(probe, 0x11e8_1234, 0x00ff, 0, 0x0006),
    ]
    .concat();
    for (framebuffer, stopped) in [(true, 2), (false, 3)] {
        let mut platform = config_space(&registers);
        assert_eq!(pci::stop_dma(&mut platform, framebuffer), stopped);
        let command = |pci| platform.config[&at(&pci, 0x04)];
        assert_eq!(command(disk), 0x0002);
        assert_eq!(command(bridge), 0x0010_0006);
        assert_eq!(command(iommu), 0x0010_0006);
        assert_eq!(command(display) & 4 != 0, framebuffer);
        assert_eq!(command(idle), 0x0010_0001);
        assert_eq!(command(usb), 0x0010_0006);
        assert_eq!(command(probe), 0x0002);
    }
}

#[test]
fn bus_mastering_stops_past_a_gap_that_drivers_are_not_offered() {
    let (first, gap, third) = (function(0, 3, 0), function(0, 3, 1), function(0, 3, 2));
    let mut platform = config_space(&[
        (first, 0x00, 0x2922_8086, 0),
        (first, 0x08, 0x0106_0000, 0),
        (first, 0x0c, 0x0080_0000, 0),
        (first, 0x04, 0x0006, 0),
        (third, 0x00, 0x2930_8086, 0),
        (third, 0x08, 0x0200_0000, 0),
        (third, 0x0c, 0, 0),
        (third, 0x04, 0x0006, 0),
    ]);
    assert_eq!(pci::stop_dma(&mut platform, false), 2);
    assert_eq!(platform.config[&at(&third, 0x04)], 0x0002);
    assert!(!platform.config.contains_key(&at(&gap, 0x04)));
    let found: Vec<_> = pci::enumerate(&mut platform, false)
        .iter()
        .map(|pci| pci.function)
        .collect();
    assert_eq!(found, [0]);
}

#[test]
fn device_registers_stay_clear_of_memory_and_registers_that_are_not_theirs() {
    use adkos_bootinfo::{MemoryKind, MemoryRegion};
    let region = |start, kind| MemoryRegion {
        start,
        pages: 16,
        kind,
    };
    let memory = [
        region(0x10_0000, MemoryKind::Usable),
        region(0xb000_0000, MemoryKind::Reserved),
        region(0xfe00_0000, MemoryKind::AcpiNonVolatile),
    ];
    let mut claims = pci::Claims::new(&memory, Vec::from([(0xfee0_0000, 0x1000)]));
    for (base, size, claimed) in [
        (0x10_8000, 0x4000, false),
        (0x10_0000 | 1 << 52, 0x4000, false),
        (0xb000_8000, 0x8000, false),
        (0xfe00_f000, 0x1000, false),
        (0xfee0_0800, 0x800, false),
        (0xfee0_0000, 0x10, false),
        (0xfebd_0800, 0x800, false),
        (0xffff_ffff_ffff_f000, 0x2000, false),
        (0xf_ffff_ffff_f000, 0x1000, true),
        (0xfebd_0000, 0x800, true),
        (0xfebd_0000, 0x800, false),
        (0xfebd_1000, 0x1000, true),
    ] {
        assert_eq!(claims.take(base, size), claimed, "{base:#x}+{size:#x}");
    }
}

#[test]
fn functions_without_a_driver_and_the_chipset_keep_their_ranges() {
    let (idle, past_gap, disk) = (function(0, 2, 0), function(0, 2, 2), function(0, 3, 0));
    let mut platform = config_space(&[
        (idle, 0x00, 0xabcd_1234, 0),
        (idle, 0x04, 0x0003, 0),
        (idle, 0x08, 0x0200_0000, 0),
        (idle, 0x0c, 0x0080_0000, 0),
        (idle, 0x10, 0xfebd_0000, 0xffff_f000),
        (idle, 0x14, 0x0000_c001, 0xffff_ffe1),
        (idle, 0x18, 0x0000_000c, 0xffe0_000c),
        (idle, 0x1c, 0x0000_0001, 0xffff_ffff),
        (idle, 0x20, 0, 0),
        (idle, 0x24, 0, 0),
        (past_gap, 0x00, 0xa323_8086, 0),
        (past_gap, 0x04, 0x0001, 0),
        (past_gap, 0x08, 0x0c05_0000, 0),
        (past_gap, 0x0c, 0, 0),
        (past_gap, 0x10, 0, 0),
        (past_gap, 0x14, 0, 0),
        (past_gap, 0x18, 0, 0),
        (past_gap, 0x1c, 0, 0),
        (past_gap, 0x20, 0x0000_efa1, 0xffff_ffe1),
        (past_gap, 0x24, 0, 0),
        (disk, 0x10, 0x0000_1801, 0xffff_ffe1),
        (disk, 0x04, 0, 0),
    ]);
    platform.chipset_ports = Vec::from([(0x1800, 0x80)]);
    let mut functions = [idle, disk];
    functions[1].vendor = 0x1af4;
    functions[1].id = 0x1001;
    let mut claims = pci::Claims::new(&[], Vec::new());
    let ports = crate::reserve(&mut platform, &mut claims);
    assert_eq!(ports, [(0x1800, 0x80), (0xc000, 0x20), (0xefa0, 0x20)]);
    assert!(
        !claims.take(0xfebd_0000, 0x1000),
        "the idle function's registers"
    );
    assert!(!claims.take(0x1_0010_0000, 0x1000), "its 64-bit BAR");
    assert!(claims.take(0x1_0020_0000, 0x1000));
    assert_eq!(
        platform.config[&at(&idle, 0x04)],
        0x0003,
        "decoding restored"
    );
    assert_eq!(
        platform.config[&at(&idle, 0x10)],
        0xfebd_0000,
        "BAR restored"
    );
    let mut taken = ports;
    let claimed = crate::claim(&mut platform, &functions, (0x1001, 4), &mut taken);
    assert!(claimed.is_empty(), "a disk over the chipset's ports");
}

/// A bridge at `pci` leading to `buses` (secondary and subordinate) with
/// `memory` as its memory window and no prefetchable window.
fn bridge(pci: process::Pci, buses: u32, memory: u32) -> [(process::Pci, u32, u32, u32); 5] {
    [
        (pci, 0x00, 0x1234_8086, 0),
        (pci, 0x0c, 0x0081_0000, 0),
        (pci, 0x18, buses, 0),
        (pci, 0x20, memory, 0),
        (pci, 0x24, 0x0000_fff0, 0),
    ]
}

#[test]
fn a_device_behind_bridges_stays_inside_their_windows() {
    use pci::Space::{Io, Memory};
    let (port, card, stray) = (function(0, 0x1c, 0), function(1, 0, 0), function(2, 0, 0));
    let mut platform = config_space(&[
        (port, 0x00, 0x1234_8086, 0),
        (port, 0x0c, 0x0001_0000, 0),
        (port, 0x18, 0x0001_0100, 0),
        (port, 0x1c, 0x0000_d0d0, 0),
        (port, 0x20, 0xfe00_fe00, 0),
        (port, 0x24, 0x0011_0001, 0),
        (port, 0x28, 0x0000_0001, 0),
        (port, 0x2c, 0x0000_0001, 0),
    ]);
    let mut inside = |pci, space| pci::inside_bridges(&mut platform, pci, space);
    assert!(inside(&card, (Memory, 0xfe00_0000, 0x10_0000)));
    assert!(
        inside(&card, (Memory, 0x1_0010_0000, 0x10_0000)),
        "prefetchable"
    );
    assert!(inside(&card, (Io, 0xd000, 0x1000)));
    assert!(
        !inside(&card, (Memory, 0xfe0f_f000, 0x2000)),
        "past the window"
    );
    assert!(
        !inside(&card, (Memory, 0xfed1_0000, 0x1000)),
        "chipset registers"
    );
    assert!(!inside(&card, (Io, 0x1800, 0x80)), "chipset ports");
    assert!(
        !inside(&stray, (Memory, 0xfe00_0000, 0x1000)),
        "no bridge leads to it"
    );
    assert!(
        inside(&port, (Memory, 0xfed1_0000, 0x1000)),
        "bus 0 is the chipset"
    );
}

#[test]
fn a_root_port_past_a_gap_in_its_device_still_leads_to_its_card() {
    use pci::Space::Memory;
    let (first, port, card) = (
        function(0, 0x1c, 0),
        function(0, 0x1c, 4),
        function(2, 0, 0),
    );
    let mut registers = Vec::from(bridge(first, 0x0001_0100, 0xfff0_0000));
    registers.extend(bridge(port, 0x0002_0200, 0xfe00_fe00));
    let mut platform = config_space(&registers);
    assert!(pci::inside_bridges(
        &mut platform,
        &card,
        (Memory, 0xfe00_0000, 0x4000)
    ));
}

#[test]
fn a_bridge_in_a_dock_cannot_take_over_a_bus_behind_another_root_port() {
    use pci::Space::Memory;
    let (dock, hostile, port, switch, disk) = (
        function(0, 0x1c, 0),
        function(1, 0, 0),
        function(0, 0x1d, 0),
        function(2, 0, 0),
        function(3, 0, 0),
    );
    let mut registers = Vec::from(bridge(dock, 0x0001_0100, 0xfd00_fd00));
    registers.extend(bridge(hostile, 0x0003_0301, 0xfff0_0000));
    registers.extend(bridge(port, 0x0003_0200, 0xfe00_fe00));
    registers.extend(bridge(switch, 0x0003_0302, 0xfe00_fe00));
    let mut platform = config_space(&registers);
    assert!(pci::inside_bridges(
        &mut platform,
        &disk,
        (Memory, 0xfe00_0000, 0x4000)
    ));
}

#[test]
fn a_window_at_address_zero_forwards_nothing() {
    use pci::Space::Memory;
    let (port, card) = (function(0, 0x1c, 0), function(1, 0, 0));
    let mut registers = Vec::from(bridge(port, 0x0001_0100, 0xfe00_fe00));
    registers.push((port, 0x24, 0, 0));
    let mut platform = config_space(&registers);
    assert!(
        !pci::inside_bridges(&mut platform, &card, (Memory, 0xa_0000, 0x1000)),
        "an unimplemented prefetchable window reads as 0"
    );
}
