use core::fmt::Write;

use adkos_gpt::{BLOCK, Disk, Slot, TABLE_BUFFER, Table};
use adkos_keys::List;

use crate::uefi::{Firmware, MemoryType, PAGE_SIZE};
use crate::{BootError, Console, Image, RELEASE, check};

const MAGIC: &[u8; 16] = b"adkos-slot-1\0\0\0\0";
const SIGNATURE_AT: usize = BLOCK;
const KERNEL_AT: usize = PAGE_SIZE;
const MAX_SLOTS: usize = 4;

pub fn boot(firmware: &Firmware, list: &List<'_>) -> Result<Option<Image>, BootError> {
    let buffer = firmware.allocate_pages(MemoryType::LoaderData, TABLE_BUFFER / PAGE_SIZE)?;
    let mut found = None;
    for mut disk in firmware.disks() {
        let Some(table) = Table::load(&mut disk, &mut buffer[..]) else {
            continue;
        };
        if table.slots().next().is_some() {
            if found.is_some() {
                return Err(BootError::SlotDisks);
            }
            found = Some(disk);
        }
    }
    let Some(mut disk) = found else {
        return Ok(None);
    };
    let mut table = Table::load(&mut disk, buffer).ok_or(BootError::SlotTable)?;
    let mut indices = [0; MAX_SLOTS];
    let mut slots = [Slot::from_attributes(0); MAX_SLOTS];
    let mut count = 0;
    for (index, partition) in table.slots().take(MAX_SLOTS) {
        indices[count] = index;
        slots[count] = Slot::from_attributes(partition.attributes);
        count += 1;
    }
    let slots = &mut slots[..count];
    loop {
        let mut before = [Slot::from_attributes(0); MAX_SLOTS];
        before[..count].copy_from_slice(slots);
        let Some(chosen) = adkos_gpt::start(slots) else {
            return Err(BootError::NoBootableSlot);
        };
        let mut recorded = true;
        for (at, slot) in slots.iter().enumerate() {
            if *slot != before[at] {
                let partition = table.partition(indices[at]).ok_or(BootError::SlotTable)?;
                recorded &= table.set(
                    &mut disk,
                    indices[at],
                    slot.attributes(partition.attributes),
                );
            }
        }
        let slot = slots[chosen];
        if !recorded {
            return Err(BootError::SlotUnrecorded);
        }
        let result = read(
            firmware,
            &mut disk,
            &table,
            indices[chosen],
            slot.successful,
        )
        .and_then(|image| check(firmware, list, &image).map(|()| image));
        match result {
            Ok(image) => {
                let _ = writeln!(
                    Console(firmware),
                    "adkos-boot: slot {} {}",
                    indices[chosen],
                    if slot.successful {
                        "confirmed"
                    } else {
                        "on trial"
                    }
                );
                let _ = writeln!(Console(firmware), "adkos-boot: tries left={}", slot.tries);
                return Ok(Some(image));
            }
            Err(BootError::FloorUnrecorded) => return Err(BootError::FloorUnrecorded),
            Err(error) => {
                let _ = writeln!(
                    Console(firmware),
                    "adkos-boot: slot {} refused: {error}",
                    indices[chosen]
                );
                let refused = Slot {
                    priority: 0,
                    trying: false,
                    ..slots[chosen]
                };
                slots[chosen] = refused;
                if slot.successful {
                    continue;
                }
                let partition = table
                    .partition(indices[chosen])
                    .ok_or(BootError::SlotTable)?;
                if !table.set(
                    &mut disk,
                    indices[chosen],
                    refused.attributes(partition.attributes),
                ) {
                    return Err(BootError::SlotUnrecorded);
                }
            }
        }
    }
}

fn read(
    firmware: &Firmware,
    disk: &mut impl Disk,
    table: &Table<'_>,
    index: usize,
    confirmed: bool,
) -> Result<Image, BootError> {
    let partition = table.partition(index).ok_or(BootError::SlotTable)?;
    let mut first = [0; BLOCK];
    if !disk.read(partition.first, &mut first) || first[..16] != *MAGIC {
        return Err(BootError::SlotImage);
    }
    let length = |at: usize| {
        first[at..at + 8]
            .try_into()
            .ok()
            .map(u64::from_le_bytes)
            .and_then(|value| usize::try_from(value).ok())
    };
    let (kernel, initrd) = (
        length(16).ok_or(BootError::SlotImage)?,
        length(24).ok_or(BootError::SlotImage)?,
    );
    let initrd_at = kernel
        .checked_next_multiple_of(BLOCK)
        .and_then(|kernel| KERNEL_AT.checked_add(kernel))
        .ok_or(BootError::SlotImage)?;
    let total = initrd_at.checked_add(initrd).ok_or(BootError::SlotImage)?;
    let capacity = (partition.last - partition.first + 1).saturating_mul(BLOCK as u64);
    if u64::try_from(total).map_or(true, |total| total > capacity) {
        return Err(BootError::SlotImage);
    }
    let image = firmware.allocate_pages(MemoryType::LoaderData, total.div_ceil(PAGE_SIZE))?;
    if !disk.read(partition.first, &mut image[..total.next_multiple_of(BLOCK)]) {
        return Err(BootError::SlotImage);
    }
    let image: &'static [u8] = image;
    Ok(Image {
        kernel: &image[KERNEL_AT..KERNEL_AT + kernel],
        initrd: &image[initrd_at..total],
        release: image[32..32 + RELEASE]
            .try_into()
            .map_err(|_| BootError::SlotImage)?,
        signature: image[SIGNATURE_AT..SIGNATURE_AT + adkos_sign::SIGNATURE]
            .try_into()
            .map_err(|_| BootError::SlotImage)?,
        confirmed,
        token: if confirmed { 0 } else { partition.token() },
    })
}
