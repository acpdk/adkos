use std::fs;
use std::path::Path;

use adkos_gpt::{BLOCK, Disk, Layout, SLOT, Slot, TABLE_BUFFER, Table};

use crate::Result;
use crate::build::{INITRD_PATH, KERNEL_PATH, RELEASE_PATH, SIGNATURE_PATH};

const MAGIC: &[u8; 16] = b"adkos-slot-1\0\0\0\0";
const KERNEL_AT: usize = 4096;
const ENTRIES: usize = 128;
const ALIGN: u64 = 2048;

pub fn image(esp: &Path) -> Result<Vec<u8>> {
    let kernel = fs::read(esp.join(KERNEL_PATH))?;
    let initrd = fs::read(esp.join(INITRD_PATH)).unwrap_or_default();
    let mut image = vec![0; KERNEL_AT];
    image[..16].copy_from_slice(MAGIC);
    image[16..24].copy_from_slice(&u64::try_from(kernel.len())?.to_le_bytes());
    image[24..32].copy_from_slice(&u64::try_from(initrd.len())?.to_le_bytes());
    image[32..48].copy_from_slice(&fs::read(esp.join(RELEASE_PATH))?);
    let signature = fs::read(esp.join(SIGNATURE_PATH))?;
    image[BLOCK..BLOCK + signature.len()].copy_from_slice(&signature);
    image.extend_from_slice(&kernel);
    image.resize(image.len().next_multiple_of(BLOCK), 0);
    image.extend_from_slice(&initrd);
    image.resize(image.len().next_multiple_of(BLOCK), 0);
    Ok(image)
}

pub struct File(Vec<[u8; BLOCK]>);

impl Disk for File {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        let Ok(start) = usize::try_from(block) else {
            return false;
        };
        let Some(blocks) = self.0.get(start..start + data.len().div_ceil(BLOCK)) else {
            return false;
        };
        for (chunk, stored) in data.chunks_mut(BLOCK).zip(blocks) {
            chunk.copy_from_slice(&stored[..chunk.len()]);
        }
        true
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        let Ok(start) = usize::try_from(block) else {
            return false;
        };
        let Some(blocks) = self.0.get_mut(start..start + data.len().div_ceil(BLOCK)) else {
            return false;
        };
        for (chunk, stored) in data.chunks(BLOCK).zip(blocks) {
            stored[..chunk.len()].copy_from_slice(chunk);
        }
        true
    }

    fn last_block(&self) -> u64 {
        self.0.len() as u64 - 1
    }
}

pub fn write_disk(path: &Path, slots: &[(&[u8], Slot)]) -> Result {
    let size = slots
        .iter()
        .map(|(image, _)| image.len())
        .max()
        .unwrap_or(0)
        .div_ceil(BLOCK) as u64;
    let span = (size + ALIGN).next_multiple_of(ALIGN);
    let blocks = ALIGN + span * slots.len() as u64 + 64;
    let mut disk = File(vec![[0; BLOCK]; usize::try_from(blocks)?]);
    let mut entries = vec![0; ENTRIES * 128];
    for (index, (image, slot)) in slots.iter().enumerate() {
        let first = ALIGN + span * index as u64;
        let mut unique = [0; 16];
        unique[0] = u8::try_from(index)? + 1;
        unique[1..6].copy_from_slice(b"adkos");
        adkos_gpt::entry(
            &mut entries,
            index,
            SLOT,
            unique,
            (first, first + span - 1),
            slot.attributes(0),
        )
        .ok_or("too many slots")?;
        if !disk.write(first, image) {
            return Err("slot image does not fit".into());
        }
    }
    let last = blocks - 1;
    let tables = entries.len().div_ceil(BLOCK) as u64;
    for (current, alternate, at) in [(1, last, 2), (last, 1, last - tables)] {
        let layout = Layout {
            current,
            alternate,
            first_usable: 2 + tables,
            last_usable: last - tables - 1,
            entries: at,
            disk: *b"adkos-slot-disk\0",
        };
        let mut header = [0; BLOCK];
        adkos_gpt::seal(&layout, &mut header, &entries).ok_or("cannot seal the table")?;
        if !(disk.write(current, &header) && disk.write(at, &entries)) {
            return Err("table does not fit".into());
        }
    }
    let mbr = &mut disk.0[0];
    mbr[446 + 4] = 0xee;
    mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    mbr[446 + 12..446 + 16]
        .copy_from_slice(&u32::try_from(last.min(u64::from(u32::MAX)))?.to_le_bytes());
    mbr[510..].copy_from_slice(&[0x55, 0xaa]);
    fs::write(path, disk.0.concat())?;
    Ok(())
}

pub fn states(path: &Path) -> Result<Vec<Slot>> {
    let bytes = fs::read(path)?;
    let mut disk = File(
        bytes
            .chunks_exact(BLOCK)
            .map(|chunk| chunk.try_into().unwrap_or([0; BLOCK]))
            .collect(),
    );
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut disk, &mut buffer).ok_or("invalid slot table")?;
    Ok(table
        .slots()
        .map(|(_, partition)| Slot::from_attributes(partition.attributes))
        .collect())
}

pub fn set(path: &Path, index: usize, slot: Slot) -> Result {
    let bytes = fs::read(path)?;
    let mut disk = File(
        bytes
            .chunks_exact(BLOCK)
            .map(|chunk| chunk.try_into().unwrap_or([0; BLOCK]))
            .collect(),
    );
    let mut buffer = vec![0; TABLE_BUFFER];
    let mut table = Table::load(&mut disk, &mut buffer).ok_or("invalid slot table")?;
    let partition = table.partition(index).ok_or("no such slot")?;
    if !table.set(&mut disk, index, slot.attributes(partition.attributes)) {
        return Err("cannot write the slot table".into());
    }
    fs::write(path, disk.0.concat())?;
    Ok(())
}
