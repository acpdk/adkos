use adkos_bootinfo::{Display, DisplayFormat};
use core::ffi::c_void;
use core::fmt;
use core::ptr;

pub type Handle = *mut c_void;

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status(usize);

impl Status {
    const ERROR: usize = 1 << (usize::BITS - 1);
    pub const SUCCESS: Self = Self(0);
    pub const LOAD_ERROR: Self = Self(Self::ERROR | 1);
    pub const INVALID_PARAMETER: Self = Self(Self::ERROR | 2);
    pub const UNSUPPORTED: Self = Self(Self::ERROR | 3);
    pub const BUFFER_TOO_SMALL: Self = Self(Self::ERROR | 5);
    pub const OUT_OF_RESOURCES: Self = Self(Self::ERROR | 9);
    pub const NOT_FOUND: Self = Self(Self::ERROR | 0xe);
    pub const SECURITY_VIOLATION: Self = Self(Self::ERROR | 0x1a);

    fn result(self) -> Result<(), Self> {
        if self == Self::SUCCESS {
            Ok(())
        } else {
            Err(self)
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "status {:#x}", self.0)
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Guid(u32, u16, u16, [u8; 8]);

const LOADED_IMAGE: Guid = Guid(
    0x5b1b_31a1,
    0x9562,
    0x11d2,
    [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
const SIMPLE_FILE_SYSTEM: Guid = Guid(
    0x964e_5b22,
    0x6459,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
const BLOCK_IO: Guid = Guid(
    0x964e_5b21,
    0x6459,
    0x11d2,
    [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);
const BY_PROTOCOL: u32 = 2;
const GRAPHICS_OUTPUT: Guid = Guid(
    0x9042_a9de,
    0x23dc,
    0x4a38,
    [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
);
const TCG2: Guid = Guid(
    0x607f_766c,
    0x7455,
    0x42be,
    [0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f],
);
const RNG: Guid = Guid(
    0x3152_bca5,
    0xeade,
    0x433d,
    [0x86, 0x2e, 0xc0, 0x1c, 0xdc, 0x29, 0x1f, 0x44],
);

#[repr(C)]
struct Rng {
    get_info: usize,
    get_rng: unsafe extern "efiapi" fn(*mut Self, *const Guid, usize, *mut u8) -> Status,
}

const EVENT_HEADER: u32 = 14;
const LOADER_EVENT: u32 = 0x0d;
const EVENT_NAME: &[u8] = b"adkos signing key";

#[repr(C)]
struct Tcg2 {
    get_capability: usize,
    get_event_log: usize,
    hash_log_extend_event: unsafe extern "efiapi" fn(*mut Self, u64, u64, u64, *mut u8) -> Status,
}

const ACPI_20_TABLE: Guid = Guid(
    0x8868_e871,
    0xe4f1,
    0x11d3,
    [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
);
const ACPI_10_TABLE: Guid = Guid(
    0xeb9d_2d30,
    0x2d88,
    0x11d3,
    [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);

#[repr(C)]
#[derive(Debug)]
struct TableHeader {
    signature: u64,
    revision: u32,
    header_size: u32,
    crc32: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Debug)]
pub struct SystemTable {
    header: TableHeader,
    firmware_vendor: *const u16,
    firmware_revision: u32,
    console_in_handle: Handle,
    console_in: *mut c_void,
    console_out_handle: Handle,
    console_out: *mut TextOutput,
    standard_error_handle: Handle,
    standard_error: *mut TextOutput,
    runtime_services: *const RuntimeServices,
    boot_services: *mut BootServicesTable,
    configuration_table_len: usize,
    configuration_table: *const ConfigurationTable,
}

#[repr(C)]
#[derive(Debug)]
pub struct RuntimeServices {
    header: TableHeader,
    time: [usize; 4],
    set_virtual_address_map: usize,
    convert_pointer: usize,
    get_variable: unsafe extern "efiapi" fn(
        *const u16,
        *const Guid,
        *mut u32,
        *mut usize,
        *mut c_void,
    ) -> Status,
    get_next_variable_name: usize,
    set_variable:
        unsafe extern "efiapi" fn(*const u16, *const Guid, u32, usize, *const c_void) -> Status,
}

const ADKOS_VARIABLES: Guid = Guid(
    0x6164_6b6f,
    0x7376,
    0x4172,
    [0x8a, 0x5d, 0x2f, 0x41, 0x6b, 0x65, 0x79, 0x73],
);
const KEY_VERSION: [u16; 16] = utf16(b"AdkosKeyVersion");
const BASE_FLOOR: [u16; 15] = utf16(b"AdkosBaseFloor");
const NON_VOLATILE_BOOT_ONLY: u32 = 0x1 | 0x2;

const fn utf16<const N: usize>(text: &[u8]) -> [u16; N] {
    let mut units = [0; N];
    let mut at = 0;
    while at < text.len() {
        units[at] = text[at] as u16;
        at += 1;
    }
    units
}

#[repr(C)]
#[derive(Debug)]
struct ConfigurationTable {
    vendor_guid: Guid,
    vendor_table: *const c_void,
}

#[repr(C)]
#[derive(Debug)]
struct TextOutput {
    reset: usize,
    output_string: unsafe extern "efiapi" fn(*mut Self, *const u16) -> Status,
}

#[repr(C)]
#[derive(Debug)]
struct BootServicesTable {
    header: TableHeader,
    raise_tpl: usize,
    restore_tpl: usize,
    allocate_pages: unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> Status,
    free_pages: usize,
    get_memory_map:
        unsafe extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> Status,
    allocate_pool: unsafe extern "efiapi" fn(u32, usize, *mut *mut u8) -> Status,
    free_pool: usize,
    events_and_protocol_installation: [usize; 9],
    handle_protocol: unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> Status,
    reserved: usize,
    protocol_lookup_and_image_services: [usize; 8],
    exit_boot_services: unsafe extern "efiapi" fn(Handle, usize) -> Status,
    miscellaneous_and_driver_support: [usize; 9],
    locate_handle_buffer: unsafe extern "efiapi" fn(
        u32,
        *const Guid,
        *mut c_void,
        *mut usize,
        *mut *mut Handle,
    ) -> Status,
    locate_protocol:
        unsafe extern "efiapi" fn(*const Guid, *mut c_void, *mut *mut c_void) -> Status,
}

#[repr(C)]
#[derive(Debug)]
struct BlockIo {
    revision: u64,
    media: *const Media,
    reset: usize,
    read_blocks: unsafe extern "efiapi" fn(*mut Self, u32, u64, usize, *mut c_void) -> Status,
    write_blocks: unsafe extern "efiapi" fn(*mut Self, u32, u64, usize, *const c_void) -> Status,
    flush_blocks: unsafe extern "efiapi" fn(*mut Self) -> Status,
}

#[repr(C)]
#[derive(Debug)]
struct Media {
    id: u32,
    removable: u8,
    present: u8,
    logical_partition: u8,
    read_only: u8,
    write_caching: u8,
    block_size: u32,
    io_align: u32,
    last_block: u64,
}

#[derive(Debug)]
pub struct BlockDisk {
    io: *mut BlockIo,
    media_id: u32,
    last: u64,
    bounce: &'static mut [u8],
}

impl adkos_gpt::Disk for BlockDisk {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        data.chunks_mut(PAGE_SIZE)
            .zip((block..).step_by(PAGE_SIZE / adkos_gpt::BLOCK))
            .all(|(chunk, at)| {
                let len = chunk.len().next_multiple_of(adkos_gpt::BLOCK);
                // SAFETY: `io` is the firmware's block protocol for this disk, and the bounce
                // buffer is page aligned and holds `len` bytes.
                let status = unsafe {
                    ((*self.io).read_blocks)(
                        self.io,
                        self.media_id,
                        at,
                        len,
                        self.bounce.as_mut_ptr().cast(),
                    )
                };
                status.result().is_ok() && {
                    chunk.copy_from_slice(&self.bounce[..chunk.len()]);
                    true
                }
            })
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        if !data.len().is_multiple_of(adkos_gpt::BLOCK) || data.len() > PAGE_SIZE {
            return false;
        }
        self.bounce[..data.len()].copy_from_slice(data);
        // SAFETY: `io` is the firmware's block protocol for this disk, and the bounce buffer
        // is page aligned and holds `data.len()` bytes.
        unsafe {
            ((*self.io).write_blocks)(
                self.io,
                self.media_id,
                block,
                data.len(),
                self.bounce.as_ptr().cast(),
            )
            .result()
            .is_ok()
                && ((*self.io).flush_blocks)(self.io).result().is_ok()
        }
    }

    fn last_block(&self) -> u64 {
        self.last
    }
}

#[repr(C)]
#[derive(Debug)]
struct GraphicsOutput {
    query_mode: usize,
    set_mode: usize,
    blt: usize,
    mode: *const GraphicsMode,
}

#[repr(C)]
#[derive(Debug)]
struct GraphicsMode {
    max_mode: u32,
    mode: u32,
    info: *const ModeInformation,
    info_size: usize,
    framebuffer_base: u64,
    framebuffer_size: usize,
}

#[repr(C)]
#[derive(Debug)]
struct ModeInformation {
    version: u32,
    width: u32,
    height: u32,
    pixel_format: u32,
    pixel_masks: [u32; 4],
    pixels_per_scan_line: u32,
}

#[repr(C)]
#[derive(Debug)]
struct LoadedImage {
    revision: u32,
    parent_handle: Handle,
    system_table: *mut SystemTable,
    device_handle: Handle,
}

#[repr(C)]
#[derive(Debug)]
struct SimpleFileSystem {
    revision: u64,
    open_volume: unsafe extern "efiapi" fn(*mut Self, *mut *mut File) -> Status,
}

#[repr(C)]
#[derive(Debug)]
struct File {
    revision: u64,
    open: unsafe extern "efiapi" fn(*mut Self, *mut *mut Self, *const u16, u64, u64) -> Status,
    close: unsafe extern "efiapi" fn(*mut Self) -> Status,
    delete: usize,
    read: unsafe extern "efiapi" fn(*mut Self, *mut usize, *mut u8) -> Status,
    write: usize,
    get_position: unsafe extern "efiapi" fn(*mut Self, *mut u64) -> Status,
    set_position: unsafe extern "efiapi" fn(*mut Self, u64) -> Status,
}

const FILE_MODE_READ: u64 = 1;
const END_OF_FILE: u64 = u64::MAX;
const ALLOCATE_ANY_PAGES: u32 = 0;
const LOADER_DATA: u32 = 2;
pub const PAGE_SIZE: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryType {
    LoaderCode,
    LoaderData,
    BootServicesCode,
    BootServicesData,
    RuntimeServicesCode,
    RuntimeServicesData,
    Conventional,
    Unusable,
    AcpiReclaim,
    AcpiNonVolatile,
    Kernel,
    Other,
}

impl MemoryType {
    const KERNEL_CODE: u32 = 0x8000_0000 | u32::from_le_bytes(*b"ADK\0");

    const fn from_raw(raw: u32) -> Self {
        match raw {
            1 => Self::LoaderCode,
            2 => Self::LoaderData,
            3 => Self::BootServicesCode,
            4 => Self::BootServicesData,
            5 => Self::RuntimeServicesCode,
            6 => Self::RuntimeServicesData,
            7 => Self::Conventional,
            8 => Self::Unusable,
            9 => Self::AcpiReclaim,
            10 => Self::AcpiNonVolatile,
            Self::KERNEL_CODE => Self::Kernel,
            _ => Self::Other,
        }
    }

    const fn raw(self) -> u32 {
        match self {
            Self::Kernel => Self::KERNEL_CODE,
            _ => LOADER_DATA,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MemoryDescriptor {
    pub kind: MemoryType,
    pub start: u64,
    pub pages: u64,
}

#[derive(Debug)]
pub struct MemoryMap {
    buffer: &'static mut [u8],
    size: usize,
    descriptor_size: usize,
}

impl MemoryMap {
    pub fn capacity(&self) -> usize {
        self.buffer.len() / self.descriptor_size.max(1)
    }

    pub fn descriptors(&self) -> impl Iterator<Item = MemoryDescriptor> + Clone + '_ {
        self.buffer[..self.size]
            .chunks_exact(self.descriptor_size)
            .filter_map(|raw| {
                let field = |offset: usize| raw.get(offset..offset + 8)?.try_into().ok();
                Some(MemoryDescriptor {
                    kind: MemoryType::from_raw(u32::from_le_bytes(raw.get(..4)?.try_into().ok()?)),
                    start: u64::from_le_bytes(field(8)?),
                    pages: u64::from_le_bytes(field(24)?),
                })
            })
    }
}

#[derive(Debug)]
pub struct Firmware {
    image: Handle,
    system_table: &'static SystemTable,
    boot_services: &'static BootServicesTable,
}

impl Firmware {
    pub unsafe fn new(image: Handle, system_table: *const SystemTable) -> Option<Self> {
        // SAFETY: the firmware passes a valid system table pointer or null.
        let system_table = unsafe { system_table.as_ref()? };
        // SAFETY: the system table holds a valid boot services pointer or null.
        let boot_services = unsafe { system_table.boot_services.as_ref()? };
        Some(Self {
            image,
            system_table,
            boot_services,
        })
    }

    pub fn print(&self, text: &str) {
        let mut buffer = [0u16; 128];
        let mut len = 0;
        for unit in text.encode_utf16().flat_map(|unit| {
            let carriage_return = (unit == u16::from(b'\n')).then_some(u16::from(b'\r'));
            carriage_return.into_iter().chain(Some(unit))
        }) {
            if len == buffer.len() - 1 {
                self.output(&mut buffer, len);
                len = 0;
            }
            buffer[len] = unit;
            len += 1;
        }
        self.output(&mut buffer, len);
    }

    fn output(&self, buffer: &mut [u16], len: usize) {
        buffer[len] = 0;
        let console = self.system_table.console_out;
        if console.is_null() {
            return;
        }
        // SAFETY: the console protocol comes from the system table and the buffer is null terminated UTF-16.
        unsafe { ((*console).output_string)(console, buffer.as_ptr()) };
    }

    /// The firmware's single instance of the protocol `guid`, or `None`.
    fn locate<T>(&self, guid: &Guid) -> Option<*mut T> {
        let mut interface = ptr::null_mut();
        // SAFETY: the GUID is valid, no registration is passed and `interface` is a valid output location.
        let status = unsafe {
            (self.boot_services.locate_protocol)(guid, ptr::null_mut(), &raw mut interface)
        };
        let protocol = interface.cast::<T>();
        (status.result().is_ok() && !protocol.is_null()).then_some(protocol)
    }

    pub fn display(&self) -> Display {
        let Some(graphics) = self.locate::<GraphicsOutput>(&GRAPHICS_OUTPUT) else {
            return Display::default();
        };
        // SAFETY: the firmware returned a graphics output protocol whose mode and mode information stay valid until boot services exit.
        let (mode, info) = unsafe {
            let mode = &*(*graphics).mode;
            (mode, &*mode.info)
        };
        let format = match info.pixel_format {
            0 => DisplayFormat::Rgb,
            1 => DisplayFormat::Bgr,
            _ => return Display::default(),
        };
        Display {
            base: mode.framebuffer_base,
            size: mode.framebuffer_size as u64,
            width: info.width,
            height: info.height,
            stride: info.pixels_per_scan_line,
            format: format as u32,
        }
    }

    fn runtime(&self) -> Option<&RuntimeServices> {
        // SAFETY: the system table holds a valid runtime services pointer or null.
        unsafe { self.system_table.runtime_services.as_ref() }
    }

    pub fn key_version(&self) -> Option<u32> {
        let mut value = [0; 4];
        self.variable(&KEY_VERSION, &mut value)
            .then(|| u32::from_le_bytes(value))
    }

    pub fn set_key_version(&self, version: u32) -> bool {
        self.set_variable(&KEY_VERSION, &version.to_le_bytes())
    }

    pub fn base_floor(&self) -> Option<u64> {
        let mut value = [0; 8];
        self.variable(&BASE_FLOOR, &mut value)
            .then(|| u64::from_le_bytes(value))
    }

    pub fn set_base_floor(&self, floor: u64) -> bool {
        self.set_variable(&BASE_FLOOR, &floor.to_le_bytes())
    }

    fn variable(&self, name: &[u16], value: &mut [u8]) -> bool {
        let Some(runtime) = self.runtime() else {
            return false;
        };
        let mut size = value.len();
        let mut attributes = 0;
        // SAFETY: the name is null terminated UTF-16, the GUID is valid, `attributes` is a valid
        // output location and `value` holds `size` bytes.
        let status = unsafe {
            (runtime.get_variable)(
                name.as_ptr(),
                &ADKOS_VARIABLES,
                &raw mut attributes,
                &raw mut size,
                value.as_mut_ptr().cast(),
            )
        };
        let found = status.result().is_ok();
        if found && attributes == NON_VOLATILE_BOOT_ONLY && size == value.len() {
            return true;
        }
        if found || status == Status::BUFFER_TOO_SMALL {
            // SAFETY: the name is null terminated UTF-16 and the GUID is valid; size 0 deletes.
            let _ = unsafe {
                (runtime.set_variable)(name.as_ptr(), &ADKOS_VARIABLES, 0, 0, ptr::null())
            };
        }
        false
    }

    fn set_variable(&self, name: &[u16], value: &[u8]) -> bool {
        let Some(runtime) = self.runtime() else {
            return false;
        };
        // SAFETY: the name is null terminated UTF-16, the GUID is valid and `value` lives across the call.
        let status = unsafe {
            (runtime.set_variable)(
                name.as_ptr(),
                &ADKOS_VARIABLES,
                NON_VOLATILE_BOOT_ONLY,
                value.len(),
                value.as_ptr().cast(),
            )
        };
        status.result().is_ok()
    }

    /// Random bytes from the firmware's `EFI_RNG_PROTOCOL` and its default
    /// algorithm, or `None` when the firmware has none or it fails.
    pub fn random(&self) -> Option<[u8; 32]> {
        let rng = self.locate::<Rng>(&RNG)?;
        let mut bytes = [0; 32];
        // SAFETY: the firmware returned an RNG protocol that stays valid until boot services exit, and `bytes` holds the length passed.
        let status = unsafe { ((*rng).get_rng)(rng, ptr::null(), bytes.len(), bytes.as_mut_ptr()) };
        status.result().is_ok().then_some(bytes)
    }

    pub fn measure(&self, pcr: u32, data: &[u8]) -> bool {
        let Some(tcg2) = self.locate::<Tcg2>(&TCG2) else {
            return false;
        };
        let mut event = [0; 4 + EVENT_HEADER as usize + EVENT_NAME.len()];
        let size = u32::try_from(event.len()).unwrap_or(0);
        for (at, field) in [(0, size), (4, EVENT_HEADER), (10, pcr), (14, LOADER_EVENT)] {
            event[at..at + 4].copy_from_slice(&field.to_le_bytes());
        }
        event[8..10].copy_from_slice(&1u16.to_le_bytes());
        event[4 + EVENT_HEADER as usize..].copy_from_slice(EVENT_NAME);
        // SAFETY: the firmware returned a TCG2 protocol that stays valid until boot services exit, and the data and event buffers live across the call.
        let status = unsafe {
            ((*tcg2).hash_log_extend_event)(
                tcg2,
                0,
                data.as_ptr() as u64,
                data.len() as u64,
                event.as_mut_ptr(),
            )
        };
        status.result().is_ok()
    }

    pub fn acpi_rsdp(&self) -> u64 {
        let tables = if self.system_table.configuration_table.is_null() {
            &[][..]
        } else {
            // SAFETY: the firmware guarantees `configuration_table_len` entries at a non-null `configuration_table`.
            unsafe {
                core::slice::from_raw_parts(
                    self.system_table.configuration_table,
                    self.system_table.configuration_table_len,
                )
            }
        };
        [ACPI_20_TABLE, ACPI_10_TABLE]
            .iter()
            .find_map(|guid| tables.iter().find(|table| table.vendor_guid == *guid))
            .map_or(0, |table| table.vendor_table as u64)
    }

    pub fn allocate_pages(
        &self,
        kind: MemoryType,
        pages: usize,
    ) -> Result<&'static mut [u8], Status> {
        let mut address = 0;
        // SAFETY: boot services are active and `address` is a valid output location.
        unsafe {
            (self.boot_services.allocate_pages)(
                ALLOCATE_ANY_PAGES,
                kind.raw(),
                pages,
                &raw mut address,
            )
        }
        .result()?;
        let pointer = ptr::with_exposed_provenance_mut::<u8>(
            usize::try_from(address).map_err(|_| Status::LOAD_ERROR)?,
        );
        // SAFETY: the firmware just allocated `pages` pages at `pointer` for the loader only.
        Ok(unsafe { core::slice::from_raw_parts_mut(pointer, pages * PAGE_SIZE) })
    }

    pub fn disks(&self) -> impl Iterator<Item = BlockDisk> + '_ {
        let mut count = 0;
        let mut handles = ptr::null_mut();
        // SAFETY: the GUID is valid and both outputs are valid locations.
        let status = unsafe {
            (self.boot_services.locate_handle_buffer)(
                BY_PROTOCOL,
                &BLOCK_IO,
                ptr::null_mut(),
                &raw mut count,
                &raw mut handles,
            )
        };
        let handles: &[Handle] = if status.result().is_ok() && !handles.is_null() {
            // SAFETY: the firmware returned `count` handles at `handles`, kept until exit.
            unsafe { core::slice::from_raw_parts(handles, count) }
        } else {
            &[]
        };
        handles.iter().filter_map(|&handle| {
            let io: *mut BlockIo = self.protocol(handle, &BLOCK_IO).ok()?;
            // SAFETY: `io` is null or a block protocol returned by the firmware, whose media
            // pointer is null or valid.
            let media = unsafe { io.as_ref()?.media.as_ref()? };
            let whole = media.present != 0
                && media.logical_partition == 0
                && media.block_size as usize == adkos_gpt::BLOCK
                && media.io_align as usize <= PAGE_SIZE;
            let bounce = whole
                .then(|| self.allocate_pages(MemoryType::LoaderData, 1).ok())
                .flatten()?;
            Some(BlockDisk {
                io,
                media_id: media.id,
                last: media.last_block,
                bounce,
            })
        })
    }

    pub fn read_file(&self, path: &str) -> Result<&'static [u8], Status> {
        let mut name = [0u16; 64];
        let mut units = path.encode_utf16();
        for slot in &mut name[..63] {
            *slot = units.next().unwrap_or(0);
        }
        if units.next().is_some() {
            return Err(Status::INVALID_PARAMETER);
        }
        let file = self.open(&name)?;
        let contents = self.read_all(file);
        // SAFETY: `file` was opened by the firmware and is closed once.
        unsafe { ((*file).close)(file) };
        contents
    }

    fn open(&self, name: &[u16]) -> Result<*mut File, Status> {
        let image: *mut LoadedImage = self.protocol(self.image, &LOADED_IMAGE)?;
        // SAFETY: `image` is the loaded image protocol returned by the firmware.
        let device = unsafe { (*image).device_handle };
        let file_system: *mut SimpleFileSystem = self.protocol(device, &SIMPLE_FILE_SYSTEM)?;
        let mut root = ptr::null_mut();
        // SAFETY: `file_system` is a protocol interface returned by the firmware for this device.
        unsafe { ((*file_system).open_volume)(file_system, &raw mut root) }.result()?;
        let mut file = ptr::null_mut();
        let status =
            // SAFETY: `root` is an open directory and `name` is null terminated UTF-16.
            unsafe { ((*root).open)(root, &raw mut file, name.as_ptr(), FILE_MODE_READ, 0) };
        // SAFETY: `root` was opened above and is closed once.
        unsafe { ((*root).close)(root) };
        status.result().map(|()| file)
    }

    fn read_all(&self, file: *mut File) -> Result<&'static [u8], Status> {
        let mut size = 0;
        // SAFETY: `file` is an open file and the outputs are valid locations.
        unsafe {
            ((*file).set_position)(file, END_OF_FILE).result()?;
            ((*file).get_position)(file, &raw mut size).result()?;
            ((*file).set_position)(file, 0).result()?;
        }
        let size = usize::try_from(size).map_err(|_| Status::LOAD_ERROR)?;
        let buffer = self.allocate_pages(MemoryType::LoaderData, size.div_ceil(PAGE_SIZE))?;
        let mut read = size;
        // SAFETY: the buffer has room for `read` bytes, which the firmware never exceeds.
        unsafe { ((*file).read)(file, &raw mut read, buffer.as_mut_ptr()) }.result()?;
        if read == size {
            Ok(&buffer[..size])
        } else {
            Err(Status::LOAD_ERROR)
        }
    }

    fn protocol<T>(&self, handle: Handle, guid: &Guid) -> Result<*mut T, Status> {
        let mut interface = ptr::null_mut();
        // SAFETY: `handle` and `guid` are valid and `interface` is a valid output location.
        unsafe { (self.boot_services.handle_protocol)(handle, guid, &raw mut interface) }
            .result()?;
        Ok(interface.cast())
    }

    pub fn memory_map_buffer(&self) -> Result<MemoryMap, Status> {
        let (mut size, mut key, mut descriptor_size, mut version) = (0, 0, 0, 0);
        // SAFETY: a null buffer with size zero asks the firmware for the required size only.
        let status = unsafe {
            (self.boot_services.get_memory_map)(
                &raw mut size,
                ptr::null_mut(),
                &raw mut key,
                &raw mut descriptor_size,
                &raw mut version,
            )
        };
        if status != Status::BUFFER_TOO_SMALL || descriptor_size == 0 {
            return Err(status);
        }
        let slack = 32 * descriptor_size;
        let pages = (size + slack).div_ceil(PAGE_SIZE);
        let buffer = self.allocate_pages(MemoryType::LoaderData, pages)?;
        Ok(MemoryMap {
            buffer,
            size: 0,
            descriptor_size,
        })
    }

    pub fn read_memory_map(&self, map: &mut MemoryMap) -> Result<usize, Status> {
        let (mut size, mut key, mut version) = (map.buffer.len(), 0, 0);
        // SAFETY: the buffer is writable and `size` holds its length in bytes.
        unsafe {
            (self.boot_services.get_memory_map)(
                &raw mut size,
                map.buffer.as_mut_ptr(),
                &raw mut key,
                &raw mut map.descriptor_size,
                &raw mut version,
            )
        }
        .result()?;
        map.size = size;
        Ok(key)
    }

    pub fn exit_boot_services(self, mut map: MemoryMap) -> Result<MemoryMap, Status> {
        let mut last = Status::INVALID_PARAMETER;
        for _ in 0..3 {
            let key = self.read_memory_map(&mut map)?;
            // SAFETY: `key` comes from the latest memory map read, as the specification requires.
            last = unsafe { (self.boot_services.exit_boot_services)(self.image, key) };
            if last == Status::SUCCESS {
                return Ok(map);
            }
        }
        Err(last)
    }
}

impl Firmware {
    pub fn allocate_array<T: Copy>(
        &self,
        len: usize,
        value: T,
    ) -> Result<&'static mut [T], Status> {
        const { assert!(align_of::<T>() <= PAGE_SIZE) };
        let bytes = len
            .checked_mul(size_of::<T>())
            .ok_or(Status::INVALID_PARAMETER)?;
        let pages = bytes.div_ceil(PAGE_SIZE).max(1);
        let memory = self.allocate_pages(MemoryType::LoaderData, pages)?;
        let base = memory.as_mut_ptr().cast::<T>();
        for index in 0..len {
            // SAFETY: the allocation holds at least `len` values of `T`, aligned to a page.
            unsafe { base.add(index).write(value) };
        }
        // SAFETY: every one of the `len` values was initialized above.
        Ok(unsafe { core::slice::from_raw_parts_mut(base, len) })
    }
}
