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
    pub const BUFFER_TOO_SMALL: Self = Self(Self::ERROR | 5);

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
    runtime_services: *mut c_void,
    boot_services: *mut BootServicesTable,
    configuration_table_len: usize,
    configuration_table: *const ConfigurationTable,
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
const ALLOCATE_ADDRESS: u32 = 2;
const LOADER_DATA: u32 = 2;
pub const PAGE_SIZE: usize = 4096;

#[derive(Debug, Clone, Copy)]
pub enum Placement {
    Anywhere,
    At(u64),
}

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

    pub fn descriptors(&self) -> impl Iterator<Item = MemoryDescriptor> + '_ {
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
        // SAFETY: the caller passes the system table the firmware handed to the image entry point.
        let system_table = unsafe { system_table.as_ref()? };
        // SAFETY: boot services stay valid until exit_boot_services consumes this value.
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
        // SAFETY: console_out is the firmware text output protocol and buffer is NUL terminated.
        unsafe { ((*console).output_string)(console, buffer.as_ptr()) };
    }

    pub fn acpi_rsdp(&self) -> u64 {
        let tables = if self.system_table.configuration_table.is_null() {
            &[][..]
        } else {
            // SAFETY: the firmware describes configuration_table_len valid entries at this address.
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
        placement: Placement,
        pages: usize,
    ) -> Result<&'static mut [u8], Status> {
        let (allocation, mut address) = match placement {
            Placement::Anywhere => (ALLOCATE_ANY_PAGES, 0),
            Placement::At(address) => (ALLOCATE_ADDRESS, address),
        };
        // SAFETY: allocate_pages writes the base of the allocated range into address.
        unsafe {
            (self.boot_services.allocate_pages)(allocation, kind.raw(), pages, &raw mut address)
        }
        .result()?;
        let pointer = ptr::with_exposed_provenance_mut::<u8>(
            usize::try_from(address).map_err(|_| Status::LOAD_ERROR)?,
        );
        // SAFETY: the firmware reserved pages * PAGE_SIZE identity-mapped bytes for us alone.
        Ok(unsafe { core::slice::from_raw_parts_mut(pointer, pages * PAGE_SIZE) })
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
        // SAFETY: file was opened above and is not used after this call.
        unsafe { ((*file).close)(file) };
        contents
    }

    fn open(&self, name: &[u16]) -> Result<*mut File, Status> {
        let image: *mut LoadedImage = self.protocol(self.image, &LOADED_IMAGE)?;
        // SAFETY: the loaded image protocol of our own image is valid while boot services run.
        let device = unsafe { (*image).device_handle };
        let file_system: *mut SimpleFileSystem = self.protocol(device, &SIMPLE_FILE_SYSTEM)?;
        let mut root = ptr::null_mut();
        // SAFETY: file_system is the protocol instance returned by handle_protocol.
        unsafe { ((*file_system).open_volume)(file_system, &raw mut root) }.result()?;
        let mut file = ptr::null_mut();
        // SAFETY: root is an open directory and name is a NUL terminated UCS-2 path.
        let status =
            unsafe { ((*root).open)(root, &raw mut file, name.as_ptr(), FILE_MODE_READ, 0) };
        // SAFETY: root was opened above and is not used afterwards.
        unsafe { ((*root).close)(root) };
        status.result().map(|()| file)
    }

    fn read_all(&self, file: *mut File) -> Result<&'static [u8], Status> {
        let mut size = 0;
        // SAFETY: file is an open file protocol instance owned by the caller.
        unsafe {
            ((*file).set_position)(file, END_OF_FILE).result()?;
            ((*file).get_position)(file, &raw mut size).result()?;
            ((*file).set_position)(file, 0).result()?;
        }
        let size = usize::try_from(size).map_err(|_| Status::LOAD_ERROR)?;
        let buffer = self.allocate_pages(
            MemoryType::LoaderData,
            Placement::Anywhere,
            size.div_ceil(PAGE_SIZE),
        )?;
        let mut read = size;
        // SAFETY: buffer holds at least size bytes and read tells the firmware how many to write.
        unsafe { ((*file).read)(file, &raw mut read, buffer.as_mut_ptr()) }.result()?;
        if read == size {
            Ok(&buffer[..size])
        } else {
            Err(Status::LOAD_ERROR)
        }
    }

    fn protocol<T>(&self, handle: Handle, guid: &Guid) -> Result<*mut T, Status> {
        let mut interface = ptr::null_mut();
        // SAFETY: handle_protocol only writes the interface pointer for a valid handle and GUID.
        unsafe { (self.boot_services.handle_protocol)(handle, guid, &raw mut interface) }
            .result()?;
        Ok(interface.cast())
    }

    pub fn memory_map_buffer(&self) -> Result<MemoryMap, Status> {
        let (mut size, mut key, mut descriptor_size, mut version) = (0, 0, 0, 0);
        // SAFETY: a zero sized call only reports the required buffer and descriptor sizes.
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
        let slack = 16 * descriptor_size;
        let pages = (size + slack).div_ceil(PAGE_SIZE);
        let buffer = self.allocate_pages(MemoryType::LoaderData, Placement::Anywhere, pages)?;
        Ok(MemoryMap {
            buffer,
            size: 0,
            descriptor_size,
        })
    }

    pub fn exit_boot_services(self, mut map: MemoryMap) -> Result<MemoryMap, Status> {
        let mut last = Status::INVALID_PARAMETER;
        for _ in 0..3 {
            let (mut size, mut key, mut version) = (map.buffer.len(), 0, 0);
            // SAFETY: the buffer is writable for size bytes and outlives the call.
            let status = unsafe {
                (self.boot_services.get_memory_map)(
                    &raw mut size,
                    map.buffer.as_mut_ptr(),
                    &raw mut key,
                    &raw mut map.descriptor_size,
                    &raw mut version,
                )
            };
            if status != Status::SUCCESS {
                return Err(status);
            }
            map.size = size;
            // SAFETY: key identifies the memory map just read and nothing allocated since.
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
        let memory = self.allocate_pages(MemoryType::LoaderData, Placement::Anywhere, pages)?;
        let base = memory.as_mut_ptr().cast::<T>();
        for index in 0..len {
            // SAFETY: index < len and the page aligned allocation holds len values of T.
            unsafe { base.add(index).write(value) };
        }
        // SAFETY: every element was initialised above and the memory is exclusively ours.
        Ok(unsafe { core::slice::from_raw_parts_mut(base, len) })
    }
}
