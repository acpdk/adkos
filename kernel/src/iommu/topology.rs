use alloc::vec::Vec;
use core::ops::RangeInclusive;

const ABSENT: u32 = 0xffff;
const STATUS: u8 = 0x04;
const HEADER_TYPE: u8 = 0x0c;
const BUSES: u8 = 0x18;
const CAPABILITY_POINTER: u8 = 0x34;
const CAPABILITIES: u32 = 1 << 20;
const MAX_CAPABILITIES: usize = 48;
const EXPRESS: u32 = 0x10;
const TO_PCI: u32 = 7;
const TO_EXPRESS: u32 = 8;

/// How a bridge forwards the requester ID of the requests it carries upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// A PCI Express port: requests keep their own ID.
    Express,
    /// A PCI Express to PCI bridge: requests take the secondary bus with device and function 0.
    ToPci,
    /// A PCI to PCI Express bridge: requests take the bridge's ID.
    ToExpress,
    /// A conventional PCI bridge: requests take the bridge's ID.
    Conventional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bridge {
    pub source: u16,
    pub secondary: u8,
    pub subordinate: u8,
    pub link: Link,
}

impl Bridge {
    /// Reads a function's configuration space through `config(offset)` and returns it when it is a
    /// PCI-to-PCI bridge whose buses lie below its own, so that walking upstream always ends.
    pub fn read(source: u16, mut config: impl FnMut(u8) -> u32) -> Option<Self> {
        if config(0) & 0xffff == ABSENT || config(HEADER_TYPE) >> 16 & 0x7f != 1 {
            return None;
        }
        let [_, secondary, subordinate, _] = config(BUSES).to_le_bytes();
        if u16::from(secondary) <= source >> 8 || secondary > subordinate {
            return None;
        }
        let mut link = Link::Conventional;
        if config(STATUS) & CAPABILITIES != 0 {
            let mut at = (config(CAPABILITY_POINTER) & 0xfc) as u8;
            for _ in 0..MAX_CAPABILITIES {
                if at < 0x40 {
                    break;
                }
                let header = config(at);
                if header & 0xff == EXPRESS {
                    link = match header >> 20 & 0xf {
                        TO_PCI => Link::ToPci,
                        TO_EXPRESS => Link::ToExpress,
                        _ => Link::Express,
                    };
                    break;
                }
                at = (header >> 8 & 0xfc) as u8;
            }
        }
        Some(Self {
            source,
            secondary,
            subordinate,
            link,
        })
    }

    #[must_use]
    pub fn sources(&self) -> RangeInclusive<u16> {
        u16::from(self.secondary) << 8..=u16::from(self.subordinate) << 8 | 0xff
    }
}

/// Finds the bridge whose secondary bus is `bus`. `Err` means the bridges are inconsistent: two
/// claim the bus, or the one that does sits on a bus that is not above it, so every step of a walk
/// upstream climbs to a lower bus and the walk ends.
fn parent(bus: u16, bridges: &[Bridge]) -> Result<Option<&Bridge>, ()> {
    let mut parents = bridges
        .iter()
        .filter(|bridge| u16::from(bridge.secondary) == bus);
    match (parents.next(), parents.next()) {
        (None, _) => Ok(None),
        (Some(parent), None) if parent.source >> 8 < bus => Ok(Some(parent)),
        _ => Err(()),
    }
}

/// Returns the requester IDs other than `source` that the device's DMA may carry when it reaches
/// the remapping unit, walking the bridges above it the way Linux's `pci_for_each_dma_alias` does.
/// `None` means the bridges are inconsistent.
#[must_use]
pub fn aliases(source: u16, bridges: &[Bridge]) -> Option<Vec<u16>> {
    let mut found = Vec::new();
    let mut bus = source >> 8;
    while let Some(parent) = parent(bus, bridges).ok()? {
        let alias = match parent.link {
            Link::Express => None,
            Link::ToPci => Some(u16::from(parent.secondary) << 8),
            Link::ToExpress | Link::Conventional => Some(parent.source),
        };
        if let Some(alias) = alias.filter(|&alias| alias != source && !found.contains(&alias)) {
            found.push(alias);
        }
        bus = parent.source >> 8;
    }
    Some(found)
}

/// Returns the slot (bus and device, function 0) on a root bus that `source` is reached through:
/// its own slot, or that of the topmost bridge above it. The kernel does not read the PCI Express access
/// control services (ACS), so it assumes that devices behind one slot can send each other DMA
/// that never reaches the IOMMU, as the functions of one device and the ports of one switch can,
/// while devices on different slots of a root bus cannot. `None` means the bridges are
/// inconsistent.
#[must_use]
pub fn group(source: u16, bridges: &[Bridge]) -> Option<u16> {
    let mut top = source;
    while let Some(parent) = parent(top >> 8, bridges).ok()? {
        top = parent.source;
    }
    Some(top & !0x7)
}

/// Whether `source` is the only device of its group among `isolated`, so that its DMA to any of
/// them passes through the IOMMU. Inconsistent bridges count as a shared group.
#[must_use]
pub fn alone(source: u16, isolated: &[u16], bridges: &[Bridge]) -> bool {
    let own = group(source, bridges);
    own.is_some()
        && isolated
            .iter()
            .all(|&other| other == source || group(other, bridges) != own)
}

/// The devices a remapping unit translates, as resolved from its ACPI device scope.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Scope {
    pub devices: Vec<u16>,
    pub ranges: Vec<RangeInclusive<u16>>,
}

impl Scope {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            devices: Vec::new(),
            ranges: Vec::new(),
        }
    }

    pub fn add_bridge(&mut self, bridge: &Bridge) {
        self.devices.push(bridge.source);
        self.ranges.push(bridge.sources());
    }

    #[must_use]
    pub fn covers(&self, source: u16) -> bool {
        self.devices.contains(&source) || self.ranges.iter().any(|range| range.contains(&source))
    }

    /// Whether the scope lists only display controllers, as the unit of an integrated GPU does;
    /// `class` reads a function's class and subclass.
    pub fn graphics_only(&self, mut class: impl FnMut(u16) -> u16) -> bool {
        let display = |&source: &u16| crate::pci::is_display(class(source));
        self.ranges.is_empty() && !self.devices.is_empty() && self.devices.iter().all(display)
    }
}

/// The devices of segment 0 whose explicitly scoped unit could not start, and whether some scope is
/// not fully known. Their DMA still goes through that unit, so the include-all unit must not claim
/// them.
#[derive(Debug, Default)]
pub struct Lost {
    scopes: Vec<Scope>,
    unknown: bool,
}

impl Lost {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            scopes: Vec::new(),
            unknown: false,
        }
    }

    /// Records the scope of a unit that did not start, or `None` when a scope could not be fully
    /// resolved, whether or not its unit started, which leaves only explicitly scoped devices
    /// isolated.
    pub fn add(&mut self, scope: Option<Scope>) {
        match scope {
            Some(scope) => self.scopes.push(scope),
            None => self.unknown = true,
        }
    }
}

/// Picks the unit that translates `source`: the first one whose scope lists it, otherwise the first
/// include-all unit, unless a unit that could not start owns it or some unit's scope is not fully
/// known.
pub fn owner<'a>(
    source: u16,
    units: impl IntoIterator<Item = (&'a Scope, bool)> + Clone,
    lost: &Lost,
) -> Option<usize> {
    if lost.scopes.iter().any(|scope| scope.covers(source)) {
        return None;
    }
    let explicit = units
        .clone()
        .into_iter()
        .position(|(scope, _)| scope.covers(source));
    explicit.or_else(|| {
        (!lost.unknown)
            .then(|| units.into_iter().position(|(_, all)| all))
            .flatten()
    })
}
