//! x86_64 4-level paging address decomposition, canonical checks, and page table entries.

pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_SHIFT: u32 = 12;
pub const OFFSET_MASK: u64 = PAGE_SIZE - 1;
pub const INDEX_MASK: u64 = 0x1FF;
/// Physical address bits 12..52 in an x86_64 4-level page table entry.
pub const PHYS_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagingError {
    NonCanonical(u64),
    UnalignedFrame(u64),
    PhysAddrOutOfRange(u64),
    InvalidFlags(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageIndices {
    pub pml4: usize,
    pub pdpt: usize,
    pub pd: usize,
    pub pt: usize,
    pub offset: usize,
}

/// Returns `true` iff bits 48..63 match the sign-extension of bit 47.
#[inline]
pub const fn is_canonical(vaddr: u64) -> bool {
    (((vaddr as i64) << 16) >> 16) as u64 == vaddr
}

#[inline]
pub const fn pml4_index(vaddr: u64) -> usize {
    ((vaddr >> 39) & INDEX_MASK) as usize
}

#[inline]
pub const fn pdpt_index(vaddr: u64) -> usize {
    ((vaddr >> 30) & INDEX_MASK) as usize
}

#[inline]
pub const fn pd_index(vaddr: u64) -> usize {
    ((vaddr >> 21) & INDEX_MASK) as usize
}

#[inline]
pub const fn pt_index(vaddr: u64) -> usize {
    ((vaddr >> 12) & INDEX_MASK) as usize
}

#[inline]
pub const fn page_offset(vaddr: u64) -> usize {
    (vaddr & OFFSET_MASK) as usize
}

pub const fn split_vaddr(vaddr: u64) -> Result<PageIndices, PagingError> {
    if !is_canonical(vaddr) {
        return Err(PagingError::NonCanonical(vaddr));
    }
    Ok(PageIndices {
        pml4: pml4_index(vaddr),
        pdpt: pdpt_index(vaddr),
        pd: pd_index(vaddr),
        pt: pt_index(vaddr),
        offset: page_offset(vaddr),
    })
}

/// x86_64 4-level page table entry storing a 4 KiB-aligned physical frame address and flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct PageEntry(u64);

impl PageEntry {
    pub const PRESENT: u64 = 1 << 0;
    pub const WRITABLE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    pub const WRITE_THROUGH: u64 = 1 << 3;
    pub const NO_CACHE: u64 = 1 << 4;
    pub const GLOBAL: u64 = 1 << 8;
    pub const NO_EXECUTE: u64 = 1 << 63;

    pub const KNOWN_FLAGS: u64 = Self::PRESENT
        | Self::WRITABLE
        | Self::USER
        | Self::WRITE_THROUGH
        | Self::NO_CACHE
        | Self::GLOBAL
        | Self::NO_EXECUTE;

    pub const fn new(phys_frame: u64, flags: u64) -> Result<Self, PagingError> {
        if (phys_frame & OFFSET_MASK) != 0 {
            return Err(PagingError::UnalignedFrame(phys_frame));
        }
        if (phys_frame & !PHYS_ADDR_MASK) != 0 {
            return Err(PagingError::PhysAddrOutOfRange(phys_frame));
        }
        if (flags & !Self::KNOWN_FLAGS) != 0 {
            return Err(PagingError::InvalidFlags(flags & !Self::KNOWN_FLAGS));
        }
        Ok(Self(phys_frame | flags))
    }

    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn frame_addr(self) -> u64 {
        self.0 & PHYS_ADDR_MASK
    }

    #[inline]
    pub const fn flags(self) -> u64 {
        self.0 & Self::KNOWN_FLAGS
    }

    #[inline]
    pub const fn has_flag(self, flag: u64) -> bool {
        (self.0 & flag) != 0
    }

    pub fn set_flags(&mut self, flags: u64) -> Result<(), PagingError> {
        if (flags & !Self::KNOWN_FLAGS) != 0 {
            return Err(PagingError::InvalidFlags(flags & !Self::KNOWN_FLAGS));
        }
        self.0 |= flags;
        Ok(())
    }

    pub fn clear_flags(&mut self, flags: u64) -> Result<(), PagingError> {
        if (flags & !Self::KNOWN_FLAGS) != 0 {
            return Err(PagingError::InvalidFlags(flags & !Self::KNOWN_FLAGS));
        }
        self.0 &= !flags;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_address_boundaries() {
        assert!(is_canonical(0x0000_0000_0000_0000));
        assert!(is_canonical(0x0000_7FFF_FFFF_FFFF));
        assert!(!is_canonical(0x0000_8000_0000_0000));
        assert!(!is_canonical(0x0001_0000_0000_0000));
        assert!(!is_canonical(0xFFFF_7FFF_FFFF_FFFF));
        assert!(is_canonical(0xFFFF_8000_0000_0000));
        assert!(is_canonical(0xFFFF_FFFF_FFFF_FFFF));
        assert_eq!(
            split_vaddr(0x0000_8000_0000_0000),
            Err(PagingError::NonCanonical(0x0000_8000_0000_0000))
        );
    }

    #[test]
    fn four_level_index_decomposition() {
        let vaddr: u64 =
            (0x1FF << 39) | (0x123 << 30) | (0x045 << 21) | (0x067 << 12) | 0x89A | 0xFFFF_0000_0000_0000;
        let idx = split_vaddr(vaddr).unwrap();
        assert_eq!(idx.pml4, 0x1FF);
        assert_eq!(idx.pdpt, 0x123);
        assert_eq!(idx.pd, 0x045);
        assert_eq!(idx.pt, 0x067);
        assert_eq!(idx.offset, 0x89A);

        assert_eq!(pml4_index(0xFFFF_8000_0000_0000), 256);
        assert_eq!(pdpt_index(0xFFFF_8000_0000_0000), 0);
        assert_eq!(pd_index(0xFFFF_8000_0000_0000), 0);
        assert_eq!(pt_index(0xFFFF_8000_0000_0000), 0);
        assert_eq!(page_offset(0xFFFF_8000_0000_0000), 0);
    }

    #[test]
    fn page_entry_roundtrip_and_validation() {
        let phys = 0x000F_FFFF_FFFF_F000;
        let flags = PageEntry::PRESENT
            | PageEntry::WRITABLE
            | PageEntry::USER
            | PageEntry::WRITE_THROUGH
            | PageEntry::NO_CACHE
            | PageEntry::GLOBAL
            | PageEntry::NO_EXECUTE;
        let mut entry = PageEntry::new(phys, flags).unwrap();
        assert_eq!(entry.frame_addr(), phys);
        assert_eq!(entry.flags(), flags);
        assert!(entry.has_flag(PageEntry::NO_EXECUTE));
        assert!(entry.has_flag(PageEntry::USER));
        assert!(entry.has_flag(PageEntry::GLOBAL));

        entry.clear_flags(PageEntry::USER | PageEntry::NO_EXECUTE).unwrap();
        assert!(!entry.has_flag(PageEntry::USER));
        assert!(!entry.has_flag(PageEntry::NO_EXECUTE));
        assert_eq!(entry.frame_addr(), phys);

        assert_eq!(
            PageEntry::new(0x1001, PageEntry::PRESENT),
            Err(PagingError::UnalignedFrame(0x1001))
        );
        assert_eq!(
            PageEntry::new(1 << 52, PageEntry::PRESENT),
            Err(PagingError::PhysAddrOutOfRange(1 << 52))
        );
        assert_eq!(
            PageEntry::new(0x2000, 1 << 20),
            Err(PagingError::InvalidFlags(1 << 20))
        );
    }
}
