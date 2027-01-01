//! Fixed-capacity, zero-allocation bitmap allocator for 4 KiB physical frames.

pub const FRAME_SIZE: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    OutOfMemory,
    Unaligned(u64),
    OutOfRange(u64),
    DoubleFree(u64),
    Reserved(u64),
}

pub struct BitmapFrameAllocator<const WORDS: usize> {
    used: [u64; WORDS],
    reserved: [u64; WORDS],
    free_frames: usize,
}

impl<const WORDS: usize> Default for BitmapFrameAllocator<WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WORDS: usize> BitmapFrameAllocator<WORDS> {
    pub const fn new() -> Self {
        Self {
            used: [0; WORDS],
            reserved: [0; WORDS],
            free_frames: WORDS * 64,
        }
    }

    #[inline]
    pub const fn capacity(&self) -> usize {
        WORDS * 64
    }

    #[inline]
    pub const fn free_count(&self) -> usize {
        self.free_frames
    }

    pub fn alloc(&mut self) -> Result<u64, FrameError> {
        for (word_idx, word) in self.used.iter_mut().enumerate() {
            if *word != u64::MAX {
                let bit = (!*word).trailing_zeros() as usize;
                *word |= 1u64 << bit;
                self.free_frames -= 1;
                let frame_idx = word_idx * 64 + bit;
                return Ok(frame_idx as u64 * FRAME_SIZE);
            }
        }
        Err(FrameError::OutOfMemory)
    }

    pub fn free(&mut self, addr: u64) -> Result<(), FrameError> {
        let frame_idx = self.validate_frame_addr(addr)?;
        let word_idx = frame_idx / 64;
        let mask = 1u64 << (frame_idx % 64);

        if (self.reserved[word_idx] & mask) != 0 {
            return Err(FrameError::Reserved(addr));
        }
        if (self.used[word_idx] & mask) == 0 {
            return Err(FrameError::DoubleFree(addr));
        }

        self.used[word_idx] &= !mask;
        self.free_frames += 1;
        Ok(())
    }

    /// Marks every frame overlapping `[start_addr, start_addr + byte_len)` as reserved.
    /// Returns the number of previously free frames consumed by this reservation.
    pub fn reserve_range(&mut self, start_addr: u64, byte_len: u64) -> Result<usize, FrameError> {
        if byte_len == 0 {
            return Ok(0);
        }
        let end_addr = start_addr
            .checked_add(byte_len)
            .ok_or(FrameError::OutOfRange(start_addr))?;
        let first_frame = start_addr / FRAME_SIZE;
        let last_frame_excl = end_addr.div_ceil(FRAME_SIZE);
        if last_frame_excl > self.capacity() as u64 {
            return Err(FrameError::OutOfRange(end_addr));
        }

        let mut newly_reserved = 0;
        for frame_idx in first_frame as usize..last_frame_excl as usize {
            let word_idx = frame_idx / 64;
            let mask = 1u64 << (frame_idx % 64);
            self.reserved[word_idx] |= mask;
            if (self.used[word_idx] & mask) == 0 {
                self.used[word_idx] |= mask;
                self.free_frames -= 1;
                newly_reserved += 1;
            }
        }
        Ok(newly_reserved)
    }

    fn validate_frame_addr(&self, addr: u64) -> Result<usize, FrameError> {
        if (addr & (FRAME_SIZE - 1)) != 0 {
            return Err(FrameError::Unaligned(addr));
        }
        let frame_idx = addr / FRAME_SIZE;
        if frame_idx >= self.capacity() as u64 {
            return Err(FrameError::OutOfRange(addr));
        }
        Ok(frame_idx as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_exhaustion_and_reuse() {
        let mut alloc = BitmapFrameAllocator::<1>::new();
        assert_eq!(alloc.capacity(), 64);
        assert_eq!(alloc.free_count(), 64);

        for i in 0..64 {
            assert_eq!(alloc.alloc().unwrap(), i * FRAME_SIZE);
        }
        assert_eq!(alloc.free_count(), 0);
        assert_eq!(alloc.alloc(), Err(FrameError::OutOfMemory));

        alloc.free(3 * FRAME_SIZE).unwrap();
        assert_eq!(alloc.free_count(), 1);
        assert_eq!(alloc.alloc().unwrap(), 3 * FRAME_SIZE);
    }

    #[test]
    fn double_free_unaligned_and_out_of_range() {
        let mut alloc = BitmapFrameAllocator::<1>::new();
        let frame = alloc.alloc().unwrap();
        alloc.free(frame).unwrap();
        assert_eq!(alloc.free(frame), Err(FrameError::DoubleFree(frame)));
        assert_eq!(alloc.free(123), Err(FrameError::Unaligned(123)));
        assert_eq!(
            alloc.free(64 * FRAME_SIZE),
            Err(FrameError::OutOfRange(64 * FRAME_SIZE))
        );
    }

    #[test]
    fn reserved_frames_are_skipped_and_protected() {
        let mut alloc = BitmapFrameAllocator::<1>::new();
        // Overlaps frames 0, 1, 2 (0x0000..0x2001).
        let marked = alloc.reserve_range(0, FRAME_SIZE * 2 + 1).unwrap();
        assert_eq!(marked, 3);
        assert_eq!(alloc.free_count(), 61);

        let first = alloc.alloc().unwrap();
        assert_eq!(first, 3 * FRAME_SIZE);
        assert_eq!(alloc.free(FRAME_SIZE), Err(FrameError::Reserved(FRAME_SIZE)));
        assert_eq!(
            alloc.reserve_range(63 * FRAME_SIZE, FRAME_SIZE * 2),
            Err(FrameError::OutOfRange(65 * FRAME_SIZE))
        );
    }
}
