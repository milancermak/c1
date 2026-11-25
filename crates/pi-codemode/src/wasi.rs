use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const ERRNO_SUCCESS: i32 = 0;
pub const ERRNO_BADF: i32 = 8;
pub const ERRNO_FAULT: i32 = 21;
pub const ERRNO_NOSYS: i32 = 52;

pub const CLOCK_REALTIME: i32 = 0;
pub const CLOCK_MONOTONIC: i32 = 1;

static NON_DET_SEED_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Deterministic `mulberry32` PRNG matching `vm.js` byte-for-byte.
#[derive(Debug, Clone)]
pub struct Mulberry32 {
    state: u32,
}

impl Mulberry32 {
    pub fn new(seed: u32) -> Self {
        Self { state: seed }
    }

    pub fn from_codemode_seed(seed: u32) -> Self {
        Self::new(seed ^ 0x9e37_79b9)
    }

    pub fn next_u32(&mut self) -> u32 {
        self.state = self.state.wrapping_add(0x6d2b_79f5);
        let mut value = (self.state ^ (self.state >> 15)).wrapping_mul(1 | self.state);
        value = value.wrapping_add((value ^ (value >> 7)).wrapping_mul(61 | value)) ^ value;
        value ^ (value >> 14)
    }

    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(4) {
            let bytes = self.next_u32().to_le_bytes();
            for (dst, src) in chunk.iter_mut().zip(bytes.iter()) {
                *dst = *src;
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct DeterministicClock {
    pub creating: bool,
    pub started_at: f64,
    pub now: f64,
    pub seed: u32,
}

impl DeterministicClock {
    pub fn new(started_at: f64, seed: u32) -> Self {
        Self {
            creating: true,
            started_at,
            now: started_at,
            seed,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WasiState {
    pub clock: Option<DeterministicClock>,
    pub prng: Mulberry32,
    pub timezone_offset_secs: i32,
}

impl WasiState {
    pub fn deterministic(started_at: f64, seed: u32) -> Self {
        Self {
            clock: Some(DeterministicClock::new(started_at, seed)),
            prng: Mulberry32::from_codemode_seed(seed),
            timezone_offset_secs: 0,
        }
    }

    pub fn non_deterministic() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let seq = NON_DET_SEED_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mixed = ((nanos ^ (nanos >> 32)).wrapping_add(seq.wrapping_mul(0x9e37_79b9_7f4a_7c15))) as u32;
        Self {
            clock: None,
            prng: Mulberry32::from_codemode_seed(mixed),
            timezone_offset_secs: 0,
        }
    }

    pub fn clock_time_get(&self, mem: &mut [u8], clock_id: i32, result_ptr: i32) -> i32 {
        let Ok(offset) = usize::try_from(result_ptr as u32) else {
            return ERRNO_FAULT;
        };
        let nanoseconds: u64 = if let Some(clock) = &self.clock {
            if clock.creating {
                if clock_id == CLOCK_REALTIME {
                    (u64::from(clock.seed) + 1).saturating_mul(1_000)
                } else {
                    0
                }
            } else if clock_id == CLOCK_REALTIME {
                let rounded_ms = clock.now.round();
                if rounded_ms <= 0.0 || !rounded_ms.is_finite() {
                    0
                } else {
                    (rounded_ms as u64).saturating_mul(1_000_000)
                }
            } else {
                let delta_ms = (clock.now - clock.started_at).round();
                if delta_ms <= 0.0 || !delta_ms.is_finite() {
                    0
                } else {
                    (delta_ms as u64).saturating_mul(1_000_000)
                }
            }
        } else if clock_id == CLOCK_REALTIME || clock_id == CLOCK_MONOTONIC {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0)
        } else {
            return ERRNO_NOSYS;
        };

        let Some(slot) = mem.get_mut(offset..offset.saturating_add(8)) else {
            return ERRNO_FAULT;
        };
        slot.copy_from_slice(&nanoseconds.to_le_bytes());
        ERRNO_SUCCESS
    }

    pub fn random_get(&mut self, mem: &mut [u8], buf_ptr: i32, buf_len: i32) -> i32 {
        if buf_len < 0 {
            return ERRNO_FAULT;
        }
        let Ok(offset) = usize::try_from(buf_ptr as u32) else {
            return ERRNO_FAULT;
        };
        let Ok(len) = usize::try_from(buf_len as u32) else {
            return ERRNO_FAULT;
        };
        let Some(end) = offset.checked_add(len) else {
            return ERRNO_FAULT;
        };
        let Some(slice) = mem.get_mut(offset..end) else {
            return ERRNO_FAULT;
        };
        self.prng.fill_bytes(slice);
        ERRNO_SUCCESS
    }

    pub fn fd_write(
        mem: &mut [u8],
        _fd: i32,
        iovs_ptr: i32,
        iovs_len: i32,
        nwritten_ptr: i32,
    ) -> i32 {
        if iovs_len < 0 {
            return ERRNO_FAULT;
        }
        let Ok(iovs_offset) = usize::try_from(iovs_ptr as u32) else {
            return ERRNO_FAULT;
        };
        let Ok(count) = usize::try_from(iovs_len as u32) else {
            return ERRNO_FAULT;
        };
        let Ok(nwritten_offset) = usize::try_from(nwritten_ptr as u32) else {
            return ERRNO_FAULT;
        };

        let mut written: u32 = 0;
        for idx in 0..count {
            let Some(len_offset) = idx
                .checked_mul(8)
                .and_then(|o| iovs_offset.checked_add(o))
                .and_then(|o| o.checked_add(4))
            else {
                return ERRNO_FAULT;
            };
            let Some(len_bytes) = mem.get(len_offset..len_offset.saturating_add(4)) else {
                return ERRNO_FAULT;
            };
            let chunk_len = u32::from_le_bytes([
                len_bytes[0],
                len_bytes[1],
                len_bytes[2],
                len_bytes[3],
            ]);
            written = written.wrapping_add(chunk_len);
        }

        let Some(out_slot) = mem.get_mut(nwritten_offset..nwritten_offset.saturating_add(4)) else {
            return ERRNO_FAULT;
        };
        out_slot.copy_from_slice(&written.to_le_bytes());
        ERRNO_SUCCESS
    }

    pub fn fd_fdstat_get(mem: &mut [u8], fd: i32, stat_ptr: i32) -> i32 {
        if fd != 1 && fd != 2 {
            return ERRNO_BADF;
        }
        let Ok(offset) = usize::try_from(stat_ptr as u32) else {
            return ERRNO_FAULT;
        };
        let Some(slot) = mem.get_mut(offset..offset.saturating_add(24)) else {
            return ERRNO_FAULT;
        };
        slot.fill(0);
        slot[0] = 2; // CHARACTER_DEVICE
        ERRNO_SUCCESS
    }

    pub fn fd_close(_fd: i32) -> i32 {
        ERRNO_NOSYS
    }

    pub fn fd_seek(_fd: i32, _offset: i64, _whence: i32, _result_ptr: i32) -> i32 {
        ERRNO_NOSYS
    }
}
