//! Best-effort, in-process memory hardening for short-lived key material.
//!
//! A user-space process cannot defend itself against a privileged attacker who
//! can read kernel memory, inspect the process as root/Administrator, use DMA,
//! or perform a cold-boot attack. What this module *can* do is reduce the
//! lifetime and accidental spill of secrets:
//!
//! * allocate key slots in their own pages (mmap / VirtualAlloc),
//! * ask the operating system to pin those pages in RAM (mlock / VirtualLock),
//! * wipe them with volatile writes before releasing them,
//! * disable core dumps where the platform allows an unprivileged process to do so.
//!
//! `LockedBytes` is intentionally neither `Clone` nor `Debug`.

use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use rand_core::{OsRng, RngCore};
use zeroize::Zeroize;

use crate::error::Error;

static LOCKED_BYTES: AtomicUsize = AtomicUsize::new(0);
static HARDENED: OnceLock<bool> = OnceLock::new();

/// A fixed-size byte buffer backed by dedicated, page-pinned memory (when the
/// operating system permits it). Contents are wiped before the memory is freed.
pub struct LockedBytes {
    ptr: NonNull<u8>,
    len: usize,
    locked: bool,
}

// The allocation is uniquely owned by this value; moving it between threads is safe.
unsafe impl Send for LockedBytes {}

impl LockedBytes {
    /// Allocates a zero-filled, page-aligned secret buffer.
    pub fn zeroed(len: usize) -> Result<Self, Error> {
        if len == 0 {
            return Err(Error::Memory("sıfır uzunlukta gizli tampon".into()));
        }

        #[cfg(windows)]
        let (ptr, locked) = allocate_windows(len)?;

        #[cfg(unix)]
        let (ptr, locked) = allocate_unix(len)?;

        if locked {
            LOCKED_BYTES.fetch_add(len, Ordering::Relaxed);
        }

        Ok(Self { ptr, len, locked })
    }

    /// Allocates a pinned buffer and copies `data` into it.
    pub fn from_slice(data: &[u8]) -> Result<Self, Error> {
        let mut buffer = Self::zeroed(data.len())?;
        buffer.as_mut_slice().copy_from_slice(data);
        Ok(buffer)
    }

    /// Allocates a pinned buffer filled with operating-system randomness.
    pub fn random(len: usize) -> Result<Self, Error> {
        let mut buffer = Self::zeroed(len)?;
        OsRng
            .try_fill_bytes(buffer.as_mut_slice())
            .map_err(|_| Error::Crypto("işletim sistemi rastgelelik kaynağı okunamadı".into()))?;
        Ok(buffer)
    }

    /// Number of bytes in this secret buffer.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether this buffer is empty. A `LockedBytes` is never empty by construction.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the operating system actually agreed to pin the page(s).
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// Read-only view of the secret. Do not log or copy the returned slice.
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `ptr` points to at least `len` initialised bytes owned by `self`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    /// Mutable view of the secret.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `ptr` points to at least `len` initialised bytes owned by `self`
        // and `&mut self` guarantees exclusive access.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for LockedBytes {
    fn drop(&mut self) {
        // SAFETY: the allocation is still alive and uniquely owned here.
        unsafe {
            std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len).zeroize();
        }

        if self.locked {
            LOCKED_BYTES.fetch_sub(self.len, Ordering::Relaxed);
        }

        #[cfg(windows)]
        unsafe {
            if self.locked {
                let _ = windows_sys::Win32::System::Memory::VirtualUnlock(
                    self.ptr.as_ptr() as *const std::ffi::c_void,
                    self.len,
                );
            }
            let _ = windows_sys::Win32::System::Memory::VirtualFree(
                self.ptr.as_ptr() as *mut std::ffi::c_void,
                0,
                windows_sys::Win32::System::Memory::MEM_RELEASE,
            );
        }

        #[cfg(unix)]
        unsafe {
            if self.locked {
                let _ = libc::munlock(self.ptr.as_ptr() as *const libc::c_void, self.len);
            }
            let _ = libc::munmap(self.ptr.as_ptr() as *mut libc::c_void, self.len);
        }
    }
}

#[cfg(windows)]
fn allocate_windows(len: usize) -> Result<(NonNull<u8>, bool), Error> {
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualLock, MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE,
    };

    // SAFETY: a null preferred address asks the OS to choose a page-aligned region.
    let raw = unsafe {
        VirtualAlloc(
            std::ptr::null_mut(),
            len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    let ptr = NonNull::new(raw.cast::<u8>())
        .ok_or_else(|| Error::Memory("VirtualAlloc başarısız".into()))?;

    // Locking can fail when the process working-set quota is exhausted. The
    // allocation is still private, zeroed on free and reported as not pinned.
    let locked = unsafe { VirtualLock(ptr.as_ptr().cast(), len) } != 0;
    Ok((ptr, locked))
}

#[cfg(unix)]
fn allocate_unix(len: usize) -> Result<(NonNull<u8>, bool), Error> {
    // SAFETY: anonymous private mapping with no file descriptor.
    let raw = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if raw == libc::MAP_FAILED {
        return Err(Error::Memory("mmap başarısız".into()));
    }
    let ptr = NonNull::new(raw.cast::<u8>())
        .ok_or_else(|| Error::Memory("mmap geçersiz adres döndürdü".into()))?;

    // mlock(2) may fail under RLIMIT_MEMLOCK or inside restricted containers.
    let locked = unsafe { libc::mlock(ptr.as_ptr().cast(), len) } == 0;
    Ok((ptr, locked))
}

/// Number of bytes currently pinned in secret buffers (for diagnostics/tests).
pub fn locked_bytes() -> usize {
    LOCKED_BYTES.load(Ordering::Relaxed)
}

/// Applies process-wide, best-effort hardening. Safe to call more than once.
///
/// Returns `true` if the process is configured to suppress core dumps
/// (Unix) or fatal-error dialogs (Windows).
pub fn harden_process() -> bool {
    *HARDENED.get_or_init(|| {
        #[cfg(unix)]
        {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `limit` is a valid rlimit value for the lifetime of the call.
            let core_ok = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } == 0;

            #[cfg(target_os = "linux")]
            {
                // Stop unprivileged debuggers and core-dump helpers from attaching
                // to /proc/<pid> of this process. Root can still override this.
                // SAFETY: PR_SET_DUMPABLE takes an integer argument by value.
                let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
            }

            core_ok
        }

        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Diagnostics::Debug::{
                SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
            };
            // SAFETY: SetErrorMode is process-wide and takes a bitmask by value.
            unsafe {
                SetErrorMode(
                    SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX,
                );
            }
            true
        }

        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    })
}

/// Probes whether pinned allocations work on this machine right now.
pub fn page_lock_available() -> bool {
    LockedBytes::zeroed(32)
        .map(|b| b.is_locked())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_buffer_roundtrips_and_is_zero_initialised() {
        let mut secret = LockedBytes::zeroed(64).unwrap();
        assert!(secret.as_slice().iter().all(|&b| b == 0));
        secret.as_mut_slice().copy_from_slice(&[7u8; 64]);
        assert_eq!(secret.as_slice(), &[7u8; 64]);
        assert_eq!(secret.len(), 64);
        assert!(!secret.is_empty());
        drop(secret);
    }

    #[test]
    fn random_buffers_differ() {
        let a = LockedBytes::random(32).unwrap();
        let b = LockedBytes::random(32).unwrap();
        assert_ne!(a.as_slice(), b.as_slice());
    }

    #[test]
    fn zero_length_is_rejected() {
        assert!(LockedBytes::zeroed(0).is_err());
    }

    #[test]
    fn hardening_is_idempotent() {
        let first = harden_process();
        let second = harden_process();
        assert_eq!(first, second);
    }
}
