//! Poison-tolerant lock acquisition.
//!
//! The kernel's shared state (registry, session queues, cipher slots)
//! is guarded by `std::sync::Mutex`/`RwLock`. With plain
//! `.lock().expect(...)`, a single panic while a lock is held poisons
//! it and every later acquisition panics too — one fault cascades
//! into a full process outage. The guarded values here are plain
//! data structures whose invariants are re-checked at use sites
//! (authorization gates, generation checks, bounded queues), so
//! recovering the guard from a poisoned lock and continuing is
//! strictly safer than cascading panics. Callers must not rely on
//! the lock to prove a multi-step invariant spanning the panic
//! point; none of the current call sites do.

use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Extension trait: lock a mutex, recovering from poisoning.
pub trait MutexExt<T> {
    fn lock_recover(&self) -> MutexGuard<'_, T>;
}

impl<T> MutexExt<T> for Mutex<T> {
    fn lock_recover(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Extension trait: read/write lock, recovering from poisoning.
pub trait RwLockExt<T> {
    fn read_recover(&self) -> RwLockReadGuard<'_, T>;
    fn write_recover(&self) -> RwLockWriteGuard<'_, T>;
}

impl<T> RwLockExt<T> for RwLock<T> {
    fn read_recover(&self) -> RwLockReadGuard<'_, T> {
        self.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
    fn write_recover(&self) -> RwLockWriteGuard<'_, T> {
        self.write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn poisoned_mutex_recovers_instead_of_cascading() {
        let lock = Arc::new(Mutex::new(41u32));
        let clone = Arc::clone(&lock);
        let _ = std::thread::spawn(move || {
            let mut guard = clone.lock().unwrap();
            *guard += 1;
            panic!("simulated fault while holding the lock");
        })
        .join();
        assert!(lock.lock().is_err(), "lock is poisoned after the panic");
        assert_eq!(*lock.lock_recover(), 42);
        *lock.lock_recover() += 1;
        assert_eq!(*lock.lock_recover(), 43);
    }

    #[test]
    fn poisoned_rwlock_recovers() {
        let lock = Arc::new(RwLock::new(String::from("ok")));
        let clone = Arc::clone(&lock);
        let _ = std::thread::spawn(move || {
            let mut guard = clone.write().unwrap();
            guard.push('!');
            panic!("simulated fault while holding the write lock");
        })
        .join();
        assert_eq!(&*lock.read_recover(), "ok!");
        lock.write_recover().push('?');
        assert_eq!(&*lock.read_recover(), "ok!?");
    }
}
