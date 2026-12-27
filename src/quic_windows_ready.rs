//! Bridge the Wintun read event into the QUIC runtime without reading packets off-thread.
use std::{
    ffi::c_void,
    io,
    os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
};
use tokio::sync::Notify;

type Handle = *mut c_void;

const WAIT_TIMEOUT: u32 = 0x102;
const WAIT_FAILED: u32 = u32::MAX;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateEventW(attributes: Handle, manual: i32, initial: i32, name: *const u16) -> Handle;
    fn SetEvent(event: Handle) -> i32;
    fn WaitForMultipleObjects(count: u32, handles: *const Handle, all: i32, timeout: u32) -> u32;
}

fn event(manual_reset: bool) -> io::Result<OwnedHandle> {
    let handle = unsafe {
        CreateEventW(
            std::ptr::null_mut(),
            manual_reset.into(),
            0,
            std::ptr::null(),
        )
    };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // The successful call returned a new handle owned by this process.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

struct State {
    ready: AtomicBool,
    stopping: AtomicBool,
    error: Mutex<Option<io::Error>>,
    wake: Notify,
}

pub(super) struct ReadEvent {
    state: Arc<State>,
    cancel: OwnedHandle,
    arm: Option<mpsc::SyncSender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl ReadEvent {
    pub(super) fn new(device: BorrowedHandle<'_>) -> io::Result<Self> {
        let device = device.try_clone_to_owned()?;
        let cancel = event(true)?;
        let worker_cancel = cancel.try_clone()?;
        let state = Arc::new(State {
            // An existing ring can contain packets even when the event has been consumed.
            ready: AtomicBool::new(true),
            stopping: AtomicBool::new(false),
            error: Mutex::new(None),
            wake: Notify::new(),
        });
        let (arm, requests) = mpsc::sync_channel(1);
        let shared = state.clone();
        let worker = thread::Builder::new()
            .name("axp-wintun-read-wait".into())
            .spawn(move || {
                let handles = [worker_cancel.as_raw_handle(), device.as_raw_handle()];
                while requests.recv().is_ok() {
                    while !shared.stopping.load(Ordering::Acquire) {
                        // Both handles are owned by this thread until the wait has returned.
                        match unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, 250) } {
                            0 => return,
                            1 => {
                                shared.ready.store(true, Ordering::Release);
                                shared.wake.notify_one();
                                break;
                            }
                            WAIT_TIMEOUT => continue,
                            status => {
                                let error = if status == WAIT_FAILED {
                                    io::Error::last_os_error()
                                } else {
                                    io::Error::other(format!(
                                        "unexpected Wintun wait status {status}"
                                    ))
                                };
                                *shared.error.lock().unwrap() = Some(error);
                                shared.wake.notify_one();
                                return;
                            }
                        }
                    }
                }
            })?;
        Ok(Self {
            state,
            cancel,
            arm: Some(arm),
            worker: Some(worker),
        })
    }

    pub(super) async fn readable(&self) -> io::Result<()> {
        loop {
            let notification = self.state.wake.notified();
            if let Some(error) = self.state.error.lock().unwrap().take() {
                return Err(error);
            }
            if self.state.ready.load(Ordering::Acquire) {
                return Ok(());
            }
            notification.await;
        }
    }

    pub(super) fn drained(&self) -> io::Result<()> {
        if self.state.ready.swap(false, Ordering::AcqRel) {
            self.arm
                .as_ref()
                .expect("live Wintun waiter")
                .try_send(())
                .map_err(|_| io::Error::other("cannot arm Wintun read wait"))?;
        }
        Ok(())
    }
}

impl Drop for ReadEvent {
    fn drop(&mut self) {
        self.state.stopping.store(true, Ordering::Release);
        // The bounded wait also observes cancellation if signaling fails.
        unsafe {
            SetEvent(self.cancel.as_raw_handle());
        }
        drop(self.arm.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::windows::io::AsHandle, time::Duration};
    use tokio::time::timeout;

    #[tokio::test]
    async fn read_event_rearms_and_can_stop_while_waiting() -> io::Result<()> {
        let device = event(false)?;
        let reader = ReadEvent::new(device.as_handle())?;
        reader.readable().await?;
        for _ in 0..2 {
            reader.drained()?;
            assert!(
                timeout(Duration::from_millis(20), reader.readable())
                    .await
                    .is_err()
            );
            assert_ne!(unsafe { SetEvent(device.as_raw_handle()) }, 0);
            timeout(Duration::from_secs(2), reader.readable()).await??;
            reader.readable().await?;
        }
        reader.drained()?;
        assert!(
            timeout(Duration::from_millis(20), reader.readable())
                .await
                .is_err()
        );
        drop(reader);
        Ok(())
    }
}
