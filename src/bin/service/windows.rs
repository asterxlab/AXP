use super::*;
use std::{ffi::c_void, io, ptr, sync::OnceLock};

type Handle = *mut c_void;
type Main = extern "system" fn(u32, *mut *mut u16);
type Handler = extern "system" fn(u32, u32, Handle, Handle) -> u32;
#[repr(C)]
struct Entry {
    name: *mut u16,
    main: Option<Main>,
}
#[repr(C)]
struct Status {
    kind: u32,
    state: u32,
    controls: u32,
    exit: u32,
    specific: u32,
    checkpoint: u32,
    hint: u32,
}
#[link(name = "advapi32")]
unsafe extern "system" {
    fn StartServiceCtrlDispatcherW(table: *const Entry) -> i32;
    fn RegisterServiceCtrlHandlerExW(name: *const u16, handler: Handler, context: Handle)
    -> Handle;
    fn SetServiceStatus(handle: Handle, status: *const Status) -> i32;
}
static ARGS: OnceLock<(String, String, Vec<String>)> = OnceLock::new();
static FAILED: AtomicBool = AtomicBool::new(false);
const START_PENDING: u32 = 2;
const RUNNING: u32 = 4;
const STOP_PENDING: u32 = 3;
const STOPPED: u32 = 1;

fn status(handle: Handle, state: u32, checkpoint: u32, failed: bool) -> io::Result<()> {
    let pending = matches!(state, START_PENDING | STOP_PENDING);
    let value = Status {
        kind: 0x10,
        state,
        controls: if state == RUNNING { 5 } else { 0 },
        exit: if failed { 1066 } else { 0 },
        specific: u32::from(failed),
        checkpoint,
        hint: if pending { 10000 } else { 0 },
    };
    if unsafe { SetServiceStatus(handle, &value) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
extern "system" fn control(code: u32, _: u32, _: Handle, _: Handle) -> u32 {
    match code {
        1 | 5 => {
            STOP.store(true, Ordering::Relaxed);
            0
        }
        4 => 0,
        _ => 120,
    }
}

extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let name: Vec<_> = "AXPLab\0".encode_utf16().collect();
    let handle = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), control, ptr::null_mut()) };
    if handle.is_null() {
        FAILED.store(true, Ordering::Relaxed);
        return;
    }
    let result = std::panic::catch_unwind(|| -> Result<()> {
        status(handle, START_PENDING, 1, false)?;
        let (dir, port, options) = ARGS.get().ok_or("missing service arguments")?;
        let (ready_tx, ready_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            serve(dir, port, options, || {
                ready_tx.send(())?;
                Ok(())
            })
        });
        let mut checkpoint = 0;
        let mut update = Ok(());
        while !worker.is_finished() {
            if ready_rx.try_recv().is_ok() {
                update = status(handle, RUNNING, 0, false);
            }
            if STOP.load(Ordering::Relaxed) && update.is_ok() {
                checkpoint += 1;
                update = status(handle, STOP_PENDING, checkpoint, false);
            }
            if update.is_err() {
                STOP.store(true, Ordering::Relaxed);
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }
        let outcome = worker.join().map_err(|_| "AXP service worker panicked")?;
        update?;
        outcome
    });
    let failed = !matches!(result, Ok(Ok(())));
    FAILED.store(failed, Ordering::Relaxed);
    let _ = status(handle, STOPPED, 0, failed);
}

pub fn run(dir: &str, port: &str, options: &[String]) -> Result<()> {
    ARGS.set((dir.into(), port.into(), options.into()))
        .map_err(|_| "service already initialized")?;
    let mut name: Vec<_> = "AXPLab\0".encode_utf16().collect();
    let table = [
        Entry {
            name: name.as_mut_ptr(),
            main: Some(service_main),
        },
        Entry {
            name: ptr::null_mut(),
            main: None,
        },
    ];
    // Both name and table live until the Windows dispatcher returns.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    if FAILED.load(Ordering::Relaxed) {
        return Err("AXP service failed".into());
    }
    Ok(())
}
