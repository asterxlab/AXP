use super::Sample;
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    time::Duration,
};

#[repr(C)]
#[derive(Default)]
struct Counters {
    size: u32,
    faults: u32,
    peak: usize,
    working_set: usize,
    quotas_and_pagefile: [usize; 6],
}
#[repr(C)]
#[derive(Default)]
struct ThreadEntry {
    size: u32,
    usage: u32,
    id: u32,
    owner: u32,
    base: i32,
    delta: i32,
    flags: u32,
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> RawHandle;
    fn GetProcessHandleCount(process: RawHandle, count: *mut u32) -> i32;
    fn GetProcessTimes(
        process: RawHandle,
        created: *mut u64,
        exit: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
    fn K32GetProcessMemoryInfo(process: RawHandle, counters: *mut Counters, size: u32) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> RawHandle;
    fn Thread32First(snapshot: RawHandle, entry: *mut ThreadEntry) -> i32;
    fn Thread32Next(snapshot: RawHandle, entry: *mut ThreadEntry) -> i32;
}

fn threads() -> io::Result<u64> {
    const SNAP_THREADS: u32 = 4;
    const NO_MORE_FILES: i32 = 18;
    // SAFETY: snapshot ownership transfers exactly once after checking INVALID_HANDLE_VALUE.
    let raw = unsafe { CreateToolhelp32Snapshot(SNAP_THREADS, 0) };
    if raw as isize == -1 {
        return Err(io::Error::last_os_error());
    }
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = ThreadEntry {
        size: size_of::<ThreadEntry>() as u32,
        ..Default::default()
    };
    let mut count = 0;
    // SAFETY: snapshot remains live and each call receives a writable THREADENTRY32.
    unsafe {
        if Thread32First(snapshot.as_raw_handle(), &mut entry) == 0 {
            return Err(io::Error::last_os_error());
        }
        loop {
            if entry.owner == std::process::id() {
                count += 1;
            }
            entry.size = size_of::<ThreadEntry>() as u32;
            if Thread32Next(snapshot.as_raw_handle(), &mut entry) == 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(NO_MORE_FILES) {
                    return Err(err);
                }
                break;
            }
        }
    }
    Ok(count)
}

pub(super) fn sample() -> io::Result<Sample> {
    let mut memory = Counters {
        size: size_of::<Counters>() as u32,
        ..Default::default()
    };
    let (mut created, mut exit, mut kernel, mut user) = (0, 0, 0, 0);
    let mut handles = 0;
    // SAFETY: the current-process pseudo handle is borrowed. FILETIME outputs
    // use separate aligned 8-byte buffers and Counters matches PROCESS_MEMORY_COUNTERS.
    unsafe {
        let process = GetCurrentProcess();
        if GetProcessTimes(process, &mut created, &mut exit, &mut kernel, &mut user) == 0
            || K32GetProcessMemoryInfo(process, &mut memory, memory.size) == 0
            || GetProcessHandleCount(process, &mut handles) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(Sample {
        cpu: Duration::from_nanos((kernel + user) * 100),
        rss: (memory.working_set / 1024) as u64,
        threads: threads()?,
        fds: None,
        handles: Some(handles as usize),
    })
}
