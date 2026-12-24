//! Windows Filtering Platform outbound IP guard. Non-dynamic filters
//! survive process exit but are not persisted across BFE restarts.
use axp_lab::Result;
use std::{
    ffi::c_void,
    io,
    net::Ipv6Addr,
    ptr::{null, null_mut},
};
type Handle = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid(u32, u16, u16, [u8; 8]);
const fn guid(n: u128) -> Guid {
    Guid(
        (n >> 96) as u32,
        (n >> 80) as u16,
        (n >> 64) as u16,
        (n as u64).to_be_bytes(),
    )
}
const OUTBOUND: Guid = guid(0x1e5c9fae_8a84_4135_a331_950b54229ecd);
const UNIVERSAL: Guid = guid(0xeebecc03_ced4_4380_819a_2734397b2b74);
const REMOTE: Guid = guid(0xb235ae9a_1d64_49b8_a44c_5ff3d9095045);
const INTERFACE: Guid = guid(0x4cd62a49_59c3_4969_b7f3_bda5d32890a4);
#[repr(C)]
struct Value {
    kind: u32,
    data: *const c_void,
}
#[repr(C)]
struct Condition {
    key: Guid,
    op: u32,
    value: Value,
}
// FWPM_FILTER0 layout. Only pointer-valued conditions and FWP_EMPTY weights.
#[repr(C)]
struct Filter {
    key: Guid,
    name: *const u16,
    description: *const u16,
    flags: u32,
    provider: *const Guid,
    blob_len: u32,
    blob: *const u8,
    layer: Guid,
    sublayer: Guid,
    weight: Value,
    count: u32,
    conditions: *const Condition,
    action: u32,
    action_key: Guid,
    context: [u64; 2],
    reserved: *const Guid,
    id: u64,
    effective: Value,
}
#[link(name = "fwpuclnt")]
unsafe extern "system" {
    fn FwpmEngineOpen0(
        server: *const u16,
        auth: u32,
        identity: Handle,
        session: Handle,
        out: *mut Handle,
    ) -> u32;
    fn FwpmEngineClose0(engine: Handle) -> u32;
    fn FwpmTransactionBegin0(engine: Handle, flags: u32) -> u32;
    fn FwpmTransactionCommit0(engine: Handle) -> u32;
    fn FwpmFilterDeleteByKey0(engine: Handle, key: *const Guid) -> u32;
    fn FwpmFilterAdd0(engine: Handle, filter: *const Filter, security: Handle, id: *mut u64)
    -> u32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateMutexW(attributes: Handle, owner: i32, name: *const u16) -> Handle;
    fn GetLastError() -> u32;
    fn CloseHandle(handle: Handle) -> i32;
}
struct Engine(Handle);
impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}
fn check(status: u32) -> Result<()> {
    if status != 0 {
        return Err(format!("Windows Filtering Platform error 0x{status:08x}").into());
    }
    Ok(())
}
pub(super) struct Guard {
    lock: Handle,
    network: [u32; 2],
    key: Guid,
}
impl Drop for Guard {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.lock);
        }
    }
}
impl Guard {
    pub(super) fn acquire(cidr: &str) -> Result<Self> {
        let (address, mask) = axp_core::ip::network(cidr)?;
        let prefix = mask.count_ones();
        if !(24..=31).contains(&prefix) {
            return Err("expected guard prefix /24 through /31".into());
        }
        let base = address & mask;
        let key = guid(
            0x96bced61_8a6b_48c5_b2a4_000000000000 | (u128::from(prefix) << 32) | u128::from(base),
        );
        let name: Vec<_> = format!("Global\\AXP-IP-{base:08x}-{prefix}")
            .encode_utf16()
            .chain([0])
            .collect();
        let lock = unsafe { CreateMutexW(null_mut(), 0, name.as_ptr()) };
        let status = unsafe { GetLastError() };
        if lock.is_null() {
            return Err(io::Error::from_raw_os_error(status as i32).into());
        }
        let guard = Self {
            lock,
            network: [base, mask],
            key,
        };
        if status == 183 {
            return Err("AXP guard is in use".into());
        }
        Ok(guard)
    }

    pub(super) fn install(&self, luid: Option<u64>, address6: Option<Ipv6Addr>) -> Result<()> {
        self.replace(Some((luid, address6)))
    }

    pub(super) fn release(&self) -> Result<()> {
        self.replace(None)
    }

    fn replace(&self, policy: Option<(Option<u64>, Option<Ipv6Addr>)>) -> Result<()> {
        let mut raw = null_mut();
        // A normal engine session leaves committed filters installed after exit.
        check(unsafe { FwpmEngineOpen0(null(), 10, null_mut(), null_mut(), &mut raw) })?;
        let engine = Engine(raw);
        check(unsafe { FwpmTransactionBegin0(engine.0, 0) })?;
        let mut key6 = self.key;
        key6.0 ^= 0x01000000;
        for (key, v6) in [(self.key, false), (key6, true)] {
            let status = unsafe { FwpmFilterDeleteByKey0(engine.0, &key) };
            if status != 0x80320003 {
                check(status)?;
            } // FWP_E_FILTER_NOT_FOUND
            if let Some((luid, address6)) = policy {
                let mut network6 = [0u8; 17];
                if v6 {
                    let Some(address) = address6 else {
                        continue;
                    };
                    network6[..8].copy_from_slice(&address.octets()[..8]);
                    network6[16] = 64;
                }
                let name: Vec<_> = if v6 {
                    "AXP IPv6 tunnel guard"
                } else {
                    "AXP IPv4 tunnel guard"
                }
                .encode_utf16()
                .chain([0])
                .collect();
                let interface = luid.unwrap_or_default();
                let conditions = [
                    Condition {
                        key: REMOTE,
                        op: 0,
                        value: Value {
                            kind: if v6 { 0x101 } else { 0x100 },
                            data: if v6 {
                                network6.as_ptr().cast()
                            } else {
                                self.network.as_ptr().cast()
                            },
                        },
                    },
                    Condition {
                        key: INTERFACE,
                        op: 10,
                        value: Value {
                            kind: 4,
                            data: (&interface as *const u64).cast(),
                        },
                    },
                ];
                // Unused FWPM_FILTER0 fields are null pointers or zero integers.
                let mut filter: Filter = unsafe { std::mem::zeroed() };
                filter.key = key;
                filter.name = name.as_ptr();
                filter.layer = if v6 {
                    guid(0xa3b3ab6b_3564_488c_9117_f34e82142763)
                } else {
                    OUTBOUND
                };
                filter.sublayer = UNIVERSAL;
                // Before the adapter exists, the destination alone matches.
                filter.count = if luid.is_some() { 2 } else { 1 };
                filter.conditions = conditions.as_ptr();
                filter.action = 0x1001; // FWP_ACTION_BLOCK
                check(unsafe { FwpmFilterAdd0(engine.0, &filter, null_mut(), null_mut()) })?;
            }
        }
        // Closing an engine with an unfinished transaction rolls back changes.
        check(unsafe { FwpmTransactionCommit0(engine.0) })
    }
}
