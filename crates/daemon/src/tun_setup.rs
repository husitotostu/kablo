use crate::runtime::{try_reserve_tun_slot, PacketBuf, RuntimeEvent, PACKET_POOL_CAPACITY};
use kablo_tun::FIXED_MTU;
use std::fs::{self, File};
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, TrySendError};
use std::sync::Arc;
use std::time::Duration;

pub const VIRTUAL_NETWORK: &str = "10.99.0.0/16";

fn resolve_ip_binary() -> io::Result<&'static str> {
    for candidate in ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"] {
        if fs::symlink_metadata(candidate).is_ok() {
            return Ok(candidate);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "iproute2 binary not found in fixed system directories",
    ))
}

pub fn lookup_group_gid(name: &str) -> io::Result<u32> {
    if let Ok(gid) = kablo_platform_linux::lookup_group_gid_nss(name) {
        return Ok(gid);
    }
    let groups = fs::read_to_string("/etc/group")?;
    for line in groups.lines() {
        let fields = line.split(':').collect::<Vec<_>>();
        if fields.first().copied() == Some(name) {
            let group_id = fields.get(2).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "group entry is incomplete")
            })?;
            return group_id.parse::<u32>().map_err(io::Error::other);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "required kablo group does not exist",
    ))
}

pub fn ensure_route_available() -> io::Result<()> {
    let ip_bin = resolve_ip_binary()?;
    let output = Command::new(ip_bin)
        .args(["-4", "route", "show", "exact", VIRTUAL_NETWORK])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("could not inspect virtual subnet route"));
    }
    if !output.stdout.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "10.99.0.0/16 already has a route; refusing to alter it",
        ));
    }
    Ok(())
}

pub fn ensure_tun_name_available(name: &str) -> io::Result<()> {
    let path = PathBuf::from("/sys/class/net").join(name);
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "refusing to attach to an existing network interface",
        )),
        Err(error) => Err(error),
    }
}

pub fn configure_tun(name: &str, address: Ipv4Addr) -> io::Result<()> {
    run_ip(["address", "add", &format!("{address}/16"), "dev", name])?;
    run_ip([
        "link",
        "set",
        "dev",
        name,
        "mtu",
        &FIXED_MTU.to_string(),
        "up",
    ])
}

fn run_ip<const N: usize>(arguments: [&str; N]) -> io::Result<()> {
    let ip_bin = resolve_ip_binary()?;
    let output = Command::new(ip_bin).args(arguments).output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other("ip command failed while configuring TUN"))
    }
}

pub fn verify_tun_route(name: &str) -> io::Result<()> {
    let ip_bin = resolve_ip_binary()?;
    let output = Command::new(ip_bin)
        .args(["-4", "route", "show", "exact", VIRTUAL_NETWORK])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("could not verify virtual subnet route"));
    }
    let route = std::str::from_utf8(&output.stdout)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "route output is not UTF-8"))?;
    if !route_is_exclusively_on_interface(route, name) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "10.99.0.0/16 route is not exclusively attached to the TUN",
        ));
    }
    Ok(())
}

pub fn route_is_exclusively_on_interface(route: &str, name: &str) -> bool {
    let mut lines = route.lines();
    let Some(line) = lines.next() else {
        return false;
    };
    if lines.next().is_some() || line.split_whitespace().next() != Some(VIRTUAL_NETWORK) {
        return false;
    }
    if line.split_whitespace().any(|field| field == "via") {
        return false;
    }
    let mut fields = line.split_whitespace();
    while let Some(field) = fields.next() {
        if field == "dev" {
            return fields.next() == Some(name);
        }
    }
    false
}

pub fn process_ids() -> io::Result<(u32, u32)> {
    let status = fs::read_to_string("/proc/self/status")?;
    let uid = status_id(&status, "Uid:")?;
    let gid = status_id(&status, "Gid:")?;
    Ok((uid, gid))
}

fn status_id(status: &str, field: &str) -> io::Result<u32> {
    status
        .lines()
        .find_map(|line| {
            line.strip_prefix(field)?
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing process id in status"))
}

pub fn read_tun(
    mut tun: File,
    sender: mpsc::SyncSender<RuntimeEvent>,
    in_flight: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) {
    let (pool_tx, pool_rx) = mpsc::sync_channel::<Vec<u8>>(PACKET_POOL_CAPACITY);
    let mut buffer = vec![0u8; FIXED_MTU];
    let mut consecutive_eio = 0u32;
    loop {
        if stop.load(Ordering::Acquire) {
            return;
        }
        match tun.read(&mut buffer) {
            Ok(0) => {
                let _ = sender.send(RuntimeEvent::TunClosed);
                return;
            }
            Ok(length) if length <= FIXED_MTU => {
                consecutive_eio = 0;
                if !try_reserve_tun_slot(&in_flight) {
                    continue;
                }
                let next_buf = pool_rx.try_recv().unwrap_or_else(|_| vec![0u8; FIXED_MTU]);
                let packet = PacketBuf::pooled(
                    std::mem::replace(&mut buffer, next_buf),
                    length,
                    pool_tx.clone(),
                );
                match sender.try_send(RuntimeEvent::Tun(packet)) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        in_flight.fetch_sub(1, Ordering::AcqRel);
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        in_flight.fetch_sub(1, Ordering::AcqRel);
                        return;
                    }
                }
            }
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.raw_os_error() == Some(libc::EIO) && consecutive_eio < 50 => {
                consecutive_eio = consecutive_eio.saturating_add(1);
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => {
                if !stop.load(Ordering::Acquire) {
                    let _ = sender.send(RuntimeEvent::TunClosed);
                }
                return;
            }
        }
    }
}
