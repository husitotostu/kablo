#![forbid(unsafe_op_in_unsafe_fn)]

use std::ffi::CStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, RawFd};

const IFF_TUN: u16 = 0x0001;
const IFF_NO_PI: u16 = 0x1000;
const IFF_TUN_EXCL: u16 = 0x8000;
const TUNSETIFF: libc::Ioctl = 0x4004_54CA as libc::Ioctl;

#[repr(C)]
struct IfReq {
    name: [libc::c_char; libc::IFNAMSIZ],
    flags: u16,
    _pad: [u8; std::mem::size_of::<libc::ifreq>() - libc::IFNAMSIZ - 2],
}

pub struct TunDevice {
    file: File,
}

impl TunDevice {
    pub fn open(name: &CStr) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        let mut request = IfReq {
            name: [0; libc::IFNAMSIZ],
            flags: IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL,
            _pad: [0; std::mem::size_of::<libc::ifreq>() - libc::IFNAMSIZ - 2],
        };
        let bytes = name.to_bytes();
        if bytes.len() >= request.name.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        for (index, byte) in bytes.iter().enumerate() {
            let Some(slot) = request.name.get_mut(index) else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            *slot = *byte as libc::c_char;
        }

        // SAFETY: the fd is open and request is a valid ifreq-sized buffer for TUNSETIFF.
        let result =
            unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut request as *mut IfReq) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { file })
    }

    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    pub fn raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}
