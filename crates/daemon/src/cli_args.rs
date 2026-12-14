use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
const DEFAULT_STATE_DIR: &str = "/var/lib/kablo";
#[cfg(target_os = "linux")]
const DEFAULT_SOCKET: &str = "/run/kablo/control.sock";
#[cfg(target_os = "linux")]
const DEFAULT_GUI_SOCKET: &str = "/run/kablo/gui.sock";

#[cfg(windows)]
const DEFAULT_SOCKET: &str = kablo_platform_windows::CONTROL_PIPE_NAME;
#[cfg(windows)]
const DEFAULT_GUI_SOCKET: &str = kablo_platform_windows::GUI_PIPE_NAME;

const DEFAULT_TUN: &str = "kablo0";
const DEFAULT_LISTEN: &str = "0.0.0.0:51820";
const MAX_TUN_NAME_LEN: usize = 15;

pub(crate) struct Options {
    pub(crate) listen: SocketAddr,
    pub(crate) listen_explicit: bool,
    pub(crate) peer: Option<SocketAddr>,
    pub(crate) tun: String,
    pub(crate) room: Option<String>,
    pub(crate) password_fd: Option<i32>,
    pub(crate) state_dir: PathBuf,
    pub(crate) socket: PathBuf,
    pub(crate) gui_socket: PathBuf,
    pub(crate) allow_tcp: Vec<u16>,
    pub(crate) allow_udp: Vec<u16>,
    pub(crate) bootstrap: Vec<SocketAddr>,
}

fn default_state_dir() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        PathBuf::from(DEFAULT_STATE_DIR)
    }
    #[cfg(windows)]
    {
        std::env::var_os("ProgramData")
            .map(|dir| PathBuf::from(dir).join("Kablo"))
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\Kablo"))
    }
}

pub(crate) fn parse_args() -> Result<Options, Box<dyn Error>> {
    let mut options = Options {
        listen: DEFAULT_LISTEN.parse()?,
        listen_explicit: false,
        peer: None,
        tun: DEFAULT_TUN.to_string(),
        room: None,
        password_fd: None,
        state_dir: default_state_dir(),
        socket: PathBuf::from(DEFAULT_SOCKET),
        gui_socket: PathBuf::from(DEFAULT_GUI_SOCKET),
        allow_tcp: Vec::new(),
        allow_udp: Vec::new(),
        bootstrap: Vec::new(),
    };
    let mut args = std::env::args().skip(1);
    while let Some(argument) = args.next() {
        let value = |args: &mut std::iter::Skip<std::env::Args>, name: &str| {
            args.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{name} requires a value"),
                )
            })
        };
        match argument.as_str() {
            "--listen" => {
                options.listen = value(&mut args, "--listen")?.parse()?;
                options.listen_explicit = true;
            }
            "--peer" => options.peer = Some(value(&mut args, "--peer")?.parse()?),
            "--tun" => options.tun = value(&mut args, "--tun")?,
            "--room" => options.room = Some(value(&mut args, "--room")?),
            "--password-fd" => {
                options.password_fd = Some(value(&mut args, "--password-fd")?.parse()?)
            }
            "--state-dir" => options.state_dir = PathBuf::from(value(&mut args, "--state-dir")?),
            "--socket" => options.socket = PathBuf::from(value(&mut args, "--socket")?),
            "--gui-socket" => options.gui_socket = PathBuf::from(value(&mut args, "--gui-socket")?),
            "--allow-tcp" => options.allow_tcp = parse_ports(&value(&mut args, "--allow-tcp")?)?,
            "--allow-udp" => options.allow_udp = parse_ports(&value(&mut args, "--allow-udp")?)?,
            "--bootstrap" => {
                options.bootstrap = value(&mut args, "--bootstrap")?
                    .split(',')
                    .map(str::parse)
                    .collect::<Result<Vec<SocketAddr>, _>>()?
            }
            "-h" | "--help" => {
                println!("Usage: kablo-daemon [--room ROOM --password-fd FD] [--listen ADDRESS] [--peer ADDRESS] [--bootstrap ADDRESS,ADDRESS] [--tun NAME] [--state-dir PATH] [--socket PATH] [--gui-socket PATH] [--allow-tcp PORTS] [--allow-udp PORTS]");
                std::process::exit(0);
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown option: {argument}"),
                )
                .into())
            }
        }
    }
    if options
        .room
        .as_ref()
        .is_some_and(|room| room.is_empty() || room.len() > 128)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--room must be at most 128 bytes",
        )
        .into());
    }
    if options.password_fd.is_some_and(|fd| fd < 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--password-fd must be non-negative",
        )
        .into());
    }
    if options.room.is_some() != options.password_fd.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--room and --password-fd must be provided together",
        )
        .into());
    }
    if options
        .allow_tcp
        .iter()
        .chain(options.allow_udp.iter())
        .any(|port| matches!(*port, 22 | 445 | 3389))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sensitive ports require explicit confirmation through IPC",
        )
        .into());
    }
    if options.tun.is_empty()
        || options.tun.len() > MAX_TUN_NAME_LEN
        || !options
            .tun
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid TUN name").into());
    }
    Ok(options)
}

fn parse_ports(value: &str) -> Result<Vec<u16>, Box<dyn Error>> {
    value
        .split(',')
        .map(|part| {
            let port = part.parse::<u16>()?;
            if port == 0 {
                return Err(
                    io::Error::new(io::ErrorKind::InvalidInput, "port 0 is invalid").into(),
                );
            }
            Ok(port)
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub(crate) fn read_password(fd: i32) -> io::Result<Zeroizing<Vec<u8>>> {
    use nix::unistd::read;

    let mut password = Zeroizing::new(Vec::with_capacity(256));
    let mut chunk = Zeroizing::new([0u8; 256]);
    loop {
        let read_count = match read(fd, &mut *chunk) {
            Ok(n) => n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(error) => return Err(io::Error::other(error)),
        };
        if read_count == 0 {
            break;
        }
        if password.len().saturating_add(read_count) > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "password input exceeds limit",
            ));
        }
        password.extend_from_slice(chunk.get(..read_count).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid password input length")
        })?);
        chunk.fill(0);
    }
    trim_password_newlines(password)
}

#[cfg(windows)]
pub(crate) fn read_password(fd: i32) -> io::Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;

    if fd != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "on Windows, only --password-fd 0 (stdin) or Named Pipe IPC is allowed",
        ));
    }
    let mut password = Zeroizing::new(Vec::with_capacity(256));
    let mut stdin = io::stdin().take(4097);
    stdin.read_to_end(&mut password)?;
    if password.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "password input exceeds limit",
        ));
    }
    trim_password_newlines(password)
}

fn trim_password_newlines(mut password: Zeroizing<Vec<u8>>) -> io::Result<Zeroizing<Vec<u8>>> {
    while matches!(password.last().copied(), Some(b'\n' | b'\r')) {
        password.pop();
    }
    if password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "password input is empty",
        ));
    }
    Ok(password)
}
