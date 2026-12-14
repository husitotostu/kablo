use crate::control::{ControlMessage, ControlRequest, ControlResponse};
use kablo_crypto::{derive_room_keys, RoomKeys};
use std::io::{self, Read, Write};
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub(crate) const MAX_CONTROL_FRAME: usize = 64 * 1024;
#[cfg(target_os = "linux")]
pub(crate) const IPC_FRAME_DEADLINE: Duration = Duration::from_secs(5);
const JOIN_ROOM_COOLDOWN: Duration = Duration::from_millis(250);
static JOIN_ROOM_KDF_GATE: Mutex<Option<Instant>> = Mutex::new(None);

pub(crate) fn prederive_join_keys(request: &ControlRequest) -> Result<Option<RoomKeys>, String> {
    let ControlRequest::JoinRoom {
        room_name,
        password,
        ..
    } = request
    else {
        return Ok(None);
    };
    if room_name.is_empty() || room_name.len() > 128 || room_name.chars().any(char::is_control) {
        return Err("invalid room name".to_string());
    }
    let Ok(mut gate) = JOIN_ROOM_KDF_GATE.lock() else {
        return Err("join room busy".to_string());
    };
    if gate.is_some_and(|last| last.elapsed() < JOIN_ROOM_COOLDOWN) {
        return Err("too many join requests; retry shortly".to_string());
    }
    let result = derive_room_keys(room_name, password.as_str())
        .map(Some)
        .map_err(|error| error.to_string());
    *gate = Some(Instant::now());
    result
}

#[cfg(target_os = "linux")]
fn read_exact_unix_deadline(
    stream: &mut UnixStream,
    buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "IPC read deadline exceeded"))?;
        stream.set_read_timeout(Some(remaining))?;
        let slice = buf
            .get_mut(offset..)
            .ok_or_else(|| io::Error::other("buffer offset out of bounds"))?;
        let read = stream.read(slice)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated IPC frame",
            ));
        }
        offset = offset.saturating_add(read);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn read_request_unix_deadline(
    stream: &mut UnixStream,
    deadline: Instant,
) -> io::Result<ControlRequest> {
    let mut length_bytes = [0u8; 4];
    read_exact_unix_deadline(stream, &mut length_bytes, deadline)?;
    let length = usize::try_from(u32::from_be_bytes(length_bytes))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "IPC frame is too large"))?;
    if length == 0 || length > MAX_CONTROL_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame size is invalid",
        ));
    }
    let mut body = Zeroizing::new(vec![0u8; length]);
    read_exact_unix_deadline(stream, body.as_mut_slice(), deadline)?;
    serde_json::from_slice(body.as_slice())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub fn write_request<W: Write>(stream: &mut W, request: &ControlRequest) -> io::Result<()> {
    let body = Zeroizing::new(
        serde_json::to_vec(request)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
    );
    write_frame(stream, body.as_slice())
}

pub fn read_request<R: Read>(stream: &mut R) -> io::Result<ControlRequest> {
    let body = read_frame(stream)?;
    serde_json::from_slice(body.as_slice())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub fn write_response<W: Write>(stream: &mut W, response: &ControlResponse) -> io::Result<()> {
    let body = serde_json::to_vec(response)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    write_frame(stream, &body)
}

pub fn read_response<R: Read>(stream: &mut R) -> io::Result<ControlResponse> {
    let body = read_frame(stream)?;
    serde_json::from_slice(body.as_slice())
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn write_frame<W: Write>(stream: &mut W, body: &[u8]) -> io::Result<()> {
    if body.is_empty() || body.len() > MAX_CONTROL_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPC frame size is invalid",
        ));
    }
    let length = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "IPC frame is too large"))?;
    stream.write_all(&length.to_be_bytes())?;
    stream.write_all(body)
}

fn read_frame<R: Read>(stream: &mut R) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut length_bytes = [0u8; 4];
    stream.read_exact(&mut length_bytes)?;
    let length = usize::try_from(u32::from_be_bytes(length_bytes))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "IPC frame is too large"))?;
    if length == 0 || length > MAX_CONTROL_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame size is invalid",
        ));
    }
    let mut body = Zeroizing::new(vec![0u8; length]);
    stream.read_exact(body.as_mut_slice())?;
    Ok(body)
}

struct ClientTrackerGuard<'a>(&'a AtomicUsize);

impl Drop for ClientTrackerGuard<'_> {
    fn drop(&mut self) {
        if self.0.fetch_sub(1, Ordering::AcqRel) == 0 {
            tracing::error!("GUI client count underflow");
        }
    }
}

pub(crate) fn execute_request(
    request: ControlRequest,
    commands: &SyncSender<ControlMessage>,
    tracker: Option<(&AtomicUsize, &Mutex<Instant>)>,
) -> io::Result<(ControlResponse, bool)> {
    let _guard = tracker.map(|(clients, activity)| {
        clients.fetch_add(1, Ordering::AcqRel);
        match activity.lock() {
            Ok(mut clock) => *clock = Instant::now(),
            Err(_) => tracing::error!("GUI activity clock lock poisoned"),
        }
        ClientTrackerGuard(clients)
    });
    let prederived_keys = match prederive_join_keys(&request) {
        Ok(keys) => keys,
        Err(message) => return Ok((ControlResponse::Error(message), false)),
    };
    let shutdown_if_idle = matches!(&request, ControlRequest::ShutdownIfIdle);
    let (response_sender, response_receiver) = std::sync::mpsc::sync_channel(1);
    match commands.try_send(ControlMessage {
        request,
        prederived_keys,
        response: response_sender,
    }) {
        Ok(()) => {}
        Err(std::sync::mpsc::TrySendError::Full(_)) => {
            return Ok((ControlResponse::Error("daemon busy".to_string()), false));
        }
        Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "daemon control loop stopped",
            ));
        }
    }
    let response = match response_receiver.recv_timeout(Duration::from_secs(5)) {
        Ok(response) => response,
        Err(RecvTimeoutError::Timeout) => {
            ControlResponse::Error("daemon request timed out".to_string())
        }
        Err(RecvTimeoutError::Disconnected) => {
            ControlResponse::Error("daemon control loop stopped".to_string())
        }
    };
    let should_shutdown = shutdown_if_idle && response == ControlResponse::Ok;
    Ok((response, should_shutdown))
}
