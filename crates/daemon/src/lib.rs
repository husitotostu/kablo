#![forbid(unsafe_code)]

pub mod control;
mod control_io;
mod ipc_protocol;
#[cfg(target_os = "linux")]
mod ipc_unix;
pub mod logging;
pub mod runtime;
pub mod storage;
#[cfg(target_os = "linux")]
pub mod tun_setup;

#[cfg(target_os = "linux")]
pub use ipc_protocol::credentials_for_socket;
#[cfg(windows)]
pub use ipc_protocol::handle_ipc_pipe_stream;
pub use ipc_protocol::{
    credentials_authorized, encode_ipc_request, encode_ipc_response, parse_ipc_request,
    peer_matches_socket_owner, process_ipc_request, IpcError, IpcRequest, IpcResponse,
    PeerCredentials,
};
#[cfg(target_os = "linux")]
pub use ipc_unix::{
    handle_ipc_stream, handle_ipc_stream_with_group, handle_ipc_stream_with_locked_peers,
    install_unix_socket, install_unix_socket_with_mode,
};
