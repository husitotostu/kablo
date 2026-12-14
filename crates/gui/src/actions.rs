use crate::app::KabloApp;
use crate::ipc::request_daemon;
use crate::room::{clear_secret_buffer, replace_secret_buffer, validate_room_credentials};
use kablo_daemon::control::{ControlPeer, ControlRequest, ControlResponse};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, TryRecvError};
use std::thread;
use zeroize::Zeroizing;

pub(crate) type JoinOutcome = (String, Zeroizing<String>, io::Result<ControlResponse>);

impl KabloApp {
    pub(crate) fn send(&mut self, request: ControlRequest) -> Option<ControlResponse> {
        match request_daemon(Path::new(&self.socket_path), &request) {
            Ok(response) => {
                self.error = match &response {
                    ControlResponse::Error(message) => Some(message.clone()),
                    _ => None,
                };
                Some(response)
            }
            Err(error) => {
                self.error = Some(error.to_string());
                None
            }
        }
    }

    pub(crate) fn refresh(&mut self) {
        self.poller.trigger_now();
    }

    pub(crate) fn poll_join_task(&mut self) {
        let Some(receiver) = self.join_receiver.as_ref() else {
            return;
        };
        match receiver.try_recv() {
            Ok((room_name, active_candidate, result)) => {
                self.join_receiver = None;
                let response = match result {
                    Ok(response) => {
                        self.error = match &response {
                            ControlResponse::Error(message) => Some(message.clone()),
                            _ => None,
                        };
                        Some(response)
                    }
                    Err(error) => {
                        self.error = Some(error.to_string());
                        None
                    }
                };
                if apply_join_outcome(
                    response.as_ref(),
                    room_name,
                    active_candidate,
                    &mut self.room_name,
                    &mut self.active_room_password,
                ) {
                    self.refresh();
                }
            }
            Err(TryRecvError::Disconnected) => {
                self.join_receiver = None;
                self.error = Some(
                    self.lang
                        .pick("Room join task failed.", "Odaya katılma görevi sonlandı.")
                        .to_string(),
                );
            }
            Err(TryRecvError::Empty) => {}
        }
    }

    pub(crate) fn join_room(&mut self) {
        if self.join_receiver.is_some() {
            return;
        }
        if self.status.is_none() {
            clear_secret_buffer(&mut self.active_room_password);
            self.error = Some(
                self.lang
                    .pick(
                        "Service is not ready yet, please wait.",
                        "Servis henüz hazır değil, lütfen bekleyin.",
                    )
                    .to_string(),
            );
            self.clear_copy_feedback("room_invite");
            return;
        }
        let room_name = match validate_room_credentials(&self.room_name, &self.password) {
            Ok(room_name) => room_name,
            Err(error) => {
                clear_secret_buffer(&mut self.active_room_password);
                self.error = Some(error.message(self.lang).to_string());
                self.clear_copy_feedback("room_invite");
                return;
            }
        };
        let direct_peer = if self.direct_peer.trim().is_empty() {
            None
        } else {
            match self.direct_peer.trim().parse() {
                Ok(address) => Some(address),
                Err(_) => {
                    self.error = Some(
                        self.lang
                            .pick(
                                "Invalid direct peer IP:Port address.",
                                "Doğrudan eş adresi geçersiz.",
                            )
                            .to_string(),
                    );
                    clear_secret_buffer(&mut self.password);
                    clear_secret_buffer(&mut self.active_room_password);
                    self.show_password = false;
                    self.clear_copy_feedback("room_invite");
                    return;
                }
            }
        };
        let password = Zeroizing::new(std::mem::take(&mut *self.password));
        let active_candidate = Zeroizing::new(password.as_str().to_owned());
        clear_secret_buffer(&mut self.password);
        clear_secret_buffer(&mut self.active_room_password);
        self.clear_password_widget_state();
        self.show_password = false;
        self.clear_copy_feedback("room_invite");
        self.error = None;
        let socket_path = PathBuf::from(&self.socket_path);
        let ctx = self.ctx.clone();
        let (tx, rx) = mpsc::channel();
        let request = ControlRequest::JoinRoom {
            room_name: room_name.clone(),
            password,
            direct_peer,
        };
        if thread::Builder::new()
            .name("kablo-gui-join".to_string())
            .spawn(move || {
                let result = request_daemon(&socket_path, &request);
                let _ = tx.send((room_name, active_candidate, result));
                ctx.request_repaint();
            })
            .is_ok()
        {
            self.join_receiver = Some(rx);
        } else {
            self.error = Some(
                self.lang
                    .pick(
                        "Could not start room join worker.",
                        "Odaya katılma iş parçacığı başlatılamadı.",
                    )
                    .to_string(),
            );
        }
    }

    pub(crate) fn leave_room(&mut self) {
        clear_secret_buffer(&mut self.active_room_password);
        self.clear_password_widget_state();
        self.clear_clipboard_secret_if_active();
        self.show_password = false;
        self.clear_copy_feedback("room_invite");
        if matches!(
            self.send(ControlRequest::LeaveRoom),
            Some(ControlResponse::Ok)
        ) {
            self.refresh();
        }
    }

    fn set_ports(&mut self, mut tcp: Vec<u16>, mut udp: Vec<u16>, confirm_sensitive: bool) -> bool {
        tcp.sort_unstable();
        tcp.dedup();
        udp.sort_unstable();
        udp.dedup();
        let ok = matches!(
            self.send(ControlRequest::SetAllowedPorts {
                tcp: tcp.clone(),
                udp: udp.clone(),
                confirm_sensitive,
            }),
            Some(ControlResponse::Ok)
        );
        if ok {
            if let Some(status) = self.status.as_mut() {
                status.allowed_tcp = tcp;
                status.allowed_udp = udp;
                status.allow_sensitive_ports = confirm_sensitive;
            }
            self.refresh();
        }
        ok
    }

    pub(crate) fn add_port(&mut self) {
        let port = match self.port_entry.trim().parse::<u16>() {
            Ok(port) if port != 0 => port,
            _ => {
                self.error = Some(
                    self.lang
                        .pick(
                            "Enter a port between 1 and 65535.",
                            "1 ile 65535 arasında bir port girin.",
                        )
                        .to_string(),
                );
                return;
            }
        };
        if matches!(port, 22 | 445 | 3389) {
            self.pending_sensitive_port = Some((port, self.port_is_tcp));
            return;
        }
        self.commit_port(port, self.port_is_tcp, false);
    }

    pub(crate) fn commit_port(&mut self, port: u16, tcp: bool, confirm_sensitive: bool) {
        let Some(status) = self.status.as_ref() else {
            self.error = Some(
                self.lang
                    .pick(
                        "Daemon status has not been received yet.",
                        "Daemon durum bilgisi henüz alınmadı.",
                    )
                    .to_string(),
            );
            return;
        };
        let mut allowed_tcp = status.allowed_tcp.clone();
        let mut allowed_udp = status.allowed_udp.clone();
        let selected = if tcp {
            &mut allowed_tcp
        } else {
            &mut allowed_udp
        };
        if !selected.contains(&port) {
            selected.push(port);
        }
        let confirm_sensitive = confirm_sensitive
            || status.allow_sensitive_ports
                && allowed_tcp
                    .iter()
                    .chain(allowed_udp.iter())
                    .any(|value| matches!(*value, 22 | 445 | 3389));
        if self.set_ports(allowed_tcp, allowed_udp, confirm_sensitive) {
            self.port_entry.clear();
            self.pending_sensitive_port = None;
        }
    }

    pub(crate) fn remove_port(&mut self, port: u16, tcp: bool) {
        let Some(status) = self.status.as_ref() else {
            return;
        };
        let mut allowed_tcp = status.allowed_tcp.clone();
        let mut allowed_udp = status.allowed_udp.clone();
        if tcp {
            allowed_tcp.retain(|allowed| *allowed != port);
        } else {
            allowed_udp.retain(|allowed| *allowed != port);
        }
        let confirm_sensitive = allowed_tcp
            .iter()
            .chain(allowed_udp.iter())
            .any(|value| matches!(*value, 22 | 445 | 3389));
        self.set_ports(allowed_tcp, allowed_udp, confirm_sensitive);
    }

    pub(crate) fn peer_actions(&mut self, peer: &ControlPeer, trust: bool) {
        let request = if trust {
            ControlRequest::TrustPeer {
                selector: peer.fingerprint.clone(),
            }
        } else {
            ControlRequest::RevokePeer {
                selector: peer.fingerprint.clone(),
            }
        };
        if matches!(self.send(request), Some(ControlResponse::Ok)) {
            self.refresh();
        }
    }

    pub(crate) fn forget_peer(&mut self, peer: &ControlPeer) {
        let request = ControlRequest::ForgetPeer {
            selector: peer.fingerprint.clone(),
        };
        if matches!(self.send(request), Some(ControlResponse::Ok)) {
            self.refresh();
        }
    }
}

fn apply_join_outcome(
    response: Option<&ControlResponse>,
    room_name: String,
    mut active_candidate: Zeroizing<String>,
    target_room_name: &mut String,
    active_room_password: &mut Zeroizing<String>,
) -> bool {
    if matches!(response, Some(ControlResponse::Ok)) {
        *target_room_name = room_name;
        replace_secret_buffer(active_room_password, active_candidate);
        true
    } else {
        clear_secret_buffer(&mut active_candidate);
        clear_secret_buffer(active_room_password);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_room_password_is_set_only_after_successful_join_and_wiped_on_failure() {
        let mut room_name = String::new();
        let mut active_password = Zeroizing::new("stale-room-secret".to_string());

        let failed = apply_join_outcome(
            Some(&ControlResponse::Error("failed".to_string())),
            "oyun-odasi".to_string(),
            Zeroizing::new("yeni-parola-123".to_string()),
            &mut room_name,
            &mut active_password,
        );
        assert!(!failed);
        assert!(room_name.is_empty());
        assert!(active_password.is_empty());

        let ipc_error = apply_join_outcome(
            None,
            "oyun-odasi".to_string(),
            Zeroizing::new("yeni-parola-123".to_string()),
            &mut room_name,
            &mut active_password,
        );
        assert!(!ipc_error);
        assert!(active_password.is_empty());

        let succeeded = apply_join_outcome(
            Some(&ControlResponse::Ok),
            "oyun-odasi".to_string(),
            Zeroizing::new("yeni-parola-123".to_string()),
            &mut room_name,
            &mut active_password,
        );
        assert!(succeeded);
        assert_eq!(room_name, "oyun-odasi");
        assert_eq!(active_password.as_str(), "yeni-parola-123");
    }
}
