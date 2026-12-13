use crate::app::KabloApp;
use crate::ipc::request_daemon;
use crate::room::{clear_secret_buffer, replace_secret_buffer, validate_room_credentials};
use kablo_daemon::control::{ControlPeer, ControlRequest, ControlResponse};
use std::path::Path;
use zeroize::Zeroizing;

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

    pub(crate) fn join_room(&mut self) {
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
            self.room_copy_status = None;
            return;
        }
        let room_name = match validate_room_credentials(&self.room_name, &self.password) {
            Ok(room_name) => room_name,
            Err(error) => {
                clear_secret_buffer(&mut self.active_room_password);
                self.error = Some(error.message(self.lang).to_string());
                self.room_copy_status = None;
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
                    self.room_copy_status = None;
                    return;
                }
            }
        };
        let password = Zeroizing::new(std::mem::take(&mut *self.password));
        let active_candidate = Zeroizing::new(password.as_str().to_owned());
        clear_secret_buffer(&mut self.password);
        clear_secret_buffer(&mut self.active_room_password);
        self.show_password = false;
        self.room_copy_status = None;
        let response = self.send(ControlRequest::JoinRoom {
            room_name: room_name.clone(),
            password,
            direct_peer,
        });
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

    pub(crate) fn leave_room(&mut self) {
        clear_secret_buffer(&mut self.active_room_password);
        self.show_password = false;
        self.room_copy_status = None;
        if matches!(
            self.send(ControlRequest::LeaveRoom),
            Some(ControlResponse::Ok)
        ) {
            self.refresh();
        }
    }

    fn set_ports(&mut self, tcp: Vec<u16>, udp: Vec<u16>, confirm_sensitive: bool) {
        if matches!(
            self.send(ControlRequest::SetAllowedPorts {
                tcp,
                udp,
                confirm_sensitive,
            }),
            Some(ControlResponse::Ok)
        ) {
            self.refresh();
        }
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
        self.set_ports(allowed_tcp, allowed_udp, confirm_sensitive);
        self.port_entry.clear();
        self.pending_sensitive_port = None;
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
