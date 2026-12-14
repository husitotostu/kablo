use super::{Runtime, OWN_EXTERNAL_ADDR_TTL};
use crate::logging::DropReason;
use kablo_protocol::MSG1_LEN;
use kablo_transport::{
    rekey_decision, RekeyDecision, KEEPALIVE_SECONDS, PEER_TIMEOUT_SECONDS, PENDING_TIMEOUT,
    SESSION_REMOVE_SECONDS,
};
use std::error::Error;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const REKEY_RETRY_INTERVAL: Duration = Duration::from_secs(10);
const PING_INTERVAL: Duration = Duration::from_secs(5);
const SLOW_PING_INTERVAL: Duration = Duration::from_secs(60);
const PEER_INFO_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const MAX_PEER_INFO_RETRIES: u8 = 5;
const PENDING_RETRANSMIT_AFTER: Duration = Duration::from_millis(1500);
const DIRECT_PEER_RETRY_INTERVAL: Duration = Duration::from_secs(5);

impl Runtime {
    pub fn expire_state(&mut self) -> Result<(), Box<dyn Error>> {
        let now = Instant::now();
        self.pending
            .retain(|_, pending| now.saturating_duration_since(pending.started) < PENDING_TIMEOUT);
        self.provisional_sessions
            .retain(|_, entry| now.saturating_duration_since(entry.created) < PENDING_TIMEOUT);
        if self
            .own_external_addr_seen
            .is_some_and(|seen| now.saturating_duration_since(seen) >= OWN_EXTERNAL_ADDR_TTL)
        {
            self.own_external_addr = None;
            self.own_external_addr_seen = None;
        }
        self.reflected_addrs
            .retain(|_, seen| now.saturating_duration_since(*seen) < OWN_EXTERNAL_ADDR_TTL);
        let expired = self
            .sessions
            .iter()
            .filter_map(|(peer_ip, session)| {
                let overdue_secs = session.rekey_started.map_or(0, |started| {
                    now.saturating_duration_since(started).as_secs()
                });
                let rekey_overdue = overdue_secs >= SESSION_REMOVE_SECONDS;
                let peer_silent = now
                    .saturating_duration_since(session.last_received)
                    .as_secs()
                    >= PEER_TIMEOUT_SECONDS;
                if self.is_peer_revoked(*peer_ip) {
                    Some((*peer_ip, session.peer_addr, "peer_revoked"))
                } else if rekey_overdue {
                    Some((*peer_ip, session.peer_addr, "rekey_overdue"))
                } else if peer_silent {
                    Some((*peer_ip, session.peer_addr, "peer_timeout"))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        for (peer_ip, address, reason) in expired {
            tracing::info!(peer_ip = %peer_ip, peer_addr = %address, reason, "removed expired session");
            self.remove_session(peer_ip);
        }
        self.outbound_flows.retain(|_, expires| now < *expires);
        self.aux.broadcast_flows.retain(|_, expires| now < *expires);
        for session in self.sessions.values_mut() {
            if session
                .previous_inbound
                .as_ref()
                .is_some_and(|(_, _, expires)| now >= *expires)
            {
                session.previous_inbound = None;
            }
        }
        if self.room_keys.is_none() {
            return Ok(());
        }
        self.rotate_cookie_key_if_due(now);
        self.retry_pending_and_direct_peer(now);
        self.send_periodic_session_control(now)?;
        self.initiate_due_rekeys(now);
        Ok(())
    }

    fn retry_pending_and_direct_peer(&mut self, now: Instant) {
        let pending_retries: Vec<(SocketAddr, [u8; MSG1_LEN])> = self
            .pending
            .iter_mut()
            .filter_map(|(&addr, pending)| {
                let due = pending.initiator
                    && now.saturating_duration_since(pending.last_retransmit)
                        >= PENDING_RETRANSMIT_AFTER;
                if due {
                    pending.last_retransmit = now;
                    pending.cookie_retries = 0;
                    pending.last_cookie = None;
                    Some((addr, pending.first_message))
                } else {
                    None
                }
            })
            .collect();
        for (addr, msg1) in pending_retries {
            if self.send_udp(&msg1, addr).is_err() {
                self.drops.record(DropReason::Policy);
            }
        }
        if let Some(peer) = self.aux.active_direct_peer {
            let needs_retry = !self.session_addresses.contains_key(&peer)
                && !self.pending.contains_key(&peer)
                && self.aux.direct_peer_last_attempt.is_none_or(|last| {
                    now.saturating_duration_since(last) >= DIRECT_PEER_RETRY_INTERVAL
                });
            if needs_retry {
                self.aux.direct_peer_last_attempt = Some(now);
                if self.start_initiator(peer).is_err() {
                    self.drops.record(DropReason::Policy);
                }
            }
        }
    }

    fn send_periodic_session_control(&mut self, now: Instant) -> Result<(), Box<dyn Error>> {
        let peer_info_targets = self
            .sessions
            .iter_mut()
            .filter_map(|(peer_ip, session)| {
                let due = (!session.peer_info_received || session.rekey_confirm_pending)
                    && session.peer_info_retries < MAX_PEER_INFO_RETRIES
                    && session.peer_info_last_sent.is_none_or(|last| {
                        now.saturating_duration_since(last) >= PEER_INFO_RETRY_INTERVAL
                    });
                if due {
                    session.peer_info_retries = session.peer_info_retries.saturating_add(1);
                    session.peer_info_last_sent = Some(now);
                    Some(*peer_ip)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        for peer_ip in peer_info_targets {
            self.send_peer_info(peer_ip)?;
        }
        let keepalive_targets = self
            .sessions
            .iter()
            .filter_map(|(peer_ip, session)| {
                (now.saturating_duration_since(session.last_sent).as_secs() >= KEEPALIVE_SECONDS)
                    .then_some(*peer_ip)
            })
            .collect::<Vec<_>>();
        for peer_ip in keepalive_targets {
            self.send_keepalive(peer_ip)?;
        }
        let ping_targets = self
            .sessions
            .iter()
            .filter_map(|(peer_ip, session)| {
                let interval = if session.rtt_ms.is_none() && session.missed_pings >= 2 {
                    SLOW_PING_INTERVAL
                } else {
                    PING_INTERVAL
                };
                session
                    .last_ping_sent
                    .is_none_or(|last| now.saturating_duration_since(last) >= interval)
                    .then_some(*peer_ip)
            })
            .collect::<Vec<_>>();
        for peer_ip in ping_targets {
            self.send_ping(peer_ip)?;
        }
        Ok(())
    }

    fn initiate_due_rekeys(&mut self, now: Instant) {
        let rekey = self
            .sessions
            .iter_mut()
            .filter_map(|(peer_ip, session)| {
                let overdue_secs = session.rekey_started.map_or(0, |started| {
                    now.saturating_duration_since(started).as_secs()
                });
                match rekey_decision(
                    now.saturating_duration_since(session.created).as_secs(),
                    session.packets,
                    overdue_secs,
                ) {
                    RekeyDecision::RekeyRequired => {
                        let due_for_attempt = session.rekey_last_attempt.is_none_or(|last| {
                            now.saturating_duration_since(last) >= REKEY_RETRY_INTERVAL
                        });
                        if !due_for_attempt {
                            return None;
                        }
                        if session.rekey_started.is_none() {
                            session.rekey_started = Some(now);
                        }
                        session.rekey_last_attempt = Some(now);
                        Some((*peer_ip, session.peer_addr))
                    }
                    RekeyDecision::Active | RekeyDecision::SessionExpired => None,
                }
            })
            .collect::<Vec<_>>();
        for (peer_ip, address) in rekey {
            if !self.is_peer_revoked(peer_ip)
                && !self.pending.contains_key(&address)
                && self.start_initiator(address).is_err()
            {
                tracing::warn!(peer_ip = %peer_ip, peer_addr = %address, "rekey initiation failed");
                self.drops.record(DropReason::Policy);
            }
        }
    }
}
