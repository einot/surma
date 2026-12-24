//! The Helper's status text: which of the fixed texts applies (ADR 0005 D6,
//! Status text; docs/linux-agent-security-spec.md §4, §53).

use surma_ipc as ipc;

/// The Helper's fixed status texts, in the order in which they are judged:
/// an unprotected host always says so first (ADR 0005 D6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceStatus {
    /// `protected` is 0 and no host ID was read.
    UnprotectedNoHostId,
    /// `protected` is 0.
    Unprotected,
    /// No host ID was read.
    NoHostId,
    /// `failsafe_active` is 1.
    Failsafe,
    /// `active_generation` is 0.
    NotHeld,
    /// Not connected, and the last peer had another protocol version.
    AgentVersion,
    /// Not connected.
    WaitingForAgent,
    /// Connected.
    AgentConnected,
}

/// What the Helper knows of the Network Agent (ADR 0005 D5, D6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    /// Not connected.
    None,
    /// Not connected, and the last connection ended without a session after a
    /// `BAD_VERSION`.
    OtherVersion,
    /// Connected.
    Connected,
}

/// The first status text that applies (ADR 0005 D6). `host_id`: whether a
/// usable host ID was read.
pub fn helper_status(host_id: bool, status: &ipc::Status, peer: Peer) -> ServiceStatus {
    if !status.protected && !host_id {
        return ServiceStatus::UnprotectedNoHostId;
    }
    if !status.protected {
        return ServiceStatus::Unprotected;
    }
    if !host_id {
        return ServiceStatus::NoHostId;
    }
    if status.failsafe_active {
        return ServiceStatus::Failsafe;
    }
    if status.active_generation == 0 {
        return ServiceStatus::NotHeld;
    }
    match peer {
        Peer::OtherVersion => ServiceStatus::AgentVersion,
        Peer::None => ServiceStatus::WaitingForAgent,
        Peer::Connected => ServiceStatus::AgentConnected,
    }
}

impl ServiceStatus {
    /// The whole datagram: `STATUS=` and the text (ADR 0005 D6).
    pub(crate) const fn datagram(self) -> &'static [u8] {
        match self {
            ServiceStatus::UnprotectedNoHostId => {
                b"STATUS=UNPROTECTED, and no usable host-id: every ruleset is refused"
            }
            ServiceStatus::Unprotected => {
                b"STATUS=UNPROTECTED, the rules are missing or cannot be confirmed"
            }
            ServiceStatus::NoHostId => {
                b"STATUS=rules in place, but no usable host-id: every ruleset is refused"
            }
            ServiceStatus::Failsafe => b"STATUS=failsafe active",
            ServiceStatus::NotHeld => {
                b"STATUS=rules in place, but no ruleset held: changes are not repaired"
            }
            ServiceStatus::AgentVersion => {
                b"STATUS=protected, surma-agent has another protocol version"
            }
            ServiceStatus::WaitingForAgent => b"STATUS=protected, waiting for surma-agent",
            ServiceStatus::AgentConnected => b"STATUS=protected, surma-agent connected",
        }
    }
}
