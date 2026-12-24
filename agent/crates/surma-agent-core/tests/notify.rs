//! `NOTIFY_SOCKET` targets and notices (ADR 0004 D8; ADR 0005 "Behaviour per
//! call").

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::borrow::Cow;

use surma_agent_core::{Notice, NotifyTarget, ServiceStatus, notify_target};
use surma_nft::Millis;

fn target(value: &[u8]) -> Option<NotifyTarget> {
    notify_target(Some(value))
}

#[test]
fn notify_targets() {
    assert_eq!(notify_target(None), Some(NotifyTarget::None));
    assert_eq!(
        target(b"/run/systemd/notify"),
        Some(NotifyTarget::Path(b"/run/systemd/notify".to_vec()))
    );

    // A path of 1 to 107 bytes.
    let path = [b"/".as_slice(), &[b'a'; 106]].concat();
    assert_eq!(path.len(), 107);
    assert_eq!(target(&path), Some(NotifyTarget::Path(path.clone())));
    let mut too_long = path;
    too_long.push(b'a');
    assert_eq!(target(&too_long), None);

    // An abstract name of 0 to 107 bytes after the `@`.
    assert_eq!(
        target(b"@abc"),
        Some(NotifyTarget::Abstract(b"abc".to_vec()))
    );
    assert_eq!(target(b"@"), Some(NotifyTarget::Abstract(Vec::new())));
    let name = [b'a'; 107];
    let abstract_name = [b"@".as_slice(), &name].concat();
    assert_eq!(
        target(&abstract_name),
        Some(NotifyTarget::Abstract(name.to_vec()))
    );
    let mut too_long = abstract_name;
    too_long.push(b'a');
    assert_eq!(target(&too_long), None);

    let invalid: [&[u8]; 4] = [b"", b"run/x", b"vsock:2:1234", b"/a\0b"];
    for value in invalid {
        assert_eq!(target(value), None, "{value:?}");
    }
}

/// The datagram of `notice`, which must be `want` and must not be allocated.
fn assert_borrowed(notice: Notice, want: &[u8]) {
    let got = notice.datagram();
    assert_eq!(&*got, want, "{notice:?}");
    assert!(matches!(got, Cow::Borrowed(_)), "{notice:?}");
}

#[test]
fn notices() {
    assert_borrowed(Notice::Ready, b"READY=1");
    assert_borrowed(Notice::Watchdog, b"WATCHDOG=1");
}

#[test]
fn status_notices_carry_the_fixed_texts() {
    let rows: [(ServiceStatus, &[u8]); 8] = [
        (
            ServiceStatus::UnprotectedNoHostId,
            b"STATUS=UNPROTECTED, and no usable host-id: every ruleset is refused",
        ),
        (
            ServiceStatus::Unprotected,
            b"STATUS=UNPROTECTED, the rules are missing or cannot be confirmed",
        ),
        (
            ServiceStatus::NoHostId,
            b"STATUS=rules in place, but no usable host-id: every ruleset is refused",
        ),
        (ServiceStatus::Failsafe, b"STATUS=failsafe active"),
        (
            ServiceStatus::NotHeld,
            b"STATUS=rules in place, but no ruleset held: changes are not repaired",
        ),
        (
            ServiceStatus::AgentVersion,
            b"STATUS=protected, surma-agent has another protocol version",
        ),
        (
            ServiceStatus::WaitingForAgent,
            b"STATUS=protected, waiting for surma-agent",
        ),
        (
            ServiceStatus::AgentConnected,
            b"STATUS=protected, surma-agent connected",
        ),
    ];
    for (status, want) in rows {
        assert_borrowed(Notice::Status(status), want);
    }
}

#[test]
fn extend_start_gives_the_time_in_microseconds() {
    let rows: [(u64, &[u8]); 4] = [
        (1, b"EXTEND_TIMEOUT_USEC=1000"),
        (45_000, b"EXTEND_TIMEOUT_USEC=45000000"),
        (315_000, b"EXTEND_TIMEOUT_USEC=315000000"),
        // The multiplication saturates.
        (u64::MAX, b"EXTEND_TIMEOUT_USEC=18446744073709551615"),
    ];
    for (millis, want) in rows {
        let got = Notice::ExtendStart(Millis(millis)).datagram();
        assert_eq!(&*got, want, "{millis}");
        assert!(matches!(got, Cow::Owned(_)), "{millis}");
    }
}
