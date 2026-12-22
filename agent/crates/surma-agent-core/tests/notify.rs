//! `NOTIFY_SOCKET` targets and notices (ADR 0004 D8).

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use surma_agent_core::{Notice, NotifyTarget, notify_target};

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

#[test]
fn notices() {
    assert_eq!(Notice::Ready.datagram(), &b"READY=1"[..]);
    assert_eq!(Notice::Watchdog.datagram(), &b"WATCHDOG=1"[..]);
}
