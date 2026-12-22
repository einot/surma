//! The bootstrap input checks, in temporary directories with `Owners` set to
//! the test user (ADR 0004 D4 file checks, order and outcomes; D15 Tier 2;
//! spec §9, §35).
//!
//! The owner check of a single file cannot be arranged without another user's
//! file, so it is left to review (D15). The owner of a directory can: `Owners`
//! names a uid that is not the test user's.
//!
//! Run with `cargo test -p surma-agent -- --include-ignored`.

#![cfg(target_os = "linux")]
#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::os::unix::fs::symlink;
use std::path::PathBuf;

use common::{HOST_ID, TempDir, chmod, file_of, hex_of, make_dir, mkfifo, vector_key, write_file};
use surma_agent::{
    InputError, InputErrorKind, InputFile, OPEN_FLAGS, Owners, Paths, open_for_reading,
    read_helper_inputs, read_saved_ruleset,
};
use surma_agent_core::{HelperInputs, MAX_SAVED_RULESET, Saved, SavedRuleset};
use surma_ipc::ruleset::Family;

const AGENT_CONF: &str = "[controller]\naddresses = 10.46.10.5, 2001:db8:46:10::5\n\
                          stream_port = 9443\nenrollment_port = 9444\n";
const HOST_ID_TEXT: &str = "00112233-4455-6677-8899-aabbccddeeff\n";
const FAILSAFE_CONF: &str = "[failsafe]\nallow_ssh_from = 10.46.99.0/24\n";

/// A valid layout in a temporary directory:
///
/// ```text
/// etc/agent.conf, etc/ruleset-keys/1.pub        (directories 0755, files 0644)
/// var/host-id, var/ruleset.bin
/// ```
struct Layout {
    dir: TempDir,
    me: u32,
}

impl Layout {
    fn new(label: &str) -> Layout {
        let dir = TempDir::new(label);
        let me = dir.uid();
        let layout = Layout { dir, me };
        make_dir(&layout.config(), 0o755);
        make_dir(&layout.keys(), 0o755);
        make_dir(&layout.state(), 0o755);
        write_file(&layout.agent_conf(), AGENT_CONF.as_bytes(), 0o644);
        let key = format!("{}\n", hex_of(&vector_key(1)));
        write_file(&layout.key_file("1.pub"), key.as_bytes(), 0o644);
        write_file(&layout.host_id(), HOST_ID_TEXT.as_bytes(), 0o644);
        write_file(&layout.ruleset(), &file_of("minimal"), 0o644);
        layout
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("etc")
    }

    fn keys(&self) -> PathBuf {
        self.config().join("ruleset-keys")
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("var")
    }

    fn agent_conf(&self) -> PathBuf {
        self.config().join("agent.conf")
    }

    fn failsafe_conf(&self) -> PathBuf {
        self.config().join("failsafe.conf")
    }

    fn key_file(&self, name: &str) -> PathBuf {
        self.keys().join(name)
    }

    fn host_id(&self) -> PathBuf {
        self.state().join("host-id")
    }

    fn ruleset(&self) -> PathBuf {
        self.state().join("ruleset.bin")
    }

    fn paths(&self) -> Paths {
        Paths {
            config_dir: self.config(),
            state_dir: self.state(),
        }
    }

    fn owners(&self) -> Owners {
        Owners {
            config_uid: self.me,
            state_uid: self.me,
        }
    }

    /// A file of the valid content elsewhere in the temporary directory, for a
    /// symlink to point to.
    fn elsewhere(&self, bytes: &[u8]) -> PathBuf {
        let path = self.dir.path().join("elsewhere");
        write_file(&path, bytes, 0o644);
        path
    }

    fn inputs(&self) -> Result<(HelperInputs, Option<InputError>), InputError> {
        read_helper_inputs(&self.paths(), &self.owners())
    }

    /// The `host_id` and the reason it is unusable, from a call that must
    /// succeed (D4 Reasons: it never stops the start).
    fn host_id_reason(&self) -> (Option<[u8; 16]>, Option<InputError>) {
        let (inputs, reason) = self.inputs().unwrap();
        (inputs.host_id, reason)
    }

    fn saved(&self) -> (Saved, Option<InputError>) {
        read_saved_ruleset(&self.paths(), &self.owners())
    }

    /// The error of `read_helper_inputs`, which must fail.
    fn error(&self) -> InputError {
        self.inputs().unwrap_err()
    }
}

fn error(file: InputFile, kind: InputErrorKind) -> InputError {
    InputError { file, kind }
}

fn saved_minimal() -> Saved {
    Saved::Present(SavedRuleset::new(file_of("minimal")).unwrap())
}

// ---------------------------------------------------------------------------
// OPEN_FLAGS and open_for_reading (D4 step 2)
// ---------------------------------------------------------------------------

#[test]
fn open_flags_value() {
    // O_NONBLOCK (2048) | O_NOCTTY (256)
    assert_eq!(OPEN_FLAGS, 2304);
}

#[test]
#[ignore = "Tier 2: Linux"]
fn open_for_reading_does_not_block_on_a_fifo() {
    let dir = TempDir::new("fifo");
    let path = dir.path().join("fifo");
    mkfifo(&path);

    // A blocking open of a FIFO with no writer waits for one forever, so this
    // test would hang, not fail, if the implementation blocked.
    let opened = open_for_reading(&path);
    assert!(opened.is_ok(), "{:?}", opened.err());
}

// ---------------------------------------------------------------------------
// read_helper_inputs
// ---------------------------------------------------------------------------

#[test]
#[ignore = "Tier 2: Linux"]
fn valid_layout() {
    let l = Layout::new("valid");
    let (inputs, reason) = l.inputs().unwrap();
    assert_eq!(reason, None, "a valid layout has no reason");

    let addresses = &inputs.controller.addresses;
    assert_eq!(addresses.len(), 2);
    assert_eq!(addresses[0].family, Family::Ipv4);
    assert_eq!(addresses[0].addr[..4], [10, 46, 10, 5]);
    assert_eq!(addresses[1].family, Family::Ipv6);
    let second: std::net::Ipv6Addr = "2001:db8:46:10::5".parse().unwrap();
    assert_eq!(addresses[1].addr, second.octets());
    assert_eq!(inputs.controller.stream_port, 9443);
    assert_eq!(inputs.controller.enrollment_port, 9444);
    assert_eq!(inputs.keys.len(), 1);
    assert_eq!(inputs.keys[0].0, 1);
    assert!(inputs.failsafe.is_none());
    assert_eq!(inputs.host_id, Some(HOST_ID));

    // With a failsafe.conf, the failsafe is configured.
    write_file(&l.failsafe_conf(), FAILSAFE_CONF.as_bytes(), 0o644);
    let (inputs, reason) = l.inputs().unwrap();
    assert_eq!(reason, None);
    let failsafe = inputs.failsafe.expect("a failsafe policy");
    assert_eq!(failsafe.len(), 1);
}

#[test]
#[ignore = "Tier 2: Linux"]
fn config_file_failures() {
    use InputErrorKind::{Missing, Mode, NotRegular, Symlink, TooLarge};

    // `InputFile` is not `Copy`.
    fn conf() -> InputFile {
        InputFile::AgentConf
    }

    let l = Layout::new("conf-missing");
    std::fs::remove_file(l.agent_conf()).unwrap();
    assert_eq!(l.error(), error(conf(), Missing));

    let l = Layout::new("conf-symlink");
    let target = l.elsewhere(AGENT_CONF.as_bytes());
    std::fs::remove_file(l.agent_conf()).unwrap();
    symlink(&target, l.agent_conf()).unwrap();
    assert_eq!(l.error(), error(conf(), Symlink));

    let l = Layout::new("conf-directory");
    std::fs::remove_file(l.agent_conf()).unwrap();
    make_dir(&l.agent_conf(), 0o755);
    assert_eq!(l.error(), error(conf(), NotRegular));

    let l = Layout::new("conf-mode");
    chmod(&l.agent_conf(), 0o664);
    assert_eq!(l.error(), error(conf(), Mode));

    let l = Layout::new("conf-large");
    write_file(&l.agent_conf(), &vec![b'#'; 65_537], 0o644);
    assert_eq!(l.error(), error(conf(), TooLarge));

    let l = Layout::new("conf-parse");
    write_file(&l.agent_conf(), b"this is not a line\n", 0o644);
    let got = l.error();
    assert_eq!(got.file, conf());
    assert!(
        matches!(got.kind, InputErrorKind::Parse(_)),
        "a parse error, got {got:?}"
    );
}

#[test]
#[ignore = "Tier 2: Linux"]
fn config_dir_failures() {
    use InputErrorKind::{Missing, Mode, Owner};

    let l = Layout::new("dir-mode");
    chmod(&l.config(), 0o775);
    assert_eq!(l.error(), error(InputFile::ConfigDir, Mode));

    let l = Layout::new("keys-mode");
    chmod(&l.keys(), 0o775);
    assert_eq!(l.error(), error(InputFile::KeysDir, Mode));

    let l = Layout::new("dir-missing");
    std::fs::remove_dir_all(l.config()).unwrap();
    assert_eq!(l.error(), error(InputFile::ConfigDir, Missing));

    // The directory is checked before any file in it (D4 Order): the files are
    // fine, and the error is the directory's.
    let l = Layout::new("dir-owner");
    let owners = Owners {
        config_uid: l.me + 1,
        state_uid: l.me,
    };
    let got = read_helper_inputs(&l.paths(), &owners).unwrap_err();
    assert_eq!(got, error(InputFile::ConfigDir, Owner));
}

#[test]
#[ignore = "Tier 2: Linux"]
fn key_dir_failures() {
    let key = format!("{}\n", hex_of(&vector_key(1)));

    let l = Layout::new("keys-none");
    std::fs::remove_file(l.key_file("1.pub")).unwrap();
    let want = error(InputFile::KeysDir, InputErrorKind::NoKeys);
    assert_eq!(l.error(), want);

    let l = Layout::new("keys-many");
    for id in 2..=17 {
        write_file(&l.key_file(&format!("{id}.pub")), key.as_bytes(), 0o644);
    }
    let want = error(InputFile::KeysDir, InputErrorKind::TooManyKeys);
    assert_eq!(l.error(), want);

    let l = Layout::new("keys-backup");
    write_file(&l.key_file("1.pub~"), key.as_bytes(), 0o644);
    let want = error(InputFile::Key, InputErrorKind::BadKeyName);
    assert_eq!(l.error(), want);

    let l = Layout::new("keys-subdirectory");
    make_dir(&l.key_file("2.pub"), 0o755);
    let want = error(InputFile::Key, InputErrorKind::BadKeyName);
    assert_eq!(l.error(), want);

    let l = Layout::new("keys-content");
    write_file(&l.key_file("1.pub"), b"not a key\n", 0o644);
    let want = error(InputFile::Key, InputErrorKind::BadKey);
    assert_eq!(l.error(), want);
}

#[test]
#[ignore = "Tier 2: Linux"]
fn host_id_failures_do_not_stop_the_start() {
    fn host_id_of(l: &Layout) -> Option<[u8; 16]> {
        l.inputs().unwrap().0.host_id
    }

    let l = Layout::new("host-id-ok");
    assert_eq!(host_id_of(&l), Some(HOST_ID));

    let l = Layout::new("host-id-missing");
    std::fs::remove_file(l.host_id()).unwrap();
    assert_eq!(host_id_of(&l), None);

    let l = Layout::new("host-id-malformed");
    write_file(&l.host_id(), b"not-a-uuid\n", 0o644);
    assert_eq!(host_id_of(&l), None);

    let l = Layout::new("host-id-symlink");
    let target = l.elsewhere(HOST_ID_TEXT.as_bytes());
    std::fs::remove_file(l.host_id()).unwrap();
    symlink(&target, l.host_id()).unwrap();
    assert_eq!(host_id_of(&l), None);

    let l = Layout::new("host-id-mode");
    chmod(&l.host_id(), 0o664);
    assert_eq!(host_id_of(&l), None);

    // A FIFO must be refused without waiting for a writer.
    let l = Layout::new("host-id-fifo");
    std::fs::remove_file(l.host_id()).unwrap();
    mkfifo(&l.host_id());
    assert_eq!(host_id_of(&l), None);

    let l = Layout::new("host-id-state-dir");
    chmod(&l.state(), 0o775);
    assert_eq!(host_id_of(&l), None);
}

// ---------------------------------------------------------------------------
// read_saved_ruleset
// ---------------------------------------------------------------------------

#[test]
#[ignore = "Tier 2: Linux"]
fn saved_ruleset_outcomes() {
    let l = Layout::new("saved-ok");
    assert_eq!(l.saved(), (saved_minimal(), None));

    let l = Layout::new("saved-missing");
    std::fs::remove_file(l.ruleset()).unwrap();
    assert_eq!(l.saved().0, Saved::Missing);

    let l = Layout::new("saved-short");
    let mut file = file_of("minimal");
    file.pop();
    write_file(&l.ruleset(), &file, 0o644);
    assert_eq!(l.saved().0, Saved::Invalid);

    let l = Layout::new("saved-symlink");
    let target = l.elsewhere(&file_of("minimal"));
    std::fs::remove_file(l.ruleset()).unwrap();
    symlink(&target, l.ruleset()).unwrap();
    assert_eq!(l.saved().0, Saved::Invalid);

    // The state directory is not the service user's.
    let l = Layout::new("saved-owner");
    let owners = Owners {
        config_uid: l.me,
        state_uid: l.me + 1,
    };
    assert_eq!(read_saved_ruleset(&l.paths(), &owners).0, Saved::Invalid);

    // A FIFO must be refused without waiting for a writer.
    let l = Layout::new("saved-fifo");
    std::fs::remove_file(l.ruleset()).unwrap();
    mkfifo(&l.ruleset());
    assert_eq!(l.saved().0, Saved::Invalid);

    let l = Layout::new("saved-no-state-dir");
    std::fs::remove_dir_all(l.state()).unwrap();
    assert_eq!(l.saved().0, Saved::Invalid);
}

// ---------------------------------------------------------------------------
// Reasons (D4 Reasons, A45)
// ---------------------------------------------------------------------------

fn reason(file: InputFile, kind: InputErrorKind) -> Option<InputError> {
    Some(error(file, kind))
}

/// `host_id` is None, the call is Ok, and the reason is this one.
fn assert_host_id_reason(l: &Layout, owners: &Owners, want: Option<InputError>) {
    let (inputs, got) = read_helper_inputs(&l.paths(), owners).unwrap();
    assert_eq!(inputs.host_id, None);
    assert_eq!(got, want);
}

#[test]
#[ignore = "Tier 2: Linux"]
fn host_id_reasons() {
    use InputErrorKind::{Malformed, Missing, Mode, NotRegular, Owner, Symlink, TooLarge};

    let l = Layout::new("reason-host-missing");
    std::fs::remove_file(l.host_id()).unwrap();
    assert_host_id_reason(&l, &l.owners(), reason(InputFile::HostId, Missing));

    let l = Layout::new("reason-host-symlink");
    let target = l.elsewhere(HOST_ID_TEXT.as_bytes());
    std::fs::remove_file(l.host_id()).unwrap();
    symlink(&target, l.host_id()).unwrap();
    assert_host_id_reason(&l, &l.owners(), reason(InputFile::HostId, Symlink));

    // World-writable only: a check of group write alone would pass it.
    let l = Layout::new("reason-host-mode");
    chmod(&l.host_id(), 0o646);
    assert_host_id_reason(&l, &l.owners(), reason(InputFile::HostId, Mode));

    // A good UUID, an LF and one more byte: 38 bytes, over the limit of 37.
    let l = Layout::new("reason-host-large");
    let text = format!("{HOST_ID_TEXT}x");
    assert_eq!(text.len(), 38);
    write_file(&l.host_id(), text.as_bytes(), 0o644);
    assert_host_id_reason(&l, &l.owners(), reason(InputFile::HostId, TooLarge));

    // 37 bytes within the limit that are no UUID.
    let l = Layout::new("reason-host-malformed");
    let text = format!("{}\n", "z".repeat(36));
    assert_eq!(text.len(), 37);
    write_file(&l.host_id(), text.as_bytes(), 0o644);
    assert_host_id_reason(&l, &l.owners(), reason(InputFile::HostId, Malformed));

    // The all-zero UUID is invalid.
    let l = Layout::new("reason-host-zero");
    let text = "00000000-0000-0000-0000-000000000000\n";
    write_file(&l.host_id(), text.as_bytes(), 0o644);
    assert_host_id_reason(&l, &l.owners(), reason(InputFile::HostId, Malformed));

    let l = Layout::new("reason-host-fifo");
    std::fs::remove_file(l.host_id()).unwrap();
    mkfifo(&l.host_id());
    assert_host_id_reason(&l, &l.owners(), reason(InputFile::HostId, NotRegular));

    // A failed check of the state directory is reported as the directory.
    let l = Layout::new("reason-state-missing");
    std::fs::remove_dir_all(l.state()).unwrap();
    assert_host_id_reason(&l, &l.owners(), reason(InputFile::StateDir, Missing));

    let l = Layout::new("reason-state-mode");
    chmod(&l.state(), 0o757);
    assert_host_id_reason(&l, &l.owners(), reason(InputFile::StateDir, Mode));

    let l = Layout::new("reason-state-owner");
    let owners = Owners {
        config_uid: l.me,
        state_uid: l.me + 1,
    };
    assert_host_id_reason(&l, &owners, reason(InputFile::StateDir, Owner));
}

/// The saved ruleset and its reason, and `read_helper_inputs` still Ok.
fn assert_saved_reason(l: &Layout, owners: &Owners, saved: Saved, want: Option<InputError>) {
    assert_eq!(read_saved_ruleset(&l.paths(), owners), (saved, want));
    assert!(read_helper_inputs(&l.paths(), owners).is_ok());
}

#[test]
#[ignore = "Tier 2: Linux"]
fn saved_ruleset_reasons() {
    use InputErrorKind::{Malformed, Missing, Mode, NotRegular, Owner, Symlink, TooLarge};

    let l = Layout::new("reason-saved-missing");
    std::fs::remove_file(l.ruleset()).unwrap();
    let want = reason(InputFile::SavedRuleset, Missing);
    assert_saved_reason(&l, &l.owners(), Saved::Missing, want);

    let l = Layout::new("reason-saved-symlink");
    let target = l.elsewhere(&file_of("minimal"));
    std::fs::remove_file(l.ruleset()).unwrap();
    symlink(&target, l.ruleset()).unwrap();
    let want = reason(InputFile::SavedRuleset, Symlink);
    assert_saved_reason(&l, &l.owners(), Saved::Invalid, want);

    // World-writable only.
    let l = Layout::new("reason-saved-mode");
    chmod(&l.ruleset(), 0o646);
    let want = reason(InputFile::SavedRuleset, Mode);
    assert_saved_reason(&l, &l.owners(), Saved::Invalid, want);

    let l = Layout::new("reason-saved-large");
    write_file(&l.ruleset(), &vec![0u8; MAX_SAVED_RULESET + 1], 0o644);
    let want = reason(InputFile::SavedRuleset, TooLarge);
    assert_saved_reason(&l, &l.owners(), Saved::Invalid, want);

    let l = Layout::new("reason-saved-short");
    let mut file = file_of("minimal");
    file.pop();
    write_file(&l.ruleset(), &file, 0o644);
    let want = reason(InputFile::SavedRuleset, Malformed);
    assert_saved_reason(&l, &l.owners(), Saved::Invalid, want);

    let l = Layout::new("reason-saved-fifo");
    std::fs::remove_file(l.ruleset()).unwrap();
    mkfifo(&l.ruleset());
    let want = reason(InputFile::SavedRuleset, NotRegular);
    assert_saved_reason(&l, &l.owners(), Saved::Invalid, want);

    let l = Layout::new("reason-saved-no-state-dir");
    std::fs::remove_dir_all(l.state()).unwrap();
    let want = reason(InputFile::StateDir, Missing);
    assert_saved_reason(&l, &l.owners(), Saved::Invalid, want);

    // The state directory is a symlink to a good one.
    let l = Layout::new("reason-saved-state-symlink");
    let real = l.dir.path().join("var-real");
    std::fs::rename(l.state(), &real).unwrap();
    symlink(&real, l.state()).unwrap();
    let want = reason(InputFile::StateDir, Symlink);
    assert_saved_reason(&l, &l.owners(), Saved::Invalid, want);

    let l = Layout::new("reason-saved-state-owner");
    let owners = Owners {
        config_uid: l.me,
        state_uid: l.me + 1,
    };
    let want = reason(InputFile::StateDir, Owner);
    assert_saved_reason(&l, &owners, Saved::Invalid, want);
}

// ---------------------------------------------------------------------------
// The mode check, the size limits and symlinks (D4 file checks)
// ---------------------------------------------------------------------------

/// `mode & 0o022` must be 0: world-writable alone must fail. 0o646 and 0o757
/// set the world bit without the group bit.
#[test]
#[ignore = "Tier 2: Linux"]
fn world_writable_alone_fails_the_mode_check() {
    use InputErrorKind::Mode;

    let l = Layout::new("world-agent-conf");
    chmod(&l.agent_conf(), 0o646);
    assert_eq!(l.error(), error(InputFile::AgentConf, Mode));

    let l = Layout::new("world-failsafe-conf");
    write_file(&l.failsafe_conf(), FAILSAFE_CONF.as_bytes(), 0o646);
    assert_eq!(l.error(), error(InputFile::FailsafeConf, Mode));

    let l = Layout::new("world-key");
    chmod(&l.key_file("1.pub"), 0o646);
    assert_eq!(l.error(), error(InputFile::Key, Mode));

    let l = Layout::new("world-config-dir");
    chmod(&l.config(), 0o757);
    assert_eq!(l.error(), error(InputFile::ConfigDir, Mode));

    let l = Layout::new("world-keys-dir");
    chmod(&l.keys(), 0o757);
    assert_eq!(l.error(), error(InputFile::KeysDir, Mode));
}

/// `MIN` plus comment lines of at most 1,024 bytes each, `total` bytes long.
fn padded_agent_conf(total: usize) -> Vec<u8> {
    let mut s = String::from(AGENT_CONF);
    while s.len() < total {
        let chunk = (total - s.len()).min(1_025);
        if chunk == 1 {
            s.push('\n');
        } else {
            s.push('#');
            s.push_str(&"a".repeat(chunk - 2));
            s.push('\n');
        }
    }
    assert_eq!(s.len(), total);
    s.into_bytes()
}

#[test]
#[ignore = "Tier 2: Linux"]
fn size_limits_are_exact() {
    // A key file: 65 bytes are accepted (the valid layout), 66 are not.
    let l = Layout::new("size-key");
    let mut bytes = format!("{}\n", hex_of(&vector_key(1))).into_bytes();
    assert_eq!(bytes.len(), 65);
    bytes.push(b'x');
    write_file(&l.key_file("1.pub"), &bytes, 0o644);
    assert_eq!(l.error(), error(InputFile::Key, InputErrorKind::TooLarge));

    // agent.conf: exactly 65,536 bytes are accepted.
    let l = Layout::new("size-conf-at-limit");
    write_file(&l.agent_conf(), &padded_agent_conf(65_536), 0o644);
    let (_, got) = l.inputs().unwrap();
    assert_eq!(got, None);

    let l = Layout::new("size-conf-over");
    write_file(&l.agent_conf(), &padded_agent_conf(65_537), 0o644);
    let want = error(InputFile::AgentConf, InputErrorKind::TooLarge);
    assert_eq!(l.error(), want);
}

#[test]
#[ignore = "Tier 2: Linux"]
fn a_symlinked_key_entry_is_refused() {
    let l = Layout::new("key-symlink");
    let key = format!("{}\n", hex_of(&vector_key(1)));
    let target = l.elsewhere(key.as_bytes());
    std::fs::remove_file(l.key_file("1.pub")).unwrap();
    symlink(&target, l.key_file("1.pub")).unwrap();
    let want = error(InputFile::Key, InputErrorKind::Symlink);
    assert_eq!(l.error(), want);
}

#[test]
#[ignore = "Tier 2: Linux"]
fn failsafe_conf_failures() {
    let l = Layout::new("failsafe-symlink");
    let target = l.elsewhere(FAILSAFE_CONF.as_bytes());
    symlink(&target, l.failsafe_conf()).unwrap();
    let want = error(InputFile::FailsafeConf, InputErrorKind::Symlink);
    assert_eq!(l.error(), want);

    let l = Layout::new("failsafe-large");
    write_file(&l.failsafe_conf(), &vec![b'#'; 65_537], 0o644);
    let want = error(InputFile::FailsafeConf, InputErrorKind::TooLarge);
    assert_eq!(l.error(), want);

    let l = Layout::new("failsafe-parse");
    write_file(&l.failsafe_conf(), b"this is not a line\n", 0o644);
    let got = l.error();
    assert_eq!(got.file, InputFile::FailsafeConf);
    assert!(
        matches!(got.kind, InputErrorKind::Parse(_)),
        "a parse error, got {got:?}"
    );
}
