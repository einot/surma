//! The bootstrap input checks, in temporary directories with `Owners` set to
//! the test user (ADR 0004 D4 file checks, order and outcomes; D15 Tier 2;
//! ADR 0005 D2, D7 and U13, the three configuration files; spec §9, §35).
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
    read_agent_conf, read_helper_inputs, read_saved_ruleset,
};
use surma_agent_core::{
    HelperConfig, HelperInputs, MAX_SAVED_RULESET, ParseError, ParseErrorKind, Saved, SavedRuleset,
};
use surma_ipc::ruleset::Family;
use surma_nft::Millis;

const SURMA_CONF: &str = "[controller]\naddresses = 10.46.10.5, 2001:db8:46:10::5\n\
                          stream_port = 9443\nenrollment_port = 9444\n";
const AGENT_CONF: &str = "[controller]\nendpoint = surma.example.com\n";
const HELPER_CONF: &str = "[timers]\nboot_wait_limit = 60\n";
const BAD_LINE: &[u8] = b"this is not a line\n";
const HOST_ID_TEXT: &str = "00112233-4455-6677-8899-aabbccddeeff\n";
const FAILSAFE_CONF: &str = "[failsafe]\nallow_ssh_from = 10.46.99.0/24\n";

/// A valid layout in a temporary directory:
///
/// ```text
/// etc/surma.conf, etc/agent.conf, etc/ruleset-keys/1.pub
///                                              (directories 0755, files 0644)
/// var/host-id, var/ruleset.bin
/// (no etc/helper.conf)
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
        write_file(&layout.surma_conf(), SURMA_CONF.as_bytes(), 0o644);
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

    fn surma_conf(&self) -> PathBuf {
        self.config().join("surma.conf")
    }

    fn agent_conf(&self) -> PathBuf {
        self.config().join("agent.conf")
    }

    fn helper_conf(&self) -> PathBuf {
        self.config().join("helper.conf")
    }

    /// `read_agent_conf`, without the value, which has no field yet.
    fn agent(&self) -> Result<(), InputError> {
        read_agent_conf(&self.paths(), &self.owners()).map(|_| ())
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
    assert!(inputs.helper.is_none(), "no helper.conf in the layout");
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
        InputFile::SurmaConf
    }

    let l = Layout::new("conf-missing");
    std::fs::remove_file(l.surma_conf()).unwrap();
    assert_eq!(l.error(), error(conf(), Missing));

    let l = Layout::new("conf-symlink");
    let target = l.elsewhere(SURMA_CONF.as_bytes());
    std::fs::remove_file(l.surma_conf()).unwrap();
    symlink(&target, l.surma_conf()).unwrap();
    assert_eq!(l.error(), error(conf(), Symlink));

    let l = Layout::new("conf-directory");
    std::fs::remove_file(l.surma_conf()).unwrap();
    make_dir(&l.surma_conf(), 0o755);
    assert_eq!(l.error(), error(conf(), NotRegular));

    let l = Layout::new("conf-mode");
    chmod(&l.surma_conf(), 0o664);
    assert_eq!(l.error(), error(conf(), Mode));

    let l = Layout::new("conf-large");
    write_file(&l.surma_conf(), &vec![b'#'; 65_537], 0o644);
    assert_eq!(l.error(), error(conf(), TooLarge));

    let l = Layout::new("conf-parse");
    write_file(&l.surma_conf(), BAD_LINE, 0o644);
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

    let l = Layout::new("world-surma-conf");
    chmod(&l.surma_conf(), 0o646);
    assert_eq!(l.error(), error(InputFile::SurmaConf, Mode));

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

/// `base` plus comment lines of at most 1,024 bytes each, `total` bytes long.
fn padded(base: &str, total: usize) -> Vec<u8> {
    let mut s = String::from(base);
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

    // surma.conf: exactly 65,536 bytes are accepted.
    let l = Layout::new("size-conf-at-limit");
    write_file(&l.surma_conf(), &padded(SURMA_CONF, 65_536), 0o644);
    let (_, got) = l.inputs().unwrap();
    assert_eq!(got, None);

    let l = Layout::new("size-conf-over");
    write_file(&l.surma_conf(), &padded(SURMA_CONF, 65_537), 0o644);
    let want = error(InputFile::SurmaConf, InputErrorKind::TooLarge);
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

// ---------------------------------------------------------------------------
// helper.conf and agent.conf (ADR 0005 D2, D7)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "Tier 2: Linux"]
fn helper_conf_is_optional() {
    let limit = |millis| {
        Some(HelperConfig {
            boot_wait_limit: Millis(millis),
        })
    };

    let l = Layout::new("helper-conf");
    let (inputs, reason) = l.inputs().unwrap();
    assert_eq!(inputs.helper, None);
    assert_eq!(reason, None);

    write_file(&l.helper_conf(), HELPER_CONF.as_bytes(), 0o644);
    assert_eq!(l.inputs().unwrap().0.helper, limit(60_000));

    write_file(&l.helper_conf(), b"", 0o644);
    assert_eq!(l.inputs().unwrap().0.helper, limit(30_000));
}

#[test]
#[ignore = "Tier 2: Linux"]
fn agent_conf_is_required() {
    let l = Layout::new("agent-conf");
    assert_eq!(l.agent(), Ok(()));

    std::fs::remove_file(l.agent_conf()).unwrap();
    let want = error(InputFile::AgentConf, InputErrorKind::Missing);
    assert_eq!(l.agent(), Err(want));
}

/// One of the two files that one service alone reads.
struct OwnFile {
    name: &'static str,
    valid: &'static str,
    file: fn() -> InputFile,
    read: fn(&Layout) -> Result<(), InputError>,
}

impl OwnFile {
    /// A layout with a valid copy of the file, and the file's path.
    fn layout(&self, case: &str) -> (Layout, PathBuf) {
        let layout = Layout::new(&format!("{}-{case}", self.name));
        let path = layout.config().join(self.name);
        write_file(&path, self.valid.as_bytes(), 0o644);
        (layout, path)
    }

    fn assert_error(&self, layout: &Layout, kind: InputErrorKind) {
        let want = error((self.file)(), kind);
        assert_eq!((self.read)(layout), Err(want), "{}", self.name);
    }
}

fn own_files() -> [OwnFile; 2] {
    [
        OwnFile {
            name: "helper.conf",
            valid: HELPER_CONF,
            file: || InputFile::HelperConf,
            read: |l| l.inputs().map(|_| ()),
        },
        OwnFile {
            name: "agent.conf",
            valid: AGENT_CONF,
            file: || InputFile::AgentConf,
            read: Layout::agent,
        },
    ]
}

/// Only a name that does not exist is "missing" (D7): each of these is an
/// error, and for helper.conf never the defaults.
#[test]
#[ignore = "Tier 2: Linux"]
fn a_faulty_own_file_is_an_error() {
    use InputErrorKind::{Io, Mode, NotRegular, Symlink, TooLarge};

    for f in own_files() {
        let (l, path) = f.layout("symlink");
        let target = l.elsewhere(f.valid.as_bytes());
        std::fs::remove_file(&path).unwrap();
        symlink(&target, &path).unwrap();
        f.assert_error(&l, Symlink);

        let (l, path) = f.layout("dangling");
        std::fs::remove_file(&path).unwrap();
        symlink(l.dir.path().join("nowhere"), &path).unwrap();
        f.assert_error(&l, Symlink);

        let (l, path) = f.layout("directory");
        std::fs::remove_file(&path).unwrap();
        make_dir(&path, 0o755);
        f.assert_error(&l, NotRegular);

        for mode in [0o664, 0o646] {
            let (l, path) = f.layout("mode");
            chmod(&path, mode);
            f.assert_error(&l, Mode);
        }

        // EACCES: the tests run as an ordinary user.
        let (l, path) = f.layout("unreadable");
        chmod(&path, 0o000);
        f.assert_error(&l, Io { errno: 13 });

        let (l, path) = f.layout("large");
        write_file(&path, &vec![b'#'; 65_537], 0o644);
        f.assert_error(&l, TooLarge);

        let (l, path) = f.layout("at-limit");
        write_file(&path, &padded(f.valid, 65_536), 0o644);
        assert_eq!((f.read)(&l), Ok(()), "{}", f.name);

        let (l, path) = f.layout("parse");
        write_file(&path, BAD_LINE, 0o644);
        let got = (f.read)(&l).unwrap_err();
        assert_eq!(got.file, (f.file)());
        assert!(
            matches!(got.kind, InputErrorKind::Parse(_)),
            "a parse error, got {got:?}"
        );
    }
}

/// D7 order: the directory, surma.conf, helper.conf, failsafe.conf.
#[test]
#[ignore = "Tier 2: Linux"]
fn the_first_faulty_file_wins() {
    let l = Layout::new("order-surma-helper");
    write_file(&l.surma_conf(), BAD_LINE, 0o644);
    write_file(&l.helper_conf(), BAD_LINE, 0o644);
    assert_eq!(l.error().file, InputFile::SurmaConf);

    let l = Layout::new("order-helper-failsafe");
    write_file(&l.helper_conf(), BAD_LINE, 0o644);
    write_file(&l.failsafe_conf(), BAD_LINE, 0o644);
    assert_eq!(l.error().file, InputFile::HelperConf);

    let l = Layout::new("order-dir-surma");
    write_file(&l.surma_conf(), BAD_LINE, 0o644);
    chmod(&l.config(), 0o775);
    assert_eq!(l.error(), error(InputFile::ConfigDir, InputErrorKind::Mode));
}

#[test]
#[ignore = "Tier 2: Linux"]
fn each_service_reads_only_its_own_file() {
    let l = Layout::new("apart-agent-missing");
    std::fs::remove_file(l.agent_conf()).unwrap();
    assert!(l.inputs().is_ok());

    let l = Layout::new("apart-agent-malformed");
    write_file(&l.agent_conf(), BAD_LINE, 0o644);
    assert!(l.inputs().is_ok());

    let l = Layout::new("apart-agent-unreadable");
    chmod(&l.agent_conf(), 0o000);
    assert!(l.inputs().is_ok());

    let l = Layout::new("apart-helper-malformed");
    write_file(&l.helper_conf(), BAD_LINE, 0o644);
    assert_eq!(l.agent(), Ok(()));
}

/// An `agent.conf` of ADR 0004 is never accepted in silence (D2).
#[test]
#[ignore = "Tier 2: Linux"]
fn an_old_agent_conf_is_refused() {
    let old = "[controller]\nendpoint = surma.example.com\nstream_port = 9443\n\
               enrollment_port = 9444\naddresses = 10.46.10.5\n\
               ca_cert = /etc/surma/ca.pem\n";

    // Beside surma.conf: the first key that moved, on line 3.
    let l = Layout::new("old-beside");
    write_file(&l.agent_conf(), old.as_bytes(), 0o644);
    let kind = InputErrorKind::Parse(ParseError {
        line: 3,
        kind: ParseErrorKind::UnknownKey,
    });
    assert_eq!(l.agent(), Err(error(InputFile::AgentConf, kind)));

    // Without surma.conf: that file is missing.
    std::fs::remove_file(l.surma_conf()).unwrap();
    let want = error(InputFile::SurmaConf, InputErrorKind::Missing);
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
