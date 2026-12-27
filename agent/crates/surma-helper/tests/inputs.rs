//! `read_helper_inputs` in temporary directories with `Owners` set to the test
//! user and the directory's group (ADR 0004 D4 file checks, order and
//! outcomes; ADR 0005 D2, D7 step 5, D8, U13, U17, "Public interfaces",
//! `surma-agent-io` and `surma-helper`, and "Test plan"; spec §9, §35). The
//! host ID is `identity/host-id` below the configuration directory, and the
//! state directory is not used.
//!
//! Another owner or group of a single file cannot be arranged without
//! privileges. A wrong owner or group is therefore made in `Owners`, and then
//! shows at the first path that is judged by that value. The tests must run as
//! an ordinary user.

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

use std::os::unix::fs::{MetadataExt, symlink};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use common::{HOST_ID, TempDir, chmod, hex_of, make_dir, mkfifo, vector_key, write_file};
use surma_agent_core::{HelperConfig, HelperInputs};
use surma_agent_io::{
    Access, InputError, InputErrorKind, InputFile, Owners, Paths, Required, WrongAccess,
};
use surma_helper::read_helper_inputs;
use surma_ipc::ruleset::Family;
use surma_nft::Millis;

const SURMA_CONF: &str = "[controller]\naddresses = 10.46.10.5, 2001:db8:46:10::5\n\
                          stream_port = 9443\nenrollment_port = 9444\n";
const AGENT_CONF: &str = "[controller]\nendpoint = surma.example.com\n";
const HELPER_CONF: &str = "[timers]\nboot_wait_limit = 60\n";
const BAD_LINE: &[u8] = b"this is not a line\n";
const HOST_ID_TEXT: &str = "00112233-4455-6677-8899-aabbccddeeff\n";
const FAILSAFE_CONF: &str = "[failsafe]\nallow_ssh_from = 10.46.99.0/24\n";

/// `max_mode` and `min_mode` of `ConfigDir` and `IdentityDir` (ADR 0005,
/// "Public interfaces", the table of `Owners::required`).
const DIR: (u32, u32) = (0o750, 0o010);
/// The same for `KeysDir`.
const KEYS: (u32, u32) = (0o750, 0o050);
/// The same for every file of `/etc/surma`.
const FILE: (u32, u32) = (0o640, 0o040);

/// A valid layout in a temporary directory:
///
/// ```text
/// etc/surma.conf, etc/agent.conf, etc/ruleset-keys/1.pub,
/// etc/identity/host-id                         (directories 0750, files 0640)
/// (no etc/helper.conf, no var)
/// ```
///
/// Everything belongs to the test user and to the directory's group.
struct Layout {
    dir: TempDir,
    me: u32,
    gid: u32,
}

impl Layout {
    fn new(label: &str) -> Layout {
        let dir = TempDir::new(label);
        let me = dir.uid();
        assert_ne!(me, 0, "these tests must run as an ordinary user, not root");
        let gid = std::fs::metadata(dir.path()).unwrap().gid();
        let layout = Layout { dir, me, gid };
        make_dir(&layout.config(), 0o750);
        make_dir(&layout.keys(), 0o750);
        make_dir(&layout.identity(), 0o750);
        write_file(&layout.surma_conf(), SURMA_CONF.as_bytes(), 0o640);
        write_file(&layout.agent_conf(), AGENT_CONF.as_bytes(), 0o640);
        let key = format!("{}\n", hex_of(&vector_key(1)));
        write_file(&layout.key_file("1.pub"), key.as_bytes(), 0o640);
        write_file(&layout.host_id(), HOST_ID_TEXT.as_bytes(), 0o640);
        layout
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("etc")
    }

    fn keys(&self) -> PathBuf {
        self.config().join("ruleset-keys")
    }

    fn identity(&self) -> PathBuf {
        self.config().join("identity")
    }

    /// Not made by `new`.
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

    fn failsafe_conf(&self) -> PathBuf {
        self.config().join("failsafe.conf")
    }

    fn key_file(&self, name: &str) -> PathBuf {
        self.keys().join(name)
    }

    fn host_id(&self) -> PathBuf {
        self.identity().join("host-id")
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
            own_gid: self.gid,
            shared_gid: self.gid,
        }
    }

    /// What is reported for a path of this layout with the mode `found`, when
    /// `owners()` is used and `bits` are the path's `max_mode` and `min_mode`.
    fn wrong(&self, bits: (u32, u32), found: u32) -> WrongAccess {
        WrongAccess {
            found: Access {
                uid: self.me,
                gid: self.gid,
                mode: found,
            },
            required: Required {
                uid: self.me,
                gid: Some(self.gid),
                max_mode: bits.0,
                min_mode: bits.1,
            },
        }
    }

    fn mode(&self, bits: (u32, u32), found: u32) -> InputErrorKind {
        InputErrorKind::Mode(self.wrong(bits, found))
    }

    /// A file of the valid content elsewhere in the temporary directory, for a
    /// symlink to point to.
    fn elsewhere(&self, bytes: &[u8]) -> PathBuf {
        let path = self.dir.path().join("elsewhere");
        write_file(&path, bytes, 0o640);
        path
    }

    fn inputs(&self) -> Result<(HelperInputs, Option<InputError>), InputError> {
        read_helper_inputs(&self.paths(), &self.owners())
    }

    /// The `host_id` and the reason it is unusable, from a call that must
    /// succeed.
    fn host_id_reason(&self) -> (Option<[u8; 16]>, Option<InputError>) {
        let (inputs, reason) = self.inputs().unwrap();
        (inputs.host_id, reason)
    }

    /// The error of `read_helper_inputs`, which must fail.
    fn error(&self) -> InputError {
        self.error_with(&self.owners())
    }

    /// As `error`, with other `Owners`.
    fn error_with(&self, owners: &Owners) -> InputError {
        match read_helper_inputs(&self.paths(), owners) {
            Ok(_) => panic!("read_helper_inputs succeeded"),
            Err(error) => error,
        }
    }
}

fn error(file: InputFile, kind: InputErrorKind) -> InputError {
    InputError { file, kind }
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
fn valid_layout() {
    let l = Layout::new("in-valid");
    assert!(!l.state().exists(), "there is no state directory");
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
    write_file(&l.failsafe_conf(), FAILSAFE_CONF.as_bytes(), 0o640);
    let (inputs, reason) = l.inputs().unwrap();
    assert_eq!(reason, None);
    let failsafe = inputs.failsafe.expect("a failsafe policy");
    assert_eq!(failsafe.len(), 1);
}

/// A stricter mode that still lets the group in is accepted (ADR 0005 D2).
#[test]
fn a_stricter_mode_is_accepted() {
    let l = Layout::new("stricter");
    write_file(&l.helper_conf(), HELPER_CONF.as_bytes(), 0o440);
    write_file(&l.failsafe_conf(), FAILSAFE_CONF.as_bytes(), 0o440);
    chmod(&l.surma_conf(), 0o440);
    chmod(&l.key_file("1.pub"), 0o440);
    chmod(&l.host_id(), 0o440);
    chmod(&l.keys(), 0o550);
    chmod(&l.identity(), 0o550);
    chmod(&l.config(), 0o550);
    let got = l.inputs().map(|(inputs, reason)| (inputs.host_id, reason));
    // Writable again, so that the temporary directory can be removed.
    chmod(&l.config(), 0o750);
    chmod(&l.keys(), 0o750);
    chmod(&l.identity(), 0o750);
    assert_eq!(got, Ok((Some(HOST_ID), None)));
}

// ---------------------------------------------------------------------------
// The directory, surma.conf and the keys
// ---------------------------------------------------------------------------

#[test]
fn surma_conf_failures() {
    use InputErrorKind::{Missing, NotRegular, Symlink, TooLarge};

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
    make_dir(&l.surma_conf(), 0o750);
    assert_eq!(l.error(), error(conf(), NotRegular));

    for mode in [0o644, 0o664] {
        let l = Layout::new("conf-mode");
        chmod(&l.surma_conf(), mode);
        let want = error(conf(), l.mode(FILE, mode));
        assert_eq!(l.error(), want);
    }

    let l = Layout::new("conf-large");
    write_file(&l.surma_conf(), &vec![b'#'; 65_537], 0o640);
    assert_eq!(l.error(), error(conf(), TooLarge));

    let l = Layout::new("conf-parse");
    write_file(&l.surma_conf(), BAD_LINE, 0o640);
    let got = l.error();
    assert_eq!(got.file, conf());
    assert!(
        matches!(got.kind, InputErrorKind::Parse(_)),
        "a parse error, got {got:?}"
    );
}

#[test]
fn config_dir_failures() {
    use InputErrorKind::Missing;

    for mode in [0o755, 0o775] {
        let l = Layout::new("dir-mode");
        chmod(&l.config(), mode);
        let want = error(InputFile::ConfigDir, l.mode(DIR, mode));
        assert_eq!(l.error(), want);
    }

    for mode in [0o755, 0o775] {
        let l = Layout::new("keys-mode");
        chmod(&l.keys(), mode);
        let want = error(InputFile::KeysDir, l.mode(KEYS, mode));
        assert_eq!(l.error(), want);
    }

    let l = Layout::new("dir-missing");
    std::fs::remove_dir_all(l.config()).unwrap();
    assert_eq!(l.error(), error(InputFile::ConfigDir, Missing));

    // The directory is checked before any file in it: the files are fine, and
    // the error is the directory's.
    let l = Layout::new("dir-owner");
    let mut owners = l.owners();
    owners.config_uid += 1;
    let mut wrong = l.wrong(DIR, 0o750);
    wrong.required.uid = l.me + 1;
    let want = error(InputFile::ConfigDir, InputErrorKind::Owner(wrong));
    assert_eq!(l.error_with(&owners), want);
    assert!(want.kind.is_access_fault());
}

// ---------------------------------------------------------------------------
// Owner and group (ADR 0005 D2, U17)
// ---------------------------------------------------------------------------

/// `/etc/surma` is judged by `shared_gid`.
#[test]
fn a_wrong_shared_gid_is_the_config_directory_s_error() {
    let l = Layout::new("group-shared");
    let mut owners = l.owners();
    owners.shared_gid += 1;
    let mut wrong = l.wrong(DIR, 0o750);
    wrong.required.gid = Some(l.gid + 1);
    let want = error(InputFile::ConfigDir, InputErrorKind::Group(wrong));
    assert_eq!(l.error_with(&owners), want);
    assert!(want.kind.is_access_fault());
}

/// `helper.conf`, `failsafe.conf` and `ruleset-keys/` are judged by `own_gid`,
/// in this order. `/etc/surma` and `surma.conf`, before them, are not.
#[test]
fn a_wrong_own_gid_is_the_error_of_the_first_of_the_helper_s_paths() {
    fn check(l: &Layout, file: InputFile, bits: (u32, u32), found: u32) {
        let mut owners = l.owners();
        owners.own_gid += 1;
        let mut wrong = l.wrong(bits, found);
        wrong.required.gid = Some(l.gid + 1);
        let want = error(file, InputErrorKind::Group(wrong));
        assert_eq!(l.error_with(&owners), want);
    }

    let l = Layout::new("group-helper-conf");
    write_file(&l.helper_conf(), HELPER_CONF.as_bytes(), 0o640);
    write_file(&l.failsafe_conf(), FAILSAFE_CONF.as_bytes(), 0o640);
    check(&l, InputFile::HelperConf, FILE, 0o640);

    let l = Layout::new("group-failsafe-conf");
    write_file(&l.failsafe_conf(), FAILSAFE_CONF.as_bytes(), 0o640);
    check(&l, InputFile::FailsafeConf, FILE, 0o640);

    let l = Layout::new("group-keys-dir");
    check(&l, InputFile::KeysDir, KEYS, 0o750);
}

#[test]
fn owner_group_and_mode_are_judged_in_this_order() {
    let l = Layout::new("check-order");
    chmod(&l.config(), 0o755);

    let mut owners = l.owners();
    owners.config_uid += 1;
    owners.shared_gid += 1;
    let mut wrong = l.wrong(DIR, 0o755);
    wrong.required.uid = l.me + 1;
    wrong.required.gid = Some(l.gid + 1);
    let want = error(InputFile::ConfigDir, InputErrorKind::Owner(wrong));
    assert_eq!(l.error_with(&owners), want);

    let mut owners = l.owners();
    owners.shared_gid += 1;
    let mut wrong = l.wrong(DIR, 0o755);
    wrong.required.gid = Some(l.gid + 1);
    let want = error(InputFile::ConfigDir, InputErrorKind::Group(wrong));
    assert_eq!(l.error_with(&owners), want);

    let want = error(InputFile::ConfigDir, l.mode(DIR, 0o755));
    assert_eq!(l.error(), want);
}

#[test]
fn key_dir_failures() {
    let key = format!("{}\n", hex_of(&vector_key(1)));

    let l = Layout::new("keys-none");
    std::fs::remove_file(l.key_file("1.pub")).unwrap();
    let want = error(InputFile::KeysDir, InputErrorKind::NoKeys);
    assert_eq!(l.error(), want);

    let l = Layout::new("keys-many");
    for id in 2..=17 {
        write_file(&l.key_file(&format!("{id}.pub")), key.as_bytes(), 0o640);
    }
    let want = error(InputFile::KeysDir, InputErrorKind::TooManyKeys);
    assert_eq!(l.error(), want);

    for name in ["1.pub~", "01.pub", "256.pub"] {
        let l = Layout::new("keys-name");
        write_file(&l.key_file(name), key.as_bytes(), 0o640);
        let want = error(InputFile::Key(None), InputErrorKind::BadKeyName);
        assert_eq!(l.error(), want, "{name}");
    }

    // An entry that is a directory is `BadKeyName` even if its name is valid
    // (ADR 0004, A42), and the name still gives the ID.
    let l = Layout::new("keys-subdirectory");
    make_dir(&l.key_file("2.pub"), 0o750);
    let want = error(InputFile::Key(Some(2)), InputErrorKind::BadKeyName);
    assert_eq!(l.error(), want);

    let l = Layout::new("keys-content");
    write_file(&l.key_file("1.pub"), b"not a key\n", 0o640);
    let want = error(InputFile::Key(Some(1)), InputErrorKind::BadKey);
    assert_eq!(l.error(), want);

    // The error names the faulty key, not the first one.
    let l = Layout::new("keys-second");
    write_file(&l.key_file("7.pub"), b"not a key\n", 0o640);
    let want = error(InputFile::Key(Some(7)), InputErrorKind::BadKey);
    assert_eq!(l.error(), want);

    let l = Layout::new("keys-mode-255");
    write_file(&l.key_file("255.pub"), key.as_bytes(), 0o644);
    let want = error(InputFile::Key(Some(255)), l.mode(FILE, 0o644));
    assert_eq!(l.error(), want);
}

#[test]
fn a_symlinked_keys_directory_is_refused() {
    let l = Layout::new("keysdir-link");
    let real = l.dir.path().join("keys-real");
    std::fs::rename(l.keys(), &real).unwrap();
    symlink(&real, l.keys()).unwrap();
    let want = error(InputFile::KeysDir, InputErrorKind::Symlink);
    assert_eq!(l.error(), want);
}

#[test]
fn a_symlinked_key_entry_is_refused() {
    let l = Layout::new("key-symlink");
    let key = format!("{}\n", hex_of(&vector_key(1)));
    let target = l.elsewhere(key.as_bytes());
    std::fs::remove_file(l.key_file("1.pub")).unwrap();
    symlink(&target, l.key_file("1.pub")).unwrap();
    let want = error(InputFile::Key(Some(1)), InputErrorKind::Symlink);
    assert_eq!(l.error(), want);
}

// ---------------------------------------------------------------------------
// The mode check and the size limits
// ---------------------------------------------------------------------------

/// 0644, the mode that was accepted until U17, is refused for every file that
/// the Helper reads.
#[test]
fn mode_0644_is_refused_for_each_file() {
    let l = Layout::new("0644-surma-conf");
    chmod(&l.surma_conf(), 0o644);
    let want = error(InputFile::SurmaConf, l.mode(FILE, 0o644));
    assert_eq!(l.error(), want);

    let l = Layout::new("0644-helper-conf");
    write_file(&l.helper_conf(), HELPER_CONF.as_bytes(), 0o644);
    let want = error(InputFile::HelperConf, l.mode(FILE, 0o644));
    assert_eq!(l.error(), want);

    let l = Layout::new("0644-failsafe-conf");
    write_file(&l.failsafe_conf(), FAILSAFE_CONF.as_bytes(), 0o644);
    let want = error(InputFile::FailsafeConf, l.mode(FILE, 0o644));
    assert_eq!(l.error(), want);

    let l = Layout::new("0644-key");
    chmod(&l.key_file("1.pub"), 0o644);
    let want = error(InputFile::Key(Some(1)), l.mode(FILE, 0o644));
    assert_eq!(l.error(), want);

    let l = Layout::new("0644-host-id");
    chmod(&l.host_id(), 0o644);
    let want = error(InputFile::HostId, l.mode(FILE, 0o644));
    assert_eq!(l.error(), want);
}

/// A mode bit for others alone must fail: 0o646 and 0o757 set the world bit
/// without the group bit.
#[test]
fn world_writable_alone_fails_the_mode_check() {
    let l = Layout::new("world-surma-conf");
    chmod(&l.surma_conf(), 0o646);
    let want = error(InputFile::SurmaConf, l.mode(FILE, 0o646));
    assert_eq!(l.error(), want);

    let l = Layout::new("world-failsafe-conf");
    write_file(&l.failsafe_conf(), FAILSAFE_CONF.as_bytes(), 0o646);
    let want = error(InputFile::FailsafeConf, l.mode(FILE, 0o646));
    assert_eq!(l.error(), want);

    let l = Layout::new("world-key");
    chmod(&l.key_file("1.pub"), 0o646);
    let want = error(InputFile::Key(Some(1)), l.mode(FILE, 0o646));
    assert_eq!(l.error(), want);

    let l = Layout::new("world-config-dir");
    chmod(&l.config(), 0o757);
    let want = error(InputFile::ConfigDir, l.mode(DIR, 0o757));
    assert_eq!(l.error(), want);

    let l = Layout::new("world-keys-dir");
    chmod(&l.keys(), 0o757);
    let want = error(InputFile::KeysDir, l.mode(KEYS, 0o757));
    assert_eq!(l.error(), want);
}

#[test]
fn size_limits_are_exact() {
    // A key file: 65 bytes are accepted (the valid layout), 66 are not.
    let l = Layout::new("size-key");
    let mut bytes = format!("{}\n", hex_of(&vector_key(1))).into_bytes();
    assert_eq!(bytes.len(), 65);
    bytes.push(b'x');
    write_file(&l.key_file("1.pub"), &bytes, 0o640);
    let want = error(InputFile::Key(Some(1)), InputErrorKind::TooLarge);
    assert_eq!(l.error(), want);

    // surma.conf: exactly 65,536 bytes are accepted.
    let l = Layout::new("size-conf-at-limit");
    write_file(&l.surma_conf(), &padded(SURMA_CONF, 65_536), 0o640);
    let (_, got) = l.inputs().unwrap();
    assert_eq!(got, None);

    let l = Layout::new("size-conf-over");
    write_file(&l.surma_conf(), &padded(SURMA_CONF, 65_537), 0o640);
    let want = error(InputFile::SurmaConf, InputErrorKind::TooLarge);
    assert_eq!(l.error(), want);
}

// ---------------------------------------------------------------------------
// helper.conf, failsafe.conf and agent.conf
// ---------------------------------------------------------------------------

#[test]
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

    write_file(&l.helper_conf(), HELPER_CONF.as_bytes(), 0o640);
    assert_eq!(l.inputs().unwrap().0.helper, limit(60_000));

    write_file(&l.helper_conf(), b"", 0o640);
    assert_eq!(l.inputs().unwrap().0.helper, limit(30_000));
}

/// A layout with a valid helper.conf.
fn with_helper_conf(label: &str) -> Layout {
    let l = Layout::new(label);
    write_file(&l.helper_conf(), HELPER_CONF.as_bytes(), 0o640);
    l
}

/// Only a name that does not exist is "missing" (D7): each of these is an
/// error, and never the defaults.
#[test]
fn a_faulty_helper_conf_is_an_error() {
    use InputErrorKind::{Io, NotRegular, Symlink, TooLarge};

    fn assert_error(l: &Layout, kind: InputErrorKind) {
        assert_eq!(l.error(), error(InputFile::HelperConf, kind));
    }

    let l = with_helper_conf("hc-symlink");
    let target = l.elsewhere(HELPER_CONF.as_bytes());
    std::fs::remove_file(l.helper_conf()).unwrap();
    symlink(&target, l.helper_conf()).unwrap();
    assert_error(&l, Symlink);

    let l = with_helper_conf("hc-dangling");
    std::fs::remove_file(l.helper_conf()).unwrap();
    symlink(l.dir.path().join("nowhere"), l.helper_conf()).unwrap();
    assert_error(&l, Symlink);

    let l = with_helper_conf("hc-directory");
    std::fs::remove_file(l.helper_conf()).unwrap();
    make_dir(&l.helper_conf(), 0o750);
    assert_error(&l, NotRegular);

    // 0000 shuts the group out: the mode is judged before the file is opened.
    for mode in [0o664, 0o646, 0o600, 0o000] {
        let l = with_helper_conf("hc-mode");
        chmod(&l.helper_conf(), mode);
        assert_error(&l, l.mode(FILE, mode));
    }

    // EACCES with a mode that passes: the owner, which the test user is, has
    // no read bit.
    let l = with_helper_conf("hc-unreadable");
    chmod(&l.helper_conf(), 0o040);
    assert_error(&l, Io { errno: 13 });

    let l = with_helper_conf("hc-large");
    write_file(&l.helper_conf(), &vec![b'#'; 65_537], 0o640);
    assert_error(&l, TooLarge);

    let l = with_helper_conf("hc-at-limit");
    write_file(&l.helper_conf(), &padded(HELPER_CONF, 65_536), 0o640);
    assert!(l.inputs().is_ok());

    let l = with_helper_conf("hc-parse");
    write_file(&l.helper_conf(), BAD_LINE, 0o640);
    let got = l.error();
    assert_eq!(got.file, InputFile::HelperConf);
    assert!(
        matches!(got.kind, InputErrorKind::Parse(_)),
        "a parse error, got {got:?}"
    );
}

#[test]
fn failsafe_conf_failures() {
    let l = Layout::new("failsafe-symlink");
    let target = l.elsewhere(FAILSAFE_CONF.as_bytes());
    symlink(&target, l.failsafe_conf()).unwrap();
    let want = error(InputFile::FailsafeConf, InputErrorKind::Symlink);
    assert_eq!(l.error(), want);

    let l = Layout::new("failsafe-large");
    write_file(&l.failsafe_conf(), &vec![b'#'; 65_537], 0o640);
    let want = error(InputFile::FailsafeConf, InputErrorKind::TooLarge);
    assert_eq!(l.error(), want);

    let l = Layout::new("failsafe-parse");
    write_file(&l.failsafe_conf(), BAD_LINE, 0o640);
    let got = l.error();
    assert_eq!(got.file, InputFile::FailsafeConf);
    assert!(
        matches!(got.kind, InputErrorKind::Parse(_)),
        "a parse error, got {got:?}"
    );
}

/// D7 order: the directory, surma.conf, helper.conf, failsafe.conf, the keys,
/// then identity/ and host-id.
#[test]
fn the_first_faulty_file_wins() {
    let l = Layout::new("order-surma-helper");
    write_file(&l.surma_conf(), BAD_LINE, 0o640);
    write_file(&l.helper_conf(), BAD_LINE, 0o640);
    assert_eq!(l.error().file, InputFile::SurmaConf);

    let l = Layout::new("order-helper-failsafe");
    write_file(&l.helper_conf(), BAD_LINE, 0o640);
    write_file(&l.failsafe_conf(), BAD_LINE, 0o640);
    assert_eq!(l.error().file, InputFile::HelperConf);

    let l = Layout::new("order-failsafe-keys");
    write_file(&l.failsafe_conf(), BAD_LINE, 0o640);
    chmod(&l.keys(), 0o775);
    assert_eq!(l.error().file, InputFile::FailsafeConf);

    let l = Layout::new("order-keys-identity");
    chmod(&l.keys(), 0o755);
    chmod(&l.identity(), 0o755);
    assert_eq!(l.error().file, InputFile::KeysDir);

    let l = Layout::new("order-identity-host-id");
    chmod(&l.identity(), 0o755);
    chmod(&l.host_id(), 0o644);
    assert_eq!(l.error().file, InputFile::IdentityDir);

    let l = Layout::new("order-dir-surma");
    write_file(&l.surma_conf(), BAD_LINE, 0o640);
    chmod(&l.config(), 0o775);
    let want = error(InputFile::ConfigDir, l.mode(DIR, 0o775));
    assert_eq!(l.error(), want);
}

#[test]
fn a_faulty_agent_conf_changes_nothing() {
    fn assert_unaffected(l: &Layout) {
        let (inputs, reason) = l.inputs().unwrap();
        assert_eq!(reason, None);
        assert_eq!(inputs.helper, None);
        assert_eq!(inputs.host_id, Some(HOST_ID));
    }

    let l = Layout::new("apart-agent-missing");
    std::fs::remove_file(l.agent_conf()).unwrap();
    assert_unaffected(&l);

    let l = Layout::new("apart-agent-malformed");
    write_file(&l.agent_conf(), BAD_LINE, 0o640);
    assert_unaffected(&l);

    let l = Layout::new("apart-agent-unreadable");
    chmod(&l.agent_conf(), 0o000);
    assert_unaffected(&l);

    let l = Layout::new("apart-agent-open");
    chmod(&l.agent_conf(), 0o644);
    assert_unaffected(&l);
}

/// An `agent.conf` of ADR 0004 is never accepted in silence (D2): without
/// surma.conf, that file is missing.
#[test]
fn an_old_agent_conf_without_surma_conf() {
    let old = "[controller]\nendpoint = surma.example.com\nstream_port = 9443\n\
               enrollment_port = 9444\naddresses = 10.46.10.5\n\
               ca_cert = /etc/surma/ca.pem\n";
    let l = Layout::new("old-alone");
    write_file(&l.agent_conf(), old.as_bytes(), 0o640);
    std::fs::remove_file(l.surma_conf()).unwrap();
    let want = error(InputFile::SurmaConf, InputErrorKind::Missing);
    assert_eq!(l.error(), want);
}

// ---------------------------------------------------------------------------
// The host ID: an access fault stops the start, no other failure does
// (ADR 0005 D8, U17)
// ---------------------------------------------------------------------------

/// `host_id` is None, the call is Ok, and the reason is this one.
fn assert_host_id_reason(l: &Layout, file: InputFile, kind: InputErrorKind) {
    let (host_id, reason) = l.host_id_reason();
    assert_eq!(host_id, None);
    assert!(!kind.is_access_fault(), "{kind:?}");
    assert_eq!(reason, Some(error(file, kind)));
}

/// The call fails with this error, which is an access fault.
fn assert_access_fault(l: &Layout, file: InputFile, kind: InputErrorKind) {
    assert!(kind.is_access_fault(), "{kind:?}");
    assert_eq!(l.error(), error(file, kind));
}

#[test]
fn host_id_reasons() {
    use InputErrorKind::{Malformed, Missing, NotRegular, Symlink, TooLarge};

    let l = Layout::new("host-missing");
    std::fs::remove_file(l.host_id()).unwrap();
    assert_host_id_reason(&l, InputFile::HostId, Missing);

    let l = Layout::new("host-symlink");
    let target = l.elsewhere(HOST_ID_TEXT.as_bytes());
    std::fs::remove_file(l.host_id()).unwrap();
    symlink(&target, l.host_id()).unwrap();
    assert_host_id_reason(&l, InputFile::HostId, Symlink);

    let l = Layout::new("host-directory");
    std::fs::remove_file(l.host_id()).unwrap();
    make_dir(&l.host_id(), 0o750);
    assert_host_id_reason(&l, InputFile::HostId, NotRegular);

    // A good UUID, an LF and one more byte: 38 bytes, over the limit of 37.
    let l = Layout::new("host-large");
    let text = format!("{HOST_ID_TEXT}x");
    assert_eq!(text.len(), 38);
    write_file(&l.host_id(), text.as_bytes(), 0o640);
    assert_host_id_reason(&l, InputFile::HostId, TooLarge);

    // A short text that is no UUID.
    let l = Layout::new("host-short");
    write_file(&l.host_id(), b"not-a-uuid\n", 0o640);
    assert_host_id_reason(&l, InputFile::HostId, Malformed);

    // 37 bytes within the limit that are no UUID.
    let l = Layout::new("host-malformed");
    let text = format!("{}\n", "z".repeat(36));
    assert_eq!(text.len(), 37);
    write_file(&l.host_id(), text.as_bytes(), 0o640);
    assert_host_id_reason(&l, InputFile::HostId, Malformed);

    // The all-zero UUID is invalid.
    let l = Layout::new("host-zero");
    let text = "00000000-0000-0000-0000-000000000000\n";
    write_file(&l.host_id(), text.as_bytes(), 0o640);
    assert_host_id_reason(&l, InputFile::HostId, Malformed);
}

#[test]
fn an_access_fault_of_the_host_id_is_the_error() {
    // Too open, group-writable, world-writable only, and closed to the group.
    for mode in [0o644, 0o664, 0o646, 0o600, 0o000] {
        let l = Layout::new("host-mode");
        chmod(&l.host_id(), mode);
        assert_access_fault(&l, InputFile::HostId, l.mode(FILE, mode));
    }

    // A mode that passes, but the owner, which the test user is, cannot read.
    let l = Layout::new("host-unreadable");
    chmod(&l.host_id(), 0o040);
    let denied = InputErrorKind::Io { errno: 13 };
    assert_access_fault(&l, InputFile::HostId, denied);
}

#[test]
fn an_access_fault_of_the_identity_directory_is_the_error() {
    // 0o2750 has the setgid bit, which `max_mode` does not.
    for mode in [0o755, 0o775, 0o757, 0o700, 0o2750] {
        let l = Layout::new("id-mode");
        chmod(&l.identity(), mode);
        assert_access_fault(&l, InputFile::IdentityDir, l.mode(DIR, mode));
    }

    // 0050 passes the check of the directory, but its owner, which the test
    // user is, cannot search it: the host ID cannot be looked at.
    let l = Layout::new("id-unsearchable");
    chmod(&l.identity(), 0o050);
    let got = l.inputs().map(|(inputs, reason)| (inputs.host_id, reason));
    // Searchable again, so that the temporary directory can be removed.
    chmod(&l.identity(), 0o750);
    let denied = InputErrorKind::Io { errno: 13 };
    assert_eq!(got, Err(error(InputFile::HostId, denied)));
}

/// A FIFO must be refused without waiting for a writer.
#[test]
fn a_host_id_fifo_is_refused_without_blocking() {
    let l = Layout::new("host-fifo");
    std::fs::remove_file(l.host_id()).unwrap();
    mkfifo(&l.host_id());

    let paths = l.paths();
    let owners = l.owners();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let got =
            read_helper_inputs(&paths, &owners).map(|(inputs, reason)| (inputs.host_id, reason));
        let _ = tx.send(got);
    });
    let got = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("read_helper_inputs had not returned after 5 s: it blocks on the FIFO");
    let want = error(InputFile::HostId, InputErrorKind::NotRegular);
    assert_eq!(got, Ok((None, Some(want))));
}

// No owner or group case for identity/ and host-id: /etc/surma shares both
// values and is judged first; see surma-agent-io/tests/host_id.rs.

/// A failed check of the identity directory that does not concern permissions
/// is reported as the directory's, and the Helper's start goes on.
#[test]
fn identity_directory_reasons() {
    use InputErrorKind::{Missing, NotDirectory, Symlink};

    let l = Layout::new("id-missing");
    std::fs::remove_dir_all(l.identity()).unwrap();
    assert_host_id_reason(&l, InputFile::IdentityDir, Missing);

    let l = Layout::new("id-symlink");
    let real = l.dir.path().join("identity-real");
    std::fs::rename(l.identity(), &real).unwrap();
    symlink(&real, l.identity()).unwrap();
    assert_host_id_reason(&l, InputFile::IdentityDir, Symlink);

    // A file where the directory should be.
    let l = Layout::new("id-file");
    std::fs::remove_dir_all(l.identity()).unwrap();
    write_file(&l.identity(), b"", 0o640);
    assert_host_id_reason(&l, InputFile::IdentityDir, NotDirectory);
}

/// The host ID of ADR 0004, in the state directory, is not read.
#[test]
fn a_host_id_in_the_old_place_is_not_used() {
    let l = Layout::new("host-old-place");
    std::fs::remove_file(l.host_id()).unwrap();
    make_dir(&l.state(), 0o755);
    write_file(&l.state().join("host-id"), HOST_ID_TEXT.as_bytes(), 0o644);
    assert_host_id_reason(&l, InputFile::HostId, InputErrorKind::Missing);
}
