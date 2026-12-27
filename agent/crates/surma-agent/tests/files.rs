//! The Network Agent's inputs, `read_agent_inputs`, `read_agent_conf` and
//! `read_saved_ruleset`, in temporary directories with `Owners` set to the
//! test user (ADR 0004 D4 file checks, order and outcomes; ADR 0005 D2, D7 and
//! U13, the three configuration files, "Public interfaces", `surma-agent`, and
//! "Test plan"; spec §9, §35). Owner, group and mode follow ADR 0005 D2, D7,
//! U17 and A27 and spec §9, "Owner, group and mode".
//!
//! The owner check of a single file cannot be arranged without another user's
//! file, so it is left to review. The owner of a directory can: `Owners` names
//! a uid that is not the test user's. A wrong group is arranged in the same way:
//! `Owners` names a GID that is not the files'.
//!
//! These tests need only Linux, and must run as an ordinary user.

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

use common::{TempDir, chmod, file_of, make_dir, mkfifo, write_file};
use surma_agent::{
    AgentInputs, InputError, InputErrorKind, InputFile, Owners, Paths, read_agent_conf,
    read_agent_inputs, read_saved_ruleset,
};
use surma_agent_core::{MAX_SAVED_RULESET, ParseError, ParseErrorKind, Saved, SavedRuleset};
use surma_agent_io::{Access, Required, WrongAccess};
use surma_ipc::ruleset::Family;

const SURMA_CONF: &str = "[controller]\naddresses = 10.46.10.5, 2001:db8:46:10::5\n\
                          stream_port = 9443\nenrollment_port = 9444\n";
const AGENT_CONF: &str = "[controller]\nendpoint = surma.example.com\n";
const BAD_LINE: &[u8] = b"this is not a line\n";

/// A valid layout in a temporary directory:
///
/// ```text
/// etc/surma.conf, etc/agent.conf               (etc 0750, files 0640)
/// var/ruleset.bin                              (var 0755, file 0644)
/// (no etc/helper.conf, etc/failsafe.conf, etc/ruleset-keys or etc/identity)
/// ```
///
/// Everything belongs to the test user and to the temporary directory's group,
/// which `Owners` names as both GIDs.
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
        make_dir(&layout.state(), 0o755);
        write_file(&layout.surma_conf(), SURMA_CONF.as_bytes(), 0o640);
        write_file(&layout.agent_conf(), AGENT_CONF.as_bytes(), 0o640);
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

    fn failsafe_conf(&self) -> PathBuf {
        self.config().join("failsafe.conf")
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
            own_gid: self.gid,
            shared_gid: self.gid,
        }
    }

    /// What D2 requires of `/etc/surma`.
    fn dir_rule(&self) -> Required {
        Required {
            uid: self.me,
            gid: Some(self.gid),
            max_mode: 0o750,
            min_mode: 0o010,
        }
    }

    /// What D2 requires of `surma.conf` and of `agent.conf`.
    fn file_rule(&self) -> Required {
        Required {
            uid: self.me,
            gid: Some(self.gid),
            max_mode: 0o640,
            min_mode: 0o040,
        }
    }

    /// What is required of the state directory and the saved ruleset.
    fn state_rule(&self) -> Required {
        Required {
            uid: self.me,
            gid: None,
            max_mode: 0o7755,
            min_mode: 0,
        }
    }

    /// The fault of something of the test user's with `mode`.
    fn wrong(&self, mode: u32, required: Required) -> WrongAccess {
        WrongAccess {
            found: Access {
                uid: self.me,
                gid: self.gid,
                mode,
            },
            required,
        }
    }

    /// A file of the valid content elsewhere in the temporary directory, for a
    /// symlink to point to.
    fn elsewhere(&self, bytes: &[u8]) -> PathBuf {
        let path = self.dir.path().join("elsewhere");
        write_file(&path, bytes, 0o640);
        path
    }

    fn inputs(&self) -> Result<AgentInputs, InputError> {
        read_agent_inputs(&self.paths(), &self.owners())
    }

    /// The result of a call that must succeed.
    fn read(&self) -> AgentInputs {
        match self.inputs() {
            Ok(inputs) => inputs,
            Err(error) => panic!("read_agent_inputs failed: {error:?}"),
        }
    }

    /// The error of `read_agent_inputs`, which must fail.
    fn error(&self) -> InputError {
        match self.inputs() {
            Ok(_) => panic!("read_agent_inputs succeeded"),
            Err(error) => error,
        }
    }

    /// `read_agent_conf`, without the value, which has no field yet.
    fn agent(&self) -> Result<(), InputError> {
        read_agent_conf(&self.paths(), &self.owners()).map(|_| ())
    }

    fn saved(&self) -> (Saved, Option<InputError>) {
        read_saved_ruleset(&self.paths(), &self.owners())
    }
}

fn error(file: InputFile, kind: InputErrorKind) -> InputError {
    InputError { file, kind }
}

fn saved_minimal() -> Saved {
    Saved::Present(SavedRuleset::new(file_of("minimal")).unwrap())
}

/// `controller` is what `SURMA_CONF` says.
fn assert_controller(inputs: &AgentInputs) {
    let addresses = &inputs.controller.addresses;
    assert_eq!(addresses.len(), 2);
    assert_eq!(addresses[0].family, Family::Ipv4);
    assert_eq!(addresses[0].addr[..4], [10, 46, 10, 5]);
    assert_eq!(addresses[1].family, Family::Ipv6);
    let second: std::net::Ipv6Addr = "2001:db8:46:10::5".parse().unwrap();
    assert_eq!(addresses[1].addr, second.octets());
    assert_eq!(inputs.controller.stream_port, 9443);
    assert_eq!(inputs.controller.enrollment_port, 9444);
}

// ---------------------------------------------------------------------------
// read_agent_inputs: the directory and surma.conf
// ---------------------------------------------------------------------------

#[test]
fn valid_layout() {
    let l = Layout::new("valid");
    let inputs = l.read();
    assert_controller(&inputs);
    assert!(inputs.settings.is_ok(), "{:?}", inputs.settings);
}

#[test]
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
    make_dir(&l.surma_conf(), 0o750);
    assert_eq!(l.error(), error(conf(), NotRegular));

    let l = Layout::new("conf-mode");
    chmod(&l.surma_conf(), 0o664);
    let want = error(conf(), Mode(l.wrong(0o664, l.file_rule())));
    assert_eq!(l.error(), want);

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
    use InputErrorKind::{Missing, Mode, Owner};

    let l = Layout::new("dir-mode");
    chmod(&l.config(), 0o775);
    let kind = Mode(l.wrong(0o775, l.dir_rule()));
    assert_eq!(l.error(), error(InputFile::ConfigDir, kind));

    let l = Layout::new("dir-missing");
    std::fs::remove_dir_all(l.config()).unwrap();
    assert_eq!(l.error(), error(InputFile::ConfigDir, Missing));

    // The directory is checked before any file in it (D4 Order): the files are
    // fine, and the error is the directory's.
    let l = Layout::new("dir-owner");
    let owners = Owners {
        config_uid: l.me + 1,
        ..l.owners()
    };
    let got = read_agent_inputs(&l.paths(), &owners).err();
    let required = Required {
        uid: l.me + 1,
        ..l.dir_rule()
    };
    let kind = Owner(l.wrong(0o750, required));
    assert_eq!(got, Some(error(InputFile::ConfigDir, kind)));
}

/// D7: an `agent.conf` that cannot be used does not stop the start; the
/// controller's settings are there all the same.
#[test]
fn an_unusable_agent_conf_leaves_the_controller() {
    use InputErrorKind::{Io, Missing, Mode, Symlink};

    fn settings_error(l: &Layout) -> InputError {
        let inputs = l.read();
        assert_controller(&inputs);
        inputs.settings.unwrap_err()
    }

    let l = Layout::new("settings-missing");
    std::fs::remove_file(l.agent_conf()).unwrap();
    assert_eq!(settings_error(&l), error(InputFile::AgentConf, Missing));

    // EACCES: the tests run as an ordinary user. The mode passes the check, but
    // the owner, which the test user is, may not read.
    let l = Layout::new("settings-unreadable");
    chmod(&l.agent_conf(), 0o040);
    let want = error(InputFile::AgentConf, Io { errno: 13 });
    assert_eq!(settings_error(&l), want);

    // A mode that shuts the group out is refused before the open.
    let l = Layout::new("settings-closed");
    chmod(&l.agent_conf(), 0o000);
    let kind = Mode(l.wrong(0o000, l.file_rule()));
    assert_eq!(settings_error(&l), error(InputFile::AgentConf, kind));

    let l = Layout::new("settings-symlink");
    let target = l.elsewhere(AGENT_CONF.as_bytes());
    std::fs::remove_file(l.agent_conf()).unwrap();
    symlink(&target, l.agent_conf()).unwrap();
    assert_eq!(settings_error(&l), error(InputFile::AgentConf, Symlink));

    let l = Layout::new("settings-parse");
    write_file(&l.agent_conf(), BAD_LINE, 0o640);
    let got = settings_error(&l);
    assert_eq!(got.file, InputFile::AgentConf);
    assert!(
        matches!(got.kind, InputErrorKind::Parse(_)),
        "a parse error, got {got:?}"
    );
}

/// D7 order: the directory, surma.conf, then agent.conf.
#[test]
fn the_first_faulty_file_wins() {
    let l = Layout::new("order-surma-agent");
    write_file(&l.surma_conf(), BAD_LINE, 0o640);
    write_file(&l.agent_conf(), BAD_LINE, 0o640);
    assert_eq!(l.error().file, InputFile::SurmaConf);

    let l = Layout::new("order-dir-surma");
    write_file(&l.surma_conf(), BAD_LINE, 0o640);
    chmod(&l.config(), 0o775);
    let kind = InputErrorKind::Mode(l.wrong(0o775, l.dir_rule()));
    assert_eq!(l.error(), error(InputFile::ConfigDir, kind));
}

/// `read_agent_inputs` opens none of the Helper's files and nothing in the
/// state directory (ADR 0005 "Public interfaces", `surma-agent`).
#[test]
fn only_the_network_agents_files_are_read() {
    for keys_present in [false, true] {
        let l = Layout::new("apart");
        write_file(&l.helper_conf(), BAD_LINE, 0o644);
        write_file(&l.failsafe_conf(), BAD_LINE, 0o644);
        if keys_present {
            make_dir(&l.keys(), 0o755);
            write_file(&l.keys().join("1.pub"), b"not a key\n", 0o644);
        }
        std::fs::remove_dir_all(l.state()).unwrap();

        let inputs = l.read();
        assert_controller(&inputs);
        assert!(
            inputs.settings.is_ok(),
            "keys present: {keys_present}: {:?}",
            inputs.settings
        );
    }
}

// ---------------------------------------------------------------------------
// read_saved_ruleset
// ---------------------------------------------------------------------------

#[test]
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
        state_uid: l.me + 1,
        ..l.owners()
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

/// The saved ruleset and its reason, and `read_agent_inputs` still Ok.
fn assert_saved_reason(l: &Layout, owners: &Owners, saved: Saved, want: Option<InputError>) {
    assert_eq!(read_saved_ruleset(&l.paths(), owners), (saved, want));
    assert!(read_agent_inputs(&l.paths(), owners).is_ok());
}

#[test]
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
    let kind = Mode(l.wrong(0o646, l.state_rule()));
    let want = reason(InputFile::SavedRuleset, kind);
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

    // Writable by the group alone, and by others alone.
    for mode in [0o775, 0o757] {
        let l = Layout::new("reason-saved-state-mode");
        chmod(&l.state(), mode);
        let kind = Mode(l.wrong(mode, l.state_rule()));
        let want = reason(InputFile::StateDir, kind);
        assert_saved_reason(&l, &l.owners(), Saved::Invalid, want);
    }

    let l = Layout::new("reason-saved-state-owner");
    let owners = Owners {
        state_uid: l.me + 1,
        ..l.owners()
    };
    let required = Required {
        uid: l.me + 1,
        ..l.state_rule()
    };
    let kind = Owner(l.wrong(0o755, required));
    let want = reason(InputFile::StateDir, kind);
    assert_saved_reason(&l, &owners, Saved::Invalid, want);
}

// ---------------------------------------------------------------------------
// The mode check and the size limits (D4 file checks)
// ---------------------------------------------------------------------------

/// A world-writable bit alone must fail: 0o646 and 0o757 set it without the
/// group's write bit.
#[test]
fn world_writable_alone_fails_the_mode_check() {
    use InputErrorKind::Mode;

    let l = Layout::new("world-surma-conf");
    chmod(&l.surma_conf(), 0o646);
    let kind = Mode(l.wrong(0o646, l.file_rule()));
    assert_eq!(l.error(), error(InputFile::SurmaConf, kind));

    let l = Layout::new("world-config-dir");
    chmod(&l.config(), 0o757);
    let kind = Mode(l.wrong(0o757, l.dir_rule()));
    assert_eq!(l.error(), error(InputFile::ConfigDir, kind));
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
fn size_limits_are_exact() {
    // surma.conf: exactly 65,536 bytes are accepted.
    let l = Layout::new("size-conf-at-limit");
    write_file(&l.surma_conf(), &padded(SURMA_CONF, 65_536), 0o640);
    assert_controller(&l.read());

    let l = Layout::new("size-conf-over");
    write_file(&l.surma_conf(), &padded(SURMA_CONF, 65_537), 0o640);
    let want = error(InputFile::SurmaConf, InputErrorKind::TooLarge);
    assert_eq!(l.error(), want);
}

// ---------------------------------------------------------------------------
// agent.conf (ADR 0005 D2, D7)
// ---------------------------------------------------------------------------

#[test]
fn agent_conf_is_required() {
    let l = Layout::new("agent-conf");
    assert_eq!(l.agent(), Ok(()));

    std::fs::remove_file(l.agent_conf()).unwrap();
    let want = error(InputFile::AgentConf, InputErrorKind::Missing);
    assert_eq!(l.agent(), Err(want));
}

/// Only a name that does not exist is "missing" (D7): each of these is an
/// error.
#[test]
fn a_faulty_own_file_is_an_error() {
    use InputErrorKind::{Io, Mode, NotRegular, Symlink, TooLarge};

    fn assert_error(l: &Layout, kind: InputErrorKind) {
        assert_eq!(l.agent(), Err(error(InputFile::AgentConf, kind)));
    }

    let l = Layout::new("ac-symlink");
    let target = l.elsewhere(AGENT_CONF.as_bytes());
    std::fs::remove_file(l.agent_conf()).unwrap();
    symlink(&target, l.agent_conf()).unwrap();
    assert_error(&l, Symlink);

    let l = Layout::new("ac-dangling");
    std::fs::remove_file(l.agent_conf()).unwrap();
    symlink(l.dir.path().join("nowhere"), l.agent_conf()).unwrap();
    assert_error(&l, Symlink);

    let l = Layout::new("ac-directory");
    std::fs::remove_file(l.agent_conf()).unwrap();
    make_dir(&l.agent_conf(), 0o750);
    assert_error(&l, NotRegular);

    for mode in [0o664, 0o646, 0o000] {
        let l = Layout::new("ac-mode");
        chmod(&l.agent_conf(), mode);
        let kind = Mode(l.wrong(mode, l.file_rule()));
        assert_error(&l, kind);
    }

    // EACCES: the tests run as an ordinary user. The mode passes the check, but
    // the owner, which the test user is, may not read.
    let l = Layout::new("ac-unreadable");
    chmod(&l.agent_conf(), 0o040);
    assert_error(&l, Io { errno: 13 });

    let l = Layout::new("ac-large");
    write_file(&l.agent_conf(), &vec![b'#'; 65_537], 0o640);
    assert_error(&l, TooLarge);

    let l = Layout::new("ac-at-limit");
    write_file(&l.agent_conf(), &padded(AGENT_CONF, 65_536), 0o640);
    assert_eq!(l.agent(), Ok(()));

    let l = Layout::new("ac-parse");
    write_file(&l.agent_conf(), BAD_LINE, 0o640);
    let got = l.agent().unwrap_err();
    assert_eq!(got.file, InputFile::AgentConf);
    assert!(
        matches!(got.kind, InputErrorKind::Parse(_)),
        "a parse error, got {got:?}"
    );
}

/// An `agent.conf` of ADR 0004 is never accepted in silence (D2).
#[test]
fn an_old_agent_conf_is_refused() {
    let old = "[controller]\nendpoint = surma.example.com\nstream_port = 9443\n\
               enrollment_port = 9444\naddresses = 10.46.10.5\n\
               ca_cert = /etc/surma/ca.pem\n";

    // Beside surma.conf: the first key that moved, on line 3.
    let l = Layout::new("old-beside");
    write_file(&l.agent_conf(), old.as_bytes(), 0o640);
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

// ---------------------------------------------------------------------------
// Owner, group and mode (ADR 0005 D2, U17, A27; spec §9)
// ---------------------------------------------------------------------------

/// `/etc/surma` must have the group `shared_gid`.
#[test]
fn a_wrong_shared_gid_is_the_config_dirs_error() {
    let l = Layout::new("group-shared");
    let owners = Owners {
        shared_gid: l.gid + 1,
        ..l.owners()
    };
    let required = Required {
        gid: Some(l.gid + 1),
        ..l.dir_rule()
    };
    let kind = InputErrorKind::Group(l.wrong(0o750, required));
    let got = read_agent_inputs(&l.paths(), &owners).err();
    assert_eq!(got, Some(error(InputFile::ConfigDir, kind)));
}

/// `agent.conf` must have the group `own_gid`; `/etc/surma` and `surma.conf`
/// are judged by `shared_gid` and pass. The start goes on (D7).
#[test]
fn a_wrong_own_gid_is_agent_confs_error() {
    let l = Layout::new("group-own");
    let owners = Owners {
        own_gid: l.gid + 1,
        ..l.owners()
    };
    let required = Required {
        gid: Some(l.gid + 1),
        ..l.file_rule()
    };
    let kind = InputErrorKind::Group(l.wrong(0o640, required));
    let want = error(InputFile::AgentConf, kind);

    let inputs = read_agent_inputs(&l.paths(), &owners).unwrap();
    assert_controller(&inputs);
    assert_eq!(inputs.settings.unwrap_err(), want);

    let got = read_agent_conf(&l.paths(), &owners).map(|_| ());
    assert_eq!(got, Err(want));
}

/// 0644 is refused for both configuration files, and 0755 for `/etc/surma`.
#[test]
fn readable_by_others_is_refused() {
    use InputErrorKind::Mode;

    let l = Layout::new("others-surma-conf");
    chmod(&l.surma_conf(), 0o644);
    let kind = Mode(l.wrong(0o644, l.file_rule()));
    assert_eq!(l.error(), error(InputFile::SurmaConf, kind));

    let l = Layout::new("others-agent-conf");
    chmod(&l.agent_conf(), 0o644);
    let want = error(InputFile::AgentConf, Mode(l.wrong(0o644, l.file_rule())));
    let inputs = l.read();
    assert_controller(&inputs);
    assert_eq!(inputs.settings.unwrap_err(), want);

    let l = Layout::new("others-config-dir");
    chmod(&l.config(), 0o755);
    let kind = Mode(l.wrong(0o755, l.dir_rule()));
    assert_eq!(l.error(), error(InputFile::ConfigDir, kind));
}

/// A stricter mode that still lets the group in is accepted.
#[test]
fn a_stricter_mode_is_accepted() {
    let l = Layout::new("strict-files");
    chmod(&l.surma_conf(), 0o440);
    chmod(&l.agent_conf(), 0o440);
    let inputs = l.read();
    assert_controller(&inputs);
    assert!(inputs.settings.is_ok(), "{:?}", inputs.settings);

    for mode in [0o550, 0o710] {
        let l = Layout::new("strict-dir");
        chmod(&l.config(), mode);
        let got = l.inputs();
        // So that the temporary directory can be removed.
        chmod(&l.config(), 0o750);
        assert!(got.is_ok(), "mode {mode:o}: {:?}", got.err());
    }
}

/// Owner, then group, then mode: the first that is wrong is reported.
#[test]
fn owner_is_judged_before_group_and_group_before_mode() {
    let l = Layout::new("order-access");
    chmod(&l.config(), 0o755);

    let owners = Owners {
        config_uid: l.me + 1,
        shared_gid: l.gid + 1,
        ..l.owners()
    };
    let required = Required {
        uid: l.me + 1,
        gid: Some(l.gid + 1),
        ..l.dir_rule()
    };
    let kind = InputErrorKind::Owner(l.wrong(0o755, required));
    let got = read_agent_inputs(&l.paths(), &owners).err();
    assert_eq!(got, Some(error(InputFile::ConfigDir, kind)));

    let owners = Owners {
        shared_gid: l.gid + 1,
        ..l.owners()
    };
    let required = Required {
        gid: Some(l.gid + 1),
        ..l.dir_rule()
    };
    let kind = InputErrorKind::Group(l.wrong(0o755, required));
    let got = read_agent_inputs(&l.paths(), &owners).err();
    assert_eq!(got, Some(error(InputFile::ConfigDir, kind)));
}

/// `/var/lib/surma` and `ruleset.bin` are not under the rule of U17: the group
/// is not looked at, and 0644 and 0755 are no fault.
#[test]
fn the_saved_ruleset_has_no_group_rule() {
    let l = Layout::new("saved-groups");
    chmod(&l.state(), 0o755);
    chmod(&l.ruleset(), 0o644);
    let owners = Owners {
        own_gid: l.gid + 1,
        shared_gid: l.gid + 1,
        ..l.owners()
    };
    let got = read_saved_ruleset(&l.paths(), &owners);
    assert_eq!(got, (saved_minimal(), None));
}
