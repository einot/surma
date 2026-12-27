//! Owner, group and mode: `Owners::required`, `check_directory`,
//! `read_checked`, `InputErrorKind::is_access_fault` and `own_gid` (ADR 0005
//! D2, D7, "Public interfaces", `surma-agent-io`, A27 and Test plan; spec §9).
//!
//! The files are in temporary directories and belong to the test user and to
//! the directory's group, so `Owners` names those. A wrong owner or group is
//! arranged by naming another ID in `Owners`.
//!
//! These tests need only Linux.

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

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use common::{TempDir, chmod, make_dir, write_file};
use surma_agent_core::{ParseError, ParseErrorKind};
use surma_agent_io::{
    Access, InputError, InputErrorKind, InputFile, Owners, Required, WrongAccess, check_directory,
    own_gid, read_checked,
};

const CONTENT: &[u8] = b"content\n";
const LIMIT: usize = 64;

/// Every bit of `st_mode & 0o7777`.
const BITS: [u32; 12] = [
    0o4000, 0o2000, 0o1000, 0o400, 0o200, 0o100, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001,
];

/// Which group D2 requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Group {
    /// `surma`, in `/etc/surma`.
    Shared,
    /// The service's own, in `/etc/surma`.
    Own,
    /// None: `/var/lib/surma` and what is in it, which `state_uid` owns.
    State,
}

/// One line of the table of `Owners::required`.
struct Row {
    file: InputFile,
    directory: bool,
    group: Group,
    max_mode: u32,
    min_mode: u32,
}

fn row(file: InputFile, directory: bool, group: Group, max_mode: u32, min_mode: u32) -> Row {
    Row {
        file,
        directory,
        group,
        max_mode,
        min_mode,
    }
}

/// The table of ADR 0005, "Public interfaces", `surma-agent-io`.
fn rows() -> Vec<Row> {
    use Group::{Own, Shared, State};

    vec![
        row(InputFile::ConfigDir, true, Shared, 0o750, 0o010),
        row(InputFile::IdentityDir, true, Shared, 0o750, 0o010),
        row(InputFile::SurmaConf, false, Shared, 0o640, 0o040),
        row(InputFile::HostId, false, Shared, 0o640, 0o040),
        row(InputFile::KeysDir, true, Own, 0o750, 0o050),
        row(InputFile::AgentConf, false, Own, 0o640, 0o040),
        row(InputFile::HelperConf, false, Own, 0o640, 0o040),
        row(InputFile::FailsafeConf, false, Own, 0o640, 0o040),
        row(InputFile::Key(Some(7)), false, Own, 0o640, 0o040),
        row(InputFile::StateDir, true, State, 0o7755, 0),
        row(InputFile::SavedRuleset, false, State, 0o7755, 0),
    ]
}

/// The rows of the paths in `/etc/surma`.
fn config_rows() -> Vec<Row> {
    let mut rows = rows();
    rows.retain(|r| r.group != Group::State);
    rows
}

fn state_rows() -> Vec<Row> {
    let mut rows = rows();
    rows.retain(|r| r.group == Group::State);
    rows
}

/// Another value of the same input, whether or not `InputFile` is `Copy`.
fn again(file: &InputFile) -> InputFile {
    match file {
        InputFile::ConfigDir => InputFile::ConfigDir,
        InputFile::IdentityDir => InputFile::IdentityDir,
        InputFile::SurmaConf => InputFile::SurmaConf,
        InputFile::HostId => InputFile::HostId,
        InputFile::KeysDir => InputFile::KeysDir,
        InputFile::AgentConf => InputFile::AgentConf,
        InputFile::HelperConf => InputFile::HelperConf,
        InputFile::FailsafeConf => InputFile::FailsafeConf,
        InputFile::Key(id) => InputFile::Key(*id),
        InputFile::StateDir => InputFile::StateDir,
        InputFile::SavedRuleset => InputFile::SavedRuleset,
    }
}

impl Row {
    /// What D2 requires of this input, with the IDs of `owners`.
    fn required(&self, owners: &Owners) -> Required {
        let (uid, gid) = match self.group {
            Group::Shared => (owners.config_uid, Some(owners.shared_gid)),
            Group::Own => (owners.config_uid, Some(owners.own_gid)),
            Group::State => (owners.state_uid, None),
        };
        Required {
            uid,
            gid,
            max_mode: self.max_mode,
            min_mode: self.min_mode,
        }
    }

    /// A mode that passes: the highest one of D2, and for the state files the
    /// mode that D2 gives them.
    fn good_mode(&self) -> u32 {
        match (self.group, self.directory) {
            (Group::State, true) => 0o700,
            (Group::State, false) => 0o600,
            _ => self.max_mode,
        }
    }
}

/// Sets the mode and makes sure that it was set. The kernel may drop a special
/// bit without an error.
fn set_mode(path: &Path, mode: u32) {
    chmod(path, mode);
    let set = std::fs::symlink_metadata(path).unwrap().mode() & 0o7777;
    assert_eq!(
        set, mode,
        "the kernel did not set the mode {mode:o} of {path:?} (it is {set:o}), so this case \
         would show nothing"
    );
}

/// A directory or a file that is to be judged.
struct Fixture {
    dir: TempDir,
    me: u32,
    gid: u32,
}

impl Fixture {
    /// The path `input`, of the type and the good mode of `row`.
    fn new(row: &Row) -> Fixture {
        let dir = TempDir::new("access");
        let me = dir.uid();
        let gid = std::fs::metadata(dir.path()).unwrap().gid();
        let fixture = Fixture { dir, me, gid };
        if row.directory {
            make_dir(&fixture.path(), row.good_mode());
        } else {
            write_file(&fixture.path(), CONTENT, row.good_mode());
        }
        fixture
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join("input")
    }

    /// The test user and the directory's group, for every ID.
    fn owners(&self) -> Owners {
        Owners {
            config_uid: self.me,
            state_uid: self.me,
            own_gid: self.gid,
            shared_gid: self.gid,
        }
    }

    /// `check_directory` for a directory, `read_checked` for a file.
    fn judge(&self, row: &Row, owners: &Owners) -> Result<(), InputError> {
        let file = again(&row.file);
        if row.directory {
            check_directory(&self.path(), owners, file)
        } else {
            read_checked(&self.path(), owners, LIMIT, file)
                .map(|content| assert_eq!(content, CONTENT))
        }
    }

    /// The error of `row` for this fixture's path at `mode`.
    fn refused(
        &self,
        row: &Row,
        owners: &Owners,
        mode: u32,
        kind: fn(WrongAccess) -> InputErrorKind,
    ) -> Result<(), InputError> {
        let found = Access {
            uid: self.me,
            gid: self.gid,
            mode,
        };
        let required = row.required(owners);
        Err(InputError {
            file: again(&row.file),
            kind: kind(WrongAccess { found, required }),
        })
    }
}

// ---------------------------------------------------------------------------
// `Owners::required`
// ---------------------------------------------------------------------------

/// Four different IDs, so that each field shows where it came from.
fn distinct_owners() -> Owners {
    Owners {
        config_uid: 11,
        state_uid: 22,
        own_gid: 33,
        shared_gid: 44,
    }
}

#[test]
fn required_for_every_input_file() {
    let owners = distinct_owners();
    for r in rows() {
        let expected = r.required(&owners);
        assert_eq!(owners.required(again(&r.file)), expected, "{:?}", r.file);
    }
}

/// The ID of a key, or the lack of one, changes nothing.
#[test]
fn required_for_a_key_with_any_id() {
    let owners = distinct_owners();
    let expected = Required {
        uid: 11,
        gid: Some(33),
        max_mode: 0o640,
        min_mode: 0o040,
    };
    for id in [None, Some(0), Some(255)] {
        assert_eq!(owners.required(InputFile::Key(id)), expected, "{id:?}");
    }
}

// ---------------------------------------------------------------------------
// Modes
// ---------------------------------------------------------------------------

#[test]
fn the_good_modes_are_accepted() {
    for r in rows() {
        let f = Fixture::new(&r);
        assert_eq!(f.judge(&r, &f.owners()), Ok(()), "{:?}", r.file);
    }
}

/// D2: a stricter mode that still lets the group in.
#[test]
fn stricter_modes_that_let_the_group_in_are_accepted() {
    for r in config_rows() {
        let f = Fixture::new(&r);
        let mut modes = vec![if r.directory { 0o550 } else { 0o440 }];
        if matches!(r.file, InputFile::ConfigDir | InputFile::IdentityDir) {
            modes.push(0o710);
        }
        for mode in modes {
            set_mode(&f.path(), mode);
            let got = f.judge(&r, &f.owners());
            assert_eq!(got, Ok(()), "{:?}, mode {mode:o}", r.file);
        }
    }
}

#[test]
fn each_bit_beyond_max_mode_is_refused() {
    for r in rows() {
        let f = Fixture::new(&r);
        for bit in BITS {
            if bit & r.max_mode != 0 {
                continue;
            }
            let mode = r.good_mode() | bit;
            set_mode(&f.path(), mode);
            let owners = f.owners();
            let expected = f.refused(&r, &owners, mode, InputErrorKind::Mode);
            assert_eq!(
                f.judge(&r, &owners),
                expected,
                "{:?}, mode {mode:o}",
                r.file
            );
        }
    }
}

#[test]
fn each_missing_bit_of_min_mode_is_refused() {
    for r in config_rows() {
        let f = Fixture::new(&r);
        for bit in BITS {
            if bit & r.min_mode == 0 {
                continue;
            }
            let mode = r.max_mode & !bit;
            set_mode(&f.path(), mode);
            let owners = f.owners();
            let expected = f.refused(&r, &owners, mode, InputErrorKind::Mode);
            assert_eq!(
                f.judge(&r, &owners),
                expected,
                "{:?}, mode {mode:o}",
                r.file
            );
        }
    }
}

/// The last row of the table: `max_mode` 7755, no minimum and no group.
#[test]
fn the_state_files_take_any_group_and_any_mode_within_7755() {
    for r in state_rows() {
        let f = Fixture::new(&r);
        let owners = Owners {
            own_gid: f.gid + 1,
            shared_gid: f.gid + 1,
            ..f.owners()
        };
        let modes = if r.directory {
            [0o500, 0o700, 0o755, 0o1700, 0o2700, 0o4700, 0o7755]
        } else {
            [0o400, 0o600, 0o644, 0o1600, 0o2600, 0o4600, 0o7755]
        };
        for mode in modes {
            set_mode(&f.path(), mode);
            let got = f.judge(&r, &owners);
            assert_eq!(got, Ok(()), "{:?}, mode {mode:o}", r.file);
        }
    }
}

// ---------------------------------------------------------------------------
// Owner and group, and the order of the three
// ---------------------------------------------------------------------------

#[test]
fn a_wrong_owner_is_refused() {
    for r in rows() {
        let f = Fixture::new(&r);
        let state = r.group == Group::State;
        let other_config = Owners {
            config_uid: f.me + 1,
            ..f.owners()
        };
        let other_state = Owners {
            state_uid: f.me + 1,
            ..f.owners()
        };
        let (wrong, unrelated) = if state {
            (other_state, other_config)
        } else {
            (other_config, other_state)
        };

        let expected = f.refused(&r, &wrong, r.good_mode(), InputErrorKind::Owner);
        assert_eq!(f.judge(&r, &wrong), expected, "{:?}", r.file);
        assert_eq!(f.judge(&r, &unrelated), Ok(()), "{:?}", r.file);
    }
}

#[test]
fn a_wrong_group_is_refused() {
    for r in config_rows() {
        let f = Fixture::new(&r);
        let other_shared = Owners {
            shared_gid: f.gid + 1,
            ..f.owners()
        };
        let other_own = Owners {
            own_gid: f.gid + 1,
            ..f.owners()
        };
        let (wrong, unrelated) = if r.group == Group::Shared {
            (other_shared, other_own)
        } else {
            (other_own, other_shared)
        };

        let expected = f.refused(&r, &wrong, r.good_mode(), InputErrorKind::Group);
        assert_eq!(f.judge(&r, &wrong), expected, "{:?}", r.file);
        assert_eq!(f.judge(&r, &unrelated), Ok(()), "{:?}", r.file);
    }
}

/// D7: owner, group and mode, in this order; the first that is wrong is
/// reported.
#[test]
fn owner_is_judged_before_group_and_group_before_mode() {
    for r in rows() {
        let f = Fixture::new(&r);
        // Others may write: beyond every `max_mode`.
        let mode = r.good_mode() | 0o002;
        set_mode(&f.path(), mode);

        let all_wrong = Owners {
            config_uid: f.me + 1,
            state_uid: f.me + 1,
            own_gid: f.gid + 1,
            shared_gid: f.gid + 1,
        };
        let expected = f.refused(&r, &all_wrong, mode, InputErrorKind::Owner);
        assert_eq!(f.judge(&r, &all_wrong), expected, "{:?}", r.file);

        let groups_wrong = Owners {
            own_gid: f.gid + 1,
            shared_gid: f.gid + 1,
            ..f.owners()
        };
        // The state files have no group to be wrong.
        let kind: fn(WrongAccess) -> InputErrorKind = if r.group == Group::State {
            InputErrorKind::Mode
        } else {
            InputErrorKind::Group
        };
        let expected = f.refused(&r, &groups_wrong, mode, kind);
        assert_eq!(f.judge(&r, &groups_wrong), expected, "{:?}", r.file);

        let expected = f.refused(&r, &f.owners(), mode, InputErrorKind::Mode);
        assert_eq!(f.judge(&r, &f.owners()), expected, "{:?}", r.file);
    }
}

// ---------------------------------------------------------------------------
// `is_access_fault` and `own_gid`
// ---------------------------------------------------------------------------

fn wrong_access() -> WrongAccess {
    WrongAccess {
        found: Access {
            uid: 1,
            gid: 2,
            mode: 0o644,
        },
        required: Required {
            uid: 0,
            gid: Some(3),
            max_mode: 0o640,
            min_mode: 0o040,
        },
    }
}

#[test]
fn access_faults() {
    let faults = [
        InputErrorKind::Owner(wrong_access()),
        InputErrorKind::Group(wrong_access()),
        InputErrorKind::Mode(wrong_access()),
        InputErrorKind::Io { errno: 13 },
    ];
    for kind in faults {
        assert!(kind.is_access_fault(), "{kind:?}");
    }
}

#[test]
fn other_kinds_are_no_access_faults() {
    let parse = ParseError {
        line: 3,
        kind: ParseErrorKind::UnknownKey,
    };
    let others = [
        InputErrorKind::Missing,
        InputErrorKind::Symlink,
        InputErrorKind::NotRegular,
        InputErrorKind::NotDirectory,
        InputErrorKind::Changed,
        InputErrorKind::TooLarge,
        // EPERM, ENOENT, EIO and no errno.
        InputErrorKind::Io { errno: 1 },
        InputErrorKind::Io { errno: 2 },
        InputErrorKind::Io { errno: 5 },
        InputErrorKind::Io { errno: 0 },
        InputErrorKind::Parse(parse),
        InputErrorKind::NoKeys,
        InputErrorKind::TooManyKeys,
        InputErrorKind::BadKeyName,
        InputErrorKind::BadKey,
        InputErrorKind::Malformed,
    ];
    for kind in others {
        assert!(!kind.is_access_fault(), "{kind:?}");
    }
}

/// The real GID, the first word of `Gid:` in the kernel's account.
#[test]
fn own_gid_is_the_gid_of_the_process() {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let gid: u32 = status
        .lines()
        .find_map(|line| line.strip_prefix("Gid:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(own_gid(), gid);
}
