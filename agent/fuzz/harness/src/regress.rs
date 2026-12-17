//! The loader for the regression inputs in `agent/fuzz/regressions/`: one
//! directory per target, one `<stem>.hex` file per input.

use std::fs;
use std::path::Path;

use crate::TARGETS;
use crate::hex::from_hex_text;

/// One regression input.
pub struct Regression {
    pub target: &'static str,
    pub stem: String,
    pub bytes: Vec<u8>,
}

fn stem_ok(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

/// Reads every regression input under `dir`. A missing `dir` means none.
/// Anything that is not a target directory holding `<stem>.hex` files is an
/// error.
pub fn load(dir: &Path) -> Result<Vec<Regression>, String> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let name = entry.file_name();
        let target = name
            .to_str()
            .and_then(|n| TARGETS.iter().find(|(t, _)| *t == n))
            .map(|(t, _)| *t);
        let (true, Some(target)) = (file_type.is_dir(), target) else {
            return Err(format!(
                "{}: not a directory named after a target",
                path.display()
            ));
        };
        let files = fs::read_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        for f in files {
            let f = f.map_err(|e| format!("{}: {e}", path.display()))?;
            let fpath = f.path();
            let ft = f
                .file_type()
                .map_err(|e| format!("{}: {e}", fpath.display()))?;
            let fname = f.file_name();
            let stem = fname
                .to_str()
                .and_then(|n| n.strip_suffix(".hex"))
                .filter(|s| stem_ok(s));
            let (true, Some(stem)) = (ft.is_file(), stem) else {
                return Err(format!(
                    "{}: not a file named <stem>.hex with a stem of [a-z0-9_-]+",
                    fpath.display()
                ));
            };
            let text =
                fs::read_to_string(&fpath).map_err(|e| format!("{}: {e}", fpath.display()))?;
            let bytes = from_hex_text(&text).map_err(|e| format!("{}: {e}", fpath.display()))?;
            out.push(Regression {
                target,
                stem: stem.to_string(),
                bytes,
            });
        }
    }
    out.sort_by(|a, b| (a.target, &a.stem).cmp(&(b.target, &b.stem)));
    Ok(out)
}
