//! Platform boundary source check (CORE-003 acceptance 16, review m4): rustix, `uname`,
//! inotify and the `/etc/ouro` and `/usr/share/ouro` paths are used only inside the Linux
//! modules `fs` and `trust` (and `watch`, a later slice). A hint only: a source check does
//! not prove portability without a non-Linux build.
#![allow(clippy::unwrap_used, clippy::panic, reason = "test code")]

use std::path::{Path, PathBuf};

/// Modules allowed to use the Linux APIs and the system paths.
const LINUX_MODULES: [&str; 3] = ["src/fs/", "src/trust.rs", "src/watch"];

/// Patterns that mark a Linux API use (`uname` is `rustix::system::uname`) or a system path
/// literal.
const FORBIDDEN: [&str; 4] = ["rustix", "inotify", "\"/etc/", "\"/usr/share/"];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn linux_apis_and_system_paths_stay_in_the_linux_modules() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    assert!(files.len() > 10, "{files:?}");
    let mut hits = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        if LINUX_MODULES.iter().any(|m| rel.starts_with(m)) {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        for (number, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            for pattern in FORBIDDEN {
                if code.contains(pattern) {
                    hits.push(format!("{rel}:{}: {pattern}: {code}", number + 1));
                }
            }
        }
    }
    assert!(
        hits.is_empty(),
        "outside the Linux modules:\n{}",
        hits.join("\n")
    );
}
