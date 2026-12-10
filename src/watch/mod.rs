//! Inotify hot-reload watcher for User-trust stores (CORE-003 Slice 4, feature `watch`).
//!
//! Watches user layer directories, system layer directories, runtime directory, and caller-added
//! extra paths (`watch_extra`); attaches parent `IN_CREATE` watches for missing directories;
//! filters out `ouro_config::fs` writer artifacts (D2-n6); debounces with zero idle timers; and
//! degrades cleanly on `ENOSPC`/`EMFILE` or network filesystems.

mod inotify;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::inotify::{ReadFlags, WatchFlags};
use rustix::io::Errno;

use crate::error::ConfigWarning;
use crate::key::KeyPath;
use crate::secret::{redact_key_uris, redact_segment};
use crate::store::ConfigDirs;
#[cfg(feature = "fixture-root")]
pub(crate) use inotify::FaultInotify;
pub(crate) use inotify::{InotifyOps, RawEvent, RealInotify};

#[cfg(feature = "fixture-root")]
pub use inotify::WatchFault;

/// Inotify mask attached to active target directories (config dirs and extra watch dirs).
const DIR_WATCH_FLAGS: WatchFlags = WatchFlags::CLOSE_WRITE
    .union(WatchFlags::MODIFY)
    .union(WatchFlags::MOVED_TO)
    .union(WatchFlags::MOVED_FROM)
    .union(WatchFlags::CREATE)
    .union(WatchFlags::DELETE)
    .union(WatchFlags::DELETE_SELF)
    .union(WatchFlags::MOVE_SELF)
    .union(WatchFlags::ONLYDIR);

/// Minimal inotify mask attached to parent-only ancestor directories waiting for missing child
/// directories to appear.
const PARENT_WATCH_FLAGS: WatchFlags = WatchFlags::CREATE
    .union(WatchFlags::MOVED_TO)
    .union(WatchFlags::DELETE_SELF)
    .union(WatchFlags::MOVE_SELF)
    .union(WatchFlags::ONLYDIR);

/// Opaque caller-chosen tag for an extra watched path registered with
/// [`crate::Store::watch_extra`] (for example `ouro-theme` theme files).
///
/// Hand-written [`fmt::Debug`] and [`fmt::Display`] redact any `SecretRef` URI per E228.
///
/// ```
/// use ouro_config::WatchTag;
/// let tag = WatchTag::new("theme");
/// assert_eq!(tag.as_str(), "theme");
/// assert_eq!(tag.to_string(), "theme");
/// ```
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WatchTag(String);

impl WatchTag {
    /// Create a new tag.
    #[must_use]
    pub fn new(tag: impl Into<String>) -> Self {
        Self(tag.into())
    }

    /// The tag text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for WatchTag {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for WatchTag {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl fmt::Display for WatchTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&redact_segment(&self.0))
    }
}

impl fmt::Debug for WatchTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("WatchTag")
            .field(&redact_segment(&self.0))
            .finish()
    }
}

/// Summary of what changed on a hot reload or explicit [`crate::Store::reload`].
///
/// Hand-written [`fmt::Debug`] redacts any sensitive/URI-bearing key paths and delegates to
/// redacting `Debug` on [`WatchTag`] and [`ConfigWarning`] (E228).
///
/// ```
/// use ouro_config::ChangeSet;
/// let cs = ChangeSet {
///     namespaces: Vec::new(),
///     keys: Vec::new(),
///     restart_required: Vec::new(),
///     extra: Vec::new(),
///     warnings: Vec::new(),
/// };
/// assert!(cs.is_empty());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ChangeSet {
    /// Namespaces whose typed value changed on this reload.
    pub namespaces: Vec<&'static str>,
    /// Effective keys whose value changed (redacted for sensitive keys/namespaces per E228).
    pub keys: Vec<KeyPath>,
    /// Changed keys whose [`crate::Reload`] policy is [`crate::Reload::Restart`].
    pub restart_required: Vec<KeyPath>,
    /// Extra watched paths (registered via [`crate::Store::watch_extra`]) that changed.
    pub extra: Vec<(WatchTag, PathBuf)>,
    /// Non-fatal warnings produced during this reload (including [`ConfigWarning::Broken`] when
    /// an invalid edit was rejected and last-known-good state was retained).
    pub warnings: Vec<ConfigWarning>,
}

impl ChangeSet {
    /// Whether nothing changed and no warnings or extra-watch notifications were produced.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.namespaces.is_empty()
            && self.keys.is_empty()
            && self.restart_required.is_empty()
            && self.extra.is_empty()
            && self.warnings.is_empty()
    }
}

impl fmt::Debug for ChangeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_keys: Vec<KeyPath> = self.keys.iter().map(redact_key_uris).collect();
        let safe_restart: Vec<KeyPath> =
            self.restart_required.iter().map(redact_key_uris).collect();
        f.debug_struct("ChangeSet")
            .field("namespaces", &self.namespaces)
            .field("keys", &safe_keys)
            .field("restart_required", &safe_restart)
            .field("extra", &self.extra)
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// Whether `name` is an `ouro_config::fs` writer artifact that watches must ignore (D2-n6):
/// `.ouro.lock`, `.<name>.ouro-<tag>.live`, `.<name>.ouro-<rand>.tmp`, `.<name>.ouro-<tx>.stage`.
pub(crate) fn is_writer_noise(name: &[u8]) -> bool {
    if name == b".ouro.lock" {
        return true;
    }
    let Some(rest) = name.strip_prefix(b".") else {
        return false;
    };
    let stem = if let Some(s) = rest.strip_suffix(b".live") {
        s
    } else if let Some(s) = rest.strip_suffix(b".tmp") {
        s
    } else if let Some(s) = rest.strip_suffix(b".stage") {
        s
    } else {
        return false;
    };
    let infix = b".ouro-";
    let Some(pos) = stem.windows(infix.len()).position(|w| w == infix) else {
        return false;
    };
    pos > 0 && pos + infix.len() < stem.len()
}

/// One caller-registered extra watch.
#[derive(Debug, Clone)]
struct ExtraWatch {
    /// Original path passed to `watch_extra`.
    path: PathBuf,
    /// Directory being watched (either `path` itself for dirs, or `path.parent()` for files).
    watch_dir: PathBuf,
    /// File name filter when watching a file (`None` when watching a directory).
    file_name: Option<std::ffi::OsString>,
    /// Caller tag.
    tag: WatchTag,
}

/// What a directory watch descriptor covers.
#[derive(Debug, Clone)]
struct WatchEntry {
    /// Actual watched directory path.
    dir: PathBuf,
    /// Inotify mask currently attached to this watch descriptor.
    flags: WatchFlags,
    /// True if `dir` is a config layer directory itself.
    is_config_dir: bool,
    /// Indices into `Watcher::extra_watches` whose `watch_dir == dir`.
    extra_indices: Vec<usize>,
    /// True if `dir` is acting as a parent watch waiting for missing child directories to appear.
    is_parent_watch: bool,
}

/// Ready work flushed after debounce elapses.
pub(crate) struct ReadyWork {
    pub(crate) reload_config: bool,
    pub(crate) extra: Vec<(WatchTag, PathBuf)>,
}

/// Linux inotify watcher with parent-directory creation tracking, writer-file noise filtering,
/// debounce with zero idle timers, and `ENOSPC`/`EMFILE`/network-fs degradation.
pub(crate) struct Watcher {
    ops: Box<dyn InotifyOps>,
    fd: Option<OwnedFd>,
    debounce: Duration,
    config_dirs: Vec<PathBuf>,
    extra_watches: Vec<ExtraWatch>,
    /// `wd -> WatchEntry`.
    watches: BTreeMap<i32, WatchEntry>,
    /// `watched_dir -> wd`.
    dir_to_wd: BTreeMap<PathBuf, i32>,
    /// Missing target directories (config or extra) waiting to appear.
    missing_targets: BTreeSet<PathBuf>,
    degraded_warned: bool,
    network_fs_warned: bool,
    pending_since: Option<Instant>,
    pending_config: bool,
    pending_extra: BTreeSet<(WatchTag, PathBuf)>,
}

impl Watcher {
    /// Initialise a watcher over all User-trust layer directories of `dirs`.
    pub(crate) fn new(dirs: &ConfigDirs, debounce: Duration, ops: Box<dyn InotifyOps>) -> Self {
        let mut config_dirs = Vec::new();
        if let Some(c) = &dirs.config_dir {
            config_dirs.push(c.clone());
            config_dirs.push(c.join("presets"));
            config_dirs.push(c.join("profiles"));
            config_dirs.push(c.join("hosts"));
        }
        config_dirs.push(dirs.share_dir.join("presets"));
        config_dirs.push(dirs.share_dir.join("profiles"));
        config_dirs.push(dirs.etc_dir.clone());
        config_dirs.push(dirs.etc_dir.join("hosts"));
        if let Some(r) = &dirs.runtime_dir {
            config_dirs.push(r.clone());
        }

        let mut watcher = Self {
            ops,
            fd: None,
            debounce,
            config_dirs,
            extra_watches: Vec::new(),
            watches: BTreeMap::new(),
            dir_to_wd: BTreeMap::new(),
            missing_targets: BTreeSet::new(),
            degraded_warned: false,
            network_fs_warned: false,
            pending_since: None,
            pending_config: false,
            pending_extra: BTreeSet::new(),
        };

        match watcher.ops.init() {
            Ok(fd) => {
                watcher.fd = Some(fd);
                watcher.sync_watches(false);
            }
            Err(errno) => {
                watcher.warn_degraded(errno, None);
            }
        }
        watcher
    }

    /// Borrowed inotify file descriptor (`None` if `inotify_init1` failed / degraded).
    pub(crate) fn fd(&self) -> Option<BorrowedFd<'_>> {
        self.fd.as_ref().map(AsFd::as_fd)
    }

    /// Update the debounce duration (hot-reloaded from `config.reload_debounce_ms`).
    pub(crate) fn set_debounce(&mut self, debounce: Duration) {
        self.debounce = debounce;
    }

    /// Register an extra path (file or directory) with `tag`.
    pub(crate) fn watch_extra(&mut self, path: &Path, tag: WatchTag) {
        let is_dir = std::fs::metadata(path).is_ok_and(|m| m.is_dir());
        let (watch_dir, file_name) = if is_dir {
            (path.to_path_buf(), None)
        } else {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let name = path.file_name().map(OsStr::to_os_string);
            (parent, name)
        };
        let entry = ExtraWatch {
            path: path.to_path_buf(),
            watch_dir,
            file_name,
            tag,
        };
        if !self
            .extra_watches
            .iter()
            .any(|e| e.path == entry.path && e.tag == entry.tag)
        {
            self.extra_watches.push(entry);
        }
        self.sync_watches(false);
    }

    /// Non-blocking drain of all queued inotify events; updates pending state and reconciles
    /// newly created directories.
    pub(crate) fn drain_events(&mut self) {
        let Some(fd) = self.fd.as_ref().map(AsFd::as_fd) else {
            return;
        };
        let mut raw = Vec::new();
        if let Err(errno) = self.ops.drain(fd, &mut raw) {
            tracing::warn!(errno = errno.raw_os_error(), "config.watch_read_failed");
            return;
        }
        if raw.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut need_resync = false;
        for ev in raw {
            self.process_event(&ev, now, &mut need_resync);
        }
        if need_resync {
            self.sync_watches(true);
        }
    }

    /// If pending events have been quiet for at least `self.debounce`, consume and return them.
    pub(crate) fn take_ready(&mut self) -> Option<ReadyWork> {
        let since = self.pending_since?;
        if Instant::now().saturating_duration_since(since) < self.debounce {
            return None;
        }
        self.pending_since = None;
        let reload_config = std::mem::take(&mut self.pending_config);
        let extra: Vec<(WatchTag, PathBuf)> = std::mem::take(&mut self.pending_extra)
            .into_iter()
            .collect();
        if !reload_config && extra.is_empty() {
            return None;
        }
        Some(ReadyWork {
            reload_config,
            extra,
        })
    }

    /// Block via `poll` until debounced events are ready or `deadline` expires (zero timers while
    /// idle).
    pub(crate) fn wait_until_ready(&mut self, deadline: Option<Instant>) -> Option<ReadyWork> {
        loop {
            self.drain_events();
            if let Some(work) = self.take_ready() {
                return Some(work);
            }
            let fd = self.fd.as_ref().map(AsFd::as_fd)?;
            let now = Instant::now();
            if let Some(dl) = deadline
                && now >= dl
            {
                return None;
            }
            let poll_timeout = match (self.pending_since, deadline) {
                (Some(since), Some(dl)) => {
                    let debounce_at = since + self.debounce;
                    let next = debounce_at.min(dl);
                    Some(next.saturating_duration_since(now))
                }
                (Some(since), None) => {
                    let debounce_at = since + self.debounce;
                    Some(debounce_at.saturating_duration_since(now))
                }
                (None, Some(dl)) => Some(dl.saturating_duration_since(now)),
                // Idle with no caller timeout: block in kernel with zero timers and zero wakeups.
                (None, None) => None,
            };
            match self.ops.poll_readable(fd, poll_timeout) {
                Ok(true) => {
                    // Events ready; next loop iteration drains them.
                }
                Ok(false) => {
                    // Timeout reached: either debounce elapsed or caller deadline elapsed.
                    if let Some(work) = self.take_ready() {
                        return Some(work);
                    }
                    if let Some(dl) = deadline
                        && Instant::now() >= dl
                    {
                        return None;
                    }
                }
                Err(errno) => {
                    tracing::warn!(errno = errno.raw_os_error(), "config.watch_poll_failed");
                    return None;
                }
            }
        }
    }

    /// Process a single raw inotify event.
    fn process_event(&mut self, ev: &RawEvent, now: Instant, need_resync: &mut bool) {
        tracing::trace!(
            wd = ev.wd,
            mask = ev.flags.bits(),
            name = ?ev.name,
            "config.inotify_event"
        );
        if ev.flags.contains(ReadFlags::QUEUE_OVERFLOW) {
            self.mark_config_dirty(now);
            let extras: Vec<(WatchTag, PathBuf)> = self
                .extra_watches
                .iter()
                .map(|e| (e.tag.clone(), e.path.clone()))
                .collect();
            for item in extras {
                self.mark_extra_dirty(item, now);
            }
            *need_resync = true;
            return;
        }
        if ev.flags.contains(ReadFlags::IGNORED) {
            if let Some(entry) = self.watches.remove(&ev.wd) {
                self.dir_to_wd.remove(&entry.dir);
                *need_resync = true;
            }
            return;
        }
        if let Some(name) = &ev.name
            && is_writer_noise(name.as_bytes())
        {
            return;
        }
        let Some(entry) = self.watches.get(&ev.wd).cloned() else {
            return;
        };
        if ev
            .flags
            .intersects(ReadFlags::DELETE_SELF | ReadFlags::MOVE_SELF)
        {
            *need_resync = true;
        }
        if entry.is_parent_watch
            && ev
                .flags
                .intersects(ReadFlags::CREATE | ReadFlags::MOVED_TO | ReadFlags::ISDIR)
        {
            *need_resync = true;
        }
        if entry.is_config_dir {
            self.mark_config_dirty(now);
        }
        for &idx in &entry.extra_indices {
            let Some(extra) = self.extra_watches.get(idx) else {
                continue;
            };
            let matches = match (&extra.file_name, &ev.name) {
                (None, _) => true,
                (Some(expected), Some(actual)) => expected == actual,
                (Some(_), None) => ev
                    .flags
                    .intersects(ReadFlags::DELETE_SELF | ReadFlags::MOVE_SELF),
            };
            if matches {
                self.mark_extra_dirty((extra.tag.clone(), extra.path.clone()), now);
            }
        }
    }

    fn mark_config_dirty(&mut self, now: Instant) {
        self.pending_config = true;
        self.pending_since = Some(now);
    }

    fn mark_extra_dirty(&mut self, item: (WatchTag, PathBuf), now: Instant) {
        self.pending_extra.insert(item);
        self.pending_since = Some(now);
    }

    /// Attach or refresh watches for all config directories, extra watch directories, and nearest
    /// existing ancestor directories for any target that does not exist yet.
    ///
    /// When `mark_newly_appeared` is true, any target directory that was previously in
    /// `missing_targets` and now exists marks config / matching extra watches dirty so files
    /// created immediately after `mkdir` are never missed.
    fn sync_watches(&mut self, mark_newly_appeared: bool) {
        if self.fd.is_none() {
            return;
        }
        let now = Instant::now();
        let prev_missing = std::mem::take(&mut self.missing_targets);
        let mut newly_appeared: Vec<PathBuf> = Vec::new();

        // Collect all desired target directories and their roles.
        let mut desired: BTreeMap<PathBuf, (bool, Vec<usize>)> = BTreeMap::new();
        for dir in &self.config_dirs {
            desired.entry(dir.clone()).or_default().0 = true;
        }
        for (idx, extra) in self.extra_watches.iter().enumerate() {
            desired
                .entry(extra.watch_dir.clone())
                .or_default()
                .1
                .push(idx);
        }

        // Reset metadata on existing entries before repopulating roles.
        for entry in self.watches.values_mut() {
            entry.is_config_dir = false;
            entry.extra_indices.clear();
            entry.is_parent_watch = false;
        }

        for (target, (is_cfg, extra_indices)) in desired {
            if let Some(wd) = self.ensure_watch(&target, DIR_WATCH_FLAGS) {
                if mark_newly_appeared && prev_missing.contains(&target) {
                    newly_appeared.push(target.clone());
                }
                if let Some(entry) = self.watches.get_mut(&wd) {
                    entry.is_config_dir |= is_cfg;
                    for idx in extra_indices {
                        if !entry.extra_indices.contains(&idx) {
                            entry.extra_indices.push(idx);
                        }
                    }
                }
            } else {
                self.missing_targets.insert(target.clone());
                // Attach parent watch on nearest existing ancestor.
                let mut cur = target.parent();
                while let Some(anc) = cur {
                    if anc.as_os_str().is_empty() {
                        break;
                    }
                    if let Some(wd) = self.ensure_watch(anc, PARENT_WATCH_FLAGS) {
                        if let Some(entry) = self.watches.get_mut(&wd) {
                            entry.is_parent_watch = true;
                        }
                        break;
                    }
                    cur = anc.parent();
                }
            }
        }

        // Remove stale parent watches whose targets have all appeared and that hold no other role.
        let stale: Vec<(i32, PathBuf)> = self
            .watches
            .iter()
            .filter(|(_, e)| !e.is_config_dir && e.extra_indices.is_empty() && !e.is_parent_watch)
            .map(|(&wd, e)| (wd, e.dir.clone()))
            .collect();
        if let Some(fd) = self.fd.as_ref().map(AsFd::as_fd) {
            for (wd, dir) in stale {
                let _ = self.ops.remove_watch(fd, wd);
                self.watches.remove(&wd);
                self.dir_to_wd.remove(&dir);
            }
        }

        if mark_newly_appeared {
            for dir in newly_appeared {
                if self.config_dirs.contains(&dir) {
                    self.mark_config_dirty(now);
                }
                let extras: Vec<(WatchTag, PathBuf)> = self
                    .extra_watches
                    .iter()
                    .filter(|e| e.watch_dir == dir)
                    .map(|e| (e.tag.clone(), e.path.clone()))
                    .collect();
                for item in extras {
                    self.mark_extra_dirty(item, now);
                }
            }
        }
    }

    /// Ensure `dir` has an active inotify watch covering at least `flags`, checking `fstatfs` on
    /// first attach, upgrading parent-only watches in place when `dir` becomes an active target,
    /// and handling `ENOSPC`/`EMFILE` degradation with warn-once.
    fn ensure_watch(&mut self, dir: &Path, flags: WatchFlags) -> Option<i32> {
        if let Some(&wd) = self.dir_to_wd.get(dir)
            && let Some(entry) = self.watches.get(&wd)
            && entry.flags.contains(flags)
        {
            return Some(wd);
        }
        let fd = self.fd.as_ref().map(AsFd::as_fd)?;
        match self.ops.add_watch(fd, dir, flags) {
            Ok(wd) => {
                if !self.network_fs_warned && self.ops.is_network_fs(dir) {
                    self.network_fs_warned = true;
                    tracing::warn!(
                        path = %dir.display(),
                        "config.watch_network_fs: config dir on network fs: hot reload limited"
                    );
                }
                self.dir_to_wd.insert(dir.to_path_buf(), wd);
                match self.watches.get_mut(&wd) {
                    Some(entry) => {
                        entry.flags = flags;
                    }
                    None => {
                        self.watches.insert(
                            wd,
                            WatchEntry {
                                dir: dir.to_path_buf(),
                                flags,
                                is_config_dir: false,
                                extra_indices: Vec::new(),
                                is_parent_watch: false,
                            },
                        );
                    }
                }
                Some(wd)
            }
            Err(Errno::NOENT | Errno::NOTDIR) => None,
            Err(errno @ (Errno::NOSPC | Errno::MFILE)) => {
                self.warn_degraded(errno, Some(dir));
                None
            }
            Err(errno) => {
                tracing::debug!(
                    path = %dir.display(),
                    errno = errno.raw_os_error(),
                    "config.watch_add_skipped"
                );
                None
            }
        }
    }

    fn warn_degraded(&mut self, errno: Errno, path: Option<&Path>) {
        if self.degraded_warned {
            return;
        }
        self.degraded_warned = true;
        tracing::warn!(
            errno = errno.raw_os_error(),
            path = ?path.map(Path::display),
            "config.watch_degraded: hot reload unavailable (inotify limit); run 'ouro config reload' or restart"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]
mod tests {
    use super::*;

    #[test]
    fn writer_noise_filter_matches_exact_d2_n6_patterns() {
        assert!(is_writer_noise(b".ouro.lock"));
        assert!(is_writer_noise(b".config.toml.ouro-0123456789abcdef.live"));
        assert!(is_writer_noise(b".config.toml.ouro-0123456789abcdef.tmp"));
        assert!(is_writer_noise(b".config.toml.ouro-tx42.stage"));

        assert!(!is_writer_noise(b"config.toml"));
        assert!(!is_writer_noise(b".config.toml"));
        assert!(!is_writer_noise(b".ouro-abc.tmp"));
        assert!(!is_writer_noise(b".config.toml.ouro-.tmp"));
        assert!(!is_writer_noise(b".config.toml.ouro-abc.toml"));
        assert!(!is_writer_noise(b"theme.toml"));
    }

    #[test]
    fn parent_watch_uses_minimal_mask_upgrades_and_removes_when_target_created() {
        let t = tempfile::tempdir().unwrap();
        let dirs = ConfigDirs::under(t.path());
        // Pre-create all standard config directories so none need a parent watch.
        if let Some(c) = &dirs.config_dir {
            std::fs::create_dir_all(c.join("presets")).unwrap();
            std::fs::create_dir_all(c.join("profiles")).unwrap();
            std::fs::create_dir_all(c.join("hosts")).unwrap();
        }
        std::fs::create_dir_all(dirs.share_dir.join("presets")).unwrap();
        std::fs::create_dir_all(dirs.share_dir.join("profiles")).unwrap();
        std::fs::create_dir_all(dirs.etc_dir.join("hosts")).unwrap();
        if let Some(r) = &dirs.runtime_dir {
            std::fs::create_dir_all(r).unwrap();
        }

        let mut watcher = Watcher::new(&dirs, Duration::from_millis(20), Box::new(RealInotify));

        // 1. Register an extra watch whose target subdir does not exist yet: nearest ancestor gets
        //    the minimal PARENT_WATCH_FLAGS mask.
        let extra_parent = t.path().join("extra_parent");
        std::fs::create_dir_all(&extra_parent).unwrap();
        let target_dir = extra_parent.join("sub");
        watcher.watch_extra(&target_dir.join("palette.toml"), WatchTag::new("theme"));

        let parent_wd = *watcher
            .dir_to_wd
            .get(&extra_parent)
            .expect("parent dir should be watched");
        let parent_entry = watcher.watches.get(&parent_wd).unwrap();
        assert_eq!(parent_entry.flags, PARENT_WATCH_FLAGS);
        assert!(parent_entry.is_parent_watch);
        assert!(!parent_entry.is_config_dir);
        assert!(parent_entry.extra_indices.is_empty());

        // 2. Create the missing target subdir + file and drain events: target gets DIR_WATCH_FLAGS
        //    and the now-stale parent watch is removed (zero idle wakeups from sibling files).
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::write(target_dir.join("palette.toml"), "accent = \"#fff\"\n").unwrap();
        watcher.drain_events();
        // Drain any kernel IN_IGNORED emitted for the removed parent wd.
        watcher.drain_events();

        let target_wd = *watcher
            .dir_to_wd
            .get(&target_dir)
            .expect("created target dir should be watched");
        assert_eq!(
            watcher.watches.get(&target_wd).unwrap().flags,
            DIR_WATCH_FLAGS
        );
        assert!(
            !watcher.dir_to_wd.contains_key(&extra_parent),
            "stale parent watch should be removed after target dir appears"
        );
        assert!(!watcher.watches.values().any(|e| e.dir == extra_parent));

        // Unrelated sibling file in former parent dir must produce zero kernel wakeups.
        std::fs::write(extra_parent.join("unrelated.txt"), "noise").unwrap();
        let fd = watcher.fd().expect("watcher fd");
        assert!(
            !RealInotify
                .poll_readable(fd, Some(Duration::from_millis(50)))
                .unwrap(),
            "removed parent watch must not wake inotify fd on unrelated sibling write"
        );

        // 3. A parent-only watch upgrades in place to DIR_WATCH_FLAGS when the same directory
        //    becomes an active target.
        let upgrade_parent = t.path().join("upgrade_parent");
        std::fs::create_dir_all(&upgrade_parent).unwrap();
        watcher.watch_extra(&upgrade_parent.join("missing/a.toml"), WatchTag::new("a"));
        let up_wd = *watcher.dir_to_wd.get(&upgrade_parent).unwrap();
        assert_eq!(
            watcher.watches.get(&up_wd).unwrap().flags,
            PARENT_WATCH_FLAGS
        );

        watcher.watch_extra(&upgrade_parent.join("b.toml"), WatchTag::new("b"));
        let up_wd_after = *watcher.dir_to_wd.get(&upgrade_parent).unwrap();
        assert_eq!(up_wd, up_wd_after);
        assert_eq!(
            watcher.watches.get(&up_wd_after).unwrap().flags,
            DIR_WATCH_FLAGS
        );
    }
}
