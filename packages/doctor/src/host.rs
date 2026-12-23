//! Read-only access to the running system.

use std::fs::{self, File, Metadata};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use nix::fcntl::{OFlag, OpenHow, ResolveFlag, open, openat2};
use nix::sys::stat::Mode;
use nix::unistd::{getegid, geteuid};
use serde::de::DeserializeOwned;

use crate::manifest::Tools;

const TIMEOUT: Duration = Duration::from_secs(5);

/// Runs a command and returns its trimmed output, or `None` if it failed.
pub type Runner<'a> = dyn Fn(&[&str]) -> Option<String> + 'a;

pub struct Host<'a> {
    pub tools: Tools,
    pub run: &'a Runner<'a>,
    pub proc: PathBuf,
    pub netns: PathBuf,
}

impl Host<'_> {
    #[must_use]
    pub fn new(tools: Tools) -> Self {
        Self {
            tools,
            run: &run,
            proc: "/proc".into(),
            netns: "/run/netns".into(),
        }
    }

    #[must_use]
    pub fn json<T: DeserializeOwned>(&self, argv: &[&str]) -> Option<T> {
        serde_json::from_str(&(self.run)(argv)?).ok()
    }
}

/// Runs a real command with a time limit. Errors can contain paths or
/// arbitrary provider output, so stderr is discarded, never reported.
#[must_use]
pub fn run(argv: &[&str]) -> Option<String> {
    let (program, rest) = argv.split_first()?;
    let mut child = Command::new(program)
        .args(rest)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + TIMEOUT;
    let (sender, receiver) = mpsc::channel();
    if let Some(mut stdout) = child.stdout.take() {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout.read_to_end(&mut bytes);
            // The receiver is gone after a timeout.
            let _ = sender.send(result.map(|_| bytes));
        });
    }
    let output = receiver.recv_timeout(TIMEOUT);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if output.is_ok() && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    // Lossy decoding could make two different rulesets look equal.
    let text = String::from_utf8(output.ok()?.ok()?).ok()?;
    Some(text.trim().to_owned())
}

/// Device and inode: equal for two names of one file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileId(u64, u64);

impl From<Metadata> for FileId {
    fn from(info: Metadata) -> Self {
        Self(info.dev(), info.ino())
    }
}

#[must_use]
pub fn file_id(path: &Path) -> Option<FileId> {
    fs::metadata(path).ok().map(FileId::from)
}

/// The file `path` names for a process with this root directory. The kernel
/// resolves every symlink and `..` inside `root`, so a link there cannot
/// lead to a file outside it.
#[must_use]
pub fn file_id_in_root(root: &Path, path: &str) -> Option<FileId> {
    let flags = OFlag::O_PATH | OFlag::O_CLOEXEC;
    let root = open(root, flags | OFlag::O_DIRECTORY, Mode::empty()).ok()?;
    let how = OpenHow::new()
        .flags(flags)
        .resolve(ResolveFlag::RESOLVE_IN_ROOT);
    let file = File::from(openat2(root, path, how).ok()?);
    file.metadata().ok().map(FileId::from)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyIssue {
    Missing,
    Exposed,
}

/// Inspects key file metadata without opening the file.
#[must_use]
pub fn key_issue(path: &str, check_mode: bool) -> Option<KeyIssue> {
    let info = match fs::metadata(path) {
        Ok(info) if info.is_file() => info,
        _ => return Some(KeyIssue::Missing),
    };
    // Owner root; readable by the root group at most.
    let mode = info.permissions().mode();
    let exposed = info.uid() != geteuid().as_raw()
        || mode & 0o007 != 0
        || (mode & 0o070 != 0 && info.gid() != getegid().as_raw());
    (check_mode && exposed).then_some(KeyIssue::Exposed)
}
