//! Linux owner-local advisory policy storage and shared revision-store locking.
use crate::{
    bounded_input,
    policy::{self, Policy},
    policyvault,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
};
// Linux O_DIRECTORY, O_NOFOLLOW, O_NONBLOCK. No raw syscalls.
#[cfg(target_arch = "x86_64")]
const DIRECTORY: i32 = 0o200000;
#[cfg(target_arch = "x86_64")]
const NOFOLLOW: i32 = 0o400000;
#[cfg(target_arch = "aarch64")]
const DIRECTORY: i32 = 0o40000;
#[cfg(target_arch = "aarch64")]
const NOFOLLOW: i32 = 0o100000;
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
compile_error!("Owner-local policy storage supports Linux AMD64 and ARM64 only");
const NONBLOCK: i32 = 0o4000;
pub fn random_hex() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let mut out = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 15) as usize] as char);
    }
    Ok(out)
}
fn err() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "unsafe local policy store")
}
fn owner() -> io::Result<u32> {
    let uid = fs::metadata("/proc/self")?.uid();
    if uid == 0 {
        return Err(err());
    }
    Ok(uid)
}
const LINK_LIMIT: usize = 40;
// Walk every directory and symlink that leads to a store and return its
// physical path. Another user who can write to any of them could rename one of
// the owner's private stores over another, for example to restore an old
// revocation snapshot, without ever reading or changing a file inside it.
fn trusted_path(path: &Path, uid: u32) -> io::Result<PathBuf> {
    let push = |pending: &mut Vec<std::ffi::OsString>, p: &Path| {
        let parts = p.components().rev().filter_map(|c| match c {
            Component::Normal(name) => Some(name.to_owned()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        });
        pending.extend(parts);
    };
    let mut pending = Vec::new();
    push(&mut pending, path);
    let mut current = PathBuf::from("/");
    let mut links = 0;
    loop {
        let m = fs::symlink_metadata(&current)?;
        if !m.is_dir() || (m.uid() != 0 && m.uid() != uid) {
            return Err(err());
        }
        let Some(name) = pending.pop() else {
            return Ok(current);
        };
        // The sticky bit stops other users renaming entries they do not own.
        if m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0 {
            return Err(err());
        }
        if name == ".." {
            current.pop();
            continue;
        }
        let next = current.join(name);
        let m = fs::symlink_metadata(&next)?;
        if !m.file_type().is_symlink() {
            current = next;
            continue;
        }
        links += 1;
        if links > LINK_LIMIT || (m.uid() != 0 && m.uid() != uid) {
            return Err(err());
        }
        let target = fs::read_link(&next)?;
        if target.is_absolute() {
            current = PathBuf::from("/");
        }
        push(&mut pending, &target);
    }
}
pub(crate) struct Store {
    dir: File,
    path: PathBuf,
    uid: u32,
}
impl Store {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(err());
        }
        let uid = owner()?;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(DIRECTORY | NOFOLLOW)
            .open(path)?;
        let m = dir.metadata()?;
        if !m.is_dir() || m.uid() != uid || m.mode() & 0o7777 != 0o700 {
            return Err(err());
        }
        // Bind the checked path to the directory already open.
        let checked = fs::symlink_metadata(trusted_path(path, uid)?)?;
        if (checked.dev(), checked.ino()) != (m.dev(), m.ino()) {
            return Err(err());
        }
        let path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        Ok(Self { dir, path, uid })
    }
    fn open_private(&self, name: &str) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(NOFOLLOW | NONBLOCK)
            .open(self.path.join(name))?;
        let m = file.metadata()?;
        if !m.is_file() || m.uid() != self.uid || m.mode() & 0o7777 != 0o600 || m.nlink() != 1 {
            return Err(err());
        }
        Ok(file)
    }
    pub(crate) fn read(&self, name: &str) -> io::Result<String> {
        bounded_input(self.open_private(name)?)
    }
    pub(crate) fn read_bytes(&self, name: &str, limit: usize) -> io::Result<Vec<u8>> {
        let mut v = Vec::new();
        self.open_private(name)?
            .take((limit + 1) as u64)
            .read_to_end(&mut v)?;
        if v.len() > limit {
            return Err(err());
        }
        Ok(v)
    }
    pub(crate) fn create(&self, name: &str) -> io::Result<File> {
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path.join(name))?;
        let m = f.metadata()?;
        if !m.is_file() || m.uid() != self.uid || m.mode() & 0o7777 != 0o600 || m.nlink() != 1 {
            return Err(err());
        }
        Ok(f)
    }
    pub(crate) fn sync(&self) -> io::Result<()> {
        self.dir.sync_all()
    }
    pub(crate) fn entry_metadata(&self, name: &std::ffi::OsStr) -> io::Result<fs::Metadata> {
        fs::symlink_metadata(self.path.join(name))
    }
    pub(crate) fn identity(&self) -> io::Result<(u64, u64)> {
        let m = self.dir.metadata()?;
        Ok((m.dev(), m.ino()))
    }
    pub(crate) fn uid_for_inspection(&self) -> u32 {
        self.uid
    }
    pub(crate) fn entries(&self) -> io::Result<fs::ReadDir> {
        fs::read_dir(&self.path)
    }
    pub(crate) fn remove(&self, name: &str) -> io::Result<()> {
        fs::remove_file(self.path.join(name))
    }
    pub(crate) fn link(&self, a: &str, b: &str) -> io::Result<()> {
        fs::hard_link(self.path.join(a), self.path.join(b))
    }
    pub(crate) fn replace(&self, a: &str, b: &str) -> io::Result<()> {
        fs::rename(self.path.join(a), self.path.join(b))
    }
    fn load(&self) -> io::Result<Policy> {
        policy::validate(&self.read("policy.conf")?).map_err(|_| err())
    }
    fn save(&self, p: Policy) -> io::Result<()> {
        let stage = self.path.join(format!(".policy-stage-{}", random_hex()?));
        let final_path = self.path.join("policy.conf");
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stage)?;
        let result = (|| {
            if f.metadata()?.mode() & 0o7777 != 0o600 {
                return Err(err());
            }
            f.write_all(policy::canonical(p).as_bytes())?;
            f.sync_all()?;
            fs::hard_link(&stage, &final_path)?;
            Ok(())
        })();
        drop(f);
        let clean = fs::remove_file(&stage);
        result?;
        clean?;
        self.dir.sync_all()?;
        if self.load()? != p {
            return Err(err());
        }
        Ok(())
    }
}
const POLICY_LOCK: &str = ".policy-lock";
// The same lock serializes both legacy and revisioned stores. Unexpected
// files or retained markers make the store unusable, rather than guessing.
pub(crate) fn policy_kind(s: &Store) -> io::Result<Option<&'static str>> {
    let mut kind = None;
    for e in s.entries()? {
        let name = e?.file_name();
        if name == POLICY_LOCK {
            continue;
        }
        let n = if name == "policy.conf" {
            "policy.conf"
        } else if name == policyvault::NAME {
            policyvault::NAME
        } else {
            return Err(err());
        };
        if kind.replace(n).is_some() {
            return Err(err());
        }
    }
    Ok(kind)
}
pub(crate) fn with_policy_lock<T, E: From<io::Error>>(
    path: &Path,
    op: impl FnOnce(&Store) -> Result<T, E>,
) -> Result<T, E> {
    let s = Store::open(path)?;
    let mut marker = s.create(POLICY_LOCK)?;
    marker.write_all(b"policy-operation-v1\n")?;
    marker.sync_all()?;
    s.sync()?;
    drop(marker);
    let result = op(&s);
    // Only release if there is no remaining staging artifact. A mutation
    // failure after rename may be indeterminate, so mutation paths retain
    // a separate durable pending marker until their readback succeeds.
    policy_kind(&s)?;
    s.remove(POLICY_LOCK)?;
    s.sync()?;
    result
}
pub fn save(path: &Path, input: &str) -> io::Result<Policy> {
    let p = policy::validate(input).map_err(|_| err())?;
    with_policy_lock(path, |s| {
        if policy_kind(s)?.is_some() {
            return Err(err());
        }
        let mut marker = s.create(".policy-save-pending")?;
        marker.write_all(b"policy-publication-v1\n")?;
        marker.sync_all()?;
        s.sync()?;
        drop(marker);
        s.save(p)?;
        s.remove(".policy-save-pending")?;
        s.sync()?;
        Ok(p)
    })
}
pub fn load(path: &Path) -> io::Result<Policy> {
    with_policy_lock(path, |s| match policy_kind(s)? {
        Some("policy.conf") => s.load(),
        Some(policyvault::NAME) => policyvault::read(s)
            .map_err(|_| err())?
            .last()
            .map(|r| r.policy)
            .ok_or_else(err),
        _ => Err(err()),
    })
}
