//! Linux owner-local create-only advisory policy storage.
use crate::{
    bounded_input,
    policy::{self, Policy},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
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
pub fn save(path: &Path, input: &str) -> io::Result<Policy> {
    let p = policy::validate(input).map_err(|_| err())?;
    Store::open(path)?.save(p)?;
    Ok(p)
}
pub fn load(path: &Path) -> io::Result<Policy> {
    Store::open(path)?.load()
}
