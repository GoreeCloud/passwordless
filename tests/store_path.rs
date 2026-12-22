//! A store is refused when another user could swap it from a parent directory.
use std::{
    fs,
    io::Write,
    os::unix::fs::{symlink, DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

const POLICY: &str = "schema=1";
static NEXT: AtomicU32 = AtomicU32::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "gc-pw-path-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        make(&path, 0o700);
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn make(path: &Path, mode: u32) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    set(path, mode);
}
fn set(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}
fn run(args: &[&str], path: &Path, input: &str) -> bool {
    let mut child = Command::new(env!("CARGO_BIN_EXE_gc-passwordless"))
        .args(args)
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // A refused store may close standard input early.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait().unwrap().success()
}
fn default_policy() -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_gc-passwordless"))
        .args(["policy", "default"])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.starts_with(POLICY));
    text
}
fn show(path: &Path) -> bool {
    run(&["policy", "show"], path, "")
}

#[test]
fn writable_parents_are_refused_at_any_depth() {
    let s = Scratch::new();
    let outer = s.0.join("outer");
    let inner = outer.join("inner");
    let store = inner.join("store");
    make(&outer, 0o755);
    make(&inner, 0o755);
    make(&store, 0o700);
    assert!(run(&["policy", "save"], &store, &default_policy()));
    assert!(show(&store));
    for parent in [&inner, &outer] {
        for (mode, accepted) in [
            (0o777, false),
            (0o775, false),
            (0o757, false),
            (0o1777, true),
            (0o1775, true),
            (0o755, true),
            (0o700, true),
        ] {
            set(parent, mode);
            assert_eq!(show(&store), accepted, "{mode:o}");
        }
        set(parent, 0o755);
    }
}

#[test]
fn every_store_family_checks_its_parents() {
    let s = Scratch::new();
    let parent = s.0.join("parent");
    let store = parent.join("store");
    make(&parent, 0o755);
    make(&store, 0o700);
    // An empty private directory is a valid registry to inspect, so only the
    // parent mode differs between the two results.
    let inspect = |kind: &str| run(&["recover", "inspect", kind], &store, "");
    let safe: Vec<bool> = ["registry", "trust", "authority", "ledger"]
        .map(inspect)
        .into();
    assert!(safe.contains(&true), "fixture must have an accepted case");
    set(&parent, 0o777);
    for kind in ["registry", "trust", "authority", "ledger"] {
        assert!(!inspect(kind), "{kind}");
    }
    for command in [
        &["policy", "save"][..],
        &["policy", "show"],
        &["device", "enroll"],
        &["trust", "krl"],
        &["trust", "status"],
        &["authority", "status"],
        &["ledger", "status"],
        &["vault", "init"],
        &["vault", "status"],
        &["recover", "token-status"],
        &["recover", "anchor-status"],
    ] {
        assert!(!run(command, &store, &default_policy()), "{command:?}");
    }
    assert_eq!(fs::read_dir(&store).unwrap().count(), 0, "refusal wrote");
}

#[test]
fn symlinks_and_parent_components_are_followed_only_through_safe_directories() {
    let s = Scratch::new();
    let home = s.0.join("home");
    let store = home.join("store");
    let open = s.0.join("open");
    make(&home, 0o755);
    make(&store, 0o700);
    make(&open, 0o755);
    assert!(run(&["policy", "save"], &store, &default_policy()));
    symlink(&home, s.0.join("absolute")).unwrap();
    symlink("home", s.0.join("relative")).unwrap();
    symlink("../home", open.join("back")).unwrap();
    symlink(open.join("back"), s.0.join("chain")).unwrap();
    symlink("loop", s.0.join("loop")).unwrap();
    symlink(&store, s.0.join("direct")).unwrap();
    let safe = [
        s.0.join("absolute/store"),
        s.0.join("relative/store"),
        open.join("back/store"),
        s.0.join("chain/store"),
        open.join("../home/store"),
        s.0.join("home/./store/"),
    ];
    for path in &safe {
        assert!(show(path), "{path:?}");
    }
    assert!(!show(&s.0.join("loop/store")));
    assert!(!show(&s.0.join("direct")), "final symlink stays refused");
    // The store's own parents are still safe; only the route through changes.
    set(&open, 0o777);
    assert!(show(&store) && show(&safe[0]) && show(&safe[1]));
    for path in [&safe[2], &safe[3], &safe[4]] {
        assert!(!show(path), "{path:?}");
    }
}
