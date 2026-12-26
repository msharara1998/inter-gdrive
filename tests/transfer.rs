//! End-to-end tests of engine::transfer against the fake Drive in common/.
mod common;
use common::*;
use inter_gdrive::{
    auth::StaticToken,
    drive::{ClientOptions, DriveClient},
    engine::{transfer, Account, Report, TransferOptions},
    grants::Journal,
    progress::{Display, Progress, Totals},
    types::{Conflict, Location, Mode},
};
use std::{future::Future, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

struct Env {
    f: Fake,
    opts: TransferOptions,
    journal: Journal,
    cancel: CancellationToken,
    _dir: tempfile::TempDir,
}

fn path(p: &str) -> Location {
    Location::Path(p.into())
}
fn id(p: &str) -> Location {
    Location::Id(p.into())
}

impl Env {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        Env {
            f: Fake::start().await,
            opts: TransferOptions {
                transfers: 8,
                listers: 4,
                mode: Mode::Auto,
                conflict: Conflict::Skip,
                dry_run: false,
                include: vec![],
                exclude: vec![],
                min_size: None,
                max_size: None,
                grant_wait_ms: 5000,
            },
            journal: Journal::new(dir.path().join("grants.json")),
            cancel: CancellationToken::new(),
            _dir: dir,
        }
    }
    async fn mode(mode: Mode) -> Self {
        let mut e = Self::new().await;
        e.opts.mode = mode;
        e
    }
    fn client(&self, email: &str, p: &Arc<Progress>) -> DriveClient {
        let opts = ClientOptions {
            api_base: format!("{}/drive/v3", self.f.url),
            upload_base: format!("{}/upload/drive/v3", self.f.url),
            tps: 1e6,
            retries: 6,
            backoff_ms: 2,
        };
        DriveClient::new(Arc::new(StaticToken(email.into())), opts, p.clone())
    }
    /// One transfer, without checks.
    async fn raw(&self, from: &Location, to_account: &str, to: &Location) -> (anyhow::Result<Report>, Totals) {
        let p = Progress::new(Display::Off);
        let account = |e: &str| Account { email: e.into(), client: self.client(e, &p) };
        let (src, dst) = (account(A), account(to_account));
        let run = transfer(&src, from, &dst, to, &self.opts, &self.journal, p.clone(), self.cancel.clone());
        let r = tokio::time::timeout(Duration::from_secs(120), run).await.expect("transfer hangs");
        (r, p.totals())
    }
    /// One transfer. The source (with its sharing) must be unchanged after it, and no grant may be left.
    async fn try_run(&self, from: &Location, to: &Location) -> (anyhow::Result<Report>, Totals) {
        self.f.st().reset_counters();
        let before = self.f.snapshot(B);
        let r = self.raw(from, B, to).await;
        assert_eq!(before, self.f.snapshot(B), "the source changed");
        assert!(self.journal.pending().unwrap().is_empty(), "journal is not empty");
        if let Ok(report) = &r.0 {
            assert_eq!(report.grants_left, 0);
        }
        self.no_violations();
        r
    }
    fn no_violations(&self) {
        assert!(self.f.st().violations.is_empty(), "{:?}", self.f.st().violations);
    }
    async fn report(&self, from: &Location, to: &Location) -> (Report, Totals) {
        let (r, t) = self.try_run(from, to).await;
        (r.expect("transfer failed"), t)
    }
    /// One transfer that must work completely.
    async fn ok_at(&self, from: &Location, to: &Location) -> Totals {
        let (r, t) = self.report(from, to).await;
        assert!(r.failures.is_empty() && !r.cancelled, "{r:?}");
        assert_eq!(t.failed, 0);
        t
    }
    async fn ok(&self) -> Totals {
        self.ok_at(&path("Src"), &path("Dst")).await
    }
    fn n(&self, op: &str) -> usize {
        self.f.st().count(op)
    }
    fn writes(&self) -> usize {
        self.f.st().writes()
    }
    fn downloaded(&self) -> usize {
        self.f.st().downloaded
    }
    fn same(&self, src: &str, dst: &str) {
        let list = |who, p: &str| self.f.listing(&self.f.at(who, p).unwrap_or_else(|| panic!("{p:?} is missing")));
        assert_eq!(list(A, src), list(B, dst));
    }
    /// Src and Dst are equal, and one more run writes nothing.
    async fn same_and_stable(&self) {
        self.same("Src", "Dst");
        self.f.clear_faults();
        self.ok().await;
        assert_eq!(
            self.writes() - self.n("perm_create") - self.n("perm_delete"),
            0,
            "second run wrote: {:?}",
            self.f.st().calls
        );
        self.same("Src", "Dst");
    }
    fn many(&self, n: usize) {
        let dir = self.f.dir(A, "Src");
        for i in 0..n {
            self.f.add(A, &dir, &format!("f{i:04}.txt"), "text/plain", format!("data {i}").as_bytes());
        }
    }
    fn nested(&self) {
        for (p, d) in [
            ("top.txt", "1"),
            ("a/one.txt", "22"),
            ("a/b/two.txt", "333"),
            ("a/b/c/three.txt", "4444"),
            ("x/one.txt", "55555"),
        ] {
            self.f.put(A, &format!("Src/{p}"), d);
        }
        self.f.dir(A, "Src/empty/inner");
        self.f.put(A, "other.txt", "not in Src");
    }
    async fn wait_for(&self, what: &str, cond: impl Fn(&State) -> bool) {
        for _ in 0..5000 {
            if cond(&self.f.st()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("timeout: {what}");
    }
}

async fn revoke_all(e: &Env) -> (usize, usize) {
    let client = e.client(A, &Progress::new(Display::Off));
    e.journal.revoke_all(&client, A).await.unwrap()
}

fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let step = |_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x.to_le_bytes()
    };
    let mut v: Vec<u8> = (0..n.div_ceil(8)).flat_map(step).collect();
    v.truncate(n);
    v
}

async fn both<F: Future<Output = ()>>(test: impl Fn(Env) -> F) {
    for m in [Mode::Server, Mode::Stream] {
        test(Env::mode(m).await).await;
    }
}

// ---------- normal use ----------

#[tokio::test]
async fn nested_tree_by_server_copy() {
    let e = Env::new().await;
    e.nested();
    let t = e.ok().await;
    e.same("Src", "Dst");
    assert_eq!((t.server_files, t.stream_files, t.server_bytes), (5, 0, 15));
    assert_eq!((t.files_total, t.bytes_total), (5, 15));
    assert_eq!((e.downloaded(), e.n("download")), (0, 0));
    assert_eq!((e.n("perm_create"), e.n("perm_delete")), (1, 1));
    e.same_and_stable().await;
}

#[tokio::test]
async fn my_drive_root_as_source() {
    let e = Env::new().await;
    e.nested();
    e.ok_at(&path(""), &path("Backup")).await;
    e.same("", "Backup");
    assert_eq!(e.downloaded(), 0);
    // Into the root of the other drive, too.
    e.ok_at(&path("Src"), &path("")).await;
    assert!(e.f.names(B, "").contains(&"a/b/c/three.txt".to_string()));
}

#[tokio::test]
async fn single_file() {
    both(|e| async move {
        e.nested();
        let t = e.ok_at(&path("Src/a/one.txt"), &path("New/Deep")).await;
        assert_eq!(e.f.names(B, "New/Deep"), ["one.txt"]);
        assert_eq!(t.files_total, 1);
        let x = e.f.put(A, "by-id.txt", "id");
        e.ok_at(&id(&x), &path("New/Deep")).await;
        e.ok_at(&id(&x), &path("New/Deep")).await;
        assert_eq!(e.f.names(B, "New/Deep"), ["by-id.txt", "one.txt"]);
    })
    .await;
}

#[tokio::test]
async fn missing_destination_path_is_created() {
    let e = Env::new().await;
    e.nested();
    let old = e.f.dir(B, "Backups");
    e.f.put(B, "Backups/keep.txt", "keep");
    e.ok_at(&path("Src"), &path("Backups/2024/May")).await;
    e.same("Src", "Backups/2024/May");
    assert_eq!(e.f.at(B, "Backups"), Some(old));
    assert_eq!(e.f.names(B, "").iter().filter(|n| *n == "Backups").count(), 1);
}

#[tokio::test]
async fn missing_source_is_an_error() {
    let e = Env::new().await;
    for from in [path("nope"), id("nope")] {
        assert!(e.try_run(&from, &path("Dst")).await.0.is_err());
        assert_eq!(e.writes(), 0);
    }
}

#[tokio::test]
async fn google_doc_stays_native() {
    let e = Env::new().await;
    let d = e.f.dir(A, "Src");
    e.f.add(A, &d, "Plan", GDOC, b"doc text");
    e.f.put(A, "Src/a.txt", "a");
    e.ok().await;
    assert_eq!(e.n("download"), 0);
    e.same_and_stable().await;
}

#[tokio::test]
async fn google_doc_cannot_be_streamed() {
    let e = Env::mode(Mode::Stream).await;
    let d = e.f.dir(A, "Src");
    e.f.add(A, &d, "Plan", GDOC, b"doc text");
    e.f.put(A, "Src/a.txt", "a");
    let (r, t) = e.report(&path("Src"), &path("Dst")).await;
    assert_eq!(e.f.names(B, "Dst"), ["a.txt"]);
    assert_eq!(t.failed + t.skipped, 1, "{r:?} {t:?}");
}

#[tokio::test]
async fn rerun_after_interruption_completes() {
    both(|e| async move {
        e.nested();
        e.many(30);
        // Some files are refused for good in the first run.
        let op = if e.opts.mode == Mode::Server { "copy" } else { "upload_multipart" };
        e.f.fail_after(op, 5, 10, Fault::Status(403, "insufficientFilePermissions"));
        let (r, t) = e.report(&path("Src"), &path("Dst")).await;
        assert!(!r.failures.is_empty() && t.failed as usize == r.failures.len(), "{r:?}");
        e.f.clear_faults();
        let t2 = e.ok().await;
        assert_eq!(t2.server_files + t2.stream_files, t.failed);
        e.same_and_stable().await;
    })
    .await;
}

#[tokio::test]
async fn duplicate_names_are_all_copied() {
    both(|e| async move {
        let d = e.f.dir(A, "Src");
        for data in ["one", "two", "two", "three"] {
            e.f.add(A, &d, "same.txt", "text/plain", data.as_bytes());
        }
        // Folders with one name, and a file with that name.
        for i in 0..2 {
            let sub = e.f.add(A, &d, "Dup", FOLDER, b"");
            e.f.add(A, &sub, "in.txt", "text/plain", format!("in {i}").as_bytes());
            e.f.add(A, &sub, &format!("only{i}.txt"), "text/plain", b"x");
        }
        e.f.add(A, &d, "Dup", "text/plain", b"a file");
        e.ok().await;
        let files = |who, p| {
            let mut l = e.f.listing(&e.f.at(who, p).unwrap());
            l.retain(|x| x.1 != FOLDER);
            l
        };
        assert_eq!(files(A, "Src"), files(B, "Dst"));
        let before = e.f.listing(&e.f.at(B, "Dst").unwrap());
        for _ in 0..2 {
            let t = e.ok().await;
            assert_eq!((t.up_to_date, e.n("copy") + e.n("upload_multipart") + e.n("create")), (9, 0));
        }
        assert_eq!(before, e.f.listing(&e.f.at(B, "Dst").unwrap()));
    })
    .await;
}

#[tokio::test]
async fn ambiguous_path_lists_the_ids() {
    let e = Env::new().await;
    e.f.put(A, "Src/a.txt", "a");
    let second = e.f.add(A, "root", "Src", FOLDER, b"");
    let text = format!("{:#}", e.try_run(&path("Src"), &path("Dst")).await.0.unwrap_err());
    assert!(text.contains("id:") && text.contains(&second), "{text}");
}

#[tokio::test]
async fn special_characters_in_names() {
    both(|e| async move {
        let names = [
            "it's",
            r"back\slash",
            r"end\",
            r"\'",
            "a/b",
            "/",
            "日本語 🎉",
            "e\u{301}",
            " space ",
            "q\"uote",
            "a&b=c?d#e%20+",
            "new\nline",
            "*[x]{y}",
            ".",
        ];
        let d = e.f.dir(A, r"Src's \ dir");
        for n in names {
            e.f.add(A, &d, n, "text/plain", n.as_bytes());
            let sub = e.f.add(A, &d, &format!("dir {n}"), FOLDER, b"");
            e.f.add(A, &sub, n, "text/plain", n.as_bytes());
        }
        for _ in 0..2 {
            e.ok_at(&path(r"Src's \ dir"), &path(r"Dst's \ dir")).await;
            e.same(r"Src's \ dir", r"Dst's \ dir");
        }
        assert_eq!(e.n("copy") + e.n("upload_multipart") + e.n("create"), 0);
    })
    .await;
}

#[tokio::test]
async fn names_that_differ_only_in_case() {
    let e = Env::new().await;
    e.f.put(A, "src/wrong.txt", "wrong");
    e.f.put(A, "Src/A.txt", "big");
    e.f.put(A, "Src/a.txt", "small");
    e.f.put(B, "dst/old.txt", "old");
    e.ok().await;
    e.same_and_stable().await;
    assert_eq!(e.f.names(B, "dst"), ["old.txt"]);
}

#[tokio::test]
async fn empty_file() {
    both(|e| async move {
        e.f.put(A, "Src/empty.bin", "");
        e.f.put(A, "Src/one.bin", "1");
        e.ok().await;
        e.same_and_stable().await;
    })
    .await;
}

#[tokio::test]
async fn shortcuts_are_skipped() {
    let e = Env::new().await;
    e.nested();
    let d = e.f.at(A, "Src").unwrap();
    let link = e.f.add(A, &d, "link", SHORTCUT, b"");
    let t = e.ok().await;
    assert_eq!((t.skipped, t.server_files), (1, 5));
    assert!(!e.f.names(B, "Dst").contains(&"link".into()));
    assert!(e.f.st().items.contains_key(&link));
}

// ---------- server copy or streaming ----------

#[tokio::test]
async fn copy_protected_files_are_streamed() {
    for rule in [CopyRule::Never, CopyRule::WritersOnly] {
        let e = Env::new().await;
        e.nested();
        let x = e.f.put(A, "Src/locked.txt", "locked");
        e.f.edit(&x, |i| i.copy = rule);
        let t = e.ok().await;
        assert_eq!((t.stream_files, t.server_files, e.downloaded()), (1, 5, 6), "{rule:?}");
        e.same_and_stable().await;
    }
}

#[tokio::test]
async fn sharing_refused() {
    let e = Env::new().await;
    e.nested();
    e.f.fail("perm_create", ALWAYS, Fault::Status(403, "insufficientFilePermissions"));
    let t = e.ok().await;
    assert_eq!((t.stream_files, t.server_files), (5, 0));
    e.same("Src", "Dst");

    let e = Env::mode(Mode::Server).await;
    e.nested();
    e.f.fail("perm_create", ALWAYS, Fault::Status(403, "insufficientFilePermissions"));
    let (r, _) = e.try_run(&path("Src"), &path("Dst")).await;
    assert!(r.is_err() || !r.unwrap().failures.is_empty());
    assert_eq!((e.downloaded(), e.n("copy")), (0, 0));
}

/// The source account can only read the folder, so it cannot share it.
#[tokio::test]
async fn source_owned_by_somebody_else() {
    let e = Env::new().await;
    let d = e.f.dir(C, "Team");
    e.f.put(C, "Team/a.txt", "a");
    e.f.put(C, "Team/sub/b.txt", "b");
    e.f.share(&d, Some(A), "reader");
    let t = e.ok_at(&id(&d), &path("Dst")).await;
    assert_eq!(t.stream_files, 2);
    assert_eq!(e.f.names(B, "Dst"), ["a.txt", "sub", "sub/b.txt"]);
}

#[tokio::test]
async fn stream_mode_never_touches_sharing() {
    let e = Env::mode(Mode::Stream).await;
    e.nested();
    let t = e.ok().await;
    assert_eq!((t.stream_files, t.stream_bytes), (5, 15));
    assert_eq!(e.n("perm_create") + e.n("perm_delete") + e.n("copy"), 0);
    e.same_and_stable().await;
}

#[tokio::test]
async fn existing_access_is_kept() {
    for (at, email, role) in [
        ("Src", Some(B), "reader"),
        ("Src", Some(B), "writer"),
        ("Up", Some(B), "reader"),
        ("Up/Src", Some(C), "reader"),
        ("Up/Src", None, "reader"),
    ] {
        let e = Env::new().await;
        let src = if at.starts_with("Up") { "Up/Src" } else { "Src" };
        e.f.put(A, &format!("{src}/a/b.txt"), "b");
        e.f.share(&e.f.at(A, at).unwrap(), email, role);
        // try_run compares the permissions before and after.
        e.ok_at(&path(src), &path("Dst")).await;
        e.same(src, "Dst");
        assert_eq!(e.downloaded(), 0, "{at} {email:?} {role}");
    }
}

#[tokio::test]
async fn delayed_sharing() {
    let e = Env::new().await;
    e.nested();
    e.f.st().share_delay = Duration::from_millis(700);
    e.f.st().inherit_delay = Duration::from_millis(500);
    let t = e.ok().await;
    assert_eq!((t.server_files, e.downloaded()), (5, 0));
    e.same("Src", "Dst");
}

// ---------- failures of the network and of Google ----------

#[tokio::test]
async fn large_stream_resumes_after_cuts() {
    let e = Env::mode(Mode::Stream).await;
    e.f.put(A, "Src/big.bin", noise(20 << 20));
    e.f.fail("download", 1, Fault::Cut(7_000_001));
    e.f.fail_after("upload_put", 1, 1, Fault::Cut(3_000_001));
    let t = e.ok().await;
    assert_eq!((t.stream_files, t.stream_bytes), (1, 20 << 20));
    assert_eq!(e.n("upload_start"), 1, "must resume, not restart");
    println!("downloaded {} bytes for {}", e.downloaded(), 20 << 20);
    e.same_and_stable().await;
}

#[tokio::test]
async fn expired_upload_session_restarts() {
    let e = Env::mode(Mode::Stream).await;
    e.f.put(A, "Src/big.bin", noise(12 << 20));
    e.f.fail("upload_put", 1, Fault::Cut(5_000_000));
    e.f.fail("upload_status", 1, Fault::Status(404, "notFound"));
    e.ok().await;
    assert_eq!(e.n("upload_start"), 2);
    e.same_and_stable().await;
}

#[tokio::test]
async fn errors_during_large_upload_recover() {
    let e = Env::mode(Mode::Stream).await;
    e.f.put(A, "Src/big.bin", noise(12 << 20));
    e.f.fail("upload_start", 2, RATE_403);
    e.f.fail("download", 2, Fault::Status(500, "backendError"));
    e.f.fail("upload_put", 1, Fault::Status(503, "backendError"));
    e.f.fail_after("upload_put", 1, 1, Fault::After500); // the file is complete, only the answer is lost
    e.ok().await;
    e.same_and_stable().await;
}

#[tokio::test]
async fn rate_limit_bursts_recover() {
    both(|e| async move {
        e.nested();
        for op in [
            "about",
            "list",
            "get",
            "ids",
            "create",
            "copy",
            "upload_multipart",
            "download",
            "perm_create",
            "perm_list",
            "perm_delete",
        ] {
            e.f.fail(op, 2, RATE_429);
            e.f.fail(op, 2, RATE_403);
            e.f.fail(op, 1, Fault::Status(500, "internalError"));
        }
        let t = e.ok().await;
        assert!(t.retries > 0 && t.throttled > 0, "{t:?}");
        e.same_and_stable().await;
    })
    .await;
}

/// The daily limit of 750 GB looks like a rate limit that does not end.
#[tokio::test]
async fn endless_rate_limit_ends_the_run() {
    let e = Env::new().await;
    e.many(200);
    e.f.fail_after("copy", 20, ALWAYS, RATE_403);
    let (r, _) = e.try_run(&path("Src"), &path("Dst")).await;
    assert!(r.is_err() || !r.unwrap().failures.is_empty());
    assert_eq!(e.f.names(B, "Dst").len(), 20);
    assert!(e.n("copy") < 200, "{} copy calls: every file was retried", e.n("copy"));
    e.f.clear_faults();
    e.ok().await;
    e.same_and_stable().await;
}

#[tokio::test]
async fn error_after_the_work_makes_no_duplicates() {
    both(|e| async move {
        e.nested();
        for op in ["create", "copy", "upload_multipart", "perm_create", "perm_delete"] {
            e.f.fail(op, 3, Fault::After500);
        }
        e.ok().await;
        e.same_and_stable().await;
    })
    .await;
}

/// Native files cannot use a pre-generated ID, so a lost answer needs a search.
#[tokio::test]
async fn error_after_native_copy_makes_no_duplicate() {
    let e = Env::new().await;
    let d = e.f.dir(A, "Src");
    for n in ["Plan", "Plan", "it's \\ here"] {
        e.f.add(A, &d, n, GDOC, n.as_bytes());
    }
    e.f.fail("copy", 2, Fault::After500);
    e.ok().await;
    assert_eq!(e.f.names(B, "Dst").len(), 3);
    e.same_and_stable().await;
}

#[tokio::test]
async fn damaged_copy_is_noticed() {
    both(|e| async move {
        e.f.put(A, "Src/a.txt", "content");
        e.f.fail(if e.opts.mode == Mode::Server { "copy" } else { "upload_multipart" }, 1, Fault::Corrupt);
        let (r, _) = e.report(&path("Src"), &path("Dst")).await;
        if r.failures.is_empty() {
            e.same("Src", "Dst");
        }
        // Whatever happened, the next run ends with a good copy.
        e.ok().await;
        e.same("Src", "Dst");
    })
    .await;
}

#[tokio::test]
async fn storage_full_stops_early() {
    for mode in [Mode::Auto, Mode::Stream] {
        let e = Env::mode(mode).await;
        e.many(300);
        let op = if mode == Mode::Auto { "copy" } else { "upload_multipart" };
        e.f.fail_after(op, 10, ALWAYS, FULL);
        let (r, _) = e.try_run(&path("Src"), &path("Dst")).await;
        assert!(r.is_err() || !r.unwrap().failures.is_empty());
        assert!(e.n(op) < 60, "{} calls after the storage was full", e.n(op));
        assert_eq!(e.f.names(B, "Dst").len(), 10);
        if mode == Mode::Auto {
            assert_eq!(e.downloaded(), 0, "streaming cannot help when the storage is full");
        }
    }
}

#[tokio::test]
async fn not_enough_free_space() {
    let e = Env::new().await;
    e.nested();
    e.f.st().limits.insert(B.into(), 14);
    let (r, _) = e.try_run(&path("Src"), &path("Dst")).await;
    let text = format!("{:#}", r.unwrap_err());
    assert!(text.contains("space") || text.contains("storage"), "{text}");
    assert_eq!(e.writes(), 0);
    e.f.st().limits.insert(B.into(), 15);
    e.ok().await;
    e.same_and_stable().await;
}

// ---------- cancel, crash, cleanup ----------

#[tokio::test]
async fn cancel_revokes_and_reports() {
    both(|mut e| async move {
        e.many(200);
        e.f.st().latency = Duration::from_millis(10);
        let op = if e.opts.mode == Mode::Server { "copy" } else { "upload_multipart" };
        let cancel = e.cancel.clone();
        let (from, to) = (path("Src"), path("Dst"));
        let ((r, _), _) = tokio::join!(e.report(&from, &to), async {
            e.wait_for("some copies", |s| s.count(op) > 20).await;
            cancel.cancel();
        });
        assert!(r.cancelled);
        assert!(e.n(op) < 100, "{} calls", e.n(op));
        e.f.st().latency = Duration::ZERO;
        e.cancel = CancellationToken::new();
        e.ok().await;
        e.same_and_stable().await;
    })
    .await;
}

#[tokio::test]
async fn cancel_while_sharing_leaves_nothing() {
    let e = Env::new().await;
    e.nested();
    e.f.st().latency = Duration::from_millis(100);
    let (from, to) = (path("Src"), path("Dst"));
    let (r, _) = tokio::join!(e.report(&from, &to), async {
        e.wait_for("sharing", |s| s.count("perm_create") > 0).await;
        e.cancel.cancel();
    });
    assert!(r.0.cancelled);
}

#[tokio::test]
async fn failed_revoke_is_reported_and_cleaned_later() {
    let e = Env::new().await;
    e.nested();
    let before = e.f.snapshot(B);
    e.f.fail("perm_delete", ALWAYS, Fault::Status(500, "backendError"));
    let (r, _) = e.raw(&path("Src"), B, &path("Dst")).await;
    assert_eq!(r.unwrap().grants_left, 1);
    assert_eq!(e.journal.pending().unwrap().len(), 1);
    e.f.clear_faults();
    assert_eq!(revoke_all(&e).await, (1, 0));
    assert!(e.journal.pending().unwrap().is_empty());
    assert_eq!(before, e.f.snapshot(B));
}

/// The process dies: during a copy, and before the answer to the sharing call arrives.
#[tokio::test]
async fn cleanup_after_a_crash() {
    for (op, known) in [("copy", true), ("perm_create", false)] {
        let e = Arc::new(Env::new().await);
        e.nested();
        e.f.share(&e.f.at(A, "Src").unwrap(), Some(C), "reader");
        let before = e.f.snapshot(B);
        e.f.fail(op, ALWAYS, Fault::HangAfter);
        // A runtime of its own, so that background tasks die with it.
        let (e2, dead) = (e.clone(), tokio::runtime::Runtime::new().unwrap());
        dead.spawn(async move { e2.raw(&path("Src"), B, &path("Dst")).await });
        e.wait_for("the fault", |s| s.count(op) > 0 && s.items.values().any(|i| i.owner == A && i.perms.len() == 2))
            .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        dead.shutdown_background();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_ne!(before, e.f.snapshot(B));
        let left = e.journal.pending().unwrap();
        assert_eq!((left.len(), left[0].permission_id.is_some()), (1, known), "{op}");
        e.f.clear_faults();
        assert_eq!(revoke_all(&e).await, (1, 0));
        assert!(e.journal.pending().unwrap().is_empty());
        assert_eq!(before, e.f.snapshot(B));
        e.ok().await;
        e.same("Src", "Dst");
    }
}

// ---------- options ----------

#[tokio::test]
async fn conflicts() {
    both(|mut e| async move {
        let x = e.f.put(A, "Src/a.txt", "new");
        e.f.put(A, "Src/same.txt", "same");
        let old = e.f.put(B, "Dst/a.txt", "old");
        e.f.put(B, "Dst/same.txt", "same");
        e.f.put(B, "Dst/extra.txt", "extra");
        let data = |e: &Env| {
            let mut v: Vec<_> =
                e.f.listing(&e.f.at(B, "Dst").unwrap()).into_iter().filter(|i| i.0 == "a.txt").map(|i| i.2).collect();
            v.sort();
            v
        };
        let sums = |v: &[&str]| {
            let mut v: Vec<_> = v.iter().map(|s| md5_hex(s.as_bytes())).collect();
            v.sort();
            v
        };
        let t = e.ok().await;
        assert_eq!((t.skipped, t.up_to_date, t.server_files + t.stream_files), (1, 1, 0));
        assert_eq!(data(&e), sums(&["old"]));

        e.opts.conflict = Conflict::KeepBoth;
        for _ in 0..2 {
            e.ok().await;
            assert_eq!(data(&e), sums(&["new", "old"]));
        }
        // The source changes after it was copied.
        e.f.edit(&x, |i| {
            i.bytes = "newer".into();
            i.modified = "2023-01-01T00:00:00.000Z".into();
        });
        e.opts.conflict = Conflict::Skip;
        e.ok().await;
        assert_eq!(data(&e), sums(&["new", "old"]));

        e.opts.conflict = Conflict::Overwrite;
        e.ok().await;
        assert_eq!(data(&e), sums(&["newer", "old"]), "only our own older copy is replaced");
        let t = e.ok().await;
        assert_eq!(t.server_files + t.stream_files, 0);
        assert!(!e.f.st().items[&old].trashed);
        assert!(e.f.names(B, "Dst").contains(&"extra.txt".into()));
    })
    .await;
}

#[tokio::test]
async fn overwrite_moves_the_old_file_to_the_trash() {
    let mut e = Env::new().await;
    e.opts.conflict = Conflict::Overwrite;
    e.f.put(A, "Src/a.txt", "new");
    let old = e.f.put(B, "Dst/a.txt", "old");
    // The new copy must exist before the old file goes away.
    e.f.fail("copy", 1, Fault::Status(403, "insufficientFilePermissions"));
    e.f.fail("upload_multipart", ALWAYS, Fault::Status(403, "insufficientFilePermissions"));
    let (r, _) = e.report(&path("Src"), &path("Dst")).await;
    assert_eq!(r.failures.len(), 1);
    assert!(!e.f.st().items[&old].trashed);
    e.f.clear_faults();
    e.ok().await;
    assert!(e.f.st().items[&old].trashed);
    e.same_and_stable().await;
}

#[tokio::test]
async fn dry_run_writes_nothing() {
    for mode in [Mode::Auto, Mode::Server, Mode::Stream] {
        let mut e = Env::mode(mode).await;
        e.nested();
        e.opts.dry_run = true;
        e.ok_at(&path("Src"), &path("New/Dst")).await;
        assert_eq!((e.writes(), e.n("download")), (0, 0));
        assert_eq!(e.f.at(B, "New"), None);
    }
}

#[tokio::test]
async fn filters() {
    let mut e = Env::new().await;
    for (p, n) in
        [("a.txt", 5), ("b.tmp", 5), ("sub/c.txt", 50), ("sub/deep/d.txt", 500), ("skip/e.txt", 5), ("sub/f.jpg", 5)]
    {
        e.f.put(A, &format!("Src/{p}"), "x".repeat(n));
    }
    let run = |e: Env, to: &'static str| async move {
        e.ok_at(&path("Src"), &path(to)).await;
        let mut l = e.f.listing(&e.f.at(B, to).unwrap());
        l.retain(|x| x.1 != FOLDER);
        (e, l.into_iter().map(|x| x.0).collect::<Vec<_>>())
    };
    let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    e.opts.include = set(&["*.txt"]);
    let (mut e, l) = run(e, "D1").await;
    assert_eq!(l, ["a.txt", "skip/e.txt", "sub/c.txt", "sub/deep/d.txt"]);
    e.opts.exclude = set(&["skip/**", "d.txt"]);
    let (mut e, l) = run(e, "D2").await;
    assert_eq!(l, ["a.txt", "sub/c.txt"]);
    (e.opts.include, e.opts.exclude) = (vec![], set(&["*.tmp", "skip"]));
    let (mut e, l) = run(e, "D3").await;
    assert_eq!(l, ["a.txt", "sub/c.txt", "sub/deep/d.txt", "sub/f.jpg"]);
    e.opts.exclude = vec![];
    (e.opts.min_size, e.opts.max_size) = (Some(50), Some(499));
    let (mut e, l) = run(e, "D4").await;
    assert_eq!(l, ["sub/c.txt"]);
    e.opts.include = set(&["[bad"]);
    assert!(e.try_run(&path("Src"), &path("D5")).await.0.is_err());
}

#[tokio::test]
async fn same_account_is_an_error() {
    let e = Env::new().await;
    e.nested();
    let before = e.f.snapshot("");
    assert!(e.raw(&path("Src"), A, &path("Dst")).await.0.is_err());
    assert_eq!(e.writes(), 0);
    assert_eq!(before, e.f.snapshot(""));
}

// ---------- listing, speed ----------

#[tokio::test]
async fn strange_list_answers() {
    for bug in [true, false] {
        let e = Env::new().await;
        for i in 0..40 {
            e.f.put(A, &format!("Src/d{}/e{i}/f{i}.txt", i % 4), format!("{i}"));
        }
        e.f.st().multi_parent_empty = bug;
        e.f.st().empty_first_page = !bug;
        e.ok().await;
        e.same_and_stable().await;
    }
}

#[tokio::test]
async fn concurrency_limit() {
    both(|mut e| async move {
        e.opts.transfers = 4;
        e.many(60);
        e.f.st().latency = Duration::from_millis(15);
        e.ok().await;
        let op = if e.opts.mode == Mode::Server { "copy" } else { "upload_multipart" };
        let max = e.f.st().max_inflight(op);
        assert!((3..=4).contains(&max), "{max} at the same time");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn throughput_2000_small_files() {
    let mut e = Env::new().await;
    e.opts.transfers = 16;
    for i in 0..2000 {
        e.f.put(A, &format!("Src/d{}/f{i}.txt", i % 40), format!("{i}"));
    }
    {
        let mut st = e.f.st();
        st.page_size = 1000;
        st.latency = Duration::from_millis(20);
    }
    let start = std::time::Instant::now();
    e.ok().await;
    let took = start.elapsed();
    println!("2000 files, 20 ms latency, 16 at a time: {took:.2?} (best possible 2.5 s), calls {:?}", e.f.st().calls);
    e.same("Src", "Dst");
    assert!(took < Duration::from_secs(20), "{took:?}");
}
