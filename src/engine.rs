//! Compare both trees and copy what is missing.
use crate::{
    drive::{DResult, DriveClient, DriveError, UploadStatus},
    grants::{Grants, Journal},
    progress::{FileProgress, Method, Progress, Side},
    scan::{self, Node, Tree},
    types::*,
};
use anyhow::{bail, Context, Result};
use bytes::{Bytes, BytesMut};
use futures::stream::{self, StreamExt};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use indicatif::HumanBytes;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    sync::OnceCell,
    task::JoinSet,
    time::{sleep, Instant},
};
use tokio_util::sync::CancellationToken;

/// Files up to this size are uploaded from memory in one request.
const SMALL: u64 = 5 << 20;
/// Tries in a row without new bytes before a streamed file fails.
const MAX_STALLS: u32 = 8;
/// Files in a row that end rate limited before the run stops.
const MAX_LIMITED: usize = 5;
/// A streamed upload that moves no bytes for this long is started again from the last saved byte.
const STUCK: Duration = Duration::from_secs(300);

#[derive(Debug, Clone)]
pub struct TransferOptions {
    /// Files copied at the same time.
    pub transfers: usize,
    /// Folder listings at the same time.
    pub listers: usize,
    pub mode: Mode,
    pub conflict: Conflict,
    pub dry_run: bool,
    /// Globs on the relative path. A pattern without '/' matches the file name at any depth.
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    /// How long to wait for new sharing to become visible, in ms.
    pub grant_wait_ms: u64,
}

pub struct Account {
    pub email: String,
    pub client: DriveClient,
}

#[derive(Debug, Default)]
pub struct Report {
    /// (path, error text)
    pub failures: Vec<(String, String)>,
    pub cancelled: bool,
    /// Grants that we could not remove; the user must run `igd cleanup`.
    pub grants_left: usize,
}

/// Copies the contents of a source folder into the destination folder (created if missing),
/// or one source file into the destination folder. Never changes or deletes source files.
#[allow(clippy::too_many_arguments)]
pub async fn transfer(
    source: &Account,
    from: &Location,
    dest: &Account,
    to: &Location,
    opts: &TransferOptions,
    journal: &Journal,
    progress: Arc<Progress>,
    cancel: CancellationToken,
) -> Result<Report> {
    if source.email.eq_ignore_ascii_case(&dest.email) {
        bail!("source and destination are the same account ({})", source.email);
    }
    let cancelled = || Ok(Report { cancelled: true, ..Default::default() });
    let run = tokio::select! {
        biased;
        _ = cancel.cancelled() => return cancelled(),
        r = prepare(source, from, dest, to, opts, journal, &progress, &cancel) => r?,
    };
    let Some((run, folders, jobs)) = run else {
        return Ok(Report::default());
    };
    let run = tokio::select! {
        biased;
        _ = cancel.cancelled() => return cancelled(),
        r = run.create_folders(folders, opts.transfers.max(1)) => r,
    };

    progress.phase("Copying files");
    let (run, total) = (Arc::new(run), jobs.len());
    let queue = Arc::new(Mutex::new(jobs.into_iter()));
    let mut workers = JoinSet::new();
    for _ in 0..opts.transfers.clamp(1, total.max(1)) {
        let (run, queue) = (run.clone(), queue.clone());
        workers.spawn(async move {
            loop {
                let Some(job) = queue.lock().unwrap().next() else {
                    break;
                };
                // `biased`: after a stop nobody may start to share an item again.
                tokio::select! {
                    biased;
                    _ = run.stop.cancelled() => break,
                    _ = run.run_job(job) => {}
                }
            }
        });
    }
    while let Some(r) = workers.join_next().await {
        if let Err(e) = r {
            run.stop_with(format!("internal error: {e}"));
        }
    }

    progress.phase("Removing temporary sharing");
    let grants_left = run.grants.revoke().await;
    let mut failures = std::mem::take(&mut *run.failures.lock().unwrap());
    let left = total - run.finished.load(Relaxed);
    if let Some(reason) = run.stop_reason.lock().unwrap().take() {
        tracing::error!("stopped: {reason}");
        failures.push((format!("{left} files not copied"), reason));
    }
    Ok(Report { failures, cancelled: cancel.is_cancelled(), grants_left })
}

/// Everything before the first copy: find, list, compare, check space. None = dry run, all done.
#[allow(clippy::too_many_arguments)]
async fn prepare(
    source: &Account,
    from: &Location,
    dest: &Account,
    to: &Location,
    opts: &TransferOptions,
    journal: &Journal,
    progress: &Arc<Progress>,
    cancel: &CancellationToken,
) -> Result<Option<(Run, Vec<usize>, Vec<Job>)>> {
    let filter = Filter::new(opts)?;
    progress.phase("Listing files");
    let (src_root, (dst_root, missing)) = tokio::try_join!(
        async { scan::resolve(&source.client, from).await.with_context(|| format!("source {}", source.email)) },
        async { scan::walk(&dest.client, to).await.with_context(|| format!("destination {}", dest.email)) },
    )?;
    let show = |l: &Location| match l {
        Location::Path(p) => format!("\"{p}\""),
        Location::Id(id) => format!("id:{id}"),
    };
    let Some(src_root) = src_root else { bail!("source {} not found in {}", show(from), source.email) };
    if src_root.is_shortcut() {
        bail!("source {} is a shortcut. Use the item that it points to", show(from));
    }
    let Some(dst_root) = dst_root else { bail!("destination {} not found in {}", show(to), dest.email) };
    if !dst_root.is_folder() {
        bail!("destination {} is a file, not a folder", show(to));
    }

    let one_file = !src_root.is_folder();
    let (tree, existing) = tokio::try_join!(
        async {
            scan::scan(&source.client, src_root, opts.listers, Side::Source, progress)
                .await
                .with_context(|| format!("list {}", source.email))
        },
        async {
            if !missing.is_empty() {
                return Ok(vec![]);
            }
            // For one file only the top level of the destination matters.
            scan::list_tree(&dest.client, &dst_root.id, opts.listers, Side::Destination, progress, !one_file)
                .await
                .with_context(|| format!("list {}", dest.email))
        },
    )?;
    if tree.root.id == dst_root.id || tree.nodes.iter().any(|n| n.file.id == dst_root.id) {
        bail!("the destination folder is inside the source folder");
    }

    progress.phase("Comparing");
    let selected = filter.select(&tree.nodes);
    let plan = make_plan(&tree.nodes, &selected.keep, &existing, opts.conflict);
    let path = |i: &usize| &tree.nodes[*i].path;
    for i in &selected.shortcuts {
        tracing::info!("skipped shortcut: {}", path(i));
    }
    for i in &plan.skipped {
        tracing::info!("skipped, a different version exists at the destination: {}", path(i));
    }
    if !selected.shortcuts.is_empty() {
        tracing::warn!("{} shortcuts skipped", selected.shortcuts.len());
    }
    if !plan.skipped.is_empty() {
        tracing::warn!(
            "{} files skipped because a different version exists at the destination (see --on-conflict)",
            plan.skipped.len()
        );
    }
    progress.add_skipped((selected.shortcuts.len() + plan.skipped.len()) as u64);
    progress.add_up_to_date(plan.up_to_date);

    let size = |j: &Job| tree.nodes[j.node].file.size.unwrap_or(0);
    let bytes: u64 = plan.jobs.iter().map(size).sum();
    if opts.dry_run {
        if !missing.is_empty() {
            progress.println(&format!("mkdir  {} (destination)", missing.join("/")));
        }
        for i in &plan.folders {
            progress.println(&format!("mkdir  {}", path(i)));
        }
        for j in &plan.jobs {
            let verb = if j.old.is_some() { "replace" } else { "copy" };
            progress.println(&format!("{verb}  {} ({})", path(&j.node), HumanBytes(size(j))));
        }
        progress.println(&format!(
            "Dry run: {} files ({}) to copy, {} folders to create, {} files up to date, {} skipped. Nothing was changed.",
            plan.jobs.len(),
            HumanBytes(bytes),
            plan.folders.len(),
            plan.up_to_date,
            selected.shortcuts.len() + plan.skipped.len(),
        ));
        return Ok(None);
    }

    if bytes > 0 {
        let about = dest.client.about().await.context("read free space of the destination")?;
        let needed: u64 = plan.jobs.iter().filter(|j| !tree.nodes[j.node].file.is_native()).map(size).sum();
        if let Some(free) = about.limit.map(|l| l.saturating_sub(about.usage)) {
            if needed > free {
                bail!("not enough space in {}: {} needed, {} free", dest.email, HumanBytes(needed), HumanBytes(free));
            }
        }
    }

    let binary = plan.jobs.iter().filter(|j| !tree.nodes[j.node].file.is_native()).count();
    let ids = IdPool {
        client: dest.client.clone(),
        left: AtomicUsize::new(missing.len() + plan.folders.len() + binary),
        ids: Default::default(),
    };
    let mut target = dst_root.id;
    for name in missing {
        let meta = NewFile {
            id: Some(ids.take().await?),
            name: name.clone(),
            mime_type: Some(FOLDER_MIME.into()),
            parents: vec![target],
            ..Default::default()
        };
        let made = dest.client.create_folder(&meta).await;
        target = made.with_context(|| format!("create destination folder \"{name}\""))?.id;
    }

    let access = plan.jobs.iter().map(|j| (top_item(&tree, j.node).id.clone(), OnceCell::new())).collect();
    progress.start_transfer(plan.jobs.len() as u64, bytes);
    let run = Run {
        src: source.client.clone(),
        dst: dest.client.clone(),
        grants: Arc::new(Grants::new(journal.clone(), source.client.clone(), source.email.clone(), dest.email.clone())),
        dirs: plan.matched.into_iter().map(|id| id.ok_or_else(String::new)).collect(),
        tree,
        target,
        mode: opts.mode,
        wait: Duration::from_millis(opts.grant_wait_ms),
        access,
        ids,
        progress: progress.clone(),
        stop: cancel.child_token(),
        stop_reason: Default::default(),
        failures: Default::default(),
        finished: Default::default(),
        limited: Default::default(),
    };
    Ok(Some((run, plan.folders, plan.jobs)))
}

// ---------- filters ----------

struct Filter {
    include: Option<GlobSet>,
    exclude: GlobSet,
    exclude_dirs: GlobSet,
    sizes: std::ops::RangeInclusive<u64>,
}

struct Selected {
    /// Per node: a folder that must exist or a file that must be copied.
    keep: Vec<bool>,
    shortcuts: Vec<usize>,
}

impl Filter {
    fn new(opts: &TransferOptions) -> Result<Self> {
        let clean: Vec<String> = opts.exclude.iter().map(|p| normalize(p)).collect();
        // `dir/**` leaves out everything in dir, so dir itself is not needed either.
        let dirs = clean.iter().filter_map(|p| p.strip_suffix("/**")).filter(|p| !p.is_empty());
        let include: Vec<String> = opts.include.iter().map(|p| normalize(p)).collect();
        Ok(Self {
            include: if include.is_empty() { None } else { Some(globs(include.iter())?) },
            exclude: globs(clean.iter())?,
            exclude_dirs: globs(dirs)?,
            sizes: opts.min_size.unwrap_or(0)..=opts.max_size.unwrap_or(u64::MAX),
        })
    }

    fn select(&self, nodes: &[Node]) -> Selected {
        let mut dropped = vec![false; nodes.len()];
        let mut out = Selected { keep: vec![false; nodes.len()], shortcuts: vec![] };
        for (i, n) in nodes.iter().enumerate() {
            let folder = n.file.is_folder();
            dropped[i] = n.parent.is_some_and(|p| dropped[p])
                || self.exclude.is_match(&n.path)
                || (folder && self.exclude_dirs.is_match(&n.path));
            if dropped[i] {
                continue;
            }
            if folder {
                out.keep[i] = self.include.is_none();
                continue;
            }
            let sized = n.file.size.filter(|_| !n.file.is_native());
            if self.include.as_ref().is_some_and(|g| !g.is_match(&n.path))
                || sized.is_some_and(|s| !self.sizes.contains(&s))
            {
                continue;
            }
            if n.file.is_shortcut() {
                out.shortcuts.push(i);
                continue;
            }
            out.keep[i] = true;
            let mut up = n.parent;
            while let Some(p) = up.filter(|p| !out.keep[*p]) {
                out.keep[p] = true;
                up = nodes[p].parent;
            }
        }
        out
    }
}

/// `name` -> `**/name`, `dir/` -> `**/dir/**`, `/a/b` -> `a/b`.
fn normalize(pattern: &str) -> String {
    let (body, tail) = match pattern.strip_suffix('/') {
        Some(b) => (b, "/**"),
        None => (pattern, ""),
    };
    match body.strip_prefix('/') {
        Some(b) => format!("{b}{tail}"),
        None if !body.contains('/') => format!("**/{body}{tail}"),
        None => format!("{body}{tail}"),
    }
}

fn globs<'a, S: AsRef<str> + 'a + ?Sized>(patterns: impl Iterator<Item = &'a S>) -> Result<GlobSet> {
    let mut set = GlobSetBuilder::new();
    for p in patterns {
        let p = p.as_ref();
        let glob = GlobBuilder::new(p).literal_separator(true).build();
        set.add(glob.with_context(|| format!("bad pattern \"{p}\""))?);
    }
    Ok(set.build()?)
}

// ---------- comparison ----------

#[derive(Debug, PartialEq)]
struct Job {
    node: usize,
    /// Destination file to move to the trash after the copy.
    old: Option<String>,
}

#[derive(Default)]
struct Plan {
    /// Per source node: the folder at the destination that it belongs to, if that exists.
    matched: Vec<Option<String>>,
    /// Folders to create.
    folders: Vec<usize>,
    /// Largest first.
    jobs: Vec<Job>,
    up_to_date: u64,
    skipped: Vec<usize>,
}

fn children(nodes: &[Node]) -> HashMap<Option<usize>, Vec<usize>> {
    let mut map: HashMap<_, Vec<_>> = HashMap::new();
    for (i, n) in nodes.iter().enumerate() {
        map.entry(n.parent).or_default().push(i);
    }
    map
}

fn make_plan(src: &[Node], keep: &[bool], dst: &[Node], conflict: Conflict) -> Plan {
    let mut plan = Plan { matched: vec![None; src.len()], ..Default::default() };
    let (src_kids, dst_kids) = (children(src), children(dst));
    let src_ids: HashSet<&str> = src.iter().map(|n| n.file.id.as_str()).collect();
    // (source folder, the same folder at the destination: None = missing)
    let mut todo = vec![(None, Some(None))];
    while let Some((src_dir, dst_dir)) = todo.pop() {
        let Some(kids) = src_kids.get(&src_dir) else {
            continue;
        };
        let there = dst_dir.and_then(|d| dst_kids.get(&d)).map_or(&[][..], |v| v);
        // Never treat a source item as a destination item, even if it is shared into this folder.
        let there: Vec<usize> = there.iter().copied().filter(|&d| !src_ids.contains(dst[d].file.id.as_str())).collect();
        let claimed = claim(src, kids, keep, dst, &there);
        for &i in kids.iter().filter(|&&i| keep[i]) {
            let found = claimed.get(&i).copied();
            if src[i].file.is_folder() {
                plan.matched[i] = found.map(|d| dst[d].file.id.clone());
                if found.is_none() {
                    plan.folders.push(i);
                }
                todo.push((Some(i), found.map(Some)));
                continue;
            }
            let old = match found {
                None => None,
                Some(d) if identical(&src[i].file, &dst[d].file) => {
                    plan.up_to_date += 1;
                    continue;
                }
                Some(d) => match conflict {
                    Conflict::Skip => {
                        plan.skipped.push(i);
                        continue;
                    }
                    Conflict::Overwrite => Some(dst[d].file.id.clone()),
                    Conflict::KeepBoth => None,
                },
            };
            plan.jobs.push(Job { node: i, old });
        }
    }
    plan.folders.sort_unstable();
    plan.skipped.sort_unstable();
    plan.jobs.sort_by_key(|j| (std::cmp::Reverse(src[j.node].file.size), j.node));
    plan
}

/// Pairs the wanted source items of one folder with destination items. Each is used at most once.
fn claim(src: &[Node], kids: &[usize], keep: &[bool], dst: &[Node], there: &[usize]) -> HashMap<usize, usize> {
    let mut by_src: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    let siblings: HashSet<&str> = kids.iter().map(|&i| src[i].file.id.as_str()).collect();
    for &d in there.iter().filter(|&&d| !dst[d].file.is_shortcut()) {
        let f = &dst[d].file;
        let from = f.app_properties.get(PROP_SRC).map(String::as_str);
        if let Some(id) = from {
            by_src.entry(id).or_default().push(d);
        }
        // A copy of another file in this folder is no match by name.
        if !from.is_some_and(|id| siblings.contains(id)) {
            by_name.entry(&f.name).or_default().push(d);
        }
    }
    let mut pairs = HashMap::new();
    let mut used = HashSet::new();
    // (match by name, must be identical). The exact matches come first, so that a changed file
    // never takes the partner of an unchanged one.
    for (named, exact) in [(false, true), (false, false), (true, true), (true, false)] {
        for &i in kids.iter().filter(|&&i| keep[i]) {
            let s = &src[i].file;
            let pool = if named { by_name.get(s.name.as_str()) } else { by_src.get(s.id.as_str()) };
            if pairs.contains_key(&i) {
                continue;
            }
            let hit = pool.into_iter().flatten().copied().find(|d| {
                let f = &dst[*d].file;
                !used.contains(d) && f.is_folder() == s.is_folder() && (!exact || identical(s, f))
            });
            if let Some(d) = hit {
                used.insert(d);
                pairs.insert(i, d);
            }
        }
    }
    pairs
}

fn identical(s: &DriveFile, d: &DriveFile) -> bool {
    if s.is_folder() || d.is_folder() {
        return s.is_folder() && d.is_folder();
    }
    if s.is_native() {
        let prop = |k| d.app_properties.get(k).map(String::as_str);
        let copied = prop(PROP_SRC) == Some(&s.id) && same_time(prop(PROP_MTIME), s.modified_time.as_deref());
        return s.mime_type == d.mime_type
            && (copied || (s.name == d.name && same_time(s.modified_time.as_deref(), d.modified_time.as_deref())));
    }
    match (&s.md5_checksum, &d.md5_checksum) {
        (Some(a), Some(b)) => a == b,
        _ => {
            !d.is_native()
                && s.size.is_some()
                && s.size == d.size
                && same_time(s.modified_time.as_deref(), d.modified_time.as_deref())
        }
    }
}

fn same_time(a: Option<&str>, b: Option<&str>) -> bool {
    let (Some(a), Some(b)) = (a, b) else {
        return false;
    };
    let ms = |s| chrono::DateTime::parse_from_rfc3339(s).map(|t| t.timestamp_millis());
    a == b || matches!((ms(a), ms(b)), (Ok(x), Ok(y)) if x == y)
}

/// The item to share so that the destination account can read this node.
fn top_item(tree: &Tree, node: usize) -> &DriveFile {
    if !tree.root_is_my_drive {
        return &tree.root;
    }
    let mut n = &tree.nodes[node];
    while let Some(p) = n.parent {
        n = &tree.nodes[p];
    }
    &n.file
}

// ---------- copying ----------

/// Hands out pre-generated IDs and fetches up to 1000 at a time.
struct IdPool {
    client: DriveClient,
    left: AtomicUsize,
    ids: tokio::sync::Mutex<Vec<String>>,
}
impl IdPool {
    async fn take(&self) -> DResult<String> {
        let mut ids = self.ids.lock().await;
        if ids.is_empty() {
            *ids = self.client.generate_ids(self.left.load(Relaxed).clamp(1, 1000)).await?;
        }
        let id = ids.pop().ok_or_else(|| DriveError::Network("Google returned no IDs".into()))?;
        self.left.store(self.left.load(Relaxed).saturating_sub(1), Relaxed);
        Ok(id)
    }
}

enum Fail {
    /// Only this file.
    File(String),
    /// Google refuses because of too many requests or the daily limit.
    Limited(String),
    /// No other file can work either.
    Stop(String),
}
impl From<DriveError> for Fail {
    fn from(e: DriveError) -> Self {
        let text = e.to_string();
        match e {
            DriveError::StorageFull(_) | DriveError::Auth(_) => Fail::Stop(text),
            DriveError::RateLimited(_) => Fail::Limited(text),
            _ => Fail::File(text),
        }
    }
}

/// Why a server-side copy did not work.
enum NoCopy {
    /// Streaming may work.
    TryStream(String),
    Fail(Fail),
}

struct Run {
    src: DriveClient,
    dst: DriveClient,
    tree: Tree,
    /// ID of the destination folder that receives everything.
    target: String,
    /// Per source folder: its ID at the destination, or why it does not exist.
    dirs: Vec<Result<String, String>>,
    mode: Mode,
    wait: Duration,
    grants: Arc<Grants>,
    /// Top item ID -> when it became readable, or why it did not.
    access: HashMap<String, OnceCell<Result<Instant, String>>>,
    ids: IdPool,
    progress: Arc<Progress>,
    stop: CancellationToken,
    stop_reason: Mutex<Option<String>>,
    failures: Mutex<Vec<(String, String)>>,
    finished: AtomicUsize,
    /// Rate limited files in a row.
    limited: AtomicUsize,
}

impl Run {
    fn stop_with(&self, reason: String) {
        self.stop_reason.lock().unwrap().get_or_insert(reason);
        self.stop.cancel();
    }

    fn fail(&self, path: &str, reason: String) {
        tracing::warn!("failed: {path}: {reason}");
        self.failures.lock().unwrap().push((path.into(), reason));
    }

    fn parent_dir(&self, node: usize) -> Result<String, String> {
        match self.tree.nodes[node].parent {
            None => Ok(self.target.clone()),
            Some(p) => self.dirs[p]
                .clone()
                .map_err(|_| format!("its folder \"{}\" could not be created", self.tree.nodes[p].path)),
        }
    }

    fn new_file(&self, node: usize, id: Option<String>, parent: String) -> NewFile {
        let f = &self.tree.nodes[node].file;
        let mut app_properties = HashMap::from([(PROP_SRC.to_string(), f.id.clone())]);
        if let Some(t) = &f.modified_time {
            app_properties.insert(PROP_MTIME.into(), t.clone());
        }
        NewFile {
            id,
            name: f.name.clone(),
            mime_type: None,
            parents: vec![parent],
            modified_time: f.modified_time.clone(),
            app_properties,
        }
    }

    async fn create_folders(mut self, folders: Vec<usize>, parallel: usize) -> Self {
        if !folders.is_empty() {
            self.progress.phase("Creating folders");
        }
        let mut levels: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for i in folders {
            let depth = std::iter::successors(self.tree.nodes[i].parent, |&p| self.tree.nodes[p].parent).count();
            levels.entry(depth).or_default().push(i);
        }
        for level in levels.into_values() {
            let this = &self;
            let made: Vec<_> = stream::iter(level)
                .map(|i| async move { (i, this.create_folder(i).await) })
                .buffer_unordered(parallel)
                .collect()
                .await;
            for (i, r) in made {
                if let Err(e) = &r {
                    self.fail(&self.tree.nodes[i].path, e.clone());
                }
                self.dirs[i] = r;
            }
            if self.stop.is_cancelled() {
                break;
            }
        }
        self
    }

    async fn create_folder(&self, node: usize) -> Result<String, String> {
        let parent = self.parent_dir(node)?;
        let create = async {
            let mut meta = self.new_file(node, Some(self.ids.take().await?), parent);
            meta.mime_type = Some(FOLDER_MIME.into());
            self.dst.create_folder(&meta).await
        };
        match create.await.map_err(Fail::from) {
            Ok(f) => Ok(f.id),
            Err(Fail::Stop(e)) => {
                self.stop_with(e.clone());
                Err(e)
            }
            Err(Fail::File(e) | Fail::Limited(e)) => Err(e),
        }
    }

    async fn run_job(&self, job: Job) {
        let Node { file, path, .. } = &self.tree.nodes[job.node];
        let size = file.size.unwrap_or(0);
        let server = self.mode != Mode::Stream && file.capabilities.can_copy != Some(false);
        let method = if server { Method::Server } else { Method::Stream };
        let fp = self.progress.begin_file(path, size, method);
        let result = self.copy_file(&job, file, server, &fp).await;
        self.finished.fetch_add(1, Relaxed);
        let reason = match result {
            Ok(()) => {
                fp.done();
                self.limited.store(0, Relaxed);
                tracing::info!("copied: {path} ({})", HumanBytes(size));
                return;
            }
            Err(Fail::Limited(e)) => {
                if self.limited.fetch_add(1, Relaxed) + 1 >= MAX_LIMITED {
                    self.stop_with(format!(
                        "{MAX_LIMITED} files in a row were refused by Google. The limit of 750 GB per day was probably reached. Run the same command again later (up to 24 hours) to continue. Last answer: {e}"
                    ));
                }
                e
            }
            Err(Fail::Stop(e)) => {
                self.stop_with(e.clone());
                e
            }
            Err(Fail::File(e)) => {
                self.limited.store(0, Relaxed);
                e
            }
        };
        fp.failed();
        self.fail(path, reason);
    }

    async fn copy_file(&self, job: &Job, file: &DriveFile, server: bool, fp: &FileProgress) -> Result<(), Fail> {
        let parent = self.parent_dir(job.node).map_err(Fail::File)?;
        let id = if file.is_native() { None } else { Some(self.ids.take().await?) };
        let mut meta = self.new_file(job.node, id, parent);
        let mut why = "the owner does not allow copies".to_string();
        if server {
            match self.copy_at_google(job.node, file, &meta).await {
                Ok(new) => match mismatch(file, &new) {
                    None => return self.replace_old(job).await,
                    Some(e) => {
                        self.discard(&meta, &new).await;
                        meta.id = Some(self.ids.take().await?);
                        why = e;
                    }
                },
                Err(NoCopy::TryStream(e)) => why = e,
                Err(NoCopy::Fail(e)) => return Err(e),
            }
        }
        if self.mode == Mode::Server {
            return Err(Fail::File(format!("Google could not copy it: {why}")));
        }
        if file.is_native() {
            return Err(Fail::File(match self.mode {
                Mode::Stream => "Google Docs files cannot be streamed. Use --mode auto".into(),
                _ => {
                    format!("Google could not copy it: {why}. Google Docs files cannot be streamed")
                }
            }));
        }
        let fallback = self.mode == Mode::Auto;
        if fallback {
            tracing::info!("streaming {} because Google could not copy it: {why}", self.tree.nodes[job.node].path);
            fp.set_method(Method::Stream);
        }
        meta.mime_type = Some(file.mime_type.clone()).filter(|m| !m.is_empty());
        let new = self.stream(file, &meta, fp).await.map_err(|e| match e {
            Fail::File(e) if fallback => Fail::File(format!("{e} (before that, Google could not copy it: {why})")),
            e => e,
        })?;
        if let Some(e) = mismatch(file, &new) {
            self.discard(&meta, &new).await;
            return Err(Fail::File(e));
        }
        self.replace_old(job).await
    }

    /// Moves a wrong copy, which we just made, to the trash.
    async fn discard(&self, meta: &NewFile, new: &DriveFile) {
        if meta.id.as_deref() == Some(&new.id) {
            if let Err(e) = self.trash(&new.id).await {
                tracing::warn!("could not remove the bad copy of {} (id:{}): {e}", new.name, new.id);
            }
        }
    }

    async fn replace_old(&self, job: &Job) -> Result<(), Fail> {
        let Some(old) = &job.old else { return Ok(()) };
        self.trash(old).await.map_err(|e| {
            Fail::File(format!(
                "the new version was copied, but the old one (id:{old}) could not be moved to the trash: {e}"
            ))
        })
    }

    /// Finishes even if this file is cancelled meanwhile.
    async fn trash(&self, id: &str) -> DResult<()> {
        let guard = self.grants.guard().await;
        let (dst, id) = (self.dst.clone(), id.to_string());
        let task = tokio::spawn(async move {
            let _guard = guard;
            dst.trash(&id).await
        });
        task.await.unwrap_or_else(|e| Err(DriveError::Network(e.to_string())))
    }

    /// Makes sure the destination account can read the file. Shares each top item once.
    async fn ensure_access(&self, node: usize) -> &Result<Instant, String> {
        let top = top_item(&self.tree, node);
        let share = || async {
            let given = self.grants.grant(top).await;
            if let Ok(false) = given {
                return Ok(Instant::now());
            }
            // Without permission to share, the item may still be readable already.
            let wait = if given.is_ok() { self.wait } else { Duration::ZERO };
            let start = Instant::now();
            let mut pause = Duration::from_millis(100);
            loop {
                let seen = self.dst.get(&top.id).await;
                let left = wait.saturating_sub(start.elapsed());
                match (seen, &given) {
                    (Ok(_), _) => return Ok(Instant::now()),
                    (Err(_), Err(e)) => return Err(format!("could not share \"{}\": {e:#}", top.name)),
                    (Err(e), _) if left.is_zero() => {
                        return Err(format!("sharing of \"{}\" did not become visible in time: {e}", top.name))
                    }
                    _ => {}
                }
                sleep(pause.min(left)).await;
                pause = (pause * 2).min(Duration::from_secs(3));
            }
        };
        let share = || async {
            let r = share().await;
            if let Err(e) = &r {
                tracing::warn!("{e}");
            }
            r
        };
        self.access[&top.id].get_or_init(share).await
    }

    async fn copy_at_google(&self, node: usize, file: &DriveFile, meta: &NewFile) -> Result<DriveFile, NoCopy> {
        let ready = self.ensure_access(node).await.clone().map_err(NoCopy::TryStream)?;
        let start = Instant::now();
        let mut pause = Duration::from_millis(250);
        let mut tries = 0;
        loop {
            let err = match self.dst.copy(&file.id, meta).await {
                Ok(f) => return Ok(f),
                Err(e) => e,
            };
            match err {
                DriveError::NotFound(_) => {
                    // New sharing reaches the items inside a folder a bit later. Long after that,
                    // a few quick tries are enough.
                    tries += 1;
                    if start.elapsed() >= self.wait || (tries > 3 && ready.elapsed() >= self.wait) {
                        return Err(NoCopy::TryStream(err.to_string()));
                    }
                    sleep(pause.min(self.wait)).await;
                    pause = (pause * 2).min(Duration::from_secs(4));
                }
                DriveError::Conflict(_) if meta.id.is_some() => return self.existing(meta).await.map_err(NoCopy::Fail),
                DriveError::StorageFull(_) | DriveError::Auth(_) | DriveError::RateLimited(_) => {
                    return Err(NoCopy::Fail(err.into()))
                }
                _ => return Err(NoCopy::TryStream(err.to_string())),
            }
        }
    }

    /// An earlier try with this pre-generated ID worked: use its result.
    async fn existing(&self, meta: &NewFile) -> Result<DriveFile, Fail> {
        let f = self.dst.get(meta.id.as_deref().unwrap_or_default()).await?;
        if f.trashed {
            return Err(Fail::File("the copy was moved to the trash".into()));
        }
        Ok(f)
    }

    async fn stream(&self, file: &DriveFile, meta: &NewFile, fp: &FileProgress) -> Result<DriveFile, Fail> {
        if file.capabilities.can_download == Some(false) {
            return Err(Fail::File("the owner does not allow downloads".into()));
        }
        let Some(size) = file.size else {
            return Err(Fail::File("Google does not report its size, so it cannot be streamed".into()));
        };
        let result = if size <= SMALL {
            let data = self.download_small(&file.id, size, fp).await?;
            self.dst.upload_multipart(meta, data).await.map_err(Fail::from)
        } else {
            self.stream_large(&file.id, size, meta, fp).await
        };
        if let Ok(f) = &result {
            fp.set_position(size);
            tracing::debug!("uploaded {} as id:{}", f.name, f.id);
        }
        result
    }

    async fn download_small(&self, id: &str, size: u64, fp: &FileProgress) -> Result<Bytes, Fail> {
        let mut tries = 0;
        loop {
            let mut resp = self.src.download(id, 0).await?;
            let mut data = BytesMut::with_capacity(size as usize);
            let error = loop {
                match resp.chunk().await {
                    Ok(Some(c)) => {
                        data.extend_from_slice(&c);
                        fp.set_position(data.len() as u64);
                        if data.len() as u64 > size {
                            return Err(Fail::File(CHANGED.into()));
                        }
                    }
                    Ok(None) if data.len() as u64 == size => return Ok(data.freeze()),
                    Ok(None) => return Err(Fail::File(CHANGED.into())),
                    Err(e) => break e,
                }
            };
            tries += 1;
            if tries >= MAX_STALLS {
                return Err(Fail::File(format!("download broke off: {error}")));
            }
            tracing::debug!("download of id:{id} broke off, trying again: {error}");
            self.progress.retry();
            backoff(tries).await;
        }
    }

    /// Pipes the download into a resumable upload. After a break it asks Google how much arrived
    /// and continues from there.
    async fn stream_large(&self, id: &str, size: u64, meta: &NewFile, fp: &FileProgress) -> Result<DriveFile, Fail> {
        let mut session = match self.dst.upload_start(meta, size).await {
            Err(DriveError::Conflict(_)) => return self.existing(meta).await,
            r => r?,
        };
        // None = unknown, ask Google.
        let mut offset = Some(0);
        let (mut best, mut stalls) = (0, 0);
        let mut last = DriveError::Network("the upload makes no progress".into());
        loop {
            if stalls >= MAX_STALLS {
                return Err(last.into());
            }
            if stalls > 0 {
                backoff(stalls).await;
            }
            let answer = match offset {
                None => self.dst.upload_status(&session, size).await,
                Some(from) => {
                    let resp = match self.src.download(id, from).await {
                        Ok(r) => r,
                        Err(e @ (DriveError::Network(_) | DriveError::Http { status: 500.., .. })) => {
                            last = e;
                            stalls += 1;
                            continue;
                        }
                        Err(e) => return Err(e.into()),
                    };
                    if resp.content_length().is_some_and(|n| n != size - from) {
                        return Err(Fail::File(CHANGED.into()));
                    }
                    self.pipe(resp, &session, from, size, fp).await
                }
            };
            match answer {
                Ok(UploadStatus::Done(f)) => return Ok(f),
                Ok(UploadStatus::Offset(o)) => {
                    fp.set_position(o);
                    if o > best {
                        (best, stalls) = (o, 0);
                    } else {
                        stalls += 1;
                    }
                    // With all bytes there only the final answer is missing.
                    offset = Some(o).filter(|o| *o < size);
                }
                Ok(UploadStatus::Expired) => {
                    tracing::debug!("upload session of {} expired, starting again", meta.name);
                    session = match self.dst.upload_start(meta, size).await {
                        Err(DriveError::Conflict(_)) => return self.existing(meta).await,
                        r => r?,
                    };
                    (offset, best) = (Some(0), 0);
                    stalls += 1;
                    fp.set_position(0);
                }
                Err(DriveError::Conflict(_)) => return self.existing(meta).await,
                Err(e @ (DriveError::StorageFull(_) | DriveError::Auth(_) | DriveError::Forbidden { .. })) => {
                    return Err(e.into())
                }
                Err(e) => {
                    tracing::debug!("upload of {} broke off, continuing: {e}", meta.name);
                    self.progress.retry();
                    // A broken upload is counted by the status question that follows.
                    if offset.take().is_none() {
                        stalls += 1;
                    }
                    last = e;
                }
            }
        }
    }

    /// One upload request whose body is the download.
    async fn pipe(
        &self,
        resp: reqwest::Response,
        session: &str,
        from: u64,
        size: u64,
        fp: &FileProgress,
    ) -> DResult<UploadStatus> {
        let sent = Arc::new(AtomicU64::new(0));
        let (a, b, want) = (sent.clone(), sent.clone(), size - from);
        let body = resp
            .bytes_stream()
            .map(move |chunk| {
                let chunk = chunk.map_err(io::Error::other)?;
                let n = a.fetch_add(chunk.len() as u64, Relaxed) + chunk.len() as u64;
                if n > want {
                    Err(io::Error::other(CHANGED))
                } else {
                    Ok(chunk)
                }
            })
            .chain(stream::once(async move {
                if b.load(Relaxed) < want {
                    Err(io::Error::other("download ended early"))
                } else {
                    Ok(Bytes::new())
                }
            }));
        let put = self.dst.upload_put(session, from, size, reqwest::Body::wrap_stream(body));
        tokio::pin!(put);
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        let mut moved = (0, Instant::now());
        loop {
            tokio::select! {
                r = &mut put => return r,
                _ = tick.tick() => {
                    let n = sent.load(Relaxed);
                    fp.set_position(from + n.min(want));
                    if n != moved.0 {
                        moved = (n, Instant::now());
                    } else if moved.1.elapsed() > STUCK {
                        return Err(DriveError::Network("the upload is stuck".into()));
                    }
                }
            }
        }
    }
}

const CHANGED: &str = "the source file changed during the transfer. Run the same command again";

async fn backoff(attempt: u32) {
    let ms = (250u64 << attempt.min(7)).min(32_000);
    sleep(Duration::from_millis(ms / 2 + rand::random::<u64>() % (ms / 2 + 1))).await;
}

/// Compares what both sides report. None = no difference found.
fn mismatch(src: &DriveFile, new: &DriveFile) -> Option<String> {
    if src.is_native() {
        return None;
    }
    let differs = matches!((&src.md5_checksum, &new.md5_checksum), (Some(a), Some(b)) if a != b)
        || matches!((src.size, new.size), (Some(a), Some(b)) if a != b);
    differs.then(|| {
        "the copy differs from the source (checksum or size). The source may have changed during the transfer".into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(include: &[&str], exclude: &[&str]) -> TransferOptions {
        TransferOptions {
            transfers: 1,
            listers: 1,
            mode: Mode::Auto,
            conflict: Conflict::Skip,
            dry_run: false,
            include: include.iter().map(|s| s.to_string()).collect(),
            exclude: exclude.iter().map(|s| s.to_string()).collect(),
            min_size: None,
            max_size: None,
            grant_wait_ms: 0,
        }
    }

    /// Each entry: path, md5 ("/" = folder, "doc" = Google Doc, "->" = shortcut). IDs are prefix + index.
    fn tree(prefix: &str, items: &[(&str, &str)]) -> Vec<Node> {
        let mut nodes: Vec<Node> = vec![];
        for (i, (path, md5)) in items.iter().enumerate() {
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
            let parent = nodes.iter().position(|n| n.path == dir && n.file.is_folder());
            assert_eq!(parent.is_none(), dir.is_empty());
            let mut file = DriveFile {
                id: format!("{prefix}{i}"),
                name: name.into(),
                modified_time: Some("2024-01-01T00:00:00.000Z".into()),
                ..Default::default()
            };
            match *md5 {
                "/" => file.mime_type = FOLDER_MIME.into(),
                "->" => file.mime_type = SHORTCUT_MIME.into(),
                "doc" => file.mime_type = "application/vnd.google-apps.document".into(),
                m => {
                    file.mime_type = "text/plain".into();
                    file.md5_checksum = Some(m.into());
                    file.size = Some(m.len() as u64);
                }
            }
            nodes.push(Node { file, path: path.to_string(), parent });
        }
        nodes
    }

    fn mark(n: &mut Node, src: &str) {
        n.file.app_properties.insert(PROP_SRC.into(), src.into());
        n.file.app_properties.insert(PROP_MTIME.into(), "2024-01-01T00:00:00.000Z".into());
    }

    fn selected(o: &TransferOptions, nodes: &[Node]) -> Vec<String> {
        let s = Filter::new(o).unwrap().select(nodes);
        nodes.iter().zip(s.keep).filter(|(_, k)| *k).map(|(n, _)| n.path.clone()).collect()
    }

    #[test]
    fn filters() {
        let t = tree(
            "s",
            &[
                ("a", "/"),
                ("a/b", "/"),
                ("a/b/x.jpg", "1"),
                ("a/b/y.txt", "22"),
                ("empty", "/"),
                ("x.jpg", "333"),
                ("doc", "doc"),
                ("link", "->"),
            ],
        );
        let all = ["a", "a/b", "a/b/x.jpg", "a/b/y.txt", "empty", "x.jpg", "doc"];
        assert_eq!(selected(&opts(&[], &[]), &t), all);
        assert_eq!(selected(&opts(&["*.jpg"], &[]), &t), ["a", "a/b", "a/b/x.jpg", "x.jpg"]);
        assert_eq!(selected(&opts(&["/x.jpg"], &[]), &t), ["x.jpg"]);
        assert_eq!(selected(&opts(&["a/*"], &[]), &t), Vec::<String>::new());
        assert_eq!(selected(&opts(&["a/**"], &["*.txt"]), &t), ["a", "a/b", "a/b/x.jpg"]);
        for p in ["b", "b/", "a/b", "a/b/**", "a/b/"] {
            assert_eq!(selected(&opts(&[], &[p]), &t), ["a", "empty", "x.jpg", "doc"], "{p}");
        }
        assert!(selected(&opts(&[], &["*"]), &t).is_empty());
        let sized = TransferOptions { min_size: Some(2), max_size: Some(2), ..opts(&[], &[]) };
        assert_eq!(selected(&sized, &t), ["a", "a/b", "a/b/y.txt", "empty", "doc"]);
        assert_eq!(Filter::new(&opts(&[], &[])).unwrap().select(&t).shortcuts, [7]);
        assert!(Filter::new(&opts(&["[a"], &[])).is_err());
    }

    fn plan(src: &[Node], dst: &[Node], c: Conflict) -> Plan {
        make_plan(src, &vec![true; src.len()], dst, c)
    }
    fn job(node: usize, old: Option<&str>) -> Job {
        Job { node, old: old.map(Into::into) }
    }

    #[test]
    fn plan_new_same_and_changed() {
        let s = tree(
            "s",
            &[
                ("d", "/"),
                ("d/same", "1"),
                ("d/changed", "22"),
                ("d/new", "333"),
                ("n", "/"),
                ("n/f", "4444"),
                ("doc", "doc"),
            ],
        );
        let d = tree("d", &[("d", "/"), ("d/same", "1"), ("d/changed", "other"), ("n", "file"), ("doc", "doc")]);
        let p = plan(&s, &d, Conflict::Skip);
        assert_eq!(p.up_to_date, 2);
        assert_eq!(p.skipped, [2]);
        assert_eq!(p.folders, [4]);
        assert_eq!(p.matched[0].as_deref(), Some("d0"));
        assert_eq!(p.jobs, [job(5, None), job(3, None)]);
        let p = plan(&s, &d, Conflict::Overwrite);
        assert_eq!(p.jobs, [job(5, None), job(3, None), job(2, Some("d2"))]);
        let p = plan(&s, &d, Conflict::KeepBoth);
        assert_eq!(p.jobs, [job(5, None), job(3, None), job(2, None)]);
    }

    #[test]
    fn duplicate_names_are_claimed_once() {
        let s = tree("s", &[("a", "1"), ("a", "2"), ("a", "3")]);
        let d = tree("d", &[("a", "3"), ("a", "1")]);
        let p = plan(&s, &d, Conflict::Skip);
        assert_eq!((p.up_to_date, p.jobs), (2, vec![job(1, None)]));
        // The same content twice needs two copies.
        let p = plan(&tree("s", &[("a", "1"), ("a", "1")]), &tree("d", &[("a", "1")]), Conflict::Skip);
        assert_eq!((p.up_to_date, p.jobs.len()), (1, 1));
    }

    #[test]
    fn source_id_wins_over_name() {
        let s = tree("s", &[("new name", "1"), ("a", "2")]);
        let mut d = tree("d", &[("old name", "1"), ("a", "old"), ("a", "2")]);
        mark(&mut d[0], "s0");
        mark(&mut d[1], "s1");
        let p = plan(&s, &d, Conflict::Overwrite);
        assert_eq!((p.up_to_date, p.jobs), (1, vec![job(1, Some("d1"))]));
        // After keep-both the old and the new version carry the same source ID.
        mark(&mut d[2], "s1");
        assert_eq!(plan(&s, &d, Conflict::KeepBoth).up_to_date, 2);
    }

    #[test]
    fn copy_of_a_sibling_is_no_conflict() {
        let s = tree("s", &[("a", "1"), ("a", "2")]);
        let mut d = tree("d", &[("a", "1")]);
        mark(&mut d[0], "s0");
        let p = make_plan(&s, &[false, true], &d, Conflict::Skip);
        assert_eq!(p.jobs, [job(1, None)]);
        // A source item inside the destination folder is never a match.
        assert_eq!(plan(&s, &s.clone(), Conflict::Overwrite).jobs, [job(0, None), job(1, None)]);
    }

    #[test]
    fn identical_rules() {
        let s = tree("s", &[("a", "1"), ("doc", "doc")]);
        let mut d = tree("d", &[("a", "1"), ("other", "doc")]);
        d[0].file.md5_checksum = None;
        assert!(identical(&s[0].file, &d[0].file));
        d[0].file.modified_time = Some("2024-01-01T01:00:00+01:00".into());
        assert!(identical(&s[0].file, &d[0].file));
        d[0].file.modified_time = Some("2024-01-01T00:00:01Z".into());
        assert!(!identical(&s[0].file, &d[0].file));
        assert!(!identical(&s[1].file, &d[1].file));
        mark(&mut d[1], "s1");
        assert!(identical(&s[1].file, &d[1].file));
        d[1].file.modified_time = None;
        assert!(identical(&s[1].file, &d[1].file));
        assert!(!identical(&s[0].file, &d[1].file) && !identical(&s[1].file, &d[0].file));
    }

    #[test]
    fn shares_the_top_item() {
        let nodes = tree("s", &[("a", "/"), ("a/b", "/"), ("a/b/x", "1"), ("y", "1")]);
        let root = DriveFile { id: "root".into(), ..Default::default() };
        let mut t = Tree { root, root_is_my_drive: false, nodes };
        assert_eq!(top_item(&t, 2).id, "root");
        t.root_is_my_drive = true;
        assert_eq!((&*top_item(&t, 2).id, &*top_item(&t, 3).id), ("s0", "s3"));
    }
}
