//! In-memory fake of Google Drive v3. The bearer token is the account's email.
//! It follows Google's documentation, not our client. Bad client behaviour goes to `State::violations`.
#![allow(dead_code)]
use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{Request, State as Ext},
    http::{HeaderMap, Method},
    response::Response,
    Router,
};
use chrono::{DateTime, SecondsFormat, Utc};
use futures::StreamExt;
use md5::{Digest, Md5};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

pub const A: &str = "src@example.test";
pub const B: &str = "dst@example.test";
pub const C: &str = "third@example.test";
pub const FOLDER: &str = "application/vnd.google-apps.folder";
pub const SHORTCUT: &str = "application/vnd.google-apps.shortcut";
pub const GDOC: &str = "application/vnd.google-apps.document";
const NATIVE: &str = "application/vnd.google-apps.";
const CHUNK: usize = 256 * 1024;
/// Calls that change something.
const WRITES: [&str; 9] = [
    "create",
    "copy",
    "update",
    "upload_multipart",
    "upload_start",
    "upload_put",
    "perm_create",
    "perm_delete",
    "unknown",
];

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CopyRule {
    Allowed,
    /// copyRequiresWriterPermission: the owner sees canCopy=true, readers get 403.
    WritersOnly,
    /// canCopy=false for everybody.
    Never,
}

#[derive(Clone, Debug)]
pub struct Perm {
    pub id: String,
    /// None = anyone with the link.
    pub email: Option<String>,
    pub role: String,
    pub visible_at: Instant,
}

#[derive(Clone, Debug)]
pub struct Item {
    pub id: String,
    pub owner: String,
    pub parent: Option<String>,
    pub name: String,
    pub mime: String,
    pub bytes: Bytes,
    pub md5: String,
    pub modified: String,
    pub created: DateTime<Utc>,
    pub props: BTreeMap<String, String>,
    pub trashed: bool,
    pub perms: Vec<Perm>,
    pub copy: CopyRule,
}

#[derive(Clone, Copy, Debug)]
pub enum Fault {
    /// Answer with this status and reason, do nothing.
    Status(u16, &'static str),
    /// Do the work, then answer 500.
    After500,
    /// Do the work, then never answer.
    HangAfter,
    /// Close the connection after this many body bytes (download, upload_put).
    Cut(usize),
    /// Store damaged content (copy, uploads).
    Corrupt,
}
pub const RATE_429: Fault = Fault::Status(429, "rateLimitExceeded");
pub const RATE_403: Fault = Fault::Status(403, "userRateLimitExceeded");
pub const FULL: Fault = Fault::Status(403, "storageQuotaExceeded");
pub const ALWAYS: usize = usize::MAX;

struct Session {
    owner: String,
    meta: Value,
    fields: Option<String>,
    data: Vec<u8>,
    done: Option<String>,
}

pub struct State {
    pub items: BTreeMap<String, Item>,
    roots: HashMap<String, String>,
    /// Storage limit per account. Missing = unlimited.
    pub limits: HashMap<String, u64>,
    generated: HashSet<(String, String)>,
    sessions: HashMap<String, Session>,
    seq: u64,
    faults: Vec<(&'static str, usize, usize, Fault)>,
    pub calls: HashMap<&'static str, usize>,
    inflight: HashMap<&'static str, (usize, usize)>,
    pub downloaded: usize,
    pub violations: Vec<String>,
    pub page_size: usize,
    pub latency: Duration,
    pub share_delay: Duration,
    /// Items inside a shared folder become readable this much later than the folder.
    pub inherit_delay: Duration,
    /// Google bug: a list with more than one parent sometimes returns nothing.
    pub multi_parent_empty: bool,
    /// Google may return an empty page that still has a nextPageToken.
    pub empty_first_page: bool,
    corrupt_next: bool,
}
type Shared = Arc<Mutex<State>>;

pub struct ApiErr(u16, String, String);
type R<T> = Result<T, ApiErr>;
fn err<T>(code: u16, reason: &str, msg: impl Into<String>) -> R<T> {
    Err(ApiErr(code, reason.into(), msg.into()))
}
fn not_found<T>(id: &str) -> R<T> {
    err(404, "notFound", format!("File not found: {id}."))
}

pub fn stamp(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}
fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    let p = |s: &str| DateTime::parse_from_rfc3339(s).ok().map(|t| t.to_utc());
    p(s).or_else(|| p(&format!("{s}Z")))
}
pub fn md5_hex(b: &[u8]) -> String {
    Md5::digest(b).iter().map(|b| format!("{b:02x}")).collect()
}
/// Google gives one user the same permission ID on every file.
pub fn perm_id(email: Option<&str>) -> String {
    match email {
        None => "anyoneWithLink".into(),
        Some(e) => e.bytes().fold(7u64, |h, b| h.wrapping_mul(131).wrapping_add(b.into())).to_string(),
    }
}
fn rank(role: &str) -> u8 {
    match role {
        "owner" => 3,
        "writer" => 2,
        _ => 1,
    }
}
fn is_native(mime: &str) -> bool {
    mime.starts_with(NATIVE) && mime != FOLDER && mime != SHORTCUT
}

impl State {
    fn new_id(&mut self) -> String {
        self.seq += 1;
        format!("1FakeDriveId_{:020}", self.seq)
    }
    fn alias(&self, me: &str, id: &str) -> String {
        if id == "root" {
            self.roots[me].clone()
        } else {
            id.into()
        }
    }
    /// 0 = no access, 1 reader, 2 writer, 3 owner. Access comes down from parent folders.
    fn access(&self, me: &str, id: &str) -> u8 {
        let (mut best, mut cur) = (0, self.items.get(id));
        while let Some(i) = cur {
            let extra = if i.id == id { Duration::ZERO } else { self.inherit_delay };
            if i.owner == me {
                return 3;
            }
            for p in &i.perms {
                if p.email.as_deref().is_none_or(|e| e == me) && p.visible_at + extra <= Instant::now() {
                    best = best.max(rank(&p.role));
                }
            }
            cur = i.parent.as_ref().and_then(|p| self.items.get(p));
        }
        best
    }
    fn visible(&self, me: &str, id: &str) -> R<&Item> {
        match self.items.get(&self.alias(me, id)) {
            Some(i) if self.access(me, &i.id) > 0 => Ok(i),
            _ => not_found(id),
        }
    }
    fn is_trashed(&self, item: &Item) -> bool {
        item.trashed || item.parent.as_ref().and_then(|p| self.items.get(p)).is_some_and(|p| self.is_trashed(p))
    }
    fn usage(&self, email: &str) -> u64 {
        self.items.values().filter(|i| i.owner == email && !is_native(&i.mime)).map(|i| i.bytes.len() as u64).sum()
    }
    pub fn count(&self, op: &str) -> usize {
        self.calls.get(op).copied().unwrap_or(0)
    }
    pub fn writes(&self) -> usize {
        WRITES.iter().map(|w| self.count(w)).sum()
    }
    /// Most calls of this kind that ran at the same time.
    pub fn max_inflight(&self, op: &str) -> usize {
        self.inflight.get(op).map_or(0, |x| x.1)
    }
    pub fn reset_counters(&mut self) {
        self.calls.clear();
        self.inflight.values_mut().for_each(|x| x.1 = x.0);
        self.downloaded = 0;
    }

    fn json(&self, me: &str, i: &Item) -> Value {
        let role = self.access(me, &i.id);
        let can_copy = i.mime != FOLDER
            && match i.copy {
                CopyRule::Allowed => true,
                CopyRule::WritersOnly => role >= 2,
                CopyRule::Never => false,
            };
        let mut v = json!({
            "kind": "drive#file", "id": i.id, "name": i.name, "mimeType": i.mime,
            "modifiedTime": i.modified, "createdTime": stamp(i.created), "trashed": self.is_trashed(i),
            "explicitlyTrashed": i.trashed, "ownedByMe": i.owner == me, "owners": [{"emailAddress": i.owner}],
            "copyRequiresWriterPermission": i.copy == CopyRule::WritersOnly,
            "capabilities": {"canCopy": can_copy, "canDownload": can_copy || role >= 2, "canEdit": role >= 2,
                "canShare": role >= 2 && i.parent.is_some(), "canAddChildren": role >= 2 && i.mime == FOLDER},
        });
        if let Some(p) = i.parent.as_ref().filter(|p| self.access(me, p) > 0) {
            v["parents"] = json!([p]);
        }
        if i.mime != FOLDER && i.mime != SHORTCUT {
            v["size"] = json!(i.bytes.len().to_string());
            if !is_native(&i.mime) {
                v["md5Checksum"] = json!(i.md5);
            }
        }
        if !i.props.is_empty() {
            v["appProperties"] = json!(i.props);
        }
        v
    }

    /// Shared by create, copy and uploads.
    fn check_new(&self, me: &str, meta: &Value, mime: &str, size: u64) -> R<String> {
        if let Some(id) = meta["id"].as_str() {
            if is_native(mime) || mime == SHORTCUT {
                return err(400, "invalid", "Generated IDs are not supported for Docs Editors formats.");
            }
            if self.items.contains_key(id) {
                return err(409, "fileIdInUse", "A file already exists with the provided ID.");
            }
            if !self.generated.contains(&(me.into(), id.into())) {
                return err(400, "invalid", "The provided file ID is not usable.");
            }
        }
        let parents = meta["parents"].as_array().cloned().unwrap_or_default();
        if parents.len() > 1 {
            return err(400, "invalid", "A file cannot have more than one parent.");
        }
        let parent = self.visible(me, parents.first().and_then(Value::as_str).unwrap_or("root"))?;
        if self.access(me, &parent.id) < 2 {
            return err(
                403,
                "insufficientFilePermissions",
                "The user does not have sufficient permissions for this file.",
            );
        }
        if parent.mime != FOLDER {
            return err(403, "parentNotAFolder", "The specified parent is not a folder.");
        }
        if let Some(p) = meta["appProperties"].as_object() {
            if p.len() > 30 || p.iter().any(|(k, v)| k.len() + v.as_str().map_or(0, str::len) > 124) {
                return err(400, "invalid", "Property too long or too many properties.");
            }
        }
        if meta["modifiedTime"].as_str().is_some_and(|t| parse_time(t).is_none()) {
            return err(400, "invalid", "Invalid value for modifiedTime.");
        }
        if size > 0 && self.limits.get(me).is_some_and(|l| self.usage(me) + size > *l) {
            return err(403, "storageQuotaExceeded", "The user's Drive storage quota has been exceeded.");
        }
        Ok(parent.id.clone())
    }

    fn insert(&mut self, me: &str, meta: &Value, mime: String, bytes: Bytes) -> R<Value> {
        let size = if is_native(&mime) { 0 } else { bytes.len() as u64 };
        let parent = self.check_new(me, meta, &mime, size)?;
        let id = meta["id"].as_str().map(String::from).unwrap_or_else(|| self.new_id());
        let bytes = if std::mem::take(&mut self.corrupt_next) {
            let mut v = bytes.to_vec();
            v[0] ^= 1;
            v.into()
        } else {
            bytes
        };
        let modified = meta["modifiedTime"].as_str().and_then(parse_time).unwrap_or_else(Utc::now);
        let props = meta["appProperties"].as_object().into_iter().flatten();
        let item = Item {
            id: id.clone(),
            owner: me.into(),
            parent: Some(parent),
            name: meta["name"].as_str().unwrap_or("Untitled").into(),
            md5: md5_hex(&bytes),
            mime,
            bytes,
            modified: stamp(modified),
            created: Utc::now(),
            props: props.map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().into())).collect(),
            trashed: false,
            perms: vec![],
            copy: CopyRule::Allowed,
        };
        self.items.insert(id.clone(), item);
        Ok(self.json(me, &self.items[&id]))
    }

    fn list(&mut self, me: &str, q: &HashMap<String, String>) -> R<Value> {
        let expr = Expr::parse(q.get("q").map_or("", |s| s))?;
        let mut parents = vec![];
        expr.parents(&mut parents);
        for p in &parents {
            self.visible(me, p)?;
        }
        if parents.len() > 1 && self.multi_parent_empty {
            return Ok(json!({"kind": "drive#fileList", "incompleteSearch": false, "files": []}));
        }
        let asked = q.get("pageSize").map_or(Some(100), |s| s.parse::<usize>().ok()).filter(|n| (1..=1000).contains(n));
        let Some(asked) = asked else { return err(400, "invalidParameter", "Invalid value for pageSize.") };
        let size = asked.min(self.page_size);
        // A token belongs to one query.
        let key = perm_id(q.get("q").map(|s| s.as_str()));
        let token = q
            .get("pageToken")
            .map(|t| t.split_once('~').filter(|(k, _)| *k == key).and_then(|x| x.1.parse::<usize>().ok()));
        let from = match token {
            None if self.empty_first_page => {
                return Ok(
                    json!({"kind": "drive#fileList", "incompleteSearch": false, "files": [], "nextPageToken": format!("{key}~0")}),
                )
            }
            None => 0,
            Some(None) => return err(400, "invalid", "Invalid value for pageToken."),
            Some(Some(n)) => n,
        };
        let hits: Vec<_> = self
            .items
            .values()
            .filter(|i| i.parent.is_some() && expr.matches(self, me, i) && self.access(me, &i.id) > 0)
            .skip(from)
            .take(size + 1)
            .collect();
        let files: Vec<_> = hits.iter().take(size).map(|i| self.json(me, i)).collect();
        let mut v = json!({"kind": "drive#fileList", "incompleteSearch": false, "files": files});
        if hits.len() > size {
            v["nextPageToken"] = json!(format!("{key}~{}", from + size));
            if q.get("fields").is_some_and(|f| f != "*" && !f.contains("nextPageToken")) {
                self.violations.push("list: fields has no nextPageToken, Google would cut the list".into());
            }
        }
        Ok(v)
    }

    fn perm_json(p: &Perm) -> Value {
        let mut v = json!({"kind": "drive#permission", "id": p.id, "role": p.role, "type": if p.email.is_some() { "user" } else { "anyone" }});
        if let Some(e) = &p.email {
            v["emailAddress"] = json!(e);
        }
        v
    }
    /// Direct permissions first, then inherited ones. One entry per person with the highest role.
    fn all_perms(&self, id: &str) -> Vec<(Perm, bool)> {
        let owner = &self.items[id].owner;
        let own = Perm {
            id: perm_id(Some(owner)),
            email: Some(owner.clone()),
            role: "owner".into(),
            visible_at: Instant::now(),
        };
        let mut out = vec![(own, true)];
        let (mut cur, mut direct) = (self.items.get(id), true);
        while let Some(i) = cur {
            for p in &i.perms {
                match out.iter_mut().find(|x| x.0.id == p.id) {
                    Some(x) if rank(&x.0.role) < rank(&p.role) => x.0.role = p.role.clone(),
                    Some(_) => {}
                    None => out.push((p.clone(), direct)),
                }
            }
            direct = false;
            cur = i.parent.as_ref().and_then(|p| self.items.get(p));
        }
        out
    }

    fn api(&mut self, op: &str, me: &str, seg: &[&str], q: &HashMap<String, String>, body: &Value) -> R<Value> {
        let id = seg.get(1).copied().unwrap_or_default();
        match op {
            "about" => {
                if !q.contains_key("fields") {
                    return err(400, "required", "The 'fields' parameter is required for this method.");
                }
                let used = self.usage(me).to_string();
                let mut quota = json!({"usage": used, "usageInDrive": used, "usageInDriveTrash": "0"});
                if let Some(l) = self.limits.get(me) {
                    quota["limit"] = json!(l.to_string());
                }
                Ok(
                    json!({"kind": "drive#about", "user": {"kind": "drive#user", "emailAddress": me, "displayName": me, "permissionId": perm_id(Some(me))}, "storageQuota": quota}),
                )
            }
            "ids" => {
                let n = q.get("count").map_or(Some(10), |c| c.parse::<usize>().ok()).filter(|n| (1..=1000).contains(n));
                let Some(n) = n else { return err(400, "invalidParameter", "Invalid value for count.") };
                let ids: Vec<_> = (0..n).map(|_| self.new_id()).collect();
                self.generated.extend(ids.iter().map(|i| (me.to_string(), i.clone())));
                Ok(json!({"kind": "drive#generatedIds", "space": "drive", "ids": ids}))
            }
            "list" => self.list(me, q),
            "get" => Ok(self.json(me, self.visible(me, id)?)),
            "create" => {
                let mime = body["mimeType"].as_str().unwrap_or("application/octet-stream").to_string();
                self.insert(me, body, mime, Bytes::new())
            }
            "copy" => {
                let src = self.visible(me, id)?.clone();
                let ok = match src.copy {
                    CopyRule::Allowed => src.mime != FOLDER && src.mime != SHORTCUT,
                    CopyRule::WritersOnly => self.access(me, &src.id) >= 2,
                    CopyRule::Never => false,
                };
                if !ok {
                    return err(403, "cannotCopyFile", "This file cannot be copied by the user.");
                }
                let mut meta = body.clone();
                if meta["name"].is_null() {
                    meta["name"] = json!(format!("Copy of {}", src.name));
                }
                self.insert(me, &meta, src.mime, src.bytes)
            }
            "update" => {
                let id = self.visible(me, id)?.id.clone();
                if self.access(me, &id) < if body.get("trashed").is_some() { 3 } else { 2 } {
                    return err(
                        403,
                        "insufficientFilePermissions",
                        "The user does not have sufficient permissions for this file.",
                    );
                }
                let i = self.items.get_mut(&id).unwrap();
                if let Some(t) = body["trashed"].as_bool() {
                    i.trashed = t;
                }
                if let Some(n) = body["name"].as_str() {
                    i.name = n.into();
                }
                if let Some(t) = body["modifiedTime"].as_str().and_then(parse_time) {
                    i.modified = stamp(t);
                }
                for (k, v) in body["appProperties"].as_object().into_iter().flatten() {
                    match v.as_str() {
                        Some(v) => i.props.insert(k.clone(), v.into()),
                        None => i.props.remove(k),
                    };
                }
                Ok(self.json(me, &self.items[&id]))
            }
            "perm_list" | "perm_create" | "perm_delete" => {
                let id = self.visible(me, id)?.id.clone();
                if self.access(me, &id) < 2 {
                    return err(
                        403,
                        "insufficientFilePermissions",
                        "The user does not have sufficient permissions for this file.",
                    );
                }
                self.perms(op, &id, seg, q, body)
            }
            _ => err(404, "notFound", "Not Found"),
        }
    }

    fn perms(&mut self, op: &str, id: &str, seg: &[&str], q: &HashMap<String, String>, body: &Value) -> R<Value> {
        match op {
            "perm_list" => {
                let perms: Vec<_> = self.all_perms(id).iter().map(|p| Self::perm_json(&p.0)).collect();
                Ok(json!({"kind": "drive#permissionList", "permissions": perms}))
            }
            "perm_create" => {
                if q.get("sendNotificationEmail").map(String::as_str) != Some("false") {
                    self.violations.push("permissions.create would send an email".into());
                }
                if self.items[id].parent.is_none() {
                    return err(403, "cannotShareRootFolder", "The root folder cannot be shared.");
                }
                let (Some(role @ ("reader" | "writer" | "commenter")), Some("user"), Some(email)) =
                    (body["role"].as_str(), body["type"].as_str(), body["emailAddress"].as_str())
                else {
                    return err(400, "invalid", "The permission body is not valid.");
                };
                if role != "reader" {
                    self.violations.push(format!("permission role {role} is more than reader"));
                }
                // The person already has access: Google returns the same permission.
                let pid = perm_id(Some(email));
                if let Some((p, _)) =
                    self.all_perms(id).into_iter().find(|p| p.0.id == pid && rank(&p.0.role) >= rank(role))
                {
                    return Ok(Self::perm_json(&p));
                }
                let p = Perm {
                    id: pid.clone(),
                    email: Some(email.into()),
                    role: role.into(),
                    visible_at: Instant::now() + self.share_delay,
                };
                let v = Self::perm_json(&p);
                let perms = &mut self.items.get_mut(id).unwrap().perms;
                perms.retain(|p| p.id != pid);
                perms.push(p);
                Ok(v)
            }
            _ => {
                let pid = seg[3];
                match self.all_perms(id).iter().find(|p| p.0.id == pid) {
                    None => err(404, "notFound", format!("Permission not found: {pid}.")),
                    Some((p, _)) if p.role == "owner" => {
                        err(403, "insufficientFilePermissions", "Cannot delete the owner.")
                    }
                    Some((_, false)) => {
                        err(403, "cannotDeleteInheritedPermission", "Cannot delete an inherited permission.")
                    }
                    _ => {
                        self.items.get_mut(id).unwrap().perms.retain(|p| p.id != pid);
                        Ok(Value::Null)
                    }
                }
            }
        }
    }

    fn take_fault(&mut self, op: &str) -> Option<Fault> {
        for (o, skip, n, f) in self.faults.iter_mut().filter(|f| f.0 == op && f.2 > 0) {
            debug_assert_eq!(*o, op);
            if *skip > 0 {
                *skip -= 1;
                continue;
            }
            if *n != ALWAYS {
                *n -= 1;
            }
            return Some(*f);
        }
        None
    }
}

/// Search query. Google evaluates `and` / `or` from left to right.
#[derive(Debug)]
enum Expr {
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Parent(String),
    Prop(String, String),
    Cmp(String, String, String),
    True,
}
#[derive(Debug, PartialEq, Clone)]
enum Tok {
    Str(String),
    Word(String),
}

impl Expr {
    fn parse(q: &str) -> R<Expr> {
        let bad = || ApiErr(400, "invalid".into(), format!("Invalid Value for q: {q}"));
        if q.trim().is_empty() {
            return Ok(Expr::True);
        }
        let (mut toks, mut it) = (vec![], q.chars().peekable());
        while let Some(c) = it.next() {
            match c {
                _ if c.is_whitespace() => {}
                '\'' => {
                    let mut s = String::new();
                    loop {
                        match it.next().ok_or_else(bad)? {
                            '\'' => break,
                            '\\' => match it.next() {
                                Some(e @ ('\'' | '\\')) => s.push(e),
                                _ => return Err(bad()),
                            },
                            c => s.push(c),
                        }
                    }
                    toks.push(Tok::Str(s));
                }
                '(' | ')' | '{' | '}' => toks.push(Tok::Word(c.into())),
                '=' | '!' | '<' | '>' => {
                    let mut s = String::from(c);
                    if c != '=' && it.peek() == Some(&'=') {
                        s.push(it.next().unwrap());
                    }
                    toks.push(Tok::Word(s));
                }
                c if c.is_alphanumeric() => {
                    let mut s = String::from(c);
                    while let Some(c) = it.next_if(|c| c.is_alphanumeric()) {
                        s.push(c);
                    }
                    toks.push(Tok::Word(s));
                }
                _ => return Err(bad()),
            }
        }
        toks.reverse();
        let e = Self::chain(&mut toks).ok_or_else(bad)?;
        if toks.is_empty() {
            Ok(e)
        } else {
            Err(bad())
        }
    }
    /// `t` is reversed, so pop() gives the next token.
    fn chain(t: &mut Vec<Tok>) -> Option<Expr> {
        let word = |s: &str| Some(Tok::Word(s.into()));
        let mut left = Self::term(t)?;
        loop {
            if t.last() == word("and").as_ref() {
                t.pop();
                left = Expr::And(left.into(), Self::term(t)?.into());
            } else if t.last() == word("or").as_ref() {
                t.pop();
                left = Expr::Or(left.into(), Self::term(t)?.into());
            } else {
                return Some(left);
            }
        }
    }
    fn term(t: &mut Vec<Tok>) -> Option<Expr> {
        let is = |t: Option<Tok>, s: &str| (t? == Tok::Word(s.into())).then_some(());
        let text = |t: Option<Tok>| match t? {
            Tok::Str(s) => Some(s),
            Tok::Word(_) => None,
        };
        match t.pop()? {
            Tok::Str(id) => {
                is(t.pop(), "in")?;
                is(t.pop(), "parents")?;
                Some(Expr::Parent(id))
            }
            Tok::Word(w) => match w.as_str() {
                "(" => {
                    let e = Self::chain(t)?;
                    is(t.pop(), ")")?;
                    Some(e)
                }
                "not" => Some(Expr::Not(Self::term(t)?.into())),
                "appProperties" => {
                    for w in ["has", "{", "key", "="] {
                        is(t.pop(), w)?;
                    }
                    let k = text(t.pop())?;
                    for w in ["and", "value", "="] {
                        is(t.pop(), w)?;
                    }
                    let v = text(t.pop())?;
                    is(t.pop(), "}")?;
                    Some(Expr::Prop(k, v))
                }
                "name" | "mimeType" | "createdTime" | "modifiedTime" | "trashed" => {
                    let Tok::Word(op) = t.pop()? else { return None };
                    let val = match (w.as_str(), t.pop()?) {
                        ("trashed", Tok::Word(b)) if b == "true" || b == "false" => b,
                        ("trashed", _) | (_, Tok::Word(_)) => return None,
                        (_, Tok::Str(s)) => s,
                    };
                    let ok = match w.as_str() {
                        "trashed" => matches!(op.as_str(), "=" | "!="),
                        "name" | "mimeType" => matches!(op.as_str(), "=" | "!=" | "contains"),
                        _ => matches!(op.as_str(), "=" | "!=" | "<" | "<=" | ">" | ">=") && parse_time(&val).is_some(),
                    };
                    ok.then_some(Expr::Cmp(w, op, val))
                }
                _ => None,
            },
        }
    }
    fn parents(&self, out: &mut Vec<String>) {
        match self {
            Expr::Or(a, b) | Expr::And(a, b) => {
                a.parents(out);
                b.parents(out);
            }
            Expr::Not(a) => a.parents(out),
            Expr::Parent(p) => out.push(p.clone()),
            _ => {}
        }
    }
    fn matches(&self, s: &State, me: &str, i: &Item) -> bool {
        match self {
            Expr::True => true,
            Expr::Or(a, b) => a.matches(s, me, i) || b.matches(s, me, i),
            Expr::And(a, b) => a.matches(s, me, i) && b.matches(s, me, i),
            Expr::Not(a) => !a.matches(s, me, i),
            Expr::Parent(p) => i.parent.as_deref() == Some(s.alias(me, p).as_str()),
            Expr::Prop(k, v) => i.props.get(k) == Some(v),
            Expr::Cmp(field, op, val) => {
                use std::cmp::Ordering::*;
                // Text comparison in Drive search ignores case.
                let (have, want) = match field.as_str() {
                    "name" => (i.name.to_lowercase(), val.to_lowercase()),
                    "mimeType" => (i.mime.clone(), val.clone()),
                    "trashed" => (s.is_trashed(i).to_string(), val.clone()),
                    f => {
                        let t = if f == "createdTime" { i.created } else { parse_time(&i.modified).unwrap() };
                        (stamp(t), stamp(parse_time(val).unwrap()))
                    }
                };
                let c = have.cmp(&want);
                match op.as_str() {
                    "=" => c == Equal,
                    "!=" => c != Equal,
                    "<" => c == Less,
                    "<=" => c != Greater,
                    ">" => c == Greater,
                    ">=" => c != Less,
                    _ if field == "mimeType" => have.contains(&want),
                    _ => have.starts_with(&want),
                }
            }
        }
    }
}

/// Partial response, e.g. `nextPageToken,files(id,name),user/emailAddress`.
fn select(v: &Value, fields: &str) -> R<Value> {
    const KNOWN: &str = " kind id name mimeType size md5Checksum sha1Checksum sha256Checksum modifiedTime createdTime parents appProperties properties trashed explicitlyTrashed ownedByMe owners copyRequiresWriterPermission capabilities canCopy canDownload canEdit canShare canAddChildren shortcutDetails targetId targetMimeType nextPageToken incompleteSearch files permissions role type emailAddress displayName permissionId permissionDetails inherited pendingOwner deleted user storageQuota limit usage usageInDrive usageInDriveTrash ids space webViewLink quotaBytesUsed driveId shared fileExtension description starred ";
    if fields == "*" {
        return Ok(v.clone());
    }
    let mut parts = vec![String::new()];
    let mut depth = 0;
    for c in fields.chars().filter(|c| !c.is_whitespace()) {
        match c {
            ',' if depth == 0 => {
                parts.push(String::new());
                continue;
            }
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        parts.last_mut().unwrap().push(c);
    }
    if let Value::Array(a) = v {
        return Ok(Value::Array(a.iter().map(|x| select(x, fields)).collect::<R<_>>()?));
    }
    let mut out = Map::new();
    for p in parts {
        let cut = p.find(['(', '/']).unwrap_or(p.len());
        let (key, rest) = p.split_at(cut);
        let sub = rest.strip_prefix('/').or_else(|| rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')));
        if !KNOWN.contains(&format!(" {key} ")) || depth != 0 || (sub.is_none() && !rest.is_empty()) {
            return err(400, "invalidParameter", format!("Invalid field selection {p}"));
        }
        let Some(x) = v.get(key) else { continue };
        let x = sub.map_or(Ok(x.clone()), |s| select(x, s))?;
        match (out.get_mut(key), x) {
            (Some(Value::Object(old)), Value::Object(new)) => old.extend(new),
            (_, x) => {
                out.insert(key.into(), x);
            }
        }
    }
    Ok(Value::Object(out))
}

fn reply(code: u16, v: &Value) -> Response {
    let r = Response::builder().status(code);
    if v.is_null() {
        return r.body(Body::empty()).unwrap();
    }
    r.header("content-type", "application/json; charset=UTF-8").body(Body::from(v.to_string())).unwrap()
}
fn error_reply(ApiErr(code, reason, msg): ApiErr) -> Response {
    let domain = if reason.contains("RateLimit") { "usageLimits" } else { "global" };
    reply(
        code,
        &json!({"error": {"code": code, "message": msg, "errors": [{"message": msg, "domain": domain, "reason": reason}]}}),
    )
}
/// Close the TCP connection without an answer. Does not print a panic message.
fn drop_connection() -> ! {
    std::panic::resume_unwind(Box::new("cut"))
}

struct InFlight(Shared, &'static str);
impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.lock().unwrap().inflight.get_mut(self.1).unwrap().0 -= 1;
    }
}

async fn handle(Ext(s): Ext<Shared>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path().to_string();
    let q: HashMap<String, String> =
        url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes()).into_owned().collect();
    let (upload, rest) = match path.strip_prefix("/upload") {
        Some(r) => (true, r),
        None => (false, path.as_str()),
    };
    let seg: Vec<&str> = rest.strip_prefix("/drive/v3/").unwrap_or("").split('/').collect();
    let h = |n: &str| parts.headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or("");
    let is = |m: Method| parts.method == m;
    let op = match seg[..] {
        ["files"] if upload && is(Method::POST) => match q.get("uploadType").map(String::as_str) {
            Some("multipart") => "upload_multipart",
            Some("resumable") => "upload_start",
            _ => "unknown",
        },
        ["files"] if upload && is(Method::PUT) && h("content-range").starts_with("bytes */") => "upload_status",
        ["files"] if upload && is(Method::PUT) => "upload_put",
        _ if upload => "unknown",
        ["about"] if is(Method::GET) => "about",
        ["files"] if is(Method::GET) => "list",
        ["files"] if is(Method::POST) => "create",
        ["files", "generateIds"] if is(Method::GET) => "ids",
        ["files", _] if is(Method::GET) && q.get("alt").map(String::as_str) == Some("media") => "download",
        ["files", _] if is(Method::GET) => "get",
        ["files", _] if is(Method::PATCH) => "update",
        ["files", _, "copy"] if is(Method::POST) => "copy",
        ["files", _, "permissions"] if is(Method::GET) => "perm_list",
        ["files", _, "permissions"] if is(Method::POST) => "perm_create",
        ["files", _, "permissions", _] if is(Method::DELETE) => "perm_delete",
        _ => "unknown",
    };
    let (fault, latency) = {
        let mut st = s.lock().unwrap();
        *st.calls.entry(op).or_default() += 1;
        let c = st.inflight.entry(op).or_default();
        c.0 += 1;
        c.1 = c.1.max(c.0);
        if op == "unknown" {
            st.violations.push(format!("unexpected request {} {path}", parts.method));
        }
        (st.take_fault(op), st.latency)
    };
    let _guard = InFlight(s.clone(), op);
    if !latency.is_zero() {
        tokio::time::sleep(latency).await;
    }
    let me = h("authorization").strip_prefix("Bearer ").unwrap_or("").to_string();
    if !op.starts_with("upload_put") && op != "upload_status" && !s.lock().unwrap().roots.contains_key(&me) {
        return error_reply(ApiErr(401, "authError".into(), "Invalid Credentials".into()));
    }
    if let Some(Fault::Status(code, reason)) = fault {
        return error_reply(ApiErr(code, reason.into(), format!("injected {reason}")));
    }
    if matches!(fault, Some(Fault::Corrupt)) {
        s.lock().unwrap().corrupt_next = true;
    }
    let fields = q.get("fields").cloned();
    let result: R<Response> = match op {
        "download" => download(&s, &me, seg[1], h("range"), fault).await,
        "upload_put" | "upload_status" => upload_put(&s, &q, h("content-range"), body, fault).await,
        _ => {
            let Ok(data) = to_bytes(body, usize::MAX).await else { drop_connection() };
            let mut st = s.lock().unwrap();
            match op {
                "upload_multipart" => multipart(&mut st, &me, h("content-type"), &data, fields),
                "upload_start" => upload_start(&mut st, &me, &parts.headers, &data, fields),
                _ => api(&mut st, op, &me, &seg, &q, &data, fields),
            }
        }
    };
    match fault {
        Some(Fault::After500) => return error_reply(ApiErr(500, "backendError".into(), "injected after work".into())),
        Some(Fault::HangAfter) => std::future::pending().await,
        _ => {}
    }
    result.unwrap_or_else(error_reply)
}

fn api(
    st: &mut State,
    op: &str,
    me: &str,
    seg: &[&str],
    q: &HashMap<String, String>,
    data: &[u8],
    fields: Option<String>,
) -> R<Response> {
    let body: Value = match data {
        [] => json!({}),
        _ => serde_json::from_slice(data).or_else(|_| err(400, "parseError", "Parse Error"))?,
    };
    let file = "kind,id,name,mimeType";
    let default = match op {
        "about" | "ids" | "perm_delete" => "*".into(),
        "list" => format!("kind,incompleteSearch,nextPageToken,files({file})"),
        "perm_list" => "kind,nextPageToken,permissions(kind,id,type,role)".into(),
        "perm_create" => "kind,id,type,role".into(),
        _ => file.into(),
    };
    // Bad fields must fail before the work is done.
    let fields = fields.unwrap_or(default);
    select(&json!({}), &fields)?;
    let v = st.api(op, me, seg, q, &body)?;
    if v.is_null() {
        return Ok(reply(204, &v));
    }
    let mut out = select(&v, &fields)?;
    if let Some(t) = v.get("nextPageToken") {
        out["nextPageToken"] = t.clone();
    }
    Ok(reply(200, &out))
}

async fn download(s: &Shared, me: &str, id: &str, range: &str, fault: Option<Fault>) -> R<Response> {
    let data = {
        let st = s.lock().unwrap();
        let i = st.visible(me, id)?;
        if i.mime.starts_with(NATIVE) {
            return err(
                403,
                "fileNotDownloadable",
                "Only files with binary content can be downloaded. Use Export with Docs Editors files.",
            );
        }
        if i.copy != CopyRule::Allowed && st.access(me, &i.id) < 2 {
            return err(403, "cannotDownloadFile", "This file cannot be downloaded by the user.");
        }
        i.bytes.clone()
    };
    let total = data.len();
    let mut r = Response::builder().header("content-type", "application/octet-stream").header("accept-ranges", "bytes");
    let mut from = 0;
    if let Some(spec) = range.strip_prefix("bytes=") {
        from = spec.strip_suffix('-').and_then(|n| n.parse().ok()).unwrap_or(usize::MAX);
        if from >= total {
            return err(416, "requestedRangeNotSatisfiable", "Request range not satisfiable");
        }
        r = r.status(206).header("content-range", format!("bytes {from}-{}/{total}", total - 1));
    }
    let data = data.slice(from..);
    let cut = match fault {
        Some(Fault::Cut(n)) => n,
        _ => usize::MAX,
    };
    r = r.header("content-length", data.len());
    let s = s.clone();
    let stream = futures::stream::unfold(0usize, move |pos| {
        let (s, data) = (s.clone(), data.clone());
        async move {
            if pos >= cut {
                tokio::time::sleep(Duration::from_millis(20)).await; // let the sent bytes arrive first
                return Some((Err(std::io::Error::other("cut")), usize::MAX));
            }
            if pos >= data.len() {
                return None;
            }
            let end = (pos + 64 * 1024).min(data.len()).min(cut);
            s.lock().unwrap().downloaded += end - pos;
            Some((Ok(data.slice(pos..end)), end))
        }
    });
    Ok(r.body(Body::from_stream(stream)).unwrap())
}

fn file_reply(v: &Value, fields: Option<&str>) -> R<Response> {
    Ok(reply(200, &select(v, fields.unwrap_or("kind,id,name,mimeType"))?))
}

fn multipart(st: &mut State, me: &str, ctype: &str, data: &[u8], fields: Option<String>) -> R<Response> {
    let bad = || ApiErr(400, "badContent".into(), "Malformed multipart body.".into());
    let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
    if !ctype.starts_with("multipart/related") {
        return Err(bad());
    }
    if data.len() > 5 * 1024 * 1024 + 64 * 1024 {
        st.violations.push("multipart upload larger than 5 MB".into());
    }
    let boundary = ctype.split("boundary=").nth(1).ok_or_else(bad)?.split(';').next().unwrap().trim().trim_matches('"');
    let open = format!("--{boundary}\r\n");
    let sep = format!("\r\n--{boundary}\r\n");
    let close = format!("\r\n--{boundary}--");
    // First part: JSON metadata. Second part: content, up to the closing boundary.
    let rest = data.strip_prefix(open.as_bytes()).ok_or_else(bad)?;
    let mid = find(rest, sep.as_bytes()).ok_or_else(bad)?;
    let (first, second) = (&rest[..mid], &rest[mid + sep.len()..]);
    let tail = second.len().saturating_sub(close.len() + 2);
    let end = tail + find(&second[tail..], close.as_bytes()).ok_or_else(bad)?;
    fn split(p: &[u8]) -> Option<(String, &[u8])> {
        let i = if p.starts_with(b"\r\n") { 0 } else { p.windows(4).position(|w| w == b"\r\n\r\n")? + 2 };
        Some((String::from_utf8_lossy(&p[..i]).to_lowercase(), &p[i + 2..]))
    }
    let (head, meta) = split(first).ok_or_else(bad)?;
    if !head.contains("application/json") {
        return Err(bad());
    }
    let (head, content) = split(&second[..end]).ok_or_else(bad)?;
    let meta: Value = serde_json::from_slice(meta).map_err(|_| bad())?;
    let part_type =
        head.lines().find_map(|l| l.strip_prefix("content-type:")).unwrap_or("application/octet-stream").trim();
    let mime = meta["mimeType"].as_str().unwrap_or(part_type).to_string();
    let v = st.insert(me, &meta, mime, Bytes::copy_from_slice(content))?;
    file_reply(&v, fields.as_deref())
}

fn upload_start(st: &mut State, me: &str, headers: &HeaderMap, data: &[u8], fields: Option<String>) -> R<Response> {
    let mut meta: Value = if data.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(data).or_else(|_| err(400, "parseError", "Parse Error"))?
    };
    let head = |n: &str| headers.get(n).and_then(|v| v.to_str().ok());
    if meta["mimeType"].is_null() {
        meta["mimeType"] = json!(head("x-upload-content-type").unwrap_or("application/octet-stream"));
    }
    let size = head("x-upload-content-length").and_then(|s| s.parse().ok()).unwrap_or(0);
    st.check_new(me, &meta, meta["mimeType"].as_str().unwrap(), size)?;
    let id = st.new_id();
    let host = head("host").unwrap();
    let uri = format!("http://{host}/upload/drive/v3/files?uploadType=resumable&upload_id={id}");
    st.sessions.insert(id, Session { owner: me.into(), meta, fields, data: vec![], done: None });
    Ok(Response::builder().header("location", uri).header("content-length", 0).body(Body::empty()).unwrap())
}

async fn upload_put(
    s: &Shared,
    q: &HashMap<String, String>,
    range: &str,
    body: Body,
    fault: Option<Fault>,
) -> R<Response> {
    let sid = q.get("upload_id").cloned().unwrap_or_default();
    let gone = || ApiErr(404, "notFound".into(), "Upload session not found or expired.".into());
    // "bytes 0-9/10", "bytes */10" or no header at all (everything in one request)
    let (span, total) = match range.strip_prefix("bytes ").and_then(|r| r.split_once('/')) {
        Some((span, total)) => (span, total.parse::<usize>().ok()),
        None => ("0-", None),
    };
    let mut total = total;
    if span != "*" {
        let (a, b) = span.split_once('-').unwrap_or(("0", ""));
        let (mut at, b) = (a.parse::<usize>().unwrap_or(0), b.parse::<usize>().ok());
        {
            let mut st = s.lock().unwrap();
            let have = st.sessions.get(&sid).ok_or_else(gone)?.data.len();
            let last = b.is_none() || total == b.map(|b| b + 1);
            if at > have || (!last && !(b.unwrap() + 1 - at).is_multiple_of(CHUNK)) {
                st.violations.push(format!("bad Content-Range {range:?}, server has {have} bytes"));
                return err(400, "badRequest", "Invalid Content-Range.");
            }
        }
        let cut = match fault {
            Some(Fault::Cut(n)) => n,
            _ => usize::MAX,
        };
        let (mut got, mut stream) = (0, body.into_data_stream());
        loop {
            let chunk = stream.next().await;
            let mut st = s.lock().unwrap();
            let up = st.sessions.get_mut(&sid).ok_or_else(gone)?;
            match chunk {
                Some(Ok(c)) if got < cut => {
                    got += c.len();
                    let skip = up.data.len().saturating_sub(at).min(c.len());
                    up.data.extend_from_slice(&c[skip..]);
                    at += c.len();
                }
                None => break,
                // Google keeps whole 256 KiB blocks of a broken request.
                _ => {
                    up.data.truncate(up.data.len() / CHUNK * CHUNK);
                    drop(st);
                    drop_connection()
                }
            }
        }
        if range.is_empty() {
            total = Some(at);
        }
    }
    let mut st = s.lock().unwrap();
    let up = st.sessions.get(&sid).ok_or_else(gone)?;
    let (owner, fields) = (up.owner.clone(), up.fields.clone());
    if let Some(id) = &up.done {
        let v = st.json(&owner, &st.items[id]);
        return file_reply(&v, fields.as_deref());
    }
    if Some(up.data.len()) != total {
        let mut r = Response::builder().status(308).header("content-length", 0);
        if !up.data.is_empty() {
            r = r.header("range", format!("bytes=0-{}", up.data.len() - 1));
        }
        return Ok(r.body(Body::empty()).unwrap());
    }
    let (meta, data) = (up.meta.clone(), Bytes::from(up.data.clone()));
    let v = st.insert(&owner, &meta, meta["mimeType"].as_str().unwrap().into(), data)?;
    st.sessions.get_mut(&sid).unwrap().done = v["id"].as_str().map(String::from);
    file_reply(&v, fields.as_deref())
}

/// (path, mime, md5, modifiedTime) of one file; folders have empty md5 and time.
pub type Entry = (String, String, String, String);

pub struct Fake {
    pub shared: Shared,
    pub url: String,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fake {
    pub async fn start() -> Self {
        let mut st = State {
            items: BTreeMap::new(),
            roots: HashMap::new(),
            limits: HashMap::from([(A.into(), 15 << 30), (B.into(), 15 << 30)]),
            generated: HashSet::new(),
            sessions: HashMap::new(),
            seq: 0,
            faults: vec![],
            calls: HashMap::new(),
            inflight: HashMap::new(),
            downloaded: 0,
            violations: vec![],
            page_size: 7,
            latency: Duration::ZERO,
            share_delay: Duration::ZERO,
            inherit_delay: Duration::ZERO,
            multi_parent_empty: false,
            empty_first_page: false,
            corrupt_next: false,
        };
        for email in [A, B, C] {
            let id = st.new_id();
            st.roots.insert(email.into(), id.clone());
            st.items.insert(id.clone(), Self::blank(id, email, None, "My Drive", FOLDER, b""));
        }
        let shared = Arc::new(Mutex::new(st));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().fallback(handle).with_state(shared.clone());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Fake { shared, url, task }
    }
    fn blank(id: String, owner: &str, parent: Option<String>, name: &str, mime: &str, data: &[u8]) -> Item {
        Item {
            id,
            owner: owner.into(),
            parent,
            name: name.into(),
            mime: mime.into(),
            bytes: Bytes::copy_from_slice(data),
            md5: md5_hex(data),
            modified: "2021-03-04T05:06:07.089Z".into(),
            created: "2021-03-04T05:06:07.089Z".parse().unwrap(),
            props: BTreeMap::new(),
            trashed: false,
            perms: vec![],
            copy: CopyRule::Allowed,
        }
    }
    pub fn st(&self) -> MutexGuard<'_, State> {
        self.shared.lock().unwrap()
    }
    /// The next `n` calls of `op` fail, after `skip` calls that work.
    pub fn fail_after(&self, op: &'static str, skip: usize, n: usize, f: Fault) {
        self.st().faults.push((op, skip, n, f));
    }
    pub fn fail(&self, op: &'static str, n: usize, f: Fault) {
        self.fail_after(op, 0, n, f);
    }
    pub fn clear_faults(&self) {
        self.st().faults.clear();
    }

    /// Always makes a new item, also when the name exists already.
    pub fn add(&self, owner: &str, parent: &str, name: &str, mime: &str, data: &[u8]) -> String {
        let mut st = self.st();
        let (id, parent) = (st.new_id(), st.alias(owner, parent));
        st.items.insert(id.clone(), Self::blank(id.clone(), owner, Some(parent), name, mime, data));
        id
    }
    /// First item at a path. "" = root.
    pub fn at(&self, owner: &str, path: &str) -> Option<String> {
        let st = self.st();
        let mut cur = st.roots[owner].clone();
        for name in path.split('/').filter(|s| !s.is_empty()) {
            cur =
                st.items.values().find(|i| i.parent.as_ref() == Some(&cur) && i.name == name && !i.trashed)?.id.clone();
        }
        Some(cur)
    }
    /// Folder at a path, made when missing.
    pub fn dir(&self, owner: &str, path: &str) -> String {
        let (mut sofar, mut cur) = (String::new(), self.at(owner, "").unwrap());
        for name in path.split('/').filter(|s| !s.is_empty()) {
            sofar = format!("{sofar}/{name}");
            cur = self.at(owner, &sofar).unwrap_or_else(|| self.add(owner, &cur, name, FOLDER, b""));
        }
        cur
    }
    pub fn put(&self, owner: &str, path: &str, data: impl AsRef<[u8]>) -> String {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        self.add(owner, &self.dir(owner, dir), name, "text/plain", data.as_ref())
    }
    pub fn edit(&self, id: &str, f: impl FnOnce(&mut Item)) {
        let mut st = self.st();
        let i = st.items.get_mut(id).unwrap();
        f(i);
        i.md5 = md5_hex(&i.bytes);
    }
    pub fn share(&self, id: &str, email: Option<&str>, role: &str) {
        self.edit(id, |i| {
            i.perms.push(Perm {
                id: perm_id(email),
                email: email.map(String::from),
                role: role.into(),
                visible_at: Instant::now(),
            })
        });
    }

    /// Everything below a folder that is not in the trash, sorted. Names with '/' stay as they are.
    pub fn listing(&self, folder: &str) -> Vec<Entry> {
        fn walk(st: &State, id: &str, prefix: &str, out: &mut Vec<Entry>) {
            for i in st.items.values().filter(|i| i.parent.as_deref() == Some(id) && !i.trashed) {
                let path = format!("{prefix}{}", i.name);
                if i.mime == FOLDER {
                    out.push((path.clone(), i.mime.clone(), String::new(), String::new()));
                    walk(st, &i.id, &format!("{path}/"), out);
                } else {
                    out.push((path, i.mime.clone(), i.md5.clone(), i.modified.clone()));
                }
            }
        }
        let mut out = vec![];
        walk(&self.st(), folder, "", &mut out);
        out.sort();
        out
    }
    pub fn names(&self, owner: &str, path: &str) -> Vec<String> {
        self.listing(&self.at(owner, path).unwrap_or_else(|| panic!("no {path:?} in {owner}")))
            .into_iter()
            .map(|e| e.0)
            .collect()
    }
    /// Full state of everything not owned by `except`, including sharing.
    pub fn snapshot(&self, except: &str) -> Vec<String> {
        let st = self.st();
        let items = st.items.values().filter(|i| i.owner != except);
        items
            .map(|i| {
                let perms: Vec<_> = i.perms.iter().map(|p| (&p.id, &p.role)).collect();
                format!(
                    "{} {:?} {:?} {} {} {} {:?} {} {perms:?}",
                    i.id, i.parent, i.name, i.mime, i.md5, i.modified, i.props, i.trashed
                )
            })
            .collect()
    }
}
