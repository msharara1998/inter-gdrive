//! Temporary read access that lets the destination account server-copy source files.
use crate::{
    drive::{DriveClient, DriveError},
    types::*,
};
use anyhow::{Context, Result};
use futures::stream::{self, StreamExt};
use std::{
    collections::{HashMap, HashSet},
    io::{ErrorKind, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::sync::{OwnedRwLockReadGuard, RwLock};

/// Guards every read-modify-write of a journal file in this process.
static LOCK: Mutex<()> = Mutex::new(());

/// Journal on disk of access we gave, so a crash never leaves sharing behind unnoticed.
#[derive(Clone)]
pub struct Journal {
    pub path: PathBuf,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Grant {
    pub source_account: String,
    pub file_id: String,
    pub file_name: String,
    pub grantee: String,
    /// None = we wrote the entry just before the API call and never saw the answer.
    pub permission_id: Option<String>,
}
impl Grant {
    fn same_item(&self, o: &Grant) -> bool {
        self.file_id == o.file_id
            && self.source_account.eq_ignore_ascii_case(&o.source_account)
            && self.grantee.eq_ignore_ascii_case(&o.grantee)
    }
}

impl Journal {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
    pub fn pending(&self) -> Result<Vec<Grant>> {
        let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.load()
    }
    /// Remove the access of every pending grant that belongs to `source_account`. Returns (removed, failed).
    pub async fn revoke_all(&self, source: &DriveClient, source_account: &str) -> Result<(usize, usize)> {
        let mut grants = self.pending()?;
        grants.retain(|g| g.source_account.eq_ignore_ascii_case(source_account));
        Ok(self.revoke_many(source, grants).await)
    }

    fn load(&self) -> Result<Vec<Grant>> {
        match std::fs::read(&self.path) {
            Ok(data) => serde_json::from_slice(&data).with_context(|| format!("{} is damaged", self.path.display())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(e).with_context(|| format!("read {}", self.path.display())),
        }
    }

    fn update(&self, change: impl FnOnce(&mut Vec<Grant>)) -> Result<()> {
        let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut grants = self.load()?;
        change(&mut grants);
        let write = || -> Result<()> {
            if let Some(dir) = self.path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let tmp = self.path.with_extension(format!("{}.tmp", std::process::id()));
            let mut open = std::fs::OpenOptions::new();
            open.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
            let mut f = open.open(&tmp)?;
            f.write_all(&serde_json::to_vec_pretty(&grants)?)?;
            f.sync_all()?;
            Ok(std::fs::rename(&tmp, &self.path)?)
        };
        write().with_context(|| format!("write {}", self.path.display()))
    }

    /// Adds the entry, or replaces the one for the same item and person.
    fn put(&self, grant: &Grant) -> Result<()> {
        self.update(|all| {
            all.retain(|g| !g.same_item(grant));
            all.push(grant.clone());
        })
    }
    fn remove(&self, grant: &Grant) -> Result<()> {
        self.update(|all| all.retain(|g| !g.same_item(grant)))
    }

    async fn revoke(&self, source: &DriveClient, grant: &Grant) -> Result<()> {
        let ids = match &grant.permission_id {
            Some(id) => vec![id.clone()],
            None => match source.list_permissions(&grant.file_id).await {
                Ok(perms) => perms
                    .into_iter()
                    .filter(|p| p.role == "reader" && is_for(p, &grant.grantee))
                    .map(|p| p.id)
                    .collect(),
                Err(DriveError::NotFound(_)) => vec![],
                Err(e) => return Err(e.into()),
            },
        };
        for id in ids {
            match source.delete_permission(&grant.file_id, &id).await {
                Ok(()) | Err(DriveError::NotFound(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.remove(grant)
    }

    /// Google does not support parallel permission changes on one item, so each item is one task.
    async fn revoke_many(&self, source: &DriveClient, grants: Vec<Grant>) -> (usize, usize) {
        let mut items: HashMap<String, Vec<Grant>> = HashMap::new();
        for g in grants {
            items.entry(g.file_id.clone()).or_default().push(g);
        }
        stream::iter(items.into_values())
            .map(|grants| async move {
                let (mut ok, mut bad) = (0, 0);
                for g in grants {
                    match self.revoke(source, &g).await {
                        Ok(()) => ok += 1,
                        Err(e) => {
                            tracing::warn!(
                                "could not remove temporary sharing of \"{}\" (id:{}) with {}: {e:#}",
                                g.file_name,
                                g.file_id,
                                g.grantee
                            );
                            bad += 1;
                        }
                    }
                }
                (ok, bad)
            })
            .buffer_unordered(8)
            .fold((0, 0), |a, b| async move { (a.0 + b.0, a.1 + b.1) })
            .await
    }
}

fn is_for(p: &Permission, email: &str) -> bool {
    p.kind == "user" && p.email_address.as_deref().is_some_and(|e| e.eq_ignore_ascii_case(email))
}

/// The access given during one transfer.
pub(crate) struct Grants {
    journal: Journal,
    source: DriveClient,
    account: String,
    grantee: String,
    /// IDs of items that this run shared, or tried to share.
    mine: Mutex<HashSet<String>>,
    busy: Arc<RwLock<()>>,
}

impl Grants {
    pub fn new(journal: Journal, source: DriveClient, account: String, grantee: String) -> Self {
        Self { journal, source, account, grantee, mine: Default::default(), busy: Default::default() }
    }

    /// While this guard lives, revoke() waits. For work that must finish even after a cancel.
    pub async fn guard(&self) -> OwnedRwLockReadGuard<()> {
        self.busy.clone().read_owned().await
    }

    /// Gives read access. Returns false when the grantee already had access, which we never remove.
    /// Finishes in the background if the caller goes away, so revoke() sees the result.
    pub async fn grant(self: &Arc<Self>, file: &DriveFile) -> Result<bool> {
        let guard = self.guard().await;
        let (this, id, name) = (self.clone(), file.id.clone(), file.name.clone());
        tokio::spawn(async move {
            let _guard = guard;
            this.grant_now(id, name).await
        })
        .await?
    }

    async fn grant_now(&self, file_id: String, file_name: String) -> Result<bool> {
        let perms = self.source.list_permissions(&file_id).await?;
        if perms.iter().any(|p| is_for(p, &self.grantee)) {
            return Ok(false);
        }
        self.mine.lock().unwrap().insert(file_id.clone());
        let mut grant = Grant {
            source_account: self.account.clone(),
            file_id,
            file_name,
            grantee: self.grantee.clone(),
            permission_id: None,
        };
        self.journal.put(&grant)?;
        match self.source.create_permission(&grant.file_id, &self.grantee, "reader").await {
            Ok(p) => {
                grant.permission_id = Some(p.id);
                if let Err(e) = self.journal.put(&grant) {
                    // The entry without an ID still lets us find the permission by email.
                    tracing::warn!("{e:#}");
                }
                Ok(true)
            }
            Err(e) => {
                // If an answer got lost, the permission may exist, so that entry stays for revoke().
                let unsure = matches!(
                    &e,
                    DriveError::Network(_) | DriveError::RateLimited(_) | DriveError::Http { status: 500.., .. }
                );
                if !unsure {
                    self.journal.remove(&grant)?;
                }
                Err(e.into())
            }
        }
    }

    /// Takes back everything this run gave. Returns how many could not be removed.
    pub async fn revoke(&self) -> usize {
        let _all_done = self.busy.write().await;
        let mine = std::mem::take(&mut *self.mine.lock().unwrap());
        if mine.is_empty() {
            return 0;
        }
        match self.journal.pending() {
            Ok(mut grants) => {
                grants.retain(|g| {
                    mine.contains(&g.file_id)
                        && g.source_account.eq_ignore_ascii_case(&self.account)
                        && g.grantee.eq_ignore_ascii_case(&self.grantee)
                });
                self.journal.revoke_many(&self.source, grants).await.1
            }
            Err(e) => {
                tracing::error!("could not remove temporary sharing: {e:#}");
                mine.len()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let j = Journal::new(dir.path().join("sub/grants.json"));
        assert!(j.pending().unwrap().is_empty());
        let mut g = Grant {
            source_account: "a@x.com".into(),
            file_id: "1".into(),
            file_name: "n".into(),
            grantee: "b@x.com".into(),
            permission_id: None,
        };
        j.put(&g).unwrap();
        g.permission_id = Some("p".into());
        j.put(&g).unwrap();
        assert_eq!(j.pending().unwrap(), [g.clone()]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&j.path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let other = Grant { file_id: "2".into(), ..g.clone() };
        std::thread::scope(|s| {
            s.spawn(|| j.put(&other).unwrap());
            s.spawn(|| j.remove(&g).unwrap());
        });
        assert_eq!(j.pending().unwrap(), [other]);
        std::fs::write(&j.path, "{").unwrap();
        assert!(j.pending().is_err() && j.put(&g).is_err());
    }
}
