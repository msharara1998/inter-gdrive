//! Resolve paths and list folder trees quickly.
use crate::{
    drive::{DriveClient, DriveError},
    progress::{Progress, Side},
    types::*,
};
use anyhow::{bail, Context, Result};
use futures::stream::{FuturesUnordered, StreamExt};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
};

/// Most parents that one list call may name.
const BATCH: usize = 50;

#[derive(Debug, Clone)]
pub struct Node {
    pub file: DriveFile,
    /// Path relative to the scan root, e.g. "Photos/2024/a.jpg".
    pub path: String,
    /// Index in Tree::nodes of the parent folder. None = child of the root.
    pub parent: Option<usize>,
}
/// Parents always come before their children in `nodes`.
#[derive(Debug, Clone)]
pub struct Tree {
    pub root: DriveFile,
    pub root_is_my_drive: bool,
    pub nodes: Vec<Node>,
}

/// Find an existing item. Ambiguous names are an error that lists the IDs and suggests `id:`.
pub async fn resolve(client: &DriveClient, loc: &Location) -> Result<Option<DriveFile>> {
    let (file, missing) = walk(client, loc).await?;
    Ok(file.filter(|_| missing.is_empty()))
}

/// Follows a location as far as it exists: the deepest item found, and the path segments after it.
/// The item is None only when an ID does not exist.
pub(crate) async fn walk(client: &DriveClient, loc: &Location) -> Result<(Option<DriveFile>, Vec<String>)> {
    let path = match loc {
        Location::Path(p) => p,
        Location::Id(id) => {
            return match client.get(id).await {
                Ok(f) if f.trashed => bail!("\"{}\" (id:{id}) is in the trash", f.name),
                Ok(f) => Ok((Some(f), vec![])),
                Err(DriveError::NotFound(_)) => Ok((None, vec![])),
                Err(e) => Err(e.into()),
            }
        }
    };
    let mut cur = client.get("root").await.context("open My Drive")?;
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    for (i, seg) in segments.iter().enumerate() {
        let here = segments[..=i].join("/");
        let mut found =
            client.find_children_named(&cur.id, seg).await.with_context(|| format!("look up \"{here}\""))?;
        // Google ignores letter case in name searches.
        found.retain(|f| f.name == *seg);
        if i + 1 < segments.len() && !found.is_empty() {
            found.retain(DriveFile::is_folder);
            if found.is_empty() {
                bail!("\"{here}\" is not a folder");
            }
        }
        match found.len() {
            0 => {
                let missing = segments[i..].iter().map(|s| s.to_string()).collect();
                return Ok((Some(cur), missing));
            }
            1 => cur = found.remove(0),
            n => {
                let ids: Vec<_> = found
                    .iter()
                    .map(|f| {
                        let kind = if f.is_folder() { "folder" } else { "file" };
                        format!("  {kind} id:{}", f.id)
                    })
                    .collect();
                bail!("{n} items are named \"{here}\". Use EMAIL:id:<ID> with one of these:\n{}", ids.join("\n"));
            }
        }
    }
    Ok((Some(cur), vec![]))
}

/// If root is a file, the tree has that one file as its only node.
pub async fn scan(
    client: &DriveClient,
    root: DriveFile,
    listers: usize,
    side: Side,
    progress: &Arc<Progress>,
) -> Result<Tree> {
    if !root.is_folder() {
        progress.scanned(side, 0, 1);
        let node = Node { path: display_name(&root.name), file: root.clone(), parent: None };
        return Ok(Tree { root, root_is_my_drive: false, nodes: vec![node] });
    }
    let my_drive = async { client.get("root").await.context("open My Drive") };
    let (my_drive, nodes) = tokio::try_join!(my_drive, list_tree(client, &root.id, listers, side, progress, true))?;
    Ok(Tree { root_is_my_drive: my_drive.id == root.id, root, nodes })
}

/// Lists everything below a folder, or only its direct children when `deep` is false.
pub(crate) async fn list_tree(
    client: &DriveClient,
    root: &str,
    listers: usize,
    side: Side,
    progress: &Arc<Progress>,
    deep: bool,
) -> Result<Vec<Node>> {
    let mut b = Builder::new(root);
    let mut active = FuturesUnordered::new();
    loop {
        while active.len() < listers.max(1) {
            let Some(batch) = b.next_batch() else { break };
            active.push(async move { (client.list_children(&batch).await, batch) });
        }
        let Some((res, batch)) = active.next().await else {
            break;
        };
        let files = res.context("could not list all folders")?;
        let (folders, others) = b.add(batch, files, deep);
        progress.scanned(side, folders, others);
    }
    Ok(b.nodes)
}

/// '/' is legal in Drive names, but it separates folders in our paths.
fn display_name(name: &str) -> String {
    name.replace('/', "\u{2215}")
}

struct Builder {
    root: String,
    nodes: Vec<Node>,
    /// Folder ID -> index in `nodes`.
    index: HashMap<String, usize>,
    seen: HashSet<String>,
    queue: VecDeque<String>,
    /// Folders that must be listed one by one.
    alone: Vec<String>,
}

impl Builder {
    fn new(root: &str) -> Self {
        Self {
            root: root.into(),
            nodes: vec![],
            index: HashMap::new(),
            seen: HashSet::from([root.to_string()]),
            queue: VecDeque::from([root.to_string()]),
            alone: vec![],
        }
    }

    fn next_batch(&mut self) -> Option<Vec<String>> {
        if let Some(id) = self.alone.pop() {
            return Some(vec![id]);
        }
        let n = self.queue.len().min(BATCH);
        (n > 0).then(|| self.queue.drain(..n).collect())
    }

    /// Returns the number of new folders and other files.
    fn add(&mut self, batch: Vec<String>, files: Vec<DriveFile>, deep: bool) -> (u64, u64) {
        let mut count = (0, 0);
        let mut recheck = false;
        for file in files {
            let parent = match file.parents.iter().find(|p| batch.contains(p)) {
                Some(p) => p,
                None if batch.len() == 1 => &batch[0],
                None => {
                    recheck = true;
                    continue;
                }
            };
            let parent = if *parent == self.root { None } else { Some(self.index[parent]) };
            if !self.seen.insert(file.id.clone()) {
                continue;
            }
            let name = display_name(&file.name);
            let path = parent.map_or(name.clone(), |p| format!("{}/{name}", self.nodes[p].path));
            if file.is_folder() {
                count.0 += 1;
                self.index.insert(file.id.clone(), self.nodes.len());
                if deep {
                    self.queue.push_back(file.id.clone());
                }
            } else {
                count.1 += 1;
            }
            self.nodes.push(Node { file, path, parent });
        }
        if recheck && batch.len() > 1 {
            self.alone.extend(batch);
        }
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, parent: &str, folder: bool) -> DriveFile {
        DriveFile {
            id: id.into(),
            name: format!("n/{id}"),
            mime_type: if folder { FOLDER_MIME } else { "text/plain" }.into(),
            parents: vec![parent.into()],
            ..Default::default()
        }
    }

    #[test]
    fn batches_and_paths() {
        let mut b = Builder::new("r");
        let batch = b.next_batch().unwrap();
        assert_eq!(batch, ["r"]);
        assert!(b.next_batch().is_none());
        let files = (0..120).map(|i| item(&format!("d{i}"), "r", true)).collect();
        assert_eq!(b.add(batch, files, true), (120, 0));
        let sizes: Vec<_> = std::iter::from_fn(|| b.next_batch()).map(|x| x.len()).collect();
        assert_eq!(sizes, [50, 50, 20]);

        // d1 contains a file, and a loop back to d0 and the root.
        let files = vec![item("f", "d1", false), item("d0", "d1", true), item("r", "d1", true)];
        assert_eq!(b.add(vec!["d0".into(), "d1".into()], files, true), (0, 1));
        let f = b.nodes.last().unwrap();
        assert_eq!((f.path.as_str(), f.parent), ("n\u{2215}d1/n\u{2215}f", Some(1)));
        assert!(b.next_batch().is_none());
    }

    #[test]
    fn unclear_batches_are_listed_again() {
        let mut b = Builder::new("r");
        b.add(vec!["r".into()], vec![item("a", "r", true), item("b", "r", true)], true);
        let batch = b.next_batch().unwrap();
        let mut lost = item("f", "", false);
        lost.parents.clear();
        assert_eq!(b.add(batch, vec![lost.clone()], true), (0, 0));
        assert_eq!(b.next_batch().unwrap().len(), 1);
        assert_eq!(b.next_batch().unwrap().len(), 1);
        // One parent: a missing `parents` field is no problem.
        assert_eq!(b.add(vec!["b".into()], vec![lost], true), (0, 1));
        assert_eq!(b.nodes[2].parent, Some(1));
    }
}
