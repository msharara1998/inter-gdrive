//! Data types shared by every module.
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;

pub const FOLDER_MIME: &str = "application/vnd.google-apps.folder";
pub const SHORTCUT_MIME: &str = "application/vnd.google-apps.shortcut";
/// appProperties key: ID of the source item a destination item was made from.
pub const PROP_SRC: &str = "igd_src";
/// appProperties key: source modifiedTime at copy time.
pub const PROP_MTIME: &str = "igd_mtime";

fn u64_str<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.and_then(|s| s.parse().ok()))
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Capabilities {
    pub can_copy: Option<bool>,
    pub can_download: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DriveFile {
    pub id: String,
    pub name: String,
    pub mime_type: String,
    /// Absent for folders and shortcuts. May be present for Google Docs.
    #[serde(deserialize_with = "u64_str")]
    pub size: Option<u64>,
    /// Present only for binary files.
    pub md5_checksum: Option<String>,
    pub modified_time: Option<String>,
    pub parents: Vec<String>,
    pub app_properties: HashMap<String, String>,
    pub capabilities: Capabilities,
    pub trashed: bool,
}

impl DriveFile {
    pub fn is_folder(&self) -> bool {
        self.mime_type == FOLDER_MIME
    }
    pub fn is_shortcut(&self) -> bool {
        self.mime_type == SHORTCUT_MIME
    }
    /// Google Docs, Sheets, Forms...: no binary content, can only be server-copied.
    pub fn is_native(&self) -> bool {
        self.mime_type.starts_with("application/vnd.google-apps.") && !self.is_folder() && !self.is_shortcut()
    }
}

/// Metadata body for create, copy and upload calls.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewFile {
    /// Pre-generated ID. It makes retries safe: a repeat gives 409, not a duplicate.
    /// Must be None for Google-native files (Docs, Sheets...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    pub parents: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_time: Option<String>,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub app_properties: HashMap<String, String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Permission {
    pub id: String,
    pub role: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub email_address: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct About {
    pub email: String,
    pub usage: u64,
    /// None = unlimited.
    pub limit: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Mode {
    /// Google copies the data itself; falls back to streaming per file.
    Auto,
    /// Only Google-side copies. Never routes data through this machine.
    Server,
    /// Never touches sharing. All data goes through this machine.
    Stream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Conflict {
    /// Leave the destination file as it is.
    Skip,
    /// Copy the new version, then move the old destination file to the trash.
    Overwrite,
    /// Keep the old file and add the new one next to it.
    KeepBoth,
}

/// Drive location given on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    /// Slash-separated path from My Drive. Empty = My Drive itself.
    Path(String),
    Id(String),
}
