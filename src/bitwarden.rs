//! Vault access through the official Bitwarden CLI, privately.
//!
//! One long-lived `bw serve` child serves Bitwarden's REST API over an
//! inherited socket pair (`--hostname fd+connected://3`, a supported `bw
//! serve` mode). Only this process holds the other end: nothing listens on a
//! port or a path. The master password travels once, in the body of
//! `POST /unlock`, and the vault key stays inside that child. No secret is
//! ever put in an environment variable or a command line, where any process
//! of the same user could read it (`ps -E`).
//!
//! Item parsing follows Bitwarden Agent Access `ap-cli`
//! (`providers/bitwarden.rs`, v0.11.0, Apache-2.0).

use std::os::fd::{AsRawFd, OwnedFd};
use std::process::Stdio;
use std::time::Duration;

use ap_client::{CredentialData, CredentialQuery};
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use zeroize::{Zeroize, Zeroizing};

use crate::intent::Generator;

const BW_FALLBACK_PATHS: &[&str] = &["/opt/homebrew/bin/bw", "/usr/local/bin/bw"];
const CHILD_FD: i32 = 3;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub enum Lookup {
    /// The credential, the vault item's name, and the fields being released.
    Found(Box<CredentialData>, Option<String>, Fields),
    NotFound,
    /// Several logins match; the requester must ask by item id.
    Ambiguous(usize),
    /// A field read: the item has no releasable field of that name.
    FieldNotFound,
    /// A field read: several fields have that name.
    FieldAmbiguous(usize),
    Locked,
    Error(String),
}

/// Which secret fields a release contains, for the approval sheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fields {
    pub password: bool,
    pub totp: bool,
    /// The vault's name of the one custom field a field read releases.
    pub custom: Option<String>,
}

impl Fields {
    pub fn describe(&self) -> String {
        if let Some(n) = &self.custom {
            return format!("field \u{201c}{n}\u{201d}");
        }
        match (self.password, self.totp) {
            (true, true) => "password + 2FA code",
            (true, false) => "password",
            (false, true) => "2FA code",
            (false, false) => "username only",
        }
        .to_string()
    }
}

/// One vault item named by a search, as bw serve returns it.
#[derive(Debug)]
pub enum Resolved {
    Item(Value),
    NotFound,
    /// Several logins match; the requester must ask by item id.
    Ambiguous(usize),
    Locked,
    Error(String),
}

/// The folder every agent-created login goes in. Only its logins may get a
/// 2FA seed from an agent.
pub const AGENT_FOLDER: &str = "Agent-created";

/// A login to create.
pub struct NewLogin<'a> {
    pub name: &'a str,
    pub username: Option<&'a str>,
    /// `None` makes a login that holds only a custom field.
    pub password: Option<&'a str>,
    /// A hidden custom field to create the login with: its name and value.
    pub field: Option<(&'a str, &'a str)>,
    pub uri: Option<&'a str>,
    pub folder_id: &'a str,
    pub notes: &'a str,
}

/// Why a `new:` or `save:` found something already there.
#[derive(Debug, PartialEq, Eq)]
pub enum Conflict {
    /// An item with that name.
    Name,
    /// A login a read of this host would find.
    Host(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum PasswordWrite {
    /// Stored. `history_kept` is whether the old password is now in the
    /// item's password history.
    Replaced {
        history_kept: bool,
    },
    NotLogin,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TotpWrite {
    Stored,
    /// The login has a seed already; it is never overwritten.
    AlreadySet,
    NotLogin,
}

/// What writing a custom field did to an item.
#[derive(Debug, PartialEq, Eq)]
pub enum FieldWrite {
    /// A new hidden field, or an empty one filled in.
    Added,
    /// The field already held this value; nothing is written.
    Unchanged,
    /// The old value now sits in the field named `archived`, and the new one
    /// in a hidden field under the old name.
    Replaced { archived: String },
    /// Several fields have that name; nothing is written.
    Ambiguous(usize),
    /// A linked field has no value of its own; nothing is written.
    Linked,
}

/// What an item's fields say about a `savefield:` before it is written.
#[derive(Debug, PartialEq, Eq)]
pub enum FieldState {
    Absent,
    /// A field of that name with no value.
    Empty,
    /// The field already holds the value.
    Same,
    /// A field of that name with another value; `vault_name` is its name.
    Present {
        vault_name: String,
    },
    Ambiguous(usize),
    Linked,
}

#[derive(Deserialize)]
struct BwItem {
    id: Option<String>,
    name: Option<String>,
    login: Option<BwLogin>,
    #[serde(default)]
    fields: Option<Vec<BwField>>,
}

#[derive(Deserialize)]
struct BwField {
    name: Option<String>,
    value: Option<String>,
    #[serde(rename = "type")]
    kind: Option<u8>,
}

#[derive(Deserialize)]
struct BwLogin {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    uris: Option<Vec<BwUri>>,
}

#[derive(Deserialize)]
struct BwUri {
    uri: Option<String>,
}

/// A running `bw serve` on a private socket.
struct Serve {
    child: Child,
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
}

pub struct Vault {
    bw: Option<String>,
    serve: Option<Serve>,
    unlocked: bool,
}

impl Vault {
    pub fn new() -> Self {
        Self {
            bw: resolve_bw(),
            serve: None,
            unlocked: false,
        }
    }

    pub fn installed(&self) -> bool {
        self.bw.is_some()
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked
    }

    fn spawn(&mut self) -> Result<(), String> {
        let bw = self.bw.as_deref().ok_or("Bitwarden CLI (bw) not found")?;
        let (ours, theirs) =
            std::os::unix::net::UnixStream::pair().map_err(|e| format!("socketpair: {e}"))?;
        let theirs: OwnedFd = theirs.into();
        let theirs_raw = theirs.as_raw_fd();
        let mut cmd = Command::new(bw);
        cmd.args(["serve", "--hostname", &format!("fd+connected://{CHILD_FD}")])
            .env("BW_NOINTERACTION", "true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        // SAFETY: only async-signal-safe libc calls between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                if libc::dup2(theirs_raw, CHILD_FD) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // dup2 clears close-on-exec on the new descriptor.
                Ok(())
            });
        }
        let child = cmd.spawn().map_err(|e| format!("start bw serve: {e}"))?;
        drop(theirs);
        ours.set_nonblocking(true)
            .map_err(|e| format!("socket: {e}"))?;
        let stream = UnixStream::from_std(ours).map_err(|e| format!("socket: {e}"))?;
        let (r, w) = stream.into_split();
        self.serve = Some(Serve {
            child,
            reader: BufReader::new(r),
            writer: w,
        });
        Ok(())
    }

    /// One HTTP request to the private `bw serve`. Returns `(ok, json)`.
    async fn call(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Value, String> {
        if self
            .serve
            .as_mut()
            .is_some_and(|s| s.child.try_wait().ok().flatten().is_some())
        {
            self.serve = None;
            self.unlocked = false;
        }
        if self.serve.is_none() {
            self.spawn()?;
        }
        let result = match self.serve.as_mut() {
            Some(s) => tokio::time::timeout(REQUEST_TIMEOUT, roundtrip(s, method, path, body))
                .await
                .unwrap_or_else(|_| Err("bw serve timed out".to_string())),
            None => Err("bw serve not running".to_string()),
        };
        if result.is_err() {
            // A broken channel means an unknown state: start over, locked.
            self.serve = None;
            self.unlocked = false;
        }
        result
    }

    /// Whether the CLI has no account logged in. Asks the private `bw serve`.
    pub async fn needs_login(&mut self) -> bool {
        if self.bw.is_none() {
            return false;
        }
        match self.call("GET", "/status", None).await {
            Ok(v) => v["data"]["template"]["status"].as_str() == Some("unauthenticated"),
            Err(_) => false,
        }
    }

    /// Log in with a personal API key. `bw login --apikey` reads the key only
    /// from its environment, so it is passed to that one short-lived child;
    /// an API key alone cannot decrypt the vault. `bw serve` is restarted
    /// afterwards so it sees the new account.
    pub async fn log_in(&mut self, client_id: &str, client_secret: &str) -> Result<(), String> {
        let bw = self.bw.clone().ok_or("Bitwarden CLI (bw) not found")?;
        self.lock().await;
        let out = Command::new(bw)
            .args(["login", "--apikey", "--raw"])
            .env("BW_CLIENTID", client_id)
            .env("BW_CLIENTSECRET", client_secret)
            .env("BW_NOINTERACTION", "true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| format!("bw login: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(if msg.is_empty() {
                "bw login failed".to_string()
            } else {
                msg
            })
        }
    }

    /// Unlock with the master password, then sync.
    pub async fn unlock(&mut self, password: &str) -> Result<(), String> {
        let mut body = serde_json::to_vec(&serde_json::json!({ "password": password }))
            .map_err(|e| e.to_string())?;
        let reply = self.call("POST", "/unlock", Some(&body)).await;
        body.zeroize();
        let mut reply = reply?;
        let ok = reply["success"].as_bool() == Some(true);
        let message = reply["message"]
            .as_str()
            .unwrap_or("bw unlock failed")
            .to_string();
        // The reply carries the raw session key; drop it at once.
        if let Some(data) = reply.get_mut("data") {
            *data = Value::Null;
        }
        if !ok {
            return Err(message);
        }
        self.unlocked = true;
        let _ = self.call("POST", "/sync", None).await;
        Ok(())
    }

    /// Pull the vault from the server. Writes go to the server directly;
    /// syncing before a write's checks sees items made elsewhere, and after
    /// it keeps the local copy current.
    pub async fn sync(&mut self) -> Result<(), String> {
        let reply = self.call("POST", "/sync", None).await?;
        self.check(&reply)
    }

    /// Lock the vault and stop `bw serve`, so the key leaves memory too.
    pub async fn lock(&mut self) {
        if self.serve.is_some() {
            let _ = self.call("POST", "/lock", None).await;
        }
        if let Some(mut s) = self.serve.take() {
            let _ = s.child.kill().await;
        }
        self.unlocked = false;
    }

    /// Mark the vault locked when bw says so, and turn a failed reply into
    /// its message.
    fn check(&mut self, reply: &Value) -> Result<(), String> {
        if reply["success"].as_bool() == Some(true) {
            return Ok(());
        }
        let message = reply["message"].as_str().unwrap_or("bw request failed");
        if message.contains("locked") {
            self.unlocked = false;
        }
        Err(message.to_string())
    }

    /// Find the one vault item a search names. A host or URL is matched on
    /// login URI hosts alone (see [`pick_by_host`]); anything else goes to
    /// bw's own lookup by id or name, then by exact name when several match.
    pub async fn resolve(&mut self, search: &str) -> Resolved {
        if self.bw.is_none() {
            return Resolved::Error("Bitwarden CLI (bw) not found".to_string());
        }
        if !self.unlocked {
            return Resolved::Locked;
        }
        if let Some(host) = host_query(search) {
            return self.resolve_by_host(&host).await;
        }
        let mut reply = match self
            .call("GET", &format!("/object/item/{}", pct(search)), None)
            .await
        {
            Ok(v) => v,
            Err(e) => return Resolved::Error(e),
        };
        if reply["success"].as_bool() == Some(true) {
            return Resolved::Item(reply["data"].take());
        }
        let message = reply["message"].as_str().unwrap_or_default().to_string();
        if message.contains("More than one result") {
            return self
                .resolve_among(search, |items| pick_by_name(items, search))
                .await;
        }
        if message.contains("Not found") {
            return Resolved::NotFound;
        }
        if message.contains("locked") {
            self.unlocked = false;
            return Resolved::Locked;
        }
        Resolved::Error(message)
    }

    /// Match a host on login URI hosts. bw's search is a substring match on
    /// names and URIs, so it returns every candidate; the choice is ours.
    async fn resolve_by_host(&mut self, host: &str) -> Resolved {
        let search = bare(host).to_string();
        self.resolve_among(&search, |items| pick_by_host(items, host))
            .await
    }

    /// List the items bw finds for `search` and keep the one `pick` chooses.
    async fn resolve_among(
        &mut self,
        search: &str,
        pick: impl FnOnce(&[Value]) -> Pick,
    ) -> Resolved {
        let mut reply = match self
            .call(
                "GET",
                &format!("/list/object/items?search={}", pct(search)),
                None,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return Resolved::Error(e),
        };
        if let Err(e) = self.check(&reply) {
            wipe(&mut reply);
            return if self.unlocked {
                Resolved::Error(e)
            } else {
                Resolved::Locked
            };
        }
        let mut items = match reply["data"]["data"].take() {
            Value::Array(items) => items,
            _ => Vec::new(),
        };
        wipe(&mut reply);
        let found = match pick(&items) {
            Pick::None => Resolved::NotFound,
            Pick::One(i) => Resolved::Item(items.swap_remove(i)),
            Pick::Several(n) => Resolved::Ambiguous(n),
        };
        items.iter_mut().for_each(wipe);
        found
    }

    /// Find and read the item a request names. Reads do not otherwise sync,
    /// so a miss syncs once and looks again: an item made elsewhere since the
    /// last sync (unlock or write) is found instead of denied.
    pub async fn lookup(&mut self, query: &CredentialQuery) -> Lookup {
        match self.find(query).await {
            Resolved::Item(v) => match serde_json::from_value::<BwItem>(v) {
                Ok(item) => self.credential_from(item).await,
                Err(e) => Lookup::Error(format!("parse item: {e}")),
            },
            Resolved::NotFound => Lookup::NotFound,
            Resolved::Ambiguous(n) => Lookup::Ambiguous(n),
            Resolved::Locked => Lookup::Locked,
            Resolved::Error(e) => Lookup::Error(e),
        }
    }

    /// Resolve a query; a miss syncs once and looks again.
    async fn find(&mut self, query: &CredentialQuery) -> Resolved {
        let search = query.search_string();
        let mut found = self.resolve(search).await;
        if matches!(found, Resolved::NotFound) {
            match self.sync().await {
                Ok(()) => found = self.resolve(search).await,
                Err(_) if !self.unlocked => return Resolved::Locked,
                Err(e) => tracing::warn!("sync after a miss failed: {e}"),
            }
        }
        found
    }

    /// Like [`Vault::lookup`], but releases one custom field (as the
    /// password) of any type of item, not the login.
    pub async fn lookup_field(&mut self, query: &CredentialQuery, field: &str) -> Lookup {
        match self.find(query).await {
            Resolved::Item(v) => match serde_json::from_value::<BwItem>(v) {
                Ok(item) => field_from(item, field),
                Err(e) => Lookup::Error(format!("parse item: {e}")),
            },
            Resolved::NotFound => Lookup::NotFound,
            Resolved::Ambiguous(n) => Lookup::Ambiguous(n),
            Resolved::Locked => Lookup::Locked,
            Resolved::Error(e) => Lookup::Error(e),
        }
    }

    /// A password from bw's generator. Older bw reads any present boolean
    /// option as true, so options that are off are left out, never false.
    pub async fn generate(&mut self, how: Generator) -> Result<Zeroizing<String>, String> {
        let path = match how {
            Generator::Passphrase { words } => format!(
                "/generate?passphrase=true&words={words}&separator=-&capitalize=true&includeNumber=true"
            ),
            Generator::Password { length, symbols } => format!(
                "/generate?length={length}&uppercase=true&lowercase=true&number=true{}",
                if symbols { "&special=true" } else { "" }
            ),
        };
        let mut reply = self.call("GET", &path, None).await?;
        self.check(&reply)?;
        let password = match reply["data"]["data"].take() {
            Value::String(s) => Zeroizing::new(s),
            _ => return Err("bw generate returned no password".to_string()),
        };
        // Organization policies may lengthen it, never shorten it.
        let short = match how {
            Generator::Passphrase { words } => password.split('-').count() < words as usize,
            Generator::Password { length, .. } => password.chars().count() < length as usize,
        };
        if short {
            return Err("bw generated a shorter password than asked".to_string());
        }
        Ok(password)
    }

    /// Ids of the folders named [`AGENT_FOLDER`].
    async fn agent_folder_ids(&mut self) -> Result<Vec<String>, String> {
        let reply = self
            .call(
                "GET",
                &format!("/list/object/folders?search={}", pct(AGENT_FOLDER)),
                None,
            )
            .await?;
        self.check(&reply)?;
        Ok(reply["data"]["data"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|f| f["name"].as_str() == Some(AGENT_FOLDER))
            .filter_map(|f| f["id"].as_str().map(String::from))
            .collect())
    }

    /// The folder agent-created logins go in; created on first use when
    /// `create` is set.
    pub async fn agent_folder(&mut self, create: bool) -> Result<Option<String>, String> {
        if let Some(id) = self.agent_folder_ids().await?.into_iter().next() {
            return Ok(Some(id));
        }
        if !create {
            return Ok(None);
        }
        let body = serde_json::to_vec(&serde_json::json!({ "name": AGENT_FOLDER }))
            .map_err(|e| e.to_string())?;
        let reply = self.call("POST", "/object/folder", Some(&body)).await?;
        self.check(&reply)?;
        reply["data"]["id"]
            .as_str()
            .map(|id| Some(id.to_string()))
            .ok_or_else(|| "bw created a folder without an id".to_string())
    }

    /// Whether an item is in a folder named [`AGENT_FOLDER`].
    pub async fn in_agent_folder(&mut self, item: &Value) -> Result<bool, String> {
        let Some(folder) = item["folderId"].as_str() else {
            return Ok(false);
        };
        Ok(self.agent_folder_ids().await?.iter().any(|id| id == folder))
    }

    /// Whether the vault already has an item with this name (exact, any
    /// case) or a login a read of this host would find in its exact tier
    /// (see [`on_host`]).
    pub async fn exists(
        &mut self,
        name: &str,
        host: Option<&str>,
    ) -> Result<Option<Conflict>, String> {
        let mut searches = vec![name];
        if let Some(h) = host.map(bare).filter(|h| !h.eq_ignore_ascii_case(name)) {
            searches.push(h);
        }
        for search in searches {
            let mut reply = self
                .call(
                    "GET",
                    &format!("/list/object/items?search={}", pct(search)),
                    None,
                )
                .await?;
            let checked = self.check(&reply);
            let items = reply["data"]["data"].as_array().into_iter().flatten();
            let mut hit = None;
            for i in items {
                if i["name"]
                    .as_str()
                    .is_some_and(|n| n.trim().eq_ignore_ascii_case(name))
                {
                    hit = Some(Conflict::Name);
                    break;
                }
                if let Some(h) = host.filter(|h| on_host(i, h)) {
                    hit = Some(Conflict::Host(h.to_string()));
                }
            }
            wipe(&mut reply);
            checked?;
            if hit.is_some() {
                return Ok(hit);
            }
        }
        Ok(None)
    }

    /// Create a login in `folder_id`. Returns the new item's id.
    /// The URI gets the match detection [`match_for`] chooses.
    pub async fn create_login(&mut self, new: &NewLogin<'_>) -> Result<String, String> {
        let uri_match = match new.uri {
            Some(u) => self.match_for_new(u).await?,
            None => None,
        };
        let uris: Vec<Value> = new
            .uri
            .map(|u| serde_json::json!({ "match": uri_match, "uri": u }))
            .into_iter()
            .collect();
        let fields: Vec<Value> = new
            .field
            .map(|(n, v)| serde_json::json!({ "name": n, "value": v, "type": 1, "linkedId": null }))
            .into_iter()
            .collect();
        let mut item = serde_json::json!({
            "organizationId": null,
            "collectionIds": null,
            "folderId": new.folder_id,
            "type": 1,
            "name": new.name,
            "notes": new.notes,
            "favorite": false,
            "fields": fields,
            "reprompt": 0,
            "login": {
                "uris": uris,
                "username": new.username,
                "password": new.password,
                "totp": null,
            },
        });
        let body = serde_json::to_vec(&item).map_err(|e| e.to_string());
        wipe(&mut item);
        let mut body = Zeroizing::new(body?);
        let reply = self.call("POST", "/object/item", Some(&body)).await;
        body.zeroize();
        let mut reply = reply?;
        let checked = self.check(&reply);
        let id = reply["data"]["id"].as_str().map(String::from);
        wipe(&mut reply);
        checked?;
        id.ok_or_else(|| "bw created an item without an id".to_string())
    }

    /// The match detection for a new login's URI: [`match_for`] over the
    /// logins that share its base domain.
    async fn match_for_new(&mut self, uri: &str) -> Result<Option<u64>, String> {
        let Some(host) = host_of(uri) else {
            return Ok(None);
        };
        let mut reply = self
            .call(
                "GET",
                &format!("/list/object/items?search={}", pct(&base_domain(&host))),
                None,
            )
            .await?;
        let checked = self.check(&reply);
        let chosen = match reply["data"]["data"].as_array() {
            Some(items) => match_for(uri, items),
            None => match_for(uri, &[]),
        };
        wipe(&mut reply);
        checked?;
        Ok(chosen)
    }

    /// Store a TOTP seed on a login that has none. Reads the item again
    /// first, so a seed set since the approval is never overwritten.
    pub async fn set_totp(&mut self, id: &str, seed: &str) -> Result<TotpWrite, String> {
        let path = format!("/object/item/{}", pct(id));
        let mut reply = self.call("GET", &path, None).await?;
        let checked = self.check(&reply);
        let mut item = reply["data"].take();
        wipe(&mut reply);
        if let Err(e) = checked {
            wipe(&mut item);
            return Err(e);
        }
        if item["type"].as_i64() != Some(1) || !item["login"].is_object() {
            wipe(&mut item);
            return Ok(TotpWrite::NotLogin);
        }
        if item["login"]["totp"]
            .as_str()
            .is_some_and(|t| !t.is_empty())
        {
            wipe(&mut item);
            return Ok(TotpWrite::AlreadySet);
        }
        item["login"]["totp"] = Value::String(seed.to_string());
        let body = serde_json::to_vec(&item).map_err(|e| e.to_string());
        wipe(&mut item);
        let mut body = Zeroizing::new(body?);
        let reply = self.call("PUT", &path, Some(&body)).await;
        body.zeroize();
        let mut reply = reply?;
        let checked = self.check(&reply);
        let stored = reply["data"]["login"]["totp"]
            .as_str()
            .is_some_and(|t| !t.is_empty());
        wipe(&mut reply);
        checked?;
        if stored {
            Ok(TotpWrite::Stored)
        } else {
            Err("bw did not store the 2FA seed".to_string())
        }
    }

    /// Replace a login's password, and its username when one is given.
    /// Reads the item again first; the old password is expected to move into
    /// the item's password history.
    pub async fn set_password(
        &mut self,
        id: &str,
        new: &str,
        username: Option<&str>,
    ) -> Result<PasswordWrite, String> {
        let path = format!("/object/item/{}", pct(id));
        let mut reply = self.call("GET", &path, None).await?;
        let checked = self.check(&reply);
        let mut item = reply["data"].take();
        wipe(&mut reply);
        if let Err(e) = checked {
            wipe(&mut item);
            return Err(e);
        }
        if item["type"].as_i64() != Some(1) || !item["login"].is_object() {
            wipe(&mut item);
            return Ok(PasswordWrite::NotLogin);
        }
        let old = item["login"]["password"]
            .as_str()
            .filter(|p| !p.is_empty())
            .map(|p| Zeroizing::new(p.to_string()));
        item["login"]["password"] = Value::String(new.to_string());
        if let Some(u) = username {
            item["login"]["username"] = Value::String(u.to_string());
        }
        let body = serde_json::to_vec(&item).map_err(|e| e.to_string());
        wipe(&mut item);
        let mut body = Zeroizing::new(body?);
        let reply = self.call("PUT", &path, Some(&body)).await;
        body.zeroize();
        let mut reply = reply?;
        let checked = self.check(&reply);
        let stored = reply["data"]["login"]["password"].as_str() == Some(new)
            && username.is_none_or(|u| reply["data"]["login"]["username"].as_str() == Some(u));
        let history_kept = old
            .as_deref()
            .is_none_or(|o| history_has(&reply["data"], o));
        wipe(&mut reply);
        checked?;
        if stored {
            Ok(PasswordWrite::Replaced { history_kept })
        } else {
            Err("bw did not store the new password".to_string())
        }
    }

    /// Store a hidden custom field on an item, keeping any value it replaces:
    /// the old field is renamed `<name> (replaced <date>)` and stays on the
    /// item. Reads the item again first, so what is archived is what is there
    /// now, and checks the reply holds everything before it reports success.
    pub async fn set_field(
        &mut self,
        id: &str,
        name: &str,
        value: &str,
        date: &str,
    ) -> Result<FieldWrite, String> {
        let path = format!("/object/item/{}", pct(id));
        let mut reply = self.call("GET", &path, None).await?;
        let checked = self.check(&reply);
        let mut item = reply["data"].take();
        wipe(&mut reply);
        if let Err(e) = checked {
            wipe(&mut item);
            return Err(e);
        }
        let old = match field_hits(&item, name).as_slice() {
            [i] => item["fields"][*i]["value"]
                .as_str()
                .filter(|v| !v.is_empty())
                .map(|v| Zeroizing::new(v.to_string())),
            _ => None,
        };
        let write = put_field(&mut item, name, value, date);
        if !matches!(write, FieldWrite::Added | FieldWrite::Replaced { .. }) {
            wipe(&mut item);
            return Ok(write);
        }
        let body = serde_json::to_vec(&item).map_err(|e| e.to_string());
        wipe(&mut item);
        let mut body = Zeroizing::new(body?);
        let reply = self.call("PUT", &path, Some(&body)).await;
        body.zeroize();
        let mut reply = reply?;
        let checked = self.check(&reply);
        let stored = field_stored(&reply["data"], name, value)
            && match &write {
                FieldWrite::Replaced { archived } => {
                    field_named(&reply["data"], archived) == old.as_deref().map(String::as_str)
                }
                _ => true,
            };
        wipe(&mut reply);
        checked?;
        if stored {
            Ok(write)
        } else {
            Err("bw did not store the field".to_string())
        }
    }

    /// The current TOTP code of an item, never its seed.
    pub async fn totp_code(&mut self, id: &str) -> Option<String> {
        self.call("GET", &format!("/object/totp/{}", pct(id)), None)
            .await
            .ok()
            .and_then(|v| v["data"]["data"].as_str().map(String::from))
    }

    async fn credential_from(&mut self, item: BwItem) -> Lookup {
        let Some(login) = item.login else {
            return Lookup::NotFound;
        };
        let uri = login.uris.iter().flatten().find_map(|u| u.uri.clone());
        let domain = uri
            .as_deref()
            .and_then(host_of)
            .or_else(|| item.name.clone());
        // The vault stores the TOTP seed; release only the current code.
        let totp = match (&login.totp, &item.id) {
            (Some(_), Some(id)) => self.totp_code(id).await,
            _ => None,
        };
        let fields = Fields {
            password: login.password.is_some(),
            totp: totp.is_some(),
            custom: None,
        };
        // Notes are deliberately not released: they can hold recovery codes.
        Lookup::Found(
            Box::new(CredentialData {
                username: login.username,
                password: login.password.map(Zeroizing::new),
                totp,
                uri,
                notes: None,
                credential_id: item.id,
                domain,
            }),
            item.name,
            fields,
        )
    }
}

/// Indices of the item's fields a request's name matches, of any type.
fn field_hits(item: &Value, name: &str) -> Vec<usize> {
    item["fields"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .filter(|(_, f)| {
            f["name"]
                .as_str()
                .is_some_and(|n| crate::intent::field_matches(n, name))
        })
        .map(|(i, _)| i)
        .collect()
}

/// What the item's fields say about storing `value` under `name`.
pub fn field_state(item: &Value, name: &str, value: &str) -> FieldState {
    let hits = field_hits(item, name);
    match hits.as_slice() {
        [] => FieldState::Absent,
        [i] => {
            let f = &item["fields"][*i];
            let current = f["value"].as_str().unwrap_or_default();
            if f["type"].as_u64() == Some(3) {
                FieldState::Linked
            } else if current == value {
                FieldState::Same
            } else if current.is_empty() {
                FieldState::Empty
            } else {
                FieldState::Present {
                    vault_name: f["name"].as_str().unwrap_or(name).to_string(),
                }
            }
        }
        more => FieldState::Ambiguous(more.len()),
    }
}

/// Store `value` as a hidden field named `name` on the item, in place. An
/// existing value is never dropped: its field is renamed
/// `<vault name> (replaced <date>)` (with ` #2`, ` #3`... if that is taken)
/// and the new value goes in a new hidden field under the old name.
pub fn put_field(item: &mut Value, name: &str, value: &str, date: &str) -> FieldWrite {
    let hits = field_hits(item, name);
    if hits.len() > 1 {
        return FieldWrite::Ambiguous(hits.len());
    }
    if !item["fields"].is_array() {
        item["fields"] = serde_json::json!([]);
    }
    let Some(fields) = item["fields"].as_array_mut() else {
        return FieldWrite::Ambiguous(0);
    };
    let fresh =
        |n: &str| serde_json::json!({ "name": n, "value": value, "type": 1, "linkedId": null });
    let Some(&i) = hits.first() else {
        fields.push(fresh(name));
        return FieldWrite::Added;
    };
    if fields[i]["type"].as_u64() == Some(3) {
        return FieldWrite::Linked;
    }
    let current = fields[i]["value"].as_str().unwrap_or_default();
    if current == value {
        return FieldWrite::Unchanged;
    }
    if current.is_empty() {
        fields[i]["value"] = Value::String(value.to_string());
        return FieldWrite::Added;
    }
    let vault_name = fields[i]["name"].as_str().unwrap_or(name).to_string();
    let base = format!("{vault_name} (replaced {date})");
    let taken = |n: &str| fields.iter().any(|f| f["name"].as_str() == Some(n));
    let mut archived = base.clone();
    let mut k = 2;
    while taken(&archived) {
        archived = format!("{base} #{k}");
        k += 1;
    }
    fields[i]["name"] = Value::String(archived.clone());
    fields.push(fresh(&vault_name));
    FieldWrite::Replaced { archived }
}

/// The value of the field named exactly `name`, if any.
fn field_named<'a>(item: &'a Value, name: &str) -> Option<&'a str> {
    item["fields"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|f| f["name"].as_str() == Some(name))
        .and_then(|f| f["value"].as_str())
}

/// Whether exactly one field matches `name` and it holds `value`.
fn field_stored(item: &Value, name: &str, value: &str) -> bool {
    match field_hits(item, name).as_slice() {
        [i] => item["fields"][*i]["value"].as_str() == Some(value),
        _ => false,
    }
}

/// `YYYY-MM-DD` (UTC) for a Unix time.
pub fn utc_date(secs: u64) -> String {
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Which of an item's custom fields a request names: text, hidden or boolean
/// ones (not linked) whose name matches, exactly one of which must have a value.
fn pick_field(fields: &[BwField], wanted: &str) -> Result<usize, Lookup> {
    let hits: Vec<usize> = fields
        .iter()
        .enumerate()
        .filter(|(_, f)| f.kind.unwrap_or(0) <= 2)
        .filter(|(_, f)| {
            f.name
                .as_deref()
                .is_some_and(|n| crate::intent::field_matches(n, wanted))
        })
        .map(|(i, _)| i)
        .collect();
    match hits.as_slice() {
        [] => Err(Lookup::FieldNotFound),
        [i] if fields[*i].value.as_deref().is_some_and(|v| !v.is_empty()) => Ok(*i),
        [_] => Err(Lookup::FieldNotFound),
        more => Err(Lookup::FieldAmbiguous(more.len())),
    }
}

/// The credential a field read releases: the field's value in the password
/// slot, with the login's username and URI when the item has them.
fn field_from(item: BwItem, wanted: &str) -> Lookup {
    let fields = item.fields.unwrap_or_default();
    let i = match pick_field(&fields, wanted) {
        Ok(i) => i,
        Err(e) => return e,
    };
    let (vault_name, value) = (
        fields[i].name.clone().unwrap_or_default(),
        fields[i].value.clone().unwrap_or_default(),
    );
    let (username, uri) = match item.login {
        Some(l) => (
            l.username,
            l.uris.iter().flatten().find_map(|u| u.uri.clone()),
        ),
        None => (None, None),
    };
    let domain = uri
        .as_deref()
        .and_then(host_of)
        .or_else(|| item.name.clone());
    Lookup::Found(
        Box::new(CredentialData {
            username,
            password: Some(Zeroizing::new(value)),
            totp: None,
            uri,
            notes: None,
            credential_id: item.id,
            domain,
        }),
        item.name,
        Fields {
            password: false,
            totp: false,
            custom: Some(vault_name),
        },
    )
}

async fn roundtrip(
    s: &mut Serve,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<Value, String> {
    let body = body.unwrap_or_default();
    let mut req = Zeroizing::new(
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost:8087\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes(),
    );
    req.extend_from_slice(body);
    s.writer
        .write_all(&req)
        .await
        .map_err(|e| format!("write: {e}"))?;

    let mut status = String::new();
    s.reader
        .read_line(&mut status)
        .await
        .map_err(|e| format!("read: {e}"))?;
    if status.is_empty() {
        return Err("bw serve closed the connection".to_string());
    }
    let mut length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        s.reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("read: {e}"))?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            length = v.trim().parse().ok();
        } else if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
            chunked = true;
        }
    }
    let mut data = Zeroizing::new(Vec::new());
    if chunked {
        loop {
            let mut size = String::new();
            s.reader
                .read_line(&mut size)
                .await
                .map_err(|e| format!("read: {e}"))?;
            let n = usize::from_str_radix(size.trim().split(';').next().unwrap_or("0"), 16)
                .map_err(|e| format!("chunk: {e}"))?;
            let mut chunk = vec![0; n + 2];
            s.reader
                .read_exact(&mut chunk)
                .await
                .map_err(|e| format!("read: {e}"))?;
            chunk.truncate(n);
            data.extend_from_slice(&chunk);
            chunk.zeroize();
            if n == 0 {
                break;
            }
        }
    } else {
        let n = length.ok_or("bw serve reply without length")?;
        data.resize(n, 0);
        s.reader
            .read_exact(&mut data)
            .await
            .map_err(|e| format!("read: {e}"))?;
    }
    serde_json::from_slice(&data).map_err(|e| format!("parse reply: {e}"))
}

/// Bitwarden URI match detection values whose URI is not a plain address:
/// regular expression (4) and never (5).
const NOT_A_HOST_MATCH: &[u64] = &[4, 5];

/// Bitwarden URI match detection "Host": the hostname and port must match.
pub const MATCH_HOST: u64 = 1;

/// Bitwarden URI match detection "Base domain", also what a URI with no
/// match set uses (Bitwarden's default).
const MATCH_BASE_DOMAIN: u64 = 0;

/// The base domain Bitwarden matches a host on by default: the registrable
/// domain by the Public Suffix List (`qbittorrent.example.com` ->
/// `example.com`, `a.b.co.uk` -> `b.co.uk`), an IP address itself, or the
/// host itself when it has none.
pub fn base_domain(host: &str) -> String {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host.to_string();
    }
    psl::domain_str(host).unwrap_or(host).to_string()
}

/// Whether a host is a private network name rather than one on the public
/// internet: an IP address, a single label (`nas`), or under a suffix the
/// Public Suffix List does not know (`nuc.lan`, `nas.local`, `x.home.arpa`).
fn private_host(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
        || !host.contains('.')
        || host.ends_with(".home.arpa")
        || psl::suffix(host.as_bytes()).is_none_or(|s| !s.is_known())
}

/// Whether a URI names a port (`https://nas.lan:8443/`).
fn has_port(uri: &str) -> bool {
    let rest = uri.split_once("://").map_or(uri, |(_, r)| r);
    let rest = rest.split(['/', '?', '#']).next().unwrap_or("");
    let rest = rest.rsplit_once('@').map_or(rest, |(_, r)| r);
    rest.split_once(':')
        .is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The match detection to give a new login's URI, `None` for Bitwarden's
/// default (base domain). Base domain suits a service that signs in across
/// its subdomains (`accounts.google.com`, `mail.google.com`), but where
/// separate services live on one domain's subdomains (a homelab on
/// `*.example.com`) it offers every one of their logins on each of them.
/// So the URI gets Host when:
///
/// 1. it names a port: services on one host told apart by port;
/// 2. its host is a private network name (see [`private_host`]); or
/// 3. another login in `others` (the vault's logins) has a URI on a
///    different host with the same base domain (`www.` ignored).
///
/// Otherwise it keeps the default.
pub fn match_for(uri: &str, others: &[Value]) -> Option<u64> {
    let host = host_of(uri)?;
    if has_port(uri) || private_host(&host) {
        return Some(MATCH_HOST);
    }
    let base = base_domain(&host);
    let sibling = others
        .iter()
        .filter(|i| i["login"].is_object())
        .flat_map(|i| i["login"]["uris"].as_array().into_iter().flatten())
        .filter_map(|u| u["uri"].as_str().and_then(host_of))
        .any(|h| bare(&h) != bare(&host) && base_domain(&h) == base);
    sibling.then_some(MATCH_HOST)
}

/// Hosts a login may be matched on: its URIs' hosts, except URIs set to
/// never match or to a regular expression.
fn matching_hosts(item: &Value) -> impl Iterator<Item = String> + '_ {
    item["login"]["uris"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|u| {
            u["match"]
                .as_u64()
                .is_none_or(|m| !NOT_A_HOST_MATCH.contains(&m))
        })
        .filter_map(|u| u["uri"].as_str().and_then(host_of))
}

/// Whether an item's password history holds this password.
fn history_has(item: &Value, old: &str) -> bool {
    item["passwordHistory"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|h| h["password"].as_str() == Some(old))
}

/// Which of a search's results to release.
#[derive(Debug, PartialEq, Eq)]
pub enum Pick {
    None,
    One(usize),
    Several(usize),
}

fn pick_where(items: &[Value], f: impl Fn(&Value) -> bool) -> Pick {
    let mut hits = items
        .iter()
        .enumerate()
        .filter(|(_, i)| f(i))
        .map(|(n, _)| n);
    match (hits.next(), hits.count()) {
        (None, _) => Pick::None,
        (Some(n), 0) => Pick::One(n),
        (Some(_), more) => Pick::Several(more + 1),
    }
}

/// `www.example.com` -> `example.com`.
fn bare(host: &str) -> &str {
    host.strip_prefix("www.").unwrap_or(host)
}

/// The host a lookup names, when it names one: a URL's host (scheme,
/// user, port, path, query and fragment dropped) or a bare
/// dotted name of letters, digits and `-` (`github.com`). Item ids and
/// names with spaces or other characters are not hosts.
pub fn host_query(search: &str) -> Option<String> {
    let s = search.trim();
    let host = host_of(s)?;
    let labels_ok = host
        .split('.')
        .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    (host.contains('.') && labels_ok).then_some(host)
}

/// Choose a login for a host, deterministically, among bw's search results:
///
/// 1. Logins with a URI on exactly that host, or named exactly that host
///    (`www.` is ignored on both sides).
/// 2. Only if there are none: logins with a URI on a subdomain of it
///    (`github.com` finds `gist.github.com`) that matches by base domain,
///    as Bitwarden would offer it there; a URI set to Host, Exact or
///    Starts with is only found on its own host.
///
/// More than one login in the first tier that has any is ambiguous. Partial
/// matches of names, URIs or usernames never count, and URIs set to never
/// match or to a regular expression are skipped.
pub fn pick_by_host(items: &[Value], host: &str) -> Pick {
    let dot_q = format!(".{}", bare(host));
    let exact = pick_where(items, |i| on_host(i, host));
    if exact != Pick::None {
        return exact;
    }
    pick_where(items, |i| {
        i["login"].is_object() && base_domain_hosts(i).any(|h| h.ends_with(&dot_q))
    })
}

/// Hosts of a login's URIs that match by base domain (Bitwarden's default),
/// the only ones that also match on other hosts of their domain.
fn base_domain_hosts(item: &Value) -> impl Iterator<Item = String> + '_ {
    item["login"]["uris"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|u| u["match"].as_u64().is_none_or(|m| m == MATCH_BASE_DOMAIN))
        .filter_map(|u| u["uri"].as_str().and_then(host_of))
}

/// Whether a login is in the first tier for a host: a URI on exactly that
/// host, or a name that is exactly that host (`www.` ignored on both sides;
/// URIs set to never match or to a regular expression do not count).
pub fn on_host(item: &Value, host: &str) -> bool {
    let q = bare(host);
    item["login"].is_object()
        && (matching_hosts(item).any(|h| bare(&h) == q)
            || item["name"]
                .as_str()
                .is_some_and(|n| bare(&n.trim().to_ascii_lowercase()) == q))
}

/// Choose among several search results the one named exactly `name` (any
/// case); otherwise every result counts toward the ambiguity.
pub fn pick_by_name(items: &[Value], name: &str) -> Pick {
    let name = name.trim();
    match pick_where(items, |i| {
        i["name"]
            .as_str()
            .is_some_and(|n| n.trim().eq_ignore_ascii_case(name))
    }) {
        Pick::None => match items.len() {
            0 => Pick::None,
            1 => Pick::One(0),
            n => Pick::Several(n),
        },
        p => p,
    }
}

/// Overwrite every string in a JSON value before it is dropped: bw replies
/// and request templates carry passwords and seeds.
pub fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(o) => o.values_mut().for_each(wipe),
        _ => {}
    }
}

/// Percent-encode a path segment or query value.
fn pct(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn resolve_bw() -> Option<String> {
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let p = dir.join("bw");
            if p.is_file() {
                return Some(p.to_string_lossy().into_owned());
            }
        }
    }
    BW_FALLBACK_PATHS
        .iter()
        .find(|p| std::path::Path::new(p).is_file())
        .map(|p| p.to_string())
}

/// Host of a URI: `https://user@example.com:8443/x` -> `example.com`.
pub fn host_of(uri: &str) -> Option<String> {
    let rest = uri.split_once("://").map_or(uri, |(_, r)| r);
    let rest = rest.split_once('@').map_or(rest, |(_, r)| r);
    let host = rest.split(['/', ':', '?', '#']).next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(
            host_of("https://GitHub.com/login").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            host_of("https://u:p@example.com:8443/x").as_deref(),
            Some("example.com")
        );
        assert_eq!(host_of("example.com").as_deref(), Some("example.com"));
        assert_eq!(host_of("https://"), None);
    }

    #[test]
    fn host_queries() {
        assert_eq!(host_query("GitHub.com").as_deref(), Some("github.com"));
        assert_eq!(
            host_query("https://github.com/login").as_deref(),
            Some("github.com")
        );
        assert_eq!(host_query("10.0.0.5").as_deref(), Some("10.0.0.5"));
        assert_eq!(
            host_query("GitHub.com/login?next=/x").as_deref(),
            Some("github.com")
        );
        assert_eq!(host_query("github.com:443").as_deref(), Some("github.com"));
        assert_eq!(host_query("GitHub"), None);
        assert_eq!(host_query("My Bank.com"), None);
        assert_eq!(host_query("a..b"), None);
        assert_eq!(host_query("github.com."), None);
        assert_eq!(host_query("2b5c1f4e-0a2d-4b7e-9f3a-1c2d3e4f5a6b"), None);
    }

    fn login(name: &str, uris: &[(&str, Option<u64>)]) -> Value {
        let uris: Vec<Value> = uris
            .iter()
            .map(|(u, m)| serde_json::json!({ "uri": u, "match": m }))
            .collect();
        serde_json::json!({ "type": 1, "name": name, "login": { "uris": uris } })
    }

    #[test]
    fn history_detection() {
        let with = serde_json::json!({
            "passwordHistory": [{ "password": "old1" }, { "password": "old2" }]
        });
        assert!(history_has(&with, "old2"));
        assert!(!history_has(&with, "other"));
        assert!(!history_has(
            &serde_json::json!({ "passwordHistory": null }),
            "old1"
        ));
        assert!(!history_has(&serde_json::json!({}), "old1"));
    }

    #[test]
    fn duplicate_guard_matches_like_reads() {
        let host = "speedtest.example.com";
        let on = |item: Value| on_host(&item, host);
        assert!(on(login(
            "X",
            &[("https://www.speedtest.example.com", None)]
        )));
        assert!(on(login(host, &[])));
        assert!(!on(login(
            "X",
            &[("https://speedtest.example.com", Some(5))]
        )));
        assert!(!on(login("X", &[("speedtest\\.example\\.com", Some(4))])));
        assert!(!on(login(
            "X",
            &[("https://login.speedtest.example.com", None)]
        )));
        assert!(!on(login("X", &[("https://example.com", None)])));
        assert!(!on(serde_json::json!({ "type": 2, "name": host })));
    }

    #[test]
    fn host_picks() {
        let gh = login("GitHub", &[("https://github.com/login", None)]);
        let gist = login("Gist", &[("https://gist.github.com", None)]);
        let named = login("github.com", &[]);
        let www = login("Amazon", &[("https://www.amazon.com/ap/signin", Some(0))]);
        let lookalike = login("Evil", &[("https://github.com.evil.io", None)]);
        let never = login("Old", &[("https://github.com", Some(5))]);
        let regex = login("Re", &[("^https://github\\.com/.*", Some(4))]);
        let note = serde_json::json!({ "type": 2, "name": "github.com" });

        let items = [
            lookalike.clone(),
            gist.clone(),
            gh.clone(),
            never,
            regex,
            note,
        ];
        // An exact host wins over a subdomain; look-alikes and skipped URIs never count.
        assert_eq!(pick_by_host(&items, "github.com"), Pick::One(2));
        assert_eq!(pick_by_host(&items, "www.github.com"), Pick::One(2));
        assert_eq!(pick_by_host(&items, "gist.github.com"), Pick::One(1));
        assert_eq!(pick_by_host(&items, "hub.com"), Pick::None);
        assert_eq!(pick_by_host(&items, "api.github.com"), Pick::None);
        // Several exact matches, or several subdomains, are ambiguous.
        assert_eq!(
            pick_by_host(&[gh.clone(), named.clone()], "github.com"),
            Pick::Several(2)
        );
        assert_eq!(pick_by_host(&[named], "github.com"), Pick::One(0));
        let api = login("API", &[("https://api.github.com", None)]);
        assert_eq!(
            pick_by_host(&[gist.clone(), api], "github.com"),
            Pick::Several(2)
        );
        assert_eq!(pick_by_host(&[gist], "github.com"), Pick::One(0));
        assert_eq!(pick_by_host(&[www], "amazon.com"), Pick::One(0));
        // A subdomain URI set to Host is found on its own host only.
        let qb = login(
            "qBittorrent",
            &[("https://qbittorrent.example.com", Some(1))],
        );
        assert_eq!(
            pick_by_host(std::slice::from_ref(&qb), "example.com"),
            Pick::None
        );
        assert_eq!(pick_by_host(&[qb], "qbittorrent.example.com"), Pick::One(0));
    }

    #[test]
    fn base_domains() {
        assert_eq!(base_domain("qbittorrent.example.com"), "example.com");
        assert_eq!(base_domain("example.com"), "example.com");
        assert_eq!(base_domain("a.b.co.uk"), "b.co.uk");
        assert_eq!(base_domain("me.github.io"), "me.github.io");
        assert_eq!(base_domain("192.168.1.5"), "192.168.1.5");
        assert_eq!(base_domain("sonarr.nuc.lan"), "nuc.lan");
    }

    #[test]
    fn ports() {
        assert!(has_port("https://nas.lan:8443/x"));
        assert!(has_port("u:p@example.com:80"));
        assert!(!has_port("https://u:p@example.com/x:1"));
        assert!(!has_port("https://example.com"));
        assert!(!has_port("example.com"));
    }

    #[test]
    fn new_login_match_detection() {
        let none: [Value; 0] = [];
        // A lone public host keeps Bitwarden's default (base domain).
        assert_eq!(match_for("https://github.com/login", &none), None);
        assert_eq!(match_for("https://accounts.google.com", &none), None);
        // A port, or a private network name, gets Host.
        assert_eq!(match_for("https://example.com:8443", &none), Some(1));
        assert_eq!(match_for("http://192.168.1.5", &none), Some(1));
        assert_eq!(match_for("http://nas", &none), Some(1));
        assert_eq!(match_for("https://sonarr.nuc.lan", &none), Some(1));
        assert_eq!(match_for("https://x.home.arpa", &none), Some(1));
        assert_eq!(match_for("no host://", &none), None);
        // Other services on the same base domain: Host, for the apex too.
        let siblings = [
            login("BookBridge", &[("https://bookbridge.example.com", None)]),
            serde_json::json!({ "type": 2, "name": "note" }),
        ];
        assert_eq!(
            match_for("https://qbittorrent.example.com", &siblings),
            Some(1)
        );
        assert_eq!(match_for("https://example.com", &siblings), Some(1));
        // The same host (www. ignored), or another domain, is no sibling.
        let same = [
            login("Old", &[("https://www.example.com/login", None)]),
            login("Look-alike", &[("https://example.com.evil.io", None)]),
            login("UK", &[("https://shop.example.co.uk", None)]),
        ];
        assert_eq!(match_for("https://example.com", &same), None);
    }

    #[test]
    fn name_picks() {
        let items = [login("GitHub Enterprise", &[]), login("github", &[])];
        assert_eq!(pick_by_name(&items, "GitHub"), Pick::One(1));
        assert_eq!(pick_by_name(&items, "Git"), Pick::Several(2));
        assert_eq!(pick_by_name(&[], "Git"), Pick::None);
    }

    #[test]
    fn percent_encoding() {
        assert_eq!(pct("github.com"), "github.com");
        assert_eq!(pct("a b/c?d"), "a%20b%2Fc%3Fd");
    }

    #[test]
    fn field_descriptions() {
        assert_eq!(
            Fields {
                password: true,
                totp: true,
                custom: None
            }
            .describe(),
            "password + 2FA code"
        );
        assert_eq!(
            Fields {
                password: true,
                totp: false,
                custom: None
            }
            .describe(),
            "password"
        );
        assert_eq!(
            Fields {
                password: false,
                totp: false,
                custom: Some("API Key".into())
            }
            .describe(),
            "field \u{201c}API Key\u{201d}"
        );
    }

    fn bwf(name: &str, value: Option<&str>, kind: u8) -> BwField {
        BwField {
            name: Some(name.into()),
            value: value.map(String::from),
            kind: Some(kind),
        }
    }

    fn with_fields(fields: Value) -> Value {
        serde_json::json!({ "name": "OpenAI", "fields": fields })
    }

    fn f(name: &str, value: Option<&str>, kind: u8) -> Value {
        serde_json::json!({ "name": name, "value": value, "type": kind, "linkedId": null })
    }

    /// Every value that was on the item is still on it afterwards.
    fn keeps_every_value(before: &Value, after: &Value) {
        for old in before["fields"].as_array().into_iter().flatten() {
            let Some(v) = old["value"].as_str().filter(|v| !v.is_empty()) else {
                continue;
            };
            assert!(
                after["fields"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|n| n["value"].as_str() == Some(v)),
                "lost {v}"
            );
        }
    }

    #[test]
    fn put_field_cases() {
        let date = "2026-11-17";
        // A new hidden field, even when the item has no fields list.
        let mut item = serde_json::json!({ "name": "OpenAI", "fields": null });
        assert_eq!(
            put_field(&mut item, "API_KEY", "new", date),
            FieldWrite::Added
        );
        assert_eq!(
            item["fields"],
            serde_json::json!([f("API_KEY", Some("new"), 1)])
        );

        // An empty one is filled in place.
        let mut item = with_fields(serde_json::json!([f("API Key", Some(""), 0)]));
        assert_eq!(
            put_field(&mut item, "api_key", "new", date),
            FieldWrite::Added
        );
        assert_eq!(
            item["fields"],
            serde_json::json!([f("API Key", Some("new"), 0)])
        );

        // The same value is not written.
        let mut item = with_fields(serde_json::json!([f("API Key", Some("new"), 1)]));
        let before = item.clone();
        assert_eq!(
            put_field(&mut item, "API_KEY", "new", date),
            FieldWrite::Unchanged
        );
        assert_eq!(item, before);

        // A different value: the old one is kept under a dated name.
        let mut item = with_fields(serde_json::json!([
            f("Other", Some("o"), 1),
            f("API Key", Some("old"), 0)
        ]));
        let before = item.clone();
        assert_eq!(
            put_field(&mut item, "API_KEY", "new", date),
            FieldWrite::Replaced {
                archived: "API Key (replaced 2026-11-17)".into()
            }
        );
        assert_eq!(
            item["fields"],
            serde_json::json!([
                f("Other", Some("o"), 1),
                f("API Key (replaced 2026-11-17)", Some("old"), 0),
                f("API Key", Some("new"), 1)
            ])
        );
        keeps_every_value(&before, &item);

        // The archive name is never reused.
        let mut item = with_fields(serde_json::json!([
            f("API Key", Some("old"), 1),
            f("API Key (replaced 2026-11-17)", Some("older"), 1),
            f("API Key (replaced 2026-11-17) #2", Some("oldest"), 1)
        ]));
        let before = item.clone();
        assert_eq!(
            put_field(&mut item, "API_KEY", "new", date),
            FieldWrite::Replaced {
                archived: "API Key (replaced 2026-11-17) #3".into()
            }
        );
        keeps_every_value(&before, &item);
        assert_eq!(item["fields"].as_array().map(Vec::len), Some(4));

        // Refusals write nothing.
        let mut item = with_fields(serde_json::json!([
            f("k", Some("a"), 1),
            f("K", Some("b"), 1)
        ]));
        let before = item.clone();
        assert_eq!(
            put_field(&mut item, "K", "new", date),
            FieldWrite::Ambiguous(2)
        );
        assert_eq!(item, before);
        let mut item = with_fields(serde_json::json!([f("K", None, 3)]));
        let before = item.clone();
        assert_eq!(put_field(&mut item, "K", "new", date), FieldWrite::Linked);
        assert_eq!(item, before);
    }

    #[test]
    fn field_states() {
        let st = |fields: Value, v: &str| field_state(&with_fields(fields), "API_KEY", v);
        assert_eq!(st(serde_json::json!([]), "v"), FieldState::Absent);
        assert_eq!(
            st(serde_json::json!([f("API Key", Some(""), 1)]), "v"),
            FieldState::Empty
        );
        assert_eq!(
            st(serde_json::json!([f("API Key", Some("v"), 1)]), "v"),
            FieldState::Same
        );
        assert_eq!(
            st(serde_json::json!([f("API Key", Some("x"), 1)]), "v"),
            FieldState::Present {
                vault_name: "API Key".into()
            }
        );
        assert_eq!(
            st(
                serde_json::json!([f("API_KEY", Some("a"), 1), f("api_key", Some("b"), 1)]),
                "v"
            ),
            FieldState::Ambiguous(2)
        );
        assert_eq!(
            st(serde_json::json!([f("API_KEY", None, 3)]), "v"),
            FieldState::Linked
        );
        assert_eq!(
            field_state(&serde_json::json!({ "fields": null }), "K", "v"),
            FieldState::Absent
        );
    }

    #[test]
    fn utc_dates() {
        assert_eq!(utc_date(0), "1970-01-01");
        assert_eq!(utc_date(951_782_400), "2000-02-29");
        assert_eq!(utc_date(1_704_067_200), "2024-01-01");
        assert_eq!(utc_date(1_794_891_543), "2026-11-17");
    }

    #[test]
    fn field_picks() {
        let fields = [
            bwf("API Key", Some("sk"), 1),
            bwf("Link", None, 3),
            bwf("Empty", Some(""), 1),
            bwf("Flag", Some("true"), 2),
            bwf("Dup", Some("a"), 0),
            bwf("dup", Some("b"), 1),
            bwf("Linked", Some("x"), 3),
        ];
        assert!(matches!(pick_field(&fields, "api_key"), Ok(0)));
        assert!(matches!(
            pick_field(&fields, "Link"),
            Err(Lookup::FieldNotFound)
        ));
        assert!(matches!(
            pick_field(&fields, "Linked"),
            Err(Lookup::FieldNotFound)
        ));
        assert!(matches!(
            pick_field(&fields, "empty"),
            Err(Lookup::FieldNotFound)
        ));
        assert!(matches!(pick_field(&fields, "flag"), Ok(3)));
        assert!(matches!(
            pick_field(&fields, "dup"),
            Err(Lookup::FieldAmbiguous(2))
        ));
        assert!(matches!(
            pick_field(&fields, "nope"),
            Err(Lookup::FieldNotFound)
        ));
    }

    #[tokio::test]
    async fn locked_vault_never_starts_bw() {
        let mut v = Vault {
            bw: Some("/nonexistent/bw".to_string()),
            serve: None,
            unlocked: false,
        };
        assert!(matches!(
            v.lookup(&CredentialQuery::Domain("github.com".into()))
                .await,
            Lookup::Locked
        ));
        assert!(v.serve.is_none());
    }

    /// A fake `bw serve` that speaks HTTP on fd 3, to test the private channel
    /// end to end without a vault: it must answer on the inherited socket and
    /// never see a secret in its environment or arguments.
    #[tokio::test]
    async fn private_channel_round_trip() {
        let dir = std::env::temp_dir().join(format!("aac-touchid-fakebw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let fake = dir.join("bw");
        std::fs::write(
            &fake,
            concat!("#!/usr/bin/env python3\n", r#"import os, socket, json, sys, urllib.parse
s = socket.socket(fileno=3)
folders = []
syncs = 0
later = {"i9": {"id": "i9", "type": 1, "folderId": None, "name": "ElevenLabs", "notes": None, "login": {"username": "el", "password": "pw", "totp": None, "uris": [{"uri": "elevenlabs.io"}]}}, "n9": {"id": "n9", "type": 2, "folderId": None, "name": "OpenAI", "notes": "SECRET", "login": None, "fields": [{"name": "API_KEY", "value": "sk-2", "type": 1}]}}
items = {"i1": {"id": "i1", "type": 1, "folderId": None, "name": "GitHub", "notes": "RECOVERY", "fields": [{"name": "API Key", "value": "sk-1", "type": 1}, {"name": "Link", "value": None, "type": 3}], "login": {"username": "me", "password": "pw", "totp": "SEED", "uris": [{"uri": "https://github.com/login"}]}}}
leak = any("hunter2" in v for v in os.environ.values()) or any("hunter2" in a for a in sys.argv)
f = s.makefile("rb")
while True:
    line = f.readline()
    if not line:
        break
    method, path, _ = line.decode().split(" ", 2)
    n = 0
    while True:
        h = f.readline().decode().strip()
        if not h:
            break
        if h.lower().startswith("content-length:"):
            n = int(h.split(":")[1])
    body = f.read(n) if n else b""
    route, _, query = path.partition("?")
    q = dict(p.split("=", 1) for p in query.split("&") if "=" in p)
    def hit(i, term):
        term = urllib.parse.unquote(term).lower()
        return term in i["name"].lower() or any(term in u["uri"] for u in ((i.get("login") or {}).get("uris") or []))
    if route == "/sync":
        # The first sync (at unlock) predates the item made elsewhere.
        syncs += 1
        if syncs > 1:
            items.update(later)
        out = {"success": True}
    elif route == "/unlock":
        ok = json.loads(body)["password"] == "hunter2" and not leak
        out = {"success": True, "data": {"raw": "SESSIONKEY"}} if ok else {"success": False, "message": "Invalid master password."}
    elif route == "/generate":
        if q.get("special") != "true" and "special" in q:
            out = {"success": False, "message": "special must be left out, not false"}
        else:
            if "passphrase" in q:
                ok = q == {"passphrase": "true", "words": q["words"], "separator": "-", "capitalize": "true", "includeNumber": "true"}
                pw = "-".join(["Word"] * int(q["words"])) if ok else "bad"
            else:
                pw = "A" * int(q["length"]) + ("!" if "special" in q else "")
            out = {"success": True, "data": {"object": "string", "data": pw}}
    elif route == "/list/object/folders":
        out = {"success": True, "data": {"object": "list", "data": folders}}
    elif route == "/object/folder" and method == "POST":
        folders.append({"object": "folder", "id": "f1", "name": json.loads(body)["name"]})
        out = {"success": True, "data": folders[-1]}
    elif route == "/list/object/items":
        out = {"success": True, "data": {"object": "list", "data": [i for i in items.values() if hit(i, q["search"])]}}
    elif route == "/object/item" and method == "POST":
        item = json.loads(body)
        item["id"] = "n%d" % len([k for k in items if k not in later])
        items[item["id"]] = item
        out = {"success": True, "data": item}
    elif route.startswith("/object/item/") and method == "PUT":
        item = json.loads(body)
        key = route.rsplit("/", 1)[1]
        old = items.get(key)
        if old and old.get("login") and item.get("login") and old["login"]["password"] != item["login"]["password"]:
            item["passwordHistory"] = [{"password": old["login"]["password"]}] + (old.get("passwordHistory") or [])
        items[key] = item
        out = {"success": True, "data": item}
    elif route.startswith("/object/item/"):
        key = urllib.parse.unquote(route.rsplit("/", 1)[1])
        found = items.get(key) or [i for i in items.values() if hit(i, key)]
        if isinstance(found, list):
            found = found[0] if len(found) == 1 else None
        out = {"success": True, "data": found} if found else {"success": False, "message": "Not found."}
    elif route.startswith("/object/totp/"):
        out = {"success": True, "data": {"object": "string", "data": "123456"}}
    else:
        out = {"success": True}
    b = json.dumps(out).encode()
    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(b)).encode() + b"\r\n\r\n" + b)
"#),
        )
        .expect("write fake");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("chmod");

        let mut v = Vault {
            bw: Some(fake.to_string_lossy().into_owned()),
            serve: None,
            unlocked: false,
        };
        assert!(v.unlock("wrong").await.is_err());
        assert!(!v.is_unlocked());
        v.unlock("hunter2").await.expect("unlock");
        assert!(v.is_unlocked());
        match v
            .lookup(&CredentialQuery::Domain("github.com".into()))
            .await
        {
            Lookup::Found(c, name, fields) => {
                assert_eq!(name.as_deref(), Some("GitHub"));
                assert_eq!(c.username.as_deref(), Some("me"));
                assert_eq!(c.totp.as_deref(), Some("123456"));
                assert!(c.notes.is_none(), "notes must not be released");
                assert_eq!(c.domain.as_deref(), Some("github.com"));
                assert_eq!(
                    fields,
                    Fields {
                        password: true,
                        totp: true,
                        custom: None
                    }
                );
            }
            other => panic!("unexpected {other:?}"),
        }

        // An item made after the unlock's sync: the miss syncs and finds it.
        match v
            .lookup(&CredentialQuery::Domain("elevenlabs.io".into()))
            .await
        {
            Lookup::Found(c, name, _) => {
                assert_eq!(name.as_deref(), Some("ElevenLabs"));
                assert_eq!(c.username.as_deref(), Some("el"));
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            v.lookup(&CredentialQuery::Domain("nowhere.example".into()))
                .await,
            Lookup::NotFound
        ));

        // Custom fields: the value comes back as the password, nothing else secret.
        match v
            .lookup_field(&CredentialQuery::Domain("github.com".into()), "api_key")
            .await
        {
            Lookup::Found(c, _, fields) => {
                assert_eq!(c.password.as_deref().map(String::as_str), Some("sk-1"));
                assert_eq!(c.username.as_deref(), Some("me"));
                assert!(c.totp.is_none() && c.notes.is_none());
                assert_eq!(fields.custom.as_deref(), Some("API Key"));
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            v.lookup_field(&CredentialQuery::Domain("github.com".into()), "Link")
                .await,
            Lookup::FieldNotFound
        ));
        match v
            .lookup_field(&CredentialQuery::Id("n9".into()), "API_KEY")
            .await
        {
            Lookup::Found(c, name, _) => {
                assert_eq!(name.as_deref(), Some("OpenAI"));
                assert_eq!(c.password.as_deref().map(String::as_str), Some("sk-2"));
                assert!(c.username.is_none());
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            v.lookup(&CredentialQuery::Id("n9".into())).await,
            Lookup::NotFound
        ));

        assert_eq!(v.sync().await, Ok(()));
        // Writes: generator, agent folder, new login, 2FA seed.
        let pw = v
            .generate(Generator::Password {
                length: 20,
                symbols: false,
            })
            .await
            .expect("generate");
        assert_eq!(pw.as_str(), "A".repeat(20));
        let with_symbols = Generator::Password {
            length: 16,
            symbols: true,
        };
        assert!(
            v.generate(with_symbols)
                .await
                .expect("generate")
                .ends_with('!')
        );
        assert_eq!(
            v.generate(Generator::Passphrase { words: 3 })
                .await
                .expect("passphrase")
                .as_str(),
            "Word-Word-Word"
        );
        assert_eq!(v.agent_folder(false).await, Ok(None));
        assert_eq!(v.agent_folder(true).await, Ok(Some("f1".to_string())));
        assert_eq!(v.agent_folder(false).await, Ok(Some("f1".to_string())));
        assert_eq!(v.exists("Acme", Some("acme.io")).await, Ok(None));
        assert_eq!(v.exists("github", None).await, Ok(Some(Conflict::Name)));
        assert_eq!(
            v.exists("Other", Some("github.com")).await,
            Ok(Some(Conflict::Host("github.com".to_string())))
        );
        let id = v
            .create_login(&NewLogin {
                name: "Acme",
                username: Some("bot@x.com"),
                password: Some(&pw),
                field: None,
                uri: Some("https://acme.io"),
                folder_id: "f1",
                notes: "Created by aac-touchid",
            })
            .await
            .expect("create");
        assert_eq!(id, "n1");
        assert_eq!(v.exists("acme", None).await, Ok(Some(Conflict::Name)));
        let Resolved::Item(item) = v.resolve(&id).await else {
            panic!("new item not found")
        };
        assert_eq!(item["login"]["password"], "A".repeat(20));
        assert_eq!(item["folderId"], "f1");
        assert_eq!(v.in_agent_folder(&item).await, Ok(true));
        let Resolved::Item(github) = v.resolve("i1").await else {
            panic!("github not found")
        };
        assert_eq!(v.in_agent_folder(&github).await, Ok(false));
        assert_eq!(
            v.set_totp(&id, "JBSWY3DPEHPK3PXP").await,
            Ok(TotpWrite::Stored)
        );
        let Resolved::Item(item) = v.resolve(&id).await else {
            panic!("item gone")
        };
        assert_eq!(item["login"]["totp"], "JBSWY3DPEHPK3PXP");
        assert_eq!(
            item["login"]["password"],
            "A".repeat(20),
            "PUT keeps the item"
        );
        assert_eq!(
            v.set_totp(&id, "KRSXG5CTMVRXEZLU").await,
            Ok(TotpWrite::AlreadySet)
        );
        assert_eq!(
            v.set_totp("i1", "KRSXG5CTMVRXEZLU").await,
            Ok(TotpWrite::AlreadySet)
        );
        assert_eq!(v.totp_code(&id).await.as_deref(), Some("123456"));
        assert!(matches!(v.resolve("nothing").await, Resolved::NotFound));
        // Hosts match on URI hosts only, never on part of one.
        assert!(matches!(
            v.resolve("https://github.com/settings").await,
            Resolved::Item(_)
        ));
        assert!(matches!(v.resolve("hub.com").await, Resolved::NotFound));
        // Rotation keeps the old password in the item's history.
        assert_eq!(
            v.set_password("i1", "newpw", Some("bot@x.com")).await,
            Ok(PasswordWrite::Replaced { history_kept: true })
        );
        let Resolved::Item(github) = v.resolve("i1").await else {
            panic!("github gone")
        };
        assert_eq!(github["login"]["password"], "newpw");
        assert_eq!(github["passwordHistory"][0]["password"], "pw");
        assert_eq!(github["login"]["username"], "bot@x.com");
        assert_eq!(github["login"]["totp"], "SEED", "PUT keeps the item");

        // Saving a field never drops the value it replaces.
        assert_eq!(
            v.set_field("i1", "API_KEY", "sk-3", "2026-11-17").await,
            Ok(FieldWrite::Replaced {
                archived: "API Key (replaced 2026-11-17)".into()
            })
        );
        let Resolved::Item(github) = v.resolve("i1").await else {
            panic!("github gone")
        };
        assert_eq!(field_named(&github, "API Key"), Some("sk-3"));
        assert_eq!(
            field_named(&github, "API Key (replaced 2026-11-17)"),
            Some("sk-1")
        );
        assert_eq!(github["login"]["password"], "newpw", "PUT keeps the item");
        assert_eq!(
            v.set_field("i1", "API_KEY", "sk-3", "2026-11-17").await,
            Ok(FieldWrite::Unchanged)
        );
        assert_eq!(
            v.set_field("i1", "Link", "x", "2026-11-17").await,
            Ok(FieldWrite::Linked)
        );
        assert_eq!(
            v.set_field("n9", "OTHER", "v", "2026-11-17").await,
            Ok(FieldWrite::Added)
        );
        let id = v
            .create_login(&NewLogin {
                name: "Acme API",
                username: None,
                password: None,
                field: Some(("API_KEY", "sk-4")),
                uri: Some("https://acme-api.io"),
                folder_id: "f1",
                notes: "x",
            })
            .await
            .expect("create");
        assert_eq!(id, "n2");
        let Resolved::Item(acme) = v.resolve(&id).await else {
            panic!("acme api not found")
        };
        assert_eq!(field_named(&acme, "API_KEY"), Some("sk-4"));
        assert!(acme["login"]["password"].is_null());

        v.lock().await;
        assert!(!v.is_unlocked());
        assert!(v.serve.is_none());
    }

    #[test]
    fn wipe_clears_every_string() {
        let mut v = serde_json::json!({"a": "pw", "b": [{"c": "seed"}], "d": 1});
        wipe(&mut v);
        assert_eq!(v, serde_json::json!({"a": "", "b": [{"c": ""}], "d": 1}));
    }
}
