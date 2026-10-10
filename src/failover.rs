//! Planned primary→replica NFS failover and opt-in failback.
//!
//! Implements §3 of `docs/failover-and-release.md`. [`plan_switch`] is pure:
//! from the autofs map, the live mount table, and the pinned consumers it
//! returns ordered steps, and it refuses any switch that would leave a mount of
//! the old server unaccounted for. [`execute`] runs a plan against a [`Host`]
//! and rolls back on any failure.
//!
//! Failover is operator- (or orca-) initiated; the plugin never fires it on
//! its own. Both directions require timestamped evidence the tools produce
//! themselves: `nfs.replica-evidence` on the target server for every export
//! moved, and for failback a run of `nfs.server-health` samples covering the
//! sustained-health window.
#![allow(clippy::disallowed_types)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use plugin_toolkit::prelude::*;
use plugin_toolkit::process::Command;
use plugin_toolkit::storage::Health;

use crate::Mount;

/// The managed autofs direct map.
pub const DEFAULT_MAP: &str = "/etc/auto.orca";

/// Release-on-reboot option set from `docs/failover-and-release.md` §2, used
/// when re-mounting pinned binds on the target.
pub const PINNED_MOUNT_OPTIONS: &str = "soft,softreval,timeo=50,retrans=2,nconnect=4,actimeo=30";

/// Default ceiling on how stale the target's newest entry may be.
pub const DEFAULT_MAX_TARGET_AGE_SECS: u64 = 24 * 60 * 60;

/// Evidence older than this is not trusted.
pub const DEFAULT_MAX_EVIDENCE_AGE_SECS: u64 = 15 * 60;

/// Default time the primary must have probed healthy before failback.
pub const DEFAULT_FAILBACK_WINDOW_SECS: u64 = 10 * 60;

/// Largest gap between health samples that still counts as continuous.
pub const MAX_SAMPLE_GAP_SECS: u64 = 120;

/// Network filesystem types a switch moves. SMB clients report `cifs` (or
/// `smb3`); both are failed over in place, SMB to SMB and NFS to NFS.
const NET_FSTYPES: &[&str] = &["nfs", "nfs4", "cifs", "smb3", "smbfs"];

/// Options for re-mounting a pinned SMB bind on the target: SMB 3.1.1 and the
/// fleet's credentials file.
pub const PINNED_CIFS_OPTIONS: &str = "vers=3.1.1,soft,credentials=/root/.orca-smb.cred";
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Runs a blocking call on its own thread and awaits it without blocking the
/// runtime. A call that never returns leaks its thread (it is stuck in the
/// kernel on a dead mount) and yields `None` at the deadline.
async fn off_thread<T: Send + 'static>(
    deadline: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let slot: Arc<Mutex<Option<T>>> = Arc::new(Mutex::new(None));
    let writer = Arc::clone(&slot);
    std::thread::spawn(move || {
        let v = f();
        if let Ok(mut g) = writer.lock() {
            *g = Some(v);
        }
    });
    let poll = async move {
        loop {
            if let Some(v) = slot.lock().ok().and_then(|mut g| g.take()) {
                return v;
            }
            plugin_toolkit::time::sleep(Duration::from_millis(25)).await;
        }
    };
    plugin_toolkit::time::timeout(deadline, poll).await
}

// ═══════════════════════════════════════════════════════════════════════════
// Health
// ═══════════════════════════════════════════════════════════════════════════

/// Server state as seen through a timed read of one of its mounts.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "snake_case")]
pub enum ServerHealth {
    /// Reads complete within the budget.
    Healthy,
    /// The mount exists but reads hang: the port may still answer, so a
    /// liveness ping would call this server up.
    Wedged,
    /// Reads fail fast.
    Down,
    /// Nothing mounted to probe, or the probe itself was inconclusive.
    Unknown,
}

impl ServerHealth {
    pub fn warrants_failover(self) -> bool {
        matches!(self, ServerHealth::Wedged | ServerHealth::Down)
    }
}

/// Maps a read-probe result to a server state.
pub fn classify(h: Health) -> ServerHealth {
    match h {
        Health::Ok | Health::WriteDenied => ServerHealth::Healthy,
        Health::Stale | Health::Timeout => ServerHealth::Wedged,
        Health::Error => ServerHealth::Down,
        _ => ServerHealth::Unknown,
    }
}

/// Read-only timed probe: no marker write. A probe still pending past its
/// own budget reports `Wedged`.
pub async fn probe_read(mountpoint: &str) -> ServerHealth {
    let mp = mountpoint.to_string();
    off_thread(PROBE_TIMEOUT + Duration::from_secs(2), move || {
        plugin_toolkit::storage::probe_health(&mp, PROBE_TIMEOUT)
    })
    .await
    .map_or(ServerHealth::Wedged, classify)
}

/// One `nfs.server-health` result, stamped so failback can require a
/// continuous run of them.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct HealthSample {
    pub server: String,
    pub mountpoint: String,
    /// Unix seconds.
    pub at: u64,
    pub health: ServerHealth,
}

// ═══════════════════════════════════════════════════════════════════════════
// Server identity
// ═══════════════════════════════════════════════════════════════════════════

/// Addresses each host name resolves to, so `--from 10.0.0.10` matches a map
/// written with `willow` and vice versa.
#[derive(Debug, Clone, Default)]
pub struct Resolved(HashMap<String, BTreeSet<String>>);

impl Resolved {
    pub fn insert(&mut self, host: &str, addrs: impl IntoIterator<Item = String>) {
        let mut set: BTreeSet<String> = addrs.into_iter().collect();
        set.insert(host.to_ascii_lowercase());
        self.0.insert(host.to_ascii_lowercase(), set);
    }

    fn of(&self, host: &str) -> BTreeSet<String> {
        let h = host.to_ascii_lowercase();
        self.0
            .get(&h)
            .cloned()
            .unwrap_or_else(|| BTreeSet::from([h]))
    }

    /// Same server: equal names, or any shared address.
    pub fn same(&self, a: &str, b: &str) -> bool {
        a.eq_ignore_ascii_case(b) || !self.of(a).is_disjoint(&self.of(b))
    }

    /// Resolves every host with the system resolver, off the runtime thread.
    pub async fn resolve_all(hosts: impl IntoIterator<Item = String>) -> Self {
        let mut r = Resolved::default();
        for h in hosts.into_iter().collect::<BTreeSet<_>>() {
            let q = h.clone();
            let addrs = off_thread(RESOLVE_TIMEOUT, move || {
                use std::net::ToSocketAddrs;
                (q.as_str(), 0)
                    .to_socket_addrs()
                    .map(|it| it.map(|sa| sa.ip().to_string()).collect::<Vec<_>>())
                    .unwrap_or_default()
            })
            .await
            .unwrap_or_default();
            r.insert(&h, addrs);
        }
        r
    }
}

/// SMB source body after its prefix: `//host/share` (mount table) or
/// `://host/share` (autofs map).
fn smb_rest(source: &str) -> Option<(&str, &str)> {
    let rest = source
        .strip_prefix("://")
        .or_else(|| source.strip_prefix("//"))?;
    let (host, share) = rest.split_once('/')?;
    (!host.is_empty() && !share.is_empty()).then_some((host, share))
}

/// Server host of a network source: NFS `host:/path` / `[v6]:/path`, or SMB
/// `//host/share` / `://host/share`.
fn source_host(source: &str) -> Option<&str> {
    if let Some((host, _)) = smb_rest(source) {
        return Some(host.trim_start_matches('[').trim_end_matches(']'));
    }
    if let Some(rest) = source.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        return tail.starts_with(":/").then_some(host);
    }
    let (host, path) = source.split_once(':')?;
    path.starts_with('/').then_some(host)
}

fn source_path(source: &str) -> &str {
    source.find(":/").map_or(source, |i| &source[i + 1..])
}

/// The evidence key for a source: the NFS export path, or `smb:<share>`.
fn export_key(source: &str) -> String {
    match smb_rest(source) {
        Some((_, share)) => format!("smb:{}", share.split('/').next().unwrap_or(share)),
        None => source_path(source).trim_end_matches('/').to_string(),
    }
}

/// `source` re-pointed at `host`, keeping its syntax.
fn relocate(source: &str, host: &str) -> String {
    let h = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    match smb_rest(source) {
        Some((_, share)) => {
            let prefix = if source.starts_with("://") {
                "://"
            } else {
                "//"
            };
            format!("{prefix}{h}/{share}")
        }
        None => with_host(source_path(source), host),
    }
}

fn with_host(path: &str, host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{path}")
    } else {
        format!("{host}:{path}")
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Target evidence
// ═══════════════════════════════════════════════════════════════════════════

/// What a server's export holds, measured on that server by
/// `nfs.replica-evidence`.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct TargetEvidence {
    /// Server name or address clients use for this export.
    pub server: String,
    /// Exported path measured.
    pub export: String,
    /// Unix seconds of the measurement.
    pub measured_at: u64,
    /// Top-level entries in the export.
    pub entries: u64,
    /// Age of the newest top-level entry's mtime; `None` when empty.
    pub newest_age_secs: Option<u64>,
}

/// Measures `path` (shallow: top-level entries only).
pub fn measure_target(server: &str, path: &Path, now: SystemTime) -> Result<TargetEvidence> {
    let mut entries = 0u64;
    let mut newest: Option<SystemTime> = None;
    for entry in
        std::fs::read_dir(path).with_context(|| format!("cannot read '{}'", path.display()))?
    {
        let meta = entry?.metadata()?;
        entries += 1;
        if let Ok(m) = meta.modified() {
            newest = Some(newest.map_or(m, |n| n.max(m)));
        }
    }
    Ok(TargetEvidence {
        server: server.to_string(),
        export: path.to_string_lossy().trim_end_matches('/').to_string(),
        measured_at: now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
        entries,
        newest_age_secs: newest.map(|n| now.duration_since(n).unwrap_or(Duration::ZERO).as_secs()),
    })
}

/// Limits applied to evidence.
#[derive(Debug, Clone, Copy)]
pub struct EvidencePolicy {
    pub now: u64,
    pub max_evidence_age_secs: u64,
    pub max_target_age_secs: u64,
}

/// Every export the switch moves needs fresh evidence from `to` showing it
/// holds recent data. Cutting clients over to an empty replica lets a
/// `sendreceive` sync propagate the emptiness back as deletions.
pub fn check_evidence(
    exports: &BTreeSet<String>,
    to: &str,
    evidence: &[TargetEvidence],
    resolved: &Resolved,
    p: EvidencePolicy,
) -> Result<()> {
    for export in exports {
        let e = evidence
            .iter()
            .filter(|e| {
                resolved.same(&e.server, to) && e.export.trim_end_matches('/') == export.as_str()
            })
            .max_by_key(|e| e.measured_at)
            .with_context(|| format!("no evidence from '{to}' for export '{export}'"))?;
        if e.measured_at > p.now + 60 {
            bail!("evidence for '{export}' is dated in the future");
        }
        let age = p.now.saturating_sub(e.measured_at);
        if age > p.max_evidence_age_secs {
            bail!(
                "evidence for '{export}' is {age}s old (limit {}s); re-measure",
                p.max_evidence_age_secs
            );
        }
        if e.entries == 0 {
            bail!("'{to}:{export}' is empty; refusing to switch clients onto it");
        }
        match e.newest_age_secs {
            None => bail!("'{to}:{export}' has no datable entries; refusing to switch"),
            Some(a) if a > p.max_target_age_secs => bail!(
                "'{to}:{export}' newest entry is {a}s old (limit {}s); refusing a stale target",
                p.max_target_age_secs
            ),
            Some(_) => {}
        }
    }
    Ok(())
}

/// Failback gate: explicit opt-in, and samples of `to` that are all healthy,
/// cover the last `window_secs`, have no gap over [`MAX_SAMPLE_GAP_SECS`], and
/// end recently.
pub fn check_failback(
    opt_in: bool,
    to: &str,
    samples: &[HealthSample],
    resolved: &Resolved,
    window_secs: u64,
    now: u64,
) -> Result<()> {
    if !opt_in {
        bail!("failback is opt-in; pass `allowFailback` to return to the primary");
    }
    let start = now.saturating_sub(window_secs);
    let mut s: Vec<&HealthSample> = samples
        .iter()
        .filter(|h| resolved.same(&h.server, to))
        .filter(|h| h.at + MAX_SAMPLE_GAP_SECS >= start && h.at <= now + 60)
        .collect();
    s.sort_by_key(|h| h.at);
    let (first, last) = match (s.first(), s.last()) {
        (Some(f), Some(l)) => (f, l),
        _ => bail!("no health samples for '{to}' in the last {window_secs}s"),
    };
    if let Some(bad) = s.iter().find(|h| h.health != ServerHealth::Healthy) {
        bail!(
            "'{to}' was {:?} at {}; failback needs sustained health",
            bad.health,
            bad.at
        );
    }
    if first.at > start {
        bail!(
            "samples only cover {}s; failback needs {window_secs}s sustained",
            now.saturating_sub(first.at)
        );
    }
    if now.saturating_sub(last.at) > MAX_SAMPLE_GAP_SECS {
        bail!(
            "newest health sample is {}s old",
            now.saturating_sub(last.at)
        );
    }
    if let Some(w) = s
        .windows(2)
        .find(|w| w[1].at - w[0].at > MAX_SAMPLE_GAP_SECS)
    {
        bail!(
            "health samples have a {}s gap; not continuous",
            w[1].at - w[0].at
        );
    }
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════════
// Pinned consumers
// ═══════════════════════════════════════════════════════════════════════════

/// A consumer whose bind is pinned at start (e.g. a Proxmox LXC mount hook):
/// it does not follow an autofs switch, so it is stopped, re-mounted, and
/// started around the switch.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct PinnedConsumer {
    pub name: String,
    pub mountpoint: String,
    /// NFS export path (`/mnt/user/data`), or the SMB share name (`data`).
    pub export: String,
    /// `nfs` (default) or `cifs`.
    #[serde(default = "default_protocol")]
    pub protocol: String,
    /// `["pct","stop",ID]`, `["systemctl","stop",UNIT]` or `["docker","stop",NAME]`.
    pub stop: Vec<String>,
    /// The matching start command for the same target.
    pub start: Vec<String>,
}

fn default_protocol() -> String {
    "nfs".into()
}

impl PinnedConsumer {
    fn is_cifs(&self) -> bool {
        self.protocol == "cifs"
    }

    fn export_key(&self) -> String {
        if self.is_cifs() {
            format!("smb:{}", self.export)
        } else {
            self.export.trim_end_matches('/').to_string()
        }
    }

    fn source_on(&self, host: &str) -> String {
        if self.is_cifs() {
            let h = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.to_string()
            };
            format!("//{h}/{}", self.export)
        } else {
            with_host(&self.export, host)
        }
    }
}

fn safe_target(tool: &str, t: &str) -> bool {
    match tool {
        "pct" => !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()),
        _ => {
            !t.is_empty()
                && !t.starts_with('-')
                && t.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-' | ':'))
        }
    }
}

/// Only `pct`, `systemctl` and `docker` stop/start of one named target are
/// accepted, so a caller cannot smuggle an arbitrary command into a root plan.
pub fn validate_pinned(c: &PinnedConsumer) -> Result<()> {
    let shape = |argv: &[String], verbs: &[&str]| -> Option<(String, String)> {
        match argv {
            [tool, verb, target]
                if ["pct", "systemctl", "docker"].contains(&tool.as_str())
                    && verbs.contains(&verb.as_str())
                    && safe_target(tool, target) =>
            {
                Some((tool.clone(), target.clone()))
            }
            _ => None,
        }
    };
    let stop = shape(&c.stop, &["stop", "shutdown"]).with_context(|| {
        format!(
            "pinned '{}': stop must be pct|systemctl|docker stop <target>",
            c.name
        )
    })?;
    let start = shape(&c.start, &["start"]).with_context(|| {
        format!(
            "pinned '{}': start must be pct|systemctl|docker start <target>",
            c.name
        )
    })?;
    if stop != start {
        bail!("pinned '{}': stop and start name different targets", c.name);
    }
    let abs = |p: &str| {
        p.starts_with('/') && !p.split('/').any(|s| s == "..") && !p.chars().any(char::is_control)
    };
    if !abs(&c.mountpoint) {
        bail!(
            "pinned '{}': mountpoint '{}' must be an absolute path",
            c.name,
            c.mountpoint
        );
    }
    match c.protocol.as_str() {
        "nfs" if !abs(&c.export) => {
            bail!(
                "pinned '{}': export '{}' must be an absolute path",
                c.name,
                c.export
            )
        }
        "cifs"
            if c.export.is_empty()
                || !c.export.chars().all(|ch| {
                    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '$')
                }) =>
        {
            bail!(
                "pinned '{}': share '{}' must be a bare share name",
                c.name,
                c.export
            )
        }
        "nfs" | "cifs" => Ok(()),
        other => bail!(
            "pinned '{}': protocol must be nfs or cifs, got '{other}'",
            c.name
        ),
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Planning
// ═══════════════════════════════════════════════════════════════════════════

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Step {
    /// Copy `path` to `backup`, then atomically replace `path` with `contents`.
    WriteMap {
        path: String,
        backup: String,
        contents: String,
    },
    /// Unmount every stacked layer at `mountpoint`.
    Drain {
        mountpoint: String,
        layers: u32,
    },
    Run {
        argv: Vec<String>,
    },
    /// Each mountpoint answers a read, and every layer there is served by `server`.
    Verify {
        server: String,
        mountpoints: Vec<String>,
    },
}

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct Leftover {
    pub mountpoint: String,
    pub layers: u32,
}

#[derive(
    Debug,
    Clone,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct SwitchPlan {
    pub from: String,
    pub to: String,
    pub map_mountpoints: Vec<String>,
    /// Kernel mounts of `from`, read from `/proc/mounts` (not `findmnt`,
    /// absent on minimal hosts), with stacked layer counts.
    pub leftovers: Vec<Leftover>,
    /// Export paths that move; each needs target evidence.
    pub exports: BTreeSet<String>,
    pub pinned: Vec<PinnedConsumer>,
    pub steps: Vec<Step>,
}

/// Rewrites every direct-map entry whose location is on `from` to `to`.
/// Returns the new text, the moved mountpoints, and their export paths.
pub fn rewrite_map(
    text: &str,
    from: &str,
    to: &str,
    resolved: &Resolved,
) -> (String, Vec<String>, BTreeSet<String>) {
    let mut moved = Vec::new();
    let mut exports = BTreeSet::new();
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        let fields: Vec<&str> = body.split_whitespace().collect();
        let location = fields.last().copied().unwrap_or("");
        let is_entry = !body.trim_start().starts_with('#') && fields.len() >= 2;
        match source_host(location) {
            Some(h) if is_entry && resolved.same(h, from) => {
                let at = body.rfind(location).unwrap_or(body.len());
                out.push_str(&body[..at]);
                out.push_str(&relocate(location, to));
                out.push_str(&line[body.len()..]);
                moved.push(fields[0].to_string());
                exports.insert(export_key(location));
            }
            _ => out.push_str(line),
        }
    }
    (out, moved, exports)
}

/// NFS mountpoints in the live table served by `server`, with layer counts.
pub fn leftovers_of(mounts: &[Mount], server: &str, resolved: &Resolved) -> Vec<Leftover> {
    let mut by_mp: BTreeMap<&str, u32> = BTreeMap::new();
    for m in mounts {
        if NET_FSTYPES.contains(&m.fstype.as_str())
            && source_host(&m.device).is_some_and(|h| resolved.same(h, server))
        {
            *by_mp.entry(&m.mountpoint).or_default() += m.layers.max(1);
        }
    }
    by_mp
        .into_iter()
        .map(|(mp, layers)| Leftover {
            mountpoint: mp.to_string(),
            layers,
        })
        .collect()
}

pub struct SwitchInput<'a> {
    pub from: &'a str,
    pub to: &'a str,
    pub map_path: &'a str,
    pub map_text: &'a str,
    pub mounts: &'a [Mount],
    pub pinned: &'a [PinnedConsumer],
    pub mount_options: &'a str,
    pub cifs_mount_options: &'a str,
    pub resolved: &'a Resolved,
    /// Unix seconds; stamps the map backup name.
    pub now: u64,
}

/// Plans moving every client mount from `from` to `to`.
///
/// Refuses when a mount of `from` is neither in the map nor a pinned
/// consumer: nothing would re-establish it, so the switch would strand it.
pub fn plan_switch(i: &SwitchInput<'_>) -> Result<SwitchPlan> {
    if i.resolved.same(i.from, i.to) {
        bail!(
            "source and target are the same server ('{}' / '{}')",
            i.from,
            i.to
        );
    }
    for c in i.pinned {
        validate_pinned(c)?;
    }
    let (new_map, map_mountpoints, mut exports) = rewrite_map(i.map_text, i.from, i.to, i.resolved);
    let leftovers = leftovers_of(i.mounts, i.from, i.resolved);

    let covered: BTreeSet<&str> = map_mountpoints
        .iter()
        .map(String::as_str)
        .chain(i.pinned.iter().map(|c| c.mountpoint.as_str()))
        .collect();
    let uncovered: Vec<&str> = leftovers
        .iter()
        .map(|l| l.mountpoint.as_str())
        .filter(|mp| !covered.contains(mp))
        .collect();
    if !uncovered.is_empty() {
        bail!(
            "mounts of '{}' not in {} and not pinned: {}; add them as pinned consumers or to the map",
            i.from,
            i.map_path,
            uncovered.join(", ")
        );
    }
    if map_mountpoints.is_empty() && i.pinned.is_empty() {
        bail!(
            "nothing references '{}' in {} and no pinned consumers given; nothing to switch",
            i.from,
            i.map_path
        );
    }
    exports.extend(i.pinned.iter().map(PinnedConsumer::export_key));

    let mut steps: Vec<Step> = i
        .pinned
        .iter()
        .map(|c| Step::Run {
            argv: c.stop.clone(),
        })
        .collect();
    if !map_mountpoints.is_empty() {
        steps.push(Step::WriteMap {
            path: i.map_path.to_string(),
            backup: format!("{}.orca-failover.{}.bak", i.map_path, i.now),
            contents: new_map,
        });
    }
    for l in &leftovers {
        steps.push(Step::Drain {
            mountpoint: l.mountpoint.clone(),
            layers: l.layers,
        });
    }
    if !map_mountpoints.is_empty() {
        steps.push(Step::Run {
            argv: argv(&["systemctl", "restart", "autofs"]),
        });
    }
    for c in i.pinned {
        let (fstype, opts) = if c.is_cifs() {
            ("cifs", i.cifs_mount_options)
        } else {
            ("nfs4", i.mount_options)
        };
        steps.push(Step::Run {
            argv: argv(&[
                "mount",
                "-t",
                fstype,
                "-o",
                opts,
                &c.source_on(i.to),
                &c.mountpoint,
            ]),
        });
    }
    for c in i.pinned {
        steps.push(Step::Run {
            argv: c.start.clone(),
        });
    }
    let verify: BTreeSet<String> = covered
        .iter()
        .map(|s| s.to_string())
        .chain(leftovers.iter().map(|l| l.mountpoint.clone()))
        .collect();
    steps.push(Step::Verify {
        server: i.to.to_string(),
        mountpoints: verify.into_iter().collect(),
    });

    Ok(SwitchPlan {
        from: i.from.to_string(),
        to: i.to.to_string(),
        map_mountpoints,
        leftovers,
        exports,
        pinned: i.pinned.to_vec(),
        steps,
    })
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

pub fn describe(step: &Step) -> String {
    match step {
        Step::WriteMap { path, backup, .. } => {
            format!("back up {path} to {backup}; rewrite {path}")
        }
        Step::Drain { mountpoint, layers } => format!("drain {mountpoint} ({layers} layer(s))"),
        Step::Run { argv } => argv.join(" "),
        Step::Verify {
            server,
            mountpoints,
        } => format!("verify {} served by {server}", mountpoints.join(", ")),
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Execution
// ═══════════════════════════════════════════════════════════════════════════

/// The host operations a switch performs; [`LiveHost`] in production, a fake
/// in tests.
pub(crate) trait Host {
    async fn run(&self, argv: &[String]) -> Result<()>;
    /// Unmounts every layer at `mountpoint`; returns layers removed.
    async fn drain(&self, mountpoint: &str) -> Result<u32>;
    async fn mounts(&self) -> Result<Vec<Mount>>;
    async fn probe(&self, mountpoint: &str) -> ServerHealth;
    fn copy(&self, from: &str, to: &str) -> Result<()>;
    fn write_atomic(&self, path: &str, contents: &str) -> Result<()>;
}

pub(crate) struct LiveHost;

impl Host for LiveHost {
    async fn run(&self, cmd: &[String]) -> Result<()> {
        let (bin, rest) = cmd.split_first().context("empty command in plan")?;
        let out = Command::new(bin)
            .args(rest)
            .output()
            .await
            .with_context(|| format!("failed to spawn '{bin}'"))?;
        if !out.status.success {
            bail!(
                "`{}` failed: {}",
                cmd.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    async fn drain(&self, mountpoint: &str) -> Result<u32> {
        let (_, popped, r) = crate::drain_mountpoint(mountpoint.to_string(), "-l").await;
        r.map(|()| popped)
            .map_err(|e| anyhow!("drain {mountpoint}: {e} after {popped} layer(s)"))
    }

    async fn mounts(&self) -> Result<Vec<Mount>> {
        crate::read_mounts().map_err(|e| anyhow!("{e}"))
    }

    async fn probe(&self, mountpoint: &str) -> ServerHealth {
        probe_read(mountpoint).await
    }

    fn copy(&self, from: &str, to: &str) -> Result<()> {
        std::fs::copy(from, to)
            .map(|_| ())
            .with_context(|| format!("failed to copy '{from}' to '{to}'"))
    }

    fn write_atomic(&self, path: &str, contents: &str) -> Result<()> {
        write_atomic(Path::new(path), contents)
    }
}

/// Writes a sibling temp file, syncs it, and renames it over `path`, so a
/// crash leaves either the old or the new map, never a torn one.
pub fn write_atomic(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension(format!("orca-tmp.{}", std::process::id()));
    let mut f = std::fs::File::create(&tmp)
        .with_context(|| format!("failed to create '{}'", tmp.display()))?;
    f.write_all(contents.as_bytes())?;
    f.sync_all()?;
    if let Ok(meta) = std::fs::metadata(path) {
        std::fs::set_permissions(&tmp, meta.permissions())?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("failed to replace '{}'", path.display()))
}

#[derive(
    Debug,
    Default,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct ExecReport {
    pub completed: Vec<String>,
    pub error: Option<String>,
    /// Rollback actions taken after a failure.
    pub rollback: Vec<String>,
    pub rollback_errors: Vec<String>,
}

async fn verify<H: Host>(
    h: &H,
    server: &str,
    mountpoints: &[String],
    from: &str,
    r: &Resolved,
) -> Result<()> {
    for mp in mountpoints {
        let health = h.probe(mp).await;
        if health != ServerHealth::Healthy {
            bail!("'{mp}' is {health:?} after the switch");
        }
    }
    let live = h.mounts().await?;
    for mp in mountpoints {
        let layers: Vec<&Mount> = live.iter().filter(|m| &m.mountpoint == mp).collect();
        if layers.is_empty() {
            bail!("'{mp}' is not mounted after the switch");
        }
        for m in layers {
            let host = source_host(&m.device).unwrap_or("");
            if !r.same(host, server) {
                bail!(
                    "'{mp}' has a layer from '{}', expected '{server}'",
                    m.device
                );
            }
        }
    }
    if let Some(l) = leftovers_of(&live, from, r).first() {
        bail!("'{}' still mounts '{from}'", l.mountpoint);
    }
    Ok(())
}

/// Runs `plan` in order. On any failure it rolls back: restores the map from
/// its backup and restarts autofs (if the map was written), then starts every
/// pinned consumer so nothing is left stopped.
pub(crate) async fn execute<H: Host>(h: &H, plan: &SwitchPlan, r: &Resolved) -> ExecReport {
    let mut rep = ExecReport::default();
    let mut map_backup: Option<(String, String)> = None;
    for step in &plan.steps {
        let res = match step {
            Step::WriteMap {
                path,
                backup,
                contents,
            } => h.copy(path, backup).and_then(|()| {
                map_backup = Some((path.clone(), backup.clone()));
                h.write_atomic(path, contents)
            }),
            Step::Drain { mountpoint, .. } => h.drain(mountpoint).await.map(|_| ()),
            Step::Run { argv } => h.run(argv).await,
            Step::Verify {
                server,
                mountpoints,
            } => verify(h, server, mountpoints, &plan.from, r).await,
        };
        match res {
            Ok(()) => rep.completed.push(describe(step)),
            Err(e) => {
                rep.error = Some(format!("{}: {e:#}", describe(step)));
                rollback(h, plan, map_backup.as_ref(), &mut rep).await;
                return rep;
            }
        }
    }
    rep
}

async fn rollback<H: Host>(
    h: &H,
    plan: &SwitchPlan,
    map_backup: Option<&(String, String)>,
    rep: &mut ExecReport,
) {
    if let Some((path, backup)) = map_backup {
        let restored = std::fs::read_to_string(backup)
            .with_context(|| format!("failed to read '{backup}'"))
            .and_then(|orig| h.write_atomic(path, &orig));
        match restored {
            Ok(()) => rep.rollback.push(format!("restored {path} from {backup}")),
            Err(e) => rep.rollback_errors.push(format!("{e:#}")),
        }
        let restart = argv(&["systemctl", "restart", "autofs"]);
        match h.run(&restart).await {
            Ok(()) => rep.rollback.push(restart.join(" ")),
            Err(e) => rep.rollback_errors.push(format!("{e:#}")),
        }
    }
    for c in &plan.pinned {
        match h.run(&c.start).await {
            Ok(()) => rep.rollback.push(c.start.join(" ")),
            Err(e) => rep.rollback_errors.push(format!("{e:#}")),
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Tools
// ═══════════════════════════════════════════════════════════════════════════

fn default_map() -> String {
    DEFAULT_MAP.to_string()
}
fn default_max_age() -> u64 {
    DEFAULT_MAX_TARGET_AGE_SECS
}
fn default_evidence_age() -> u64 {
    DEFAULT_MAX_EVIDENCE_AGE_SECS
}
fn default_window() -> u64 {
    DEFAULT_FAILBACK_WINDOW_SECS
}
fn default_options() -> String {
    PINNED_MOUNT_OPTIONS.to_string()
}
fn default_cifs_options() -> String {
    PINNED_CIFS_OPTIONS.to_string()
}

#[derive(
    plugin_toolkit::clap::Args,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct SwitchArgs {
    /// Server clients move away from (name or address).
    #[arg(long)]
    pub from: String,
    /// Server clients move to, written into the map as given.
    #[arg(long)]
    pub to: String,
    /// `nfs.replica-evidence` results from `to`, one per moved export (JSON).
    #[arg(skip)]
    #[serde(default)]
    pub evidence: Vec<TargetEvidence>,
    #[arg(long, default_value_t = DEFAULT_MAX_TARGET_AGE_SECS)]
    #[serde(default = "default_max_age")]
    pub max_target_age_secs: u64,
    #[arg(long, default_value_t = DEFAULT_MAX_EVIDENCE_AGE_SECS)]
    #[serde(default = "default_evidence_age")]
    pub max_evidence_age_secs: u64,
    #[arg(long, default_value = DEFAULT_MAP)]
    #[serde(default = "default_map")]
    pub map_path: String,
    /// Consumers with a pinned bind (JSON `PinnedConsumer` objects).
    #[arg(skip)]
    #[serde(default)]
    pub pinned: Vec<PinnedConsumer>,
    #[arg(long, default_value = PINNED_MOUNT_OPTIONS)]
    #[serde(default = "default_options")]
    pub mount_options: String,
    /// Options for re-mounting pinned SMB binds on the target.
    #[arg(long, default_value = PINNED_CIFS_OPTIONS)]
    #[serde(default = "default_cifs_options")]
    pub cifs_mount_options: String,
    /// Run the plan. Without it the call returns the plan only.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

#[derive(
    plugin_toolkit::clap::Args,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct FailbackArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub switch: SwitchArgs,
    /// Required: failback never happens implicitly.
    #[arg(long)]
    #[serde(default)]
    pub allow_failback: bool,
    /// `nfs.server-health` samples of the primary (`to`) covering the window (JSON).
    #[arg(skip)]
    #[serde(default)]
    pub health_samples: Vec<HealthSample>,
    #[arg(long, default_value_t = DEFAULT_FAILBACK_WINDOW_SECS)]
    #[serde(default = "default_window")]
    pub window_secs: u64,
}

#[derive(
    Debug,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct SwitchOutput {
    pub dry_run: bool,
    pub plan: SwitchPlan,
    #[serde(flatten)]
    pub report: ExecReport,
}

async fn prepare(a: &SwitchArgs, now: u64) -> Result<(SwitchPlan, Resolved)> {
    let map_text = match std::fs::read_to_string(&a.map_path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(anyhow!("cannot read '{}': {e}", a.map_path)),
    };
    let mounts = crate::read_mounts().map_err(|e| anyhow!("{e}"))?;
    let mut hosts: Vec<String> = vec![a.from.clone(), a.to.clone()];
    hosts.extend(
        mounts
            .iter()
            .filter_map(|m| source_host(&m.device).map(str::to_string)),
    );
    hosts.extend(map_text.lines().filter_map(|l| {
        l.split_whitespace()
            .last()
            .and_then(source_host)
            .map(str::to_string)
    }));
    hosts.extend(a.evidence.iter().map(|e| e.server.clone()));
    let resolved = Resolved::resolve_all(hosts).await;
    let plan = plan_switch(&SwitchInput {
        from: &a.from,
        to: &a.to,
        map_path: &a.map_path,
        map_text: &map_text,
        mounts: &mounts,
        pinned: &a.pinned,
        mount_options: &a.mount_options,
        cifs_mount_options: &a.cifs_mount_options,
        resolved: &resolved,
        now,
    })?;
    check_evidence(
        &plan.exports,
        &a.to,
        &a.evidence,
        &resolved,
        EvidencePolicy {
            now,
            max_evidence_age_secs: a.max_evidence_age_secs,
            max_target_age_secs: a.max_target_age_secs,
        },
    )?;
    Ok((plan, resolved))
}

async fn run_switch(plan: SwitchPlan, resolved: &Resolved, execute_it: bool) -> SwitchOutput {
    if !execute_it {
        return SwitchOutput {
            dry_run: true,
            plan,
            report: ExecReport::default(),
        };
    }
    let report = execute(&LiveHost, &plan, resolved).await;
    SwitchOutput {
        dry_run: false,
        plan,
        report,
    }
}

/// [MUTATES STATE] **Switch this host's NFS clients from one server to
/// another** (planned failover). Requires fresh `nfs.replica-evidence` from
/// the target for every moved export, refuses mounts it cannot account for,
/// and rolls back on any failure. Requires admin, for dry runs too.
/// Dry-run unless `execute`.
#[orca_tool(domain = "nfs", verb = "failover", role = "admin")]
async fn nfs_failover(args: SwitchArgs, ctx: &ToolCtx) -> Result<SwitchOutput> {
    crate::authz::require_admin(ctx)?;
    let (plan, resolved) = prepare(&args, unix_now()).await?;
    Ok(run_switch(plan, &resolved, args.execute).await)
}

/// [MUTATES STATE] **Return clients to the primary.** The `nfs.failover`
/// switch, gated on `allowFailback` and continuous healthy samples of the
/// primary across the window. Requires admin, for dry runs too. Dry-run
/// unless `execute`.
#[orca_tool(domain = "nfs", verb = "failback", role = "admin")]
async fn nfs_failback(args: FailbackArgs, ctx: &ToolCtx) -> Result<SwitchOutput> {
    crate::authz::require_admin(ctx)?;
    let now = unix_now();
    let (plan, resolved) = prepare(&args.switch, now).await?;
    check_failback(
        args.allow_failback,
        &args.switch.to,
        &args.health_samples,
        &resolved,
        args.window_secs,
        now,
    )?;
    Ok(run_switch(plan, &resolved, args.switch.execute).await)
}

#[derive(
    plugin_toolkit::clap::Args,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct EvidenceArgs {
    /// Name or address clients use for this server.
    #[arg(long)]
    pub server: String,
    /// Exported path to measure, on this server.
    #[arg(long)]
    pub path: String,
    /// SMB share name served from `path`; the evidence is then keyed `smb:<share>`.
    #[arg(long)]
    #[serde(default)]
    pub share: Option<String>,
}

/// **Measure an export for failover** (read-only). Run on the target server;
/// pass the result to `nfs.failover` / `nfs.failback` as `evidence`.
#[orca_tool(domain = "nfs", verb = "replica-evidence")]
async fn nfs_replica_evidence(args: EvidenceArgs, _ctx: &ToolCtx) -> Result<TargetEvidence> {
    let mut e = off_thread(PROBE_TIMEOUT, move || {
        measure_target(&args.server, Path::new(&args.path), SystemTime::now())
            .map(|e| (e, args.share))
    })
    .await
    .context("measuring the export timed out")??;
    if let Some(share) = e.1 {
        e.0.export = format!("smb:{share}");
    }
    Ok(e.0)
}

#[derive(
    plugin_toolkit::clap::Args,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct ProbeArgs {
    /// Server the mountpoint is served by; recorded in the sample.
    #[arg(long)]
    pub server: String,
    /// A mountpoint served by that server.
    #[arg(long)]
    pub mountpoint: String,
}

#[derive(
    Debug,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct ProbeOutput {
    #[serde(flatten)]
    pub sample: HealthSample,
    pub warrants_failover: bool,
}

/// **Classify an NFS server by a timed read** (read-only, no write probe):
/// `healthy`, `wedged`, `down`, or `unknown`. The stamped sample feeds
/// `nfs.failback`'s sustained-health check.
#[orca_tool(domain = "nfs", verb = "server-health")]
async fn nfs_server_health(args: ProbeArgs, _ctx: &ToolCtx) -> Result<ProbeOutput> {
    let health = probe_read(&args.mountpoint).await;
    Ok(ProbeOutput {
        sample: HealthSample {
            server: args.server,
            mountpoint: args.mountpoint,
            at: unix_now(),
            health,
        },
        warrants_failover: health.warrants_failover(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn mount(device: &str, mp: &str) -> Mount {
        Mount {
            device: device.into(),
            mountpoint: mp.into(),
            fstype: "nfs4".into(),
            health: None,
            layers: 1,
        }
    }

    const MAP: &str = "\
# managed by orca
/mnt/data -fstype=nfs4,soft willow:/mnt/user/data
/mnt/backups\t-fstype=nfs4,soft\t10.0.0.10:/mnt/user/backups
/mnt/other -fstype=nfs4 other:/export
#/mnt/old -fstype=nfs4 willow:/mnt/user/old
";

    fn resolved() -> Resolved {
        let mut r = Resolved::default();
        r.insert("willow", ["10.0.0.10".to_string()]);
        r.insert("10.0.0.10", []);
        r.insert("maple", ["10.0.0.11".to_string()]);
        r.insert("other", ["10.0.0.99".to_string()]);
        r
    }

    fn pinned() -> PinnedConsumer {
        PinnedConsumer {
            name: "jellyfin".into(),
            mountpoint: "/mnt/pinned".into(),
            export: "/mnt/user/media".into(),
            protocol: "nfs".into(),
            stop: argv(&["pct", "stop", "113"]),
            start: argv(&["pct", "start", "113"]),
        }
    }

    fn plan_with(mounts: &[Mount], pins: &[PinnedConsumer]) -> Result<SwitchPlan> {
        let r = resolved();
        plan_switch(&SwitchInput {
            from: "willow",
            to: "maple",
            map_path: "/etc/auto.orca",
            map_text: MAP,
            mounts,
            pinned: pins,
            mount_options: "soft",
            cifs_mount_options: "vers=3.1.1",
            resolved: &r,
            now: 1000,
        })
    }

    #[test]
    fn classify_separates_wedged_from_down() {
        assert_eq!(classify(Health::Ok), ServerHealth::Healthy);
        assert_eq!(classify(Health::Stale), ServerHealth::Wedged);
        assert_eq!(classify(Health::Timeout), ServerHealth::Wedged);
        assert_eq!(classify(Health::Error), ServerHealth::Down);
        assert_eq!(classify(Health::Missing), ServerHealth::Unknown);
        assert!(ServerHealth::Wedged.warrants_failover());
        assert!(!ServerHealth::Unknown.warrants_failover());
    }

    #[test]
    fn hostname_and_ip_are_the_same_server() {
        let r = resolved();
        assert!(r.same("willow", "10.0.0.10"));
        assert!(r.same("WILLOW", "willow"));
        assert!(!r.same("willow", "maple"));
        assert!(!r.same("10.0.0.1", "10.0.0.10"));
    }

    #[test]
    fn rewrite_map_matches_name_or_address_and_skips_comments() {
        let (out, moved, exports) = rewrite_map(MAP, "willow", "maple", &resolved());
        assert_eq!(moved, ["/mnt/data", "/mnt/backups"]);
        assert_eq!(
            exports.into_iter().collect::<Vec<_>>(),
            ["/mnt/user/backups", "/mnt/user/data"]
        );
        assert!(out.contains("/mnt/data -fstype=nfs4,soft maple:/mnt/user/data\n"));
        assert!(out.contains("/mnt/backups\t-fstype=nfs4,soft\tmaple:/mnt/user/backups\n"));
        assert!(out.contains("#/mnt/old -fstype=nfs4 willow:/mnt/user/old"));
        assert!(out.contains("other:/export"));
    }

    #[test]
    fn rewrite_map_round_trips() {
        let r = resolved();
        let (there, _, _) = rewrite_map("/a -fstype=nfs4 willow:/x\n", "willow", "maple", &r);
        let (back, _, _) = rewrite_map(&there, "maple", "willow", &r);
        assert_eq!(back, "/a -fstype=nfs4 willow:/x\n");
    }

    #[test]
    fn pinned_accepts_only_known_shapes() {
        assert!(validate_pinned(&pinned()).is_ok());
        let ok_sd = PinnedConsumer {
            stop: argv(&["systemctl", "stop", "jellyfin.service"]),
            start: argv(&["systemctl", "start", "jellyfin.service"]),
            ..pinned()
        };
        assert!(validate_pinned(&ok_sd).is_ok());
        for (stop, start) in [
            (vec!["bash", "-c", "rm -rf /"], vec!["pct", "start", "113"]),
            (vec!["pct", "stop", "113;x"], vec!["pct", "start", "113;x"]),
            (vec!["pct", "stop", "113"], vec!["pct", "start", "114"]),
            (vec!["docker", "stop", "-f"], vec!["docker", "start", "-f"]),
            (vec!["pct", "start", "113"], vec!["pct", "start", "113"]),
            (vec!["pct", "stop", "113", "x"], vec!["pct", "start", "113"]),
        ] {
            let c = PinnedConsumer {
                stop: argv(&stop),
                start: argv(&start),
                ..pinned()
            };
            assert!(validate_pinned(&c).is_err(), "{stop:?} / {start:?}");
        }
    }

    #[test]
    fn refuses_uncovered_leftover_mounts() {
        let mounts = [mount("willow:/mnt/user/media", "/srv/stray")];
        let err = plan_with(&mounts, &[]).unwrap_err().to_string();
        assert!(err.contains("/srv/stray"), "{err}");
        // An IP-addressed stray of the same server is caught too.
        let mounts = [mount("10.0.0.10:/x", "/srv/ip")];
        assert!(plan_with(&mounts, &[]).is_err());
    }

    #[test]
    fn plan_orders_steps_and_drains_every_layer() {
        let mounts = [
            mount("willow:/mnt/user/media", "/mnt/pinned"),
            mount("willow:/mnt/user/media", "/mnt/pinned"),
            mount("10.0.0.10:/mnt/user/data", "/mnt/data"),
            mount("other:/export", "/mnt/other"),
        ];
        let plan = plan_with(&mounts, &[pinned()]).unwrap();
        assert_eq!(
            plan.leftovers,
            [
                Leftover {
                    mountpoint: "/mnt/data".into(),
                    layers: 1
                },
                Leftover {
                    mountpoint: "/mnt/pinned".into(),
                    layers: 2
                }
            ]
        );
        let d: Vec<_> = plan.steps.iter().map(describe).collect();
        assert_eq!(
            d,
            [
                "pct stop 113",
                "back up /etc/auto.orca to /etc/auto.orca.orca-failover.1000.bak; rewrite /etc/auto.orca",
                "drain /mnt/data (1 layer(s))",
                "drain /mnt/pinned (2 layer(s))",
                "systemctl restart autofs",
                "mount -t nfs4 -o soft maple:/mnt/user/media /mnt/pinned",
                "pct start 113",
                "verify /mnt/backups, /mnt/data, /mnt/pinned served by maple",
            ]
        );
        assert!(plan.exports.contains("/mnt/user/media"));
    }

    #[test]
    fn refuses_self_switch_by_address() {
        let r = resolved();
        let err = plan_switch(&SwitchInput {
            from: "willow",
            to: "10.0.0.10",
            map_path: "/m",
            map_text: MAP,
            mounts: &[],
            pinned: &[],
            mount_options: "soft",
            cifs_mount_options: "vers=3.1.1",
            resolved: &r,
            now: 0,
        })
        .unwrap_err();
        assert!(err.to_string().contains("same server"));
    }

    fn ev(
        server: &str,
        export: &str,
        at: u64,
        entries: u64,
        newest: Option<u64>,
    ) -> TargetEvidence {
        TargetEvidence {
            server: server.into(),
            export: export.into(),
            measured_at: at,
            entries,
            newest_age_secs: newest,
        }
    }

    #[test]
    fn evidence_is_bound_to_target_export_and_freshness() {
        let r = resolved();
        let exports: BTreeSet<String> = ["/mnt/user/data".to_string()].into();
        let p = EvidencePolicy {
            now: 10_000,
            max_evidence_age_secs: 900,
            max_target_age_secs: 3600,
        };
        let good = ev("10.0.0.11", "/mnt/user/data/", 9_800, 4, Some(60));
        assert!(check_evidence(&exports, "maple", std::slice::from_ref(&good), &r, p).is_ok());
        let cases = [
            (
                ev("willow", "/mnt/user/data", 9_800, 4, Some(60)),
                "no evidence",
            ),
            (
                ev("maple", "/mnt/user/other", 9_800, 4, Some(60)),
                "no evidence",
            ),
            (
                ev("maple", "/mnt/user/data", 1_000, 4, Some(60)),
                "re-measure",
            ),
            (ev("maple", "/mnt/user/data", 99_999, 4, Some(60)), "future"),
            (ev("maple", "/mnt/user/data", 9_800, 0, None), "empty"),
            (ev("maple", "/mnt/user/data", 9_800, 2, None), "datable"),
            (ev("maple", "/mnt/user/data", 9_800, 2, Some(7200)), "stale"),
        ];
        for (e, want) in cases {
            let err = check_evidence(&exports, "maple", &[e], &r, p)
                .unwrap_err()
                .to_string();
            assert!(err.contains(want), "{want}: {err}");
        }
    }

    #[test]
    fn measure_target_stamps_server_and_time() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a"), b"x").unwrap();
        let e = measure_target("maple", tmp.path(), SystemTime::now()).unwrap();
        assert_eq!((e.server.as_str(), e.entries), ("maple", 1));
        assert!(e.measured_at > 0 && e.newest_age_secs.is_some());
    }

    fn sample(server: &str, at: u64, health: ServerHealth) -> HealthSample {
        HealthSample {
            server: server.into(),
            mountpoint: "/mnt/data".into(),
            at,
            health,
        }
    }

    #[test]
    fn failback_needs_opt_in_and_continuous_recent_health() {
        let r = resolved();
        let now = 10_000;
        let run: Vec<_> = (0..=10)
            .map(|i| sample("10.0.0.10", now - 600 + i * 60, ServerHealth::Healthy))
            .collect();
        assert!(check_failback(true, "willow", &run, &r, 600, now).is_ok());
        assert!(check_failback(false, "willow", &run, &r, 600, now)
            .unwrap_err()
            .to_string()
            .contains("opt-in"));
        let mut sick = run.clone();
        sick[5].health = ServerHealth::Wedged;
        assert!(check_failback(true, "willow", &sick, &r, 600, now).is_err());
        let gappy: Vec<_> = run
            .iter()
            .filter(|s| s.at < now - 400 || s.at > now - 100)
            .cloned()
            .collect();
        assert!(check_failback(true, "willow", &gappy, &r, 600, now)
            .unwrap_err()
            .to_string()
            .contains("gap"));
        assert!(check_failback(true, "willow", &run[5..], &r, 600, now)
            .unwrap_err()
            .to_string()
            .contains("cover"));
        assert!(check_failback(true, "willow", &run[..8], &r, 600, now)
            .unwrap_err()
            .to_string()
            .contains("old"));
        assert!(check_failback(true, "maple", &run, &r, 600, now).is_err());
    }

    #[test]
    fn write_atomic_replaces_and_keeps_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("auto.orca");
        std::fs::write(&p, "old").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        write_atomic(&p, "new").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new");
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    /// Fake host: a mount table the steps mutate, a log, and failure injection.
    struct Fake {
        log: RefCell<Vec<String>>,
        table: RefCell<Vec<Mount>>,
        fail_on: Option<&'static str>,
        dir: std::path::PathBuf,
    }

    impl Fake {
        fn new(table: Vec<Mount>, fail_on: Option<&'static str>) -> Self {
            Self {
                log: RefCell::new(Vec::new()),
                table: RefCell::new(table),
                fail_on,
                dir: tempfile::tempdir().unwrap().keep(),
            }
        }
        fn map(&self) -> String {
            self.dir.join("auto.orca").to_string_lossy().into_owned()
        }
        fn note(&self, s: String) -> Result<()> {
            let fail = self.fail_on.is_some_and(|f| s.contains(f));
            self.log.borrow_mut().push(s.clone());
            if fail {
                bail!("injected failure at '{s}'");
            }
            Ok(())
        }
    }

    impl Host for Fake {
        async fn run(&self, a: &[String]) -> Result<()> {
            self.note(a.join(" "))?;
            if a[0] == "mount" {
                self.table.borrow_mut().push(mount(&a[5], &a[6]));
            }
            if a.ends_with(&["restart".into(), "autofs".into()]) {
                let text = std::fs::read_to_string(self.map()).unwrap();
                for l in text.lines().filter(|l| !l.starts_with('#')) {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    if f.len() >= 2 {
                        self.table.borrow_mut().push(mount(f[f.len() - 1], f[0]));
                    }
                }
            }
            Ok(())
        }
        async fn drain(&self, mp: &str) -> Result<u32> {
            self.note(format!("drain {mp}"))?;
            let mut t = self.table.borrow_mut();
            let before = t.len();
            t.retain(|m| m.mountpoint != mp);
            Ok((before - t.len()) as u32)
        }
        async fn mounts(&self) -> Result<Vec<Mount>> {
            Ok(self.table.borrow().clone())
        }
        async fn probe(&self, mp: &str) -> ServerHealth {
            if self.note(format!("probe {mp}")).is_err() {
                ServerHealth::Wedged
            } else {
                ServerHealth::Healthy
            }
        }
        fn copy(&self, from: &str, to: &str) -> Result<()> {
            self.note(format!("copy {to}"))?;
            std::fs::copy(from, to).map(|_| ()).map_err(Into::into)
        }
        fn write_atomic(&self, path: &str, contents: &str) -> Result<()> {
            self.note("write map".into())?;
            write_atomic(Path::new(path), contents)
        }
    }

    fn fake_plan(f: &Fake, map: &str) -> SwitchPlan {
        std::fs::write(f.map(), map).unwrap();
        let r = resolved();
        plan_switch(&SwitchInput {
            from: "willow",
            to: "maple",
            map_path: &f.map(),
            map_text: map,
            mounts: &f.table.borrow(),
            pinned: &[pinned()],
            mount_options: "soft",
            cifs_mount_options: "vers=3.1.1",
            resolved: &r,
            now: 1000,
        })
        .unwrap()
    }

    const SMALL_MAP: &str = "/mnt/data -fstype=nfs4 willow:/mnt/user/data\n";

    fn stacked_table() -> Vec<Mount> {
        vec![
            mount("willow:/mnt/user/data", "/mnt/data"),
            mount("willow:/mnt/user/media", "/mnt/pinned"),
            mount("10.0.0.10:/mnt/user/media", "/mnt/pinned"),
        ]
    }

    #[tokio::test]
    async fn execute_switches_and_verifies_every_layer() {
        let f = Fake::new(stacked_table(), None);
        let plan = fake_plan(&f, SMALL_MAP);
        let rep = execute(&f, &plan, &resolved()).await;
        assert_eq!(rep.error, None, "{:?}", f.log.borrow());
        assert!(rep.rollback.is_empty());
        assert!(f
            .table
            .borrow()
            .iter()
            .all(|m| m.device.starts_with("maple:")));
        assert!(std::fs::read_to_string(f.map())
            .unwrap()
            .contains("maple:/mnt/user/data"));
        assert!(Path::new(&format!("{}.orca-failover.1000.bak", f.map())).exists());
    }

    #[tokio::test]
    async fn failure_mid_switch_rolls_back_map_autofs_and_consumers() {
        let f = Fake::new(stacked_table(), Some("mount -t nfs4"));
        let plan = fake_plan(&f, SMALL_MAP);
        let rep = execute(&f, &plan, &resolved()).await;
        assert!(rep.error.as_deref().unwrap().contains("injected"));
        assert_eq!(std::fs::read_to_string(f.map()).unwrap(), SMALL_MAP);
        assert_eq!(
            rep.rollback[1..],
            [
                "systemctl restart autofs".to_string(),
                "pct start 113".into()
            ]
        );
        assert!(rep.rollback[0].starts_with("restored "));
        assert!(rep.rollback_errors.is_empty());
    }

    #[tokio::test]
    async fn failure_before_map_write_only_restarts_consumers() {
        let f = Fake::new(stacked_table(), Some("copy"));
        let plan = fake_plan(&f, SMALL_MAP);
        let rep = execute(&f, &plan, &resolved()).await;
        assert!(rep.error.is_some());
        assert_eq!(rep.rollback, ["pct start 113"]);
        assert_eq!(std::fs::read_to_string(f.map()).unwrap(), SMALL_MAP);
    }

    #[tokio::test]
    async fn verify_fails_when_a_stale_layer_survives() {
        let f = Fake::new(stacked_table(), None);
        let plan = fake_plan(&f, SMALL_MAP);
        // Simulate a layer the drain did not reach: re-add it after draining.
        let mut steps = plan.steps.clone();
        let at = steps
            .iter()
            .position(|s| matches!(s, Step::Verify { .. }))
            .unwrap();
        steps.insert(
            at,
            Step::Run {
                argv: argv(&[
                    "mount",
                    "-t",
                    "nfs4",
                    "-o",
                    "soft",
                    "willow:/mnt/user/media",
                    "/mnt/pinned",
                ]),
            },
        );
        let plan = SwitchPlan { steps, ..plan };
        let rep = execute(&f, &plan, &resolved()).await;
        let err = rep.error.unwrap();
        assert!(err.contains("layer from 'willow:"), "{err}");
        assert!(rep.rollback.iter().any(|r| r == "pct start 113"));
    }

    #[tokio::test]
    async fn verify_fails_on_unreadable_target() {
        let f = Fake::new(stacked_table(), Some("probe /mnt/data"));
        let plan = fake_plan(&f, SMALL_MAP);
        let rep = execute(&f, &plan, &resolved()).await;
        assert!(rep.error.unwrap().contains("Wedged"));
        assert_eq!(std::fs::read_to_string(f.map()).unwrap(), SMALL_MAP);
    }

    fn switch_args() -> SwitchArgs {
        SwitchArgs {
            from: "willow".into(),
            to: "maple".into(),
            evidence: Vec::new(),
            max_target_age_secs: DEFAULT_MAX_TARGET_AGE_SECS,
            max_evidence_age_secs: DEFAULT_MAX_EVIDENCE_AGE_SECS,
            // A path that cannot be read: refusal must come before any planning.
            map_path: "/nonexistent/dir/auto.orca".into(),
            pinned: Vec::new(),
            mount_options: default_options(),
            cifs_mount_options: default_cifs_options(),
            execute: false,
        }
    }

    #[tokio::test]
    async fn failover_and_failback_refuse_non_admin_before_planning() {
        use crate::authz::testing::{assert_refused, ctx};
        for c in [ctx(None), ctx(Some("user"))] {
            assert_refused(&nfs_failover(switch_args(), &c).await.unwrap_err());
            let fb = FailbackArgs {
                switch: switch_args(),
                allow_failback: true,
                health_samples: Vec::new(),
                window_secs: DEFAULT_FAILBACK_WINDOW_SECS,
            };
            assert_refused(&nfs_failback(fb, &c).await.unwrap_err());
        }
        // An admin gets past the gate and fails later, on planning.
        let err = nfs_failover(switch_args(), &ctx(Some("admin")))
            .await
            .unwrap_err();
        assert!(!err.to_string().contains("admin role required"), "{err}");
    }

    fn cifs_mount(device: &str, mp: &str) -> Mount {
        Mount {
            fstype: "cifs".into(),
            ..mount(device, mp)
        }
    }

    const SMB_MAP: &str = "\
/mnt/data -fstype=cifs,vers=3.1.1,credentials=/root/.orca-smb.cred ://willow/data
/mnt/nfsdata -fstype=nfs4 10.0.0.10:/mnt/user/data
/mnt/elsewhere -fstype=cifs ://other/media
";

    #[test]
    fn smb_sources_parse_and_relocate() {
        assert_eq!(source_host("//10.0.0.10/data"), Some("10.0.0.10"));
        assert_eq!(source_host("://willow/data"), Some("willow"));
        assert_eq!(source_host("//willow"), None);
        assert_eq!(export_key("//willow/data/sub"), "smb:data");
        assert_eq!(export_key("willow:/mnt/user/data/"), "/mnt/user/data");
        assert_eq!(relocate("://willow/data", "maple"), "://maple/data");
        assert_eq!(relocate("//willow/data", "fd00::2"), "//[fd00::2]/data");
    }

    #[test]
    fn smb_and_nfs_map_entries_move_together_in_place() {
        let (out, moved, exports) = rewrite_map(SMB_MAP, "willow", "maple", &resolved());
        assert_eq!(moved, ["/mnt/data", "/mnt/nfsdata"]);
        assert!(out.contains(" ://maple/data\n"));
        assert!(out.contains(" maple:/mnt/user/data\n"));
        assert!(out.contains("://other/media"));
        assert_eq!(
            exports.into_iter().collect::<Vec<_>>(),
            ["/mnt/user/data", "smb:data"]
        );
    }

    #[test]
    fn smb_leftovers_and_pinned_smb_consumer() {
        let mounts = [
            cifs_mount("//10.0.0.10/media", "/mnt/media"),
            cifs_mount("//willow/media", "/mnt/media"),
        ];
        let pin = PinnedConsumer {
            name: "jellyfin".into(),
            mountpoint: "/mnt/media".into(),
            export: "media".into(),
            protocol: "cifs".into(),
            stop: argv(&["pct", "stop", "113"]),
            start: argv(&["pct", "start", "113"]),
        };
        let r = resolved();
        let plan = plan_switch(&SwitchInput {
            from: "willow",
            to: "maple",
            map_path: "/etc/auto.orca",
            map_text: "",
            mounts: &mounts,
            pinned: std::slice::from_ref(&pin),
            mount_options: "soft",
            cifs_mount_options: "vers=3.1.1,credentials=/root/.orca-smb.cred",
            resolved: &r,
            now: 1,
        })
        .unwrap();
        assert_eq!(plan.leftovers[0].layers, 2);
        assert!(plan.exports.contains("smb:media"));
        let d: Vec<_> = plan.steps.iter().map(describe).collect();
        assert!(d.contains(&"mount -t cifs -o vers=3.1.1,credentials=/root/.orca-smb.cred //maple/media /mnt/media".to_string()), "{d:?}");
    }

    #[test]
    fn cifs_pinned_export_must_be_a_share_name() {
        let mut c = pinned();
        c.protocol = "cifs".into();
        c.export = "media".into();
        assert!(validate_pinned(&c).is_ok());
        for bad in ["/mnt/user/media", "a b", "", "x;y"] {
            c.export = bad.into();
            assert!(validate_pinned(&c).is_err(), "{bad}");
        }
        c.protocol = "s3".into();
        c.export = "media".into();
        assert!(validate_pinned(&c).is_err());
    }

    #[tokio::test]
    async fn off_thread_times_out_without_blocking() {
        let r = off_thread(Duration::from_millis(100), || {
            std::thread::sleep(Duration::from_secs(5));
            1
        })
        .await;
        assert_eq!(r, None);
        assert_eq!(off_thread(Duration::from_secs(1), || 7).await, Some(7));
    }
}
