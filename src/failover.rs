//! NFS steps core's `mount_converge` delegates during a failover.
//!
//! Core elects the source, owns the autofs map, and sequences hosts. This
//! module holds only what needs NFS grammar or must run on a specific node:
//!
//! - `nfs.target-evidence` — on the target server: is the export served, and
//!   does it hold recent data.
//! - `nfs.server-health` — on a client: is the mountpoint served by the
//!   expected source, and does a timed read complete.
//! - `nfs.consumer-remount` — on a client: move a pinned mount (one that does
//!   not follow the autofs map) from one source to another around its
//!   consumers, rolling back on any failure.
//!
//! An unresolvable host name refuses rather than being compared as text.
#![allow(clippy::disallowed_types)]

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use plugin_toolkit::prelude::*;
use plugin_toolkit::process::Command;
use plugin_toolkit::storage::Health;

use crate::Mount;

/// Release-on-reboot option set from `docs/failover-and-release.md` §2.
pub const PINNED_MOUNT_OPTIONS: &str = "soft,softreval,timeo=50,retrans=2,nconnect=4,actimeo=30";

/// Default ceiling on how stale the target's newest entry may be.
pub const DEFAULT_MAX_TARGET_AGE_SECS: u64 = 24 * 60 * 60;

const NFS_FSTYPES: &[&str] = &["nfs", "nfs4"];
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
    /// The probe itself was inconclusive.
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

// ═══════════════════════════════════════════════════════════════════════════
// Sources and server identity
// ═══════════════════════════════════════════════════════════════════════════

/// An NFS mount source, `host:/path` or `[v6]:/path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfsSource {
    pub host: String,
    pub path: String,
}

impl NfsSource {
    pub fn parse(s: &str) -> Option<Self> {
        let (host, path) = match s.strip_prefix('[') {
            Some(rest) => {
                let (h, tail) = rest.split_once(']')?;
                (h, tail.strip_prefix(':')?)
            }
            None => s.split_once(':')?,
        };
        let path = path.trim_end_matches('/');
        let path = if path.is_empty() { "/" } else { path };
        (!host.is_empty() && path.starts_with('/')).then(|| NfsSource {
            host: host.to_string(),
            path: path.to_string(),
        })
    }

    fn required(what: &str, s: &str) -> Result<Self> {
        let src = Self::parse(s)
            .with_context(|| format!("{what} '{s}' is not an NFS source (host:/path)"))?;
        if src.path.split('/').any(|p| p == "..")
            || s.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            bail!("{what} '{s}' is not a clean NFS source");
        }
        Ok(src)
    }
}

impl std::fmt::Display for NfsSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.path)
        } else {
            write!(f, "{}:{}", self.host, self.path)
        }
    }
}

/// Addresses for `host` with the system resolver, off the runtime thread.
/// An address literal is itself. A lookup that fails, times out, or returns
/// nothing is an error: comparing unresolved names as text could call two
/// different servers the same, or the same server different.
async fn resolve_live(host: &str) -> Result<BTreeSet<String>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(BTreeSet::from([ip.to_string()]));
    }
    let q = host.to_string();
    let addrs = off_thread(RESOLVE_TIMEOUT, move || {
        use std::net::ToSocketAddrs;
        (q.as_str(), 0)
            .to_socket_addrs()
            .map(|it| it.map(|sa| sa.ip().to_string()).collect::<BTreeSet<_>>())
    })
    .await
    .with_context(|| format!("resolving '{host}' timed out; refusing"))?
    .with_context(|| format!("cannot resolve '{host}'; refusing"))?;
    if addrs.is_empty() {
        bail!("'{host}' resolved to no addresses; refusing");
    }
    Ok(addrs)
}

async fn same_server<H: Host>(h: &H, a: &str, b: &str) -> Result<bool> {
    if a.eq_ignore_ascii_case(b) {
        return Ok(true);
    }
    Ok(!h.resolve(a).await?.is_disjoint(&h.resolve(b).await?))
}

/// NFS layers at `mountpoint`, as `(device, parsed source)`.
fn nfs_layers<'a>(mounts: &'a [Mount], mountpoint: &str) -> Vec<&'a Mount> {
    mounts
        .iter()
        .filter(|m| m.mountpoint == mountpoint && NFS_FSTYPES.contains(&m.fstype.as_str()))
        .collect()
}

/// Devices of NFS layers at `mountpoint` that are not `want` (same server by
/// address, same path). Errors only when a host cannot be resolved.
async fn foreign_layers<H: Host>(
    h: &H,
    mounts: &[Mount],
    mountpoint: &str,
    want: &NfsSource,
) -> Result<Vec<String>> {
    let mut foreign = Vec::new();
    for m in nfs_layers(mounts, mountpoint) {
        let ok = match NfsSource::parse(&m.device) {
            Some(s) => s.path == want.path && same_server(h, &s.host, &want.host).await?,
            None => false,
        };
        if !ok {
            foreign.push(m.device.clone());
        }
    }
    Ok(foreign)
}

// ═══════════════════════════════════════════════════════════════════════════
// Host seam
// ═══════════════════════════════════════════════════════════════════════════

/// Host operations; [`LiveHost`] in production, a fake in tests.
pub(crate) trait Host {
    async fn run(&self, argv: &[String]) -> Result<()>;
    /// Runs a read-only query; returns `(exit success, stdout)`.
    async fn query(&self, argv: &[String]) -> Result<(bool, String)>;
    /// Unmounts every layer at `mountpoint`; returns layers removed.
    async fn drain(&self, mountpoint: &str) -> Result<u32>;
    async fn mounts(&self) -> Result<Vec<Mount>>;
    async fn probe(&self, mountpoint: &str) -> ServerHealth;
    async fn resolve(&self, host: &str) -> Result<BTreeSet<String>>;
}

pub(crate) struct LiveHost;

async fn spawn(cmd: &[String]) -> Result<plugin_toolkit::process::Output> {
    let (bin, rest) = cmd.split_first().context("empty command")?;
    Command::new(bin)
        .args(rest)
        .output()
        .await
        .with_context(|| format!("failed to spawn '{bin}'"))
}

impl Host for LiveHost {
    async fn run(&self, cmd: &[String]) -> Result<()> {
        let out = spawn(cmd).await?;
        if !out.status.success {
            bail!(
                "`{}` failed: {}",
                cmd.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    async fn query(&self, cmd: &[String]) -> Result<(bool, String)> {
        let out = spawn(cmd).await?;
        Ok((
            out.status.success,
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ))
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

    async fn resolve(&self, host: &str) -> Result<BTreeSet<String>> {
        resolve_live(host).await
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// nfs.target-evidence
// ═══════════════════════════════════════════════════════════════════════════

/// What an export holds, measured on the server that serves it.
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
    /// Hostname of the node that measured, read locally.
    pub node: String,
    pub export: String,
    /// The path is in this node's export table.
    pub exported: bool,
    /// Unix seconds of the measurement.
    pub measured_at: u64,
    /// Top-level entries in the export.
    pub entries: u64,
    /// Age of the newest top-level entry's mtime; `None` when empty.
    pub newest_age_secs: Option<u64>,
    /// Safe to move clients onto this export.
    pub ready: bool,
    /// Why `ready` is false.
    pub reasons: Vec<String>,
}

/// Counts top-level entries of `path` and the newest mtime (shallow).
pub fn measure(path: &Path, now: SystemTime) -> Result<(u64, Option<u64>)> {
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
    Ok((
        entries,
        newest.map(|n| now.duration_since(n).unwrap_or(Duration::ZERO).as_secs()),
    ))
}

/// Fills `ready`/`reasons`. Cutting clients over to an empty or stale replica
/// lets a `sendreceive` sync propagate the gap back as deletions.
pub fn judge(mut e: TargetEvidence, max_target_age_secs: u64) -> TargetEvidence {
    let mut reasons = Vec::new();
    if !e.exported {
        reasons.push(format!("'{}' is not exported by {}", e.export, e.node));
    }
    if e.entries == 0 {
        reasons.push(format!("'{}' is empty", e.export));
    }
    match e.newest_age_secs {
        None if e.entries > 0 => reasons.push(format!("'{}' has no datable entries", e.export)),
        Some(a) if a > max_target_age_secs => reasons.push(format!(
            "'{}' newest entry is {a}s old (limit {max_target_age_secs}s)",
            e.export
        )),
        _ => {}
    }
    e.ready = reasons.is_empty();
    e.reasons = reasons;
    e
}

fn local_hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

fn default_max_age() -> u64 {
    DEFAULT_MAX_TARGET_AGE_SECS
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
pub struct EvidenceArgs {
    /// Exported path on this node.
    #[arg(long)]
    pub export: String,
    #[arg(long, default_value_t = DEFAULT_MAX_TARGET_AGE_SECS)]
    #[serde(default = "default_max_age")]
    pub max_target_age_secs: u64,
}

/// **Measure an export on the server that serves it** (read-only). Core calls
/// this on the failover target before moving any client: `ready` is true only
/// when the path is in this node's export table, is non-empty, and its newest
/// entry is within the age limit.
#[orca_tool(domain = "nfs", verb = "target-evidence")]
async fn nfs_target_evidence(args: EvidenceArgs, _ctx: &ToolCtx) -> Result<TargetEvidence> {
    let export = args.export.trim_end_matches('/').to_string();
    let exported = crate::read_exports()
        .await
        .map_err(|e| anyhow!("{e}"))?
        .iter()
        .any(|x| x.path.trim_end_matches('/') == export);
    let path = export.clone();
    let (entries, newest_age_secs) = off_thread(PROBE_TIMEOUT, move || {
        measure(Path::new(&path), SystemTime::now())
    })
    .await
    .context("measuring the export timed out")??;
    Ok(judge(
        TargetEvidence {
            node: local_hostname(),
            export,
            exported,
            measured_at: unix_now(),
            entries,
            newest_age_secs,
            ready: false,
            reasons: Vec::new(),
        },
        args.max_target_age_secs,
    ))
}

// ═══════════════════════════════════════════════════════════════════════════
// nfs.server-health
// ═══════════════════════════════════════════════════════════════════════════

#[derive(
    plugin_toolkit::clap::Args,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct ProbeArgs {
    /// Source the mountpoint must be served by (`host:/path`).
    #[arg(long)]
    pub source: String,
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
    pub source: String,
    pub mountpoint: String,
    /// Unix seconds.
    pub at: u64,
    pub health: ServerHealth,
    pub warrants_failover: bool,
}

/// Probes first (which triggers an autofs mount), then requires every NFS
/// layer at the mountpoint to come from `source`, so a sample can never be
/// attributed to the wrong server.
pub(crate) async fn server_health<H: Host>(h: &H, a: &ProbeArgs) -> Result<ProbeOutput> {
    let want = NfsSource::required("source", &a.source)?;
    let health = h.probe(&a.mountpoint).await;
    let mounts = h.mounts().await?;
    if nfs_layers(&mounts, &a.mountpoint).is_empty() {
        bail!("nothing NFS is mounted at '{}'", a.mountpoint);
    }
    let foreign = foreign_layers(h, &mounts, &a.mountpoint, &want).await?;
    if !foreign.is_empty() {
        bail!(
            "'{}' is served by {}, not {want}",
            a.mountpoint,
            foreign.join(", ")
        );
    }
    Ok(ProbeOutput {
        source: want.to_string(),
        mountpoint: a.mountpoint.clone(),
        at: unix_now(),
        health,
        warrants_failover: health.warrants_failover(),
    })
}

/// **Classify an NFS source by a timed read of its mount** (read-only, no
/// write probe): `healthy`, `wedged`, `down`, or `unknown`. Errors when the
/// mountpoint is not served by `source` or a host does not resolve.
#[orca_tool(domain = "nfs", verb = "server-health")]
async fn nfs_server_health(args: ProbeArgs, _ctx: &ToolCtx) -> Result<ProbeOutput> {
    server_health(&LiveHost, &args).await
}

// ═══════════════════════════════════════════════════════════════════════════
// nfs.consumer-remount
// ═══════════════════════════════════════════════════════════════════════════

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
pub enum ConsumerKind {
    /// Proxmox CT, by numeric id.
    Pct,
    /// systemd unit.
    Systemd,
    /// Docker container, by name.
    Docker,
}

/// Something whose bind of the mountpoint is fixed at start (e.g. a Proxmox CT
/// mount hook), so it must be stopped and started around the remount.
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
pub struct Consumer {
    pub kind: ConsumerKind,
    pub id: String,
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

impl Consumer {
    /// The id becomes one argv element; this keeps it from reading as a flag
    /// or naming anything but a single target.
    pub fn validate(&self) -> Result<()> {
        let ok = match self.kind {
            ConsumerKind::Pct => !self.id.is_empty() && self.id.chars().all(|c| c.is_ascii_digit()),
            ConsumerKind::Systemd | ConsumerKind::Docker => {
                !self.id.is_empty()
                    && !self.id.starts_with('-')
                    && self.id.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-' | ':')
                    })
            }
        };
        if !ok {
            bail!(
                "consumer {:?} id '{}' is not a valid target",
                self.kind,
                self.id
            );
        }
        Ok(())
    }

    fn status_argv(&self) -> Vec<String> {
        match self.kind {
            ConsumerKind::Pct => argv(&["pct", "status", &self.id]),
            ConsumerKind::Systemd => argv(&["systemctl", "is-active", &self.id]),
            ConsumerKind::Docker => {
                argv(&["docker", "inspect", "-f", "{{.State.Running}}", &self.id])
            }
        }
    }

    fn is_running(&self, success: bool, stdout: &str) -> bool {
        let out = stdout.trim();
        match self.kind {
            ConsumerKind::Pct => success && out == "status: running",
            ConsumerKind::Systemd => success && out == "active",
            ConsumerKind::Docker => success && out == "true",
        }
    }

    fn verb_argv(&self, verb: &str) -> Vec<String> {
        match self.kind {
            ConsumerKind::Pct => argv(&["pct", verb, &self.id]),
            ConsumerKind::Systemd => argv(&["systemctl", verb, &self.id]),
            ConsumerKind::Docker => argv(&["docker", verb, &self.id]),
        }
    }
}

/// Rejects anything that is not a comma list of plain `key` / `key=value`
/// tokens, and any version option: the version comes from `vers`, per export.
pub fn validate_options(opts: &str) -> Result<()> {
    for tok in opts.split(',') {
        let key = tok.split('=').next().unwrap_or("");
        if tok.is_empty()
            || !tok
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '=' | '.' | '_' | '-'))
        {
            bail!("mount option '{tok}' is not a plain key or key=value");
        }
        if matches!(key, "vers" | "nfsvers" | "minorversion") {
            bail!("set the NFS version with `vers`, not the '{key}' option");
        }
    }
    Ok(())
}

/// `mount` argv for one export at its NFS version (`4` or `3`).
pub fn mount_argv(
    vers: u8,
    options: &str,
    src: &NfsSource,
    mountpoint: &str,
) -> Result<Vec<String>> {
    let (fstype, opts) = match vers {
        4 => ("nfs4", options.to_string()),
        3 => ("nfs", format!("vers=3,{options}")),
        v => bail!("vers must be 3 or 4, got {v}"),
    };
    Ok(argv(&[
        "mount",
        "-t",
        fstype,
        "-o",
        &opts,
        &src.to_string(),
        mountpoint,
    ]))
}

fn clean_abs(what: &str, p: &str) -> Result<()> {
    if !p.starts_with('/')
        || p == "/"
        || p.split('/').any(|s| s == "..")
        || p.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("{what} '{p}' must be a clean absolute path");
    }
    Ok(())
}

fn default_vers() -> u8 {
    4
}
fn default_options() -> String {
    PINNED_MOUNT_OPTIONS.to_string()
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
pub struct RemountArgs {
    #[arg(long)]
    pub mountpoint: String,
    /// Source the mountpoint is on now (`host:/path`).
    #[arg(long)]
    pub from: String,
    /// Source to move it to.
    #[arg(long)]
    pub to: String,
    /// NFS version of this export: 4 (`-t nfs4`) or 3 (`-t nfs -o vers=3`).
    #[arg(long, default_value_t = 4)]
    #[serde(default = "default_vers")]
    pub vers: u8,
    /// Mount options, without a version option.
    #[arg(long, default_value = PINNED_MOUNT_OPTIONS)]
    #[serde(default = "default_options")]
    pub options: String,
    /// Consumers pinned to this mountpoint (JSON `{kind, id}` objects).
    #[arg(skip)]
    #[serde(default)]
    pub consumers: Vec<Consumer>,
    /// Run the plan. Without it the call returns the plan only.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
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
pub struct RemountOutput {
    pub dry_run: bool,
    /// Consumers that were running and so are stopped and started again.
    /// Stopped consumers are left stopped.
    pub was_running: Vec<Consumer>,
    pub plan: Vec<String>,
    pub completed: Vec<String>,
}

struct Prepared {
    to: NfsSource,
    was_running: Vec<Consumer>,
    mount_to: Vec<String>,
    mount_from: Vec<String>,
}

async fn prepare<H: Host>(h: &H, a: &RemountArgs) -> Result<Prepared> {
    clean_abs("mountpoint", &a.mountpoint)?;
    let from = NfsSource::required("from", &a.from)?;
    let to = NfsSource::required("to", &a.to)?;
    validate_options(&a.options)?;
    for c in &a.consumers {
        c.validate()?;
    }
    if same_server(h, &from.host, &to.host).await? {
        bail!("'{from}' and '{to}' are on the same server");
    }
    let foreign = foreign_layers(h, &h.mounts().await?, &a.mountpoint, &from).await?;
    if !foreign.is_empty() {
        bail!(
            "'{}' is mounted from {}, not '{from}'; refusing to move it",
            a.mountpoint,
            foreign.join(", ")
        );
    }
    let mut was_running = Vec::new();
    for c in &a.consumers {
        let (ok, out) = h.query(&c.status_argv()).await?;
        if c.is_running(ok, &out) {
            was_running.push(c.clone());
        }
    }
    Ok(Prepared {
        mount_to: mount_argv(a.vers, &a.options, &to, &a.mountpoint)?,
        mount_from: mount_argv(a.vers, &a.options, &from, &a.mountpoint)?,
        to,
        was_running,
    })
}

fn plan_lines(a: &RemountArgs, p: &Prepared) -> Vec<String> {
    let mut plan: Vec<String> = p
        .was_running
        .iter()
        .map(|c| c.verb_argv("stop").join(" "))
        .collect();
    plan.push(format!("drain {}", a.mountpoint));
    plan.push(p.mount_to.join(" "));
    plan.push(format!(
        "verify {} served by {} and readable",
        a.mountpoint, p.to
    ));
    plan.extend(p.was_running.iter().map(|c| c.verb_argv("start").join(" ")));
    plan
}

async fn verify_on<H: Host>(h: &H, mountpoint: &str, want: &NfsSource) -> Result<()> {
    let health = h.probe(mountpoint).await;
    if health != ServerHealth::Healthy {
        bail!("'{mountpoint}' is {health:?} after the remount");
    }
    let mounts = h.mounts().await?;
    if nfs_layers(&mounts, mountpoint).is_empty() {
        bail!("'{mountpoint}' is not mounted after the remount");
    }
    let foreign = foreign_layers(h, &mounts, mountpoint, want).await?;
    if !foreign.is_empty() {
        bail!(
            "'{mountpoint}' still has layers from {}",
            foreign.join(", ")
        );
    }
    Ok(())
}

/// Unmounts the target, remounts the source, and starts the consumers that
/// were running. Returns what it did and what failed.
async fn rollback<H: Host>(h: &H, a: &RemountArgs, p: &Prepared) -> (Vec<String>, Vec<String>) {
    let (mut done, mut errs) = (Vec::new(), Vec::new());
    match h.drain(&a.mountpoint).await {
        Ok(_) => done.push(format!("drain {}", a.mountpoint)),
        Err(e) => errs.push(format!("{e:#}")),
    }
    match h.run(&p.mount_from).await {
        Ok(()) => done.push(p.mount_from.join(" ")),
        Err(e) => errs.push(format!("{e:#}")),
    }
    for c in &p.was_running {
        let start = c.verb_argv("start");
        match h.run(&start).await {
            Ok(()) => done.push(start.join(" ")),
            Err(e) => errs.push(format!("{e:#}")),
        }
    }
    (done, errs)
}

pub(crate) async fn consumer_remount<H: Host>(h: &H, a: &RemountArgs) -> Result<RemountOutput> {
    let p = prepare(h, a).await?;
    let mut out = RemountOutput {
        dry_run: !a.execute,
        was_running: p.was_running.clone(),
        plan: plan_lines(a, &p),
        completed: Vec::new(),
    };
    if !a.execute {
        return Ok(out);
    }
    for c in &p.was_running {
        let stop = c.verb_argv("stop");
        if let Err(e) = h.run(&stop).await {
            let (rb, rb_err) = rollback(h, a, &p).await;
            return Err(failed(&stop.join(" "), e, &out.completed, &rb, &rb_err));
        }
        out.completed.push(stop.join(" "));
    }
    let mut step = format!("drain {}", a.mountpoint);
    let mut r = h.drain(&a.mountpoint).await.map(|_| ());
    if r.is_ok() {
        out.completed.push(step.clone());
        step = p.mount_to.join(" ");
        r = h.run(&p.mount_to).await;
    }
    if r.is_ok() {
        out.completed.push(step.clone());
        step = format!("verify {}", a.mountpoint);
        r = verify_on(h, &a.mountpoint, &p.to).await;
    }
    if let Err(e) = r {
        let (rb, rb_err) = rollback(h, a, &p).await;
        return Err(failed(&step, e, &out.completed, &rb, &rb_err));
    }
    out.completed.push(step);
    let mut start_errs = Vec::new();
    for c in &p.was_running {
        let start = c.verb_argv("start");
        match h.run(&start).await {
            Ok(()) => out.completed.push(start.join(" ")),
            Err(e) => start_errs.push(format!("{e:#}")),
        }
    }
    if !start_errs.is_empty() {
        bail!(
            "remounted '{}' on {} but consumers did not start: {}; completed: {}",
            a.mountpoint,
            p.to,
            start_errs.join("; "),
            out.completed.join("; ")
        );
    }
    Ok(out)
}

fn failed(
    step: &str,
    e: plugin_toolkit::anyhow::Error,
    completed: &[String],
    rollback: &[String],
    rollback_errors: &[String],
) -> plugin_toolkit::anyhow::Error {
    let list = |v: &[String]| {
        if v.is_empty() {
            "none".to_string()
        } else {
            v.join("; ")
        }
    };
    anyhow!(
        "{step}: {e:#}; completed: {}; rolled back: {}; rollback errors: {}",
        list(completed),
        list(rollback),
        list(rollback_errors)
    )
}

/// [MUTATES STATE] **Move a pinned NFS mount to another source.** Core calls
/// this for each mountpoint whose consumers bind it at start, after
/// `nfs.target-evidence` on the target reports `ready`. Records which
/// consumers are running, stops only those, drains every layer, mounts `to`
/// at the export's NFS version, verifies the source and a read, and starts
/// them again. Any failure unmounts the target, remounts `from`, restarts the
/// consumers, and returns an error. Requires admin, for dry runs too.
/// Dry-run unless `execute`.
#[orca_tool(domain = "nfs", verb = "consumer-remount", role = "admin")]
async fn nfs_consumer_remount(args: RemountArgs, ctx: &ToolCtx) -> Result<RemountOutput> {
    crate::authz::require_admin(ctx)?;
    consumer_remount(&LiveHost, &args).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, HashMap};

    fn mount(device: &str, mp: &str) -> Mount {
        Mount {
            device: device.into(),
            mountpoint: mp.into(),
            fstype: "nfs4".into(),
            health: None,
            layers: 1,
        }
    }

    struct Fake {
        table: RefCell<Vec<Mount>>,
        calls: RefCell<Vec<String>>,
        running: HashMap<String, bool>,
        dns: BTreeMap<&'static str, &'static str>,
        fail_on: Option<&'static str>,
        health: ServerHealth,
    }

    impl Fake {
        fn new(table: Vec<Mount>) -> Self {
            Fake {
                table: RefCell::new(table),
                calls: RefCell::new(Vec::new()),
                running: HashMap::from([("113".into(), true), ("114".into(), false)]),
                dns: BTreeMap::from([("willow", "10.0.0.10"), ("maple", "10.0.0.11")]),
                fail_on: None,
                health: ServerHealth::Healthy,
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }

        fn note(&self, s: String) -> Result<()> {
            let fail = self.fail_on.is_some_and(|f| s.starts_with(f));
            self.calls.borrow_mut().push(s.clone());
            if fail {
                bail!("injected failure: {s}");
            }
            Ok(())
        }
    }

    impl Host for Fake {
        async fn run(&self, a: &[String]) -> Result<()> {
            self.note(a.join(" "))?;
            if a[0] == "mount" {
                self.table.borrow_mut().push(Mount {
                    fstype: a[2].clone(),
                    ..mount(&a[5], &a[6])
                });
            }
            Ok(())
        }

        async fn query(&self, a: &[String]) -> Result<(bool, String)> {
            let id = a.last().unwrap();
            let up = self.running.get(id).copied().unwrap_or(false);
            Ok((
                true,
                if up {
                    "status: running"
                } else {
                    "status: stopped"
                }
                .into(),
            ))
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

        async fn probe(&self, _mp: &str) -> ServerHealth {
            self.health
        }

        async fn resolve(&self, host: &str) -> Result<BTreeSet<String>> {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok(BTreeSet::from([ip.to_string()]));
            }
            self.dns
                .get(host)
                .map(|a| BTreeSet::from([a.to_string()]))
                .with_context(|| format!("cannot resolve '{host}'; refusing"))
        }
    }

    fn pct(id: &str) -> Consumer {
        Consumer {
            kind: ConsumerKind::Pct,
            id: id.into(),
        }
    }

    fn args(execute: bool) -> RemountArgs {
        RemountArgs {
            mountpoint: "/mnt/media".into(),
            from: "willow:/mnt/user/media".into(),
            to: "maple:/mnt/user/media".into(),
            vers: 4,
            options: PINNED_MOUNT_OPTIONS.into(),
            consumers: vec![pct("113"), pct("114")],
            execute,
        }
    }

    fn on_willow() -> Fake {
        Fake::new(vec![mount("10.0.0.10:/mnt/user/media", "/mnt/media")])
    }

    #[test]
    fn classify_separates_wedged_from_down() {
        assert_eq!(classify(Health::Ok), ServerHealth::Healthy);
        assert_eq!(classify(Health::Timeout), ServerHealth::Wedged);
        assert_eq!(classify(Health::Stale), ServerHealth::Wedged);
        assert_eq!(classify(Health::Error), ServerHealth::Down);
        assert!(ServerHealth::Wedged.warrants_failover());
        assert!(!ServerHealth::Healthy.warrants_failover());
    }

    #[test]
    fn sources_parse_hosts_v6_and_trailing_slash() {
        let s = NfsSource::parse("willow:/mnt/user/data/").unwrap();
        assert_eq!(
            (s.host.as_str(), s.path.as_str()),
            ("willow", "/mnt/user/data")
        );
        let v6 = NfsSource::parse("[fd00::1]:/export").unwrap();
        assert_eq!(v6.host, "fd00::1");
        assert_eq!(v6.to_string(), "[fd00::1]:/export");
        assert!(NfsSource::parse("/dev/sda1").is_none());
        assert!(NfsSource::parse("willow:relative").is_none());
        assert!(NfsSource::required("to", "willow:/a/../b").is_err());
    }

    #[tokio::test]
    async fn address_literals_resolve_to_themselves_without_dns() {
        let a = resolve_live("10.0.0.10").await.unwrap();
        assert_eq!(a, BTreeSet::from(["10.0.0.10".to_string()]));
    }

    #[test]
    fn consumers_accept_only_single_safe_targets() {
        assert!(pct("113").validate().is_ok());
        assert!(pct("113; reboot").validate().is_err());
        let unit = |id: &str| Consumer {
            kind: ConsumerKind::Systemd,
            id: id.into(),
        };
        assert!(unit("jellyfin@media.service").validate().is_ok());
        assert!(unit("--now").validate().is_err());
        assert!(unit("a b").validate().is_err());
        assert!(unit("").validate().is_err());
    }

    #[test]
    fn running_state_is_read_per_runtime() {
        assert!(pct("1").is_running(true, "status: running\n"));
        assert!(!pct("1").is_running(true, "status: stopped\n"));
        let d = Consumer {
            kind: ConsumerKind::Docker,
            id: "plex".into(),
        };
        assert!(d.is_running(true, "true\n"));
        assert!(!d.is_running(false, "true\n"));
        let s = Consumer {
            kind: ConsumerKind::Systemd,
            id: "x.service".into(),
        };
        assert!(s.is_running(true, "active\n"));
        assert!(!s.is_running(false, "inactive\n"));
    }

    #[test]
    fn options_are_plain_and_version_free() {
        validate_options(PINNED_MOUNT_OPTIONS).unwrap();
        assert!(validate_options("soft,vers=4.2").is_err());
        assert!(validate_options("soft,,hard").is_err());
        assert!(validate_options("soft x").is_err());
    }

    #[test]
    fn mount_argv_follows_the_export_version() {
        let src = NfsSource::parse("maple:/e").unwrap();
        let v4 = mount_argv(4, "soft", &src, "/mnt/e").unwrap();
        assert_eq!(
            v4,
            argv(&["mount", "-t", "nfs4", "-o", "soft", "maple:/e", "/mnt/e"])
        );
        let v3 = mount_argv(3, "soft", &src, "/mnt/e").unwrap();
        assert_eq!(&v3[2..5], ["nfs", "-o", "vers=3,soft"]);
        assert!(mount_argv(2, "soft", &src, "/mnt/e").is_err());
    }

    fn evidence(exported: bool, entries: u64, age: Option<u64>) -> TargetEvidence {
        judge(
            TargetEvidence {
                node: "maple".into(),
                export: "/mnt/user/media".into(),
                exported,
                measured_at: 1,
                entries,
                newest_age_secs: age,
                ready: false,
                reasons: Vec::new(),
            },
            DEFAULT_MAX_TARGET_AGE_SECS,
        )
    }

    #[test]
    fn evidence_is_ready_only_when_exported_full_and_fresh() {
        assert!(evidence(true, 3, Some(60)).ready);
        let not = evidence(false, 3, Some(60));
        assert!(!not.ready && not.reasons[0].contains("not exported by maple"));
        assert!(!evidence(true, 0, None).ready);
        assert!(!evidence(true, 3, None).ready);
        assert!(!evidence(true, 3, Some(DEFAULT_MAX_TARGET_AGE_SECS + 1)).ready);
    }

    #[test]
    fn measure_counts_entries_and_newest_age() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), "x").unwrap();
        std::fs::create_dir(dir.path().join("b")).unwrap();
        let (n, age) = measure(dir.path(), SystemTime::now() + Duration::from_secs(5)).unwrap();
        assert_eq!(n, 2);
        assert!(age.unwrap() >= 4);
    }

    #[tokio::test]
    async fn health_requires_the_expected_source() {
        let f = on_willow();
        let ok = server_health(
            &f,
            &ProbeArgs {
                source: "willow:/mnt/user/media".into(),
                mountpoint: "/mnt/media".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(ok.health, ServerHealth::Healthy);
        let err = server_health(
            &f,
            &ProbeArgs {
                source: "maple:/mnt/user/media".into(),
                mountpoint: "/mnt/media".into(),
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("not maple"), "{err}");
        let err = server_health(
            &f,
            &ProbeArgs {
                source: "ghost:/mnt/user/media".into(),
                mountpoint: "/mnt/media".into(),
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("cannot resolve 'ghost'"), "{err}");
    }

    #[tokio::test]
    async fn dry_run_records_running_consumers_and_changes_nothing() {
        let f = on_willow();
        let out = consumer_remount(&f, &args(false)).await.unwrap();
        assert!(out.dry_run);
        assert_eq!(out.was_running, [pct("113")]);
        assert_eq!(
            out.plan,
            [
                "pct stop 113",
                "drain /mnt/media",
                &format!(
                    "mount -t nfs4 -o {PINNED_MOUNT_OPTIONS} maple:/mnt/user/media /mnt/media"
                ),
                "verify /mnt/media served by maple:/mnt/user/media and readable",
                "pct start 113",
            ]
        );
        assert!(f.calls().is_empty());
    }

    #[tokio::test]
    async fn remount_moves_only_running_consumers_and_verifies() {
        let f = on_willow();
        let out = consumer_remount(&f, &args(true)).await.unwrap();
        assert_eq!(
            f.calls(),
            [
                "pct stop 113".to_string(),
                "drain /mnt/media".into(),
                format!("mount -t nfs4 -o {PINNED_MOUNT_OPTIONS} maple:/mnt/user/media /mnt/media"),
                "pct start 113".into(),
            ]
        );
        assert_eq!(out.completed.len(), 5);
        assert_eq!(f.table.borrow()[0].device, "maple:/mnt/user/media");
    }

    #[tokio::test]
    async fn failed_mount_rolls_back_to_the_source_and_errors() {
        let mut f = on_willow();
        f.fail_on =
            Some("mount -t nfs4 -o soft,softreval,timeo=50,retrans=2,nconnect=4,actimeo=30 maple");
        let err = consumer_remount(&f, &args(true))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("rolled back"), "{err}");
        let calls = f.calls();
        let tail = &calls[calls.len() - 3..];
        assert_eq!(tail[0], "drain /mnt/media");
        assert!(
            tail[1].ends_with("willow:/mnt/user/media /mnt/media"),
            "{tail:?}"
        );
        assert_eq!(tail[2], "pct start 113");
        assert!(!calls.iter().any(|c| c == "pct start 114"));
    }

    #[tokio::test]
    async fn unreadable_target_rolls_back() {
        let mut f = on_willow();
        f.health = ServerHealth::Wedged;
        let err = consumer_remount(&f, &args(true))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("verify /mnt/media") && err.contains("Wedged"),
            "{err}"
        );
        assert!(f
            .table
            .borrow()
            .iter()
            .any(|m| m.device == "willow:/mnt/user/media"));
    }

    #[tokio::test]
    async fn refuses_drift_same_server_and_unresolvable_hosts() {
        let f = Fake::new(vec![mount("other:/x", "/mnt/media")]);
        let mut f = f;
        f.dns.insert("other", "10.0.0.99");
        let err = consumer_remount(&f, &args(false)).await.unwrap_err();
        assert!(
            err.to_string().contains("not 'willow:/mnt/user/media'"),
            "{err}"
        );

        let f = on_willow();
        let mut same = args(false);
        same.to = "10.0.0.10:/mnt/user/media2".into();
        let err = consumer_remount(&f, &same).await.unwrap_err();
        assert!(err.to_string().contains("same server"), "{err}");

        let mut ghost = args(false);
        ghost.to = "ghost:/mnt/user/media".into();
        let err = consumer_remount(&f, &ghost).await.unwrap_err();
        assert!(err.to_string().contains("cannot resolve 'ghost'"), "{err}");
        assert!(f.calls().is_empty());
    }

    #[tokio::test]
    async fn remount_refuses_non_admin_even_on_dry_run() {
        use crate::authz::testing::{assert_refused, ctx};
        for c in [ctx(None), ctx(Some("user"))] {
            assert_refused(&nfs_consumer_remount(args(false), &c).await.unwrap_err());
        }
    }

    #[tokio::test]
    async fn off_thread_times_out_without_blocking() {
        let r = off_thread(Duration::from_millis(50), || {
            std::thread::sleep(Duration::from_secs(2));
            1
        })
        .await;
        assert!(r.is_none());
    }
}
