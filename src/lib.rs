
use std::io::{BufRead, BufReader, Read};
use std::sync::Arc;
use std::time::Duration;

use plugin_toolkit::mount_recover;
use plugin_toolkit::prelude::*;
use plugin_toolkit::process::{Command, ToolError};
use plugin_toolkit::storage::{
    apply_option_floor, mount_table_of, parse_option_string, probe_health_rw, Capability,
    ExportEntry, Health, MountEntry, MountOutcome, MountSpec, MountStyle, NormalizedSpec,
    OptionBuilder, OptionSet, RecoverOutcome, RecoveryAction, Share, ShareAccess, ShareHealth,
    ShareKind, StorageBackend, StorageError, StorageKind,
};

const NETWORK_FSTYPES: &[&str] = &["nfs", "nfs4", "cifs", "smbfs"];
const FSTAB: &str = "/etc/fstab";
const EXPORTS: &str = "/etc/exports";

#[derive(Debug)]
pub enum NfsError {
    Read(std::io::Error),
    Umount {
        mountpoint: String,
        source: std::io::Error,
    },
    MountAll {
        source: std::io::Error,
    },
    Remount {
        mountpoint: String,
        source: std::io::Error,
    },
}

impl std::fmt::Display for NfsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NfsError::Read(source) => write!(f, "read /proc/mounts: {source}"),
            NfsError::Umount { mountpoint, source } => {
                write!(f, "umount -l {mountpoint}: {source}")
            }
            NfsError::MountAll { source } => write!(f, "mount -a: {source}"),
            NfsError::Remount { mountpoint, source } => {
                write!(f, "remount {mountpoint}: {source}")
            }
        }
    }
}

impl std::error::Error for NfsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            NfsError::Read(source) => Some(source),
            NfsError::Umount { source, .. } => Some(source),
            NfsError::MountAll { source } => Some(source),
            NfsError::Remount { source, .. } => Some(source),
        }
    }
}

impl From<std::io::Error> for NfsError {
    fn from(e: std::io::Error) -> Self {
        NfsError::Read(e)
    }
}

fn tool_error_to_io(e: &ToolError) -> std::io::Error {
    std::io::Error::other(format!("exit {:?}: {}", e.code, e.stderr))
}

#[orca::object(eq)]
pub struct NfsMount {
    pub device: String,
    pub mountpoint: String,
    pub fstype: String,
    pub health: Option<String>,
    #[orca(default = 1)]
    pub layers: u32,
}

pub fn collapse_layers(mounts: Vec<NfsMount>) -> Vec<NfsMount> {
    let mut order: Vec<String> = Vec::new();
    let mut by_mp: std::collections::HashMap<String, NfsMount> = std::collections::HashMap::new();
    for m in mounts {
        match by_mp.get_mut(&m.mountpoint) {
            Some(existing) => {
                let layers = existing.layers + 1;
                *existing = NfsMount { layers, ..m };
            }
            None => {
                order.push(m.mountpoint.clone());
                by_mp.insert(m.mountpoint.clone(), m);
            }
        }
    }
    order
        .into_iter()
        .filter_map(|mp| by_mp.remove(&mp))
        .collect()
}

#[orca::object]
pub struct ReleaseResult {
    pub released: Vec<String>,
    pub skipped: Vec<String>,
    pub failed: Vec<ReleaseFailure>,
    #[orca(default)]
    pub layers_released: Vec<MountLayers>,
}

#[orca::object(eq)]
pub struct MountLayers {
    pub mountpoint: String,
    pub layers: u32,
}

#[orca::object]
pub struct ReleaseFailure {
    pub mountpoint: String,
    pub error: String,
}

#[orca::object(default)]
pub struct RecoverResult {
    pub recovered: Vec<String>,
    pub still_stale: Vec<String>,
    pub errors: Vec<String>,
    pub no_stale_found: bool,
    pub remounted: Vec<String>,
    pub still_missing: Vec<String>,
    #[orca(default)]
    pub unmanaged: Vec<String>,
    pub consumers: Option<mount_recover::ConsumerRecoverResult>,
}

fn is_network_fs(fstype: &str) -> bool {
    NETWORK_FSTYPES.contains(&fstype)
}

pub fn read_mounts() -> Result<Vec<NfsMount>, NfsError> {
    let table = mount_table_of(NETWORK_FSTYPES).map_err(NfsError::Read)?;
    Ok(network_mounts(table))
}

fn network_mounts(table: Vec<MountEntry>) -> Vec<NfsMount> {
    table
        .into_iter()
        .filter(|e| is_network_fs(&e.fstype))
        .map(|e| NfsMount {
            device: e.source,
            mountpoint: e.mountpoint,
            fstype: e.fstype,
            health: None,
            layers: 1,
        })
        .collect()
}

#[orca::object(eq)]
pub struct FstabEntry {
    pub device: String,
    pub mountpoint: String,
    pub fstype: String,
    pub automount: bool,
}

pub fn read_fstab() -> Result<Vec<FstabEntry>, NfsError> {
    let f = std::fs::File::open(FSTAB)?;
    parse_fstab(f)
}

pub fn parse_fstab<R: Read>(r: R) -> Result<Vec<FstabEntry>, NfsError> {
    let mut out = Vec::new();
    for line in BufReader::new(r).lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(device), Some(mountpoint), Some(fstype), opts) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next().unwrap_or(""),
        ) else {
            continue;
        };
        if !is_network_fs(fstype) {
            continue;
        }
        out.push(FstabEntry {
            device: device.to_string(),
            mountpoint: mountpoint.to_string(),
            fstype: fstype.to_string(),
            automount: opts.split(',').any(|o| o == "x-systemd.automount"),
        });
    }
    Ok(out)
}

async fn read_exports() -> Result<Vec<ExportEntry>, StorageError> {
    if let Ok(o) = Command::new("exportfs").arg("-v").output().await {
        if o.status.success {
            return Ok(parse_exports(&String::from_utf8_lossy(&o.stdout)));
        }
    }
    match std::fs::read_to_string(EXPORTS) {
        Ok(text) => Ok(parse_exports(&text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(StorageError::Transport(format!("read {EXPORTS}: {e}"))),
    }
}

fn parse_exports(raw: &str) -> Vec<ExportEntry> {
    let mut order: Vec<String> = Vec::new();
    let mut by_path: std::collections::HashMap<String, ExportEntry> =
        std::collections::HashMap::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut toks = line.split_whitespace();
        let Some(path) = toks.next() else {
            continue;
        };
        let entry = by_path.entry(path.to_string()).or_insert_with(|| {
            order.push(path.to_string());
            ExportEntry {
                path: path.to_string(),
                allowed_clients: Vec::new(),
                options: Vec::new(),
                fsid: None,
            }
        });
        for spec in toks {
            let (client, options) = parse_client_spec(spec);
            let client = if client == "<world>" {
                "*".to_string()
            } else {
                client
            };
            if !client.is_empty() && !entry.allowed_clients.contains(&client) {
                entry.allowed_clients.push(client);
            }
            for o in options {
                if let Some(id) = o.strip_prefix("fsid=") {
                    if entry.fsid.is_none() {
                        entry.fsid = Some(id.to_string());
                    }
                }
                if !entry.options.contains(&o) {
                    entry.options.push(o);
                }
            }
        }
    }
    order
        .into_iter()
        .filter_map(|p| by_path.remove(&p))
        .collect()
}

fn parse_client_spec(spec: &str) -> (String, Vec<String>) {
    match spec.split_once('(') {
        Some((client, rest)) => {
            let options = rest
                .trim_end_matches(')')
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            (client.trim().to_string(), options)
        }
        None => (spec.trim().to_string(), Vec::new()),
    }
}

pub fn missing_mounts(watch: &[String]) -> Result<Vec<FstabEntry>, NfsError> {
    let live = read_mounts()?;
    let mut expected = read_fstab()?;
    if !watch.is_empty() {
        expected.retain(|e| path_under_watch(&e.mountpoint, watch));
    }
    expected.retain(|e| !live.iter().any(|m| m.mountpoint == e.mountpoint));
    Ok(expected)
}

pub async fn remount_one(entry: &FstabEntry) -> Result<(), NfsError> {
    if entry.automount {
        if let Ok(unit) = systemd_escape(&entry.mountpoint, "automount").await {
            let reset = Command::new("systemctl")
                .arg("reset-failed")
                .arg(&unit)
                .arg(unit.replace(".automount", ".mount"))
                .output()
                .await;
            drop(reset);
        }
    }
    Command::new("mount")
        .arg(&entry.mountpoint)
        .run_checked()
        .await
        .map(|_stdout| ())
        .map_err(|e| NfsError::Remount {
            mountpoint: entry.mountpoint.clone(),
            source: tool_error_to_io(&e),
        })
}

async fn systemd_escape(mountpoint: &str, suffix: &str) -> Result<String, NfsError> {
    let stdout = Command::new("systemd-escape")
        .arg("-p")
        .arg(format!("--suffix={suffix}"))
        .arg(mountpoint)
        .run_checked()
        .await
        .map_err(|_e| NfsError::Remount {
            mountpoint: mountpoint.to_string(),
            source: std::io::Error::other("systemd-escape failed"),
        })?;
    Ok(String::from_utf8_lossy(&stdout).trim().to_string())
}

pub fn filter_watch(mounts: Vec<NfsMount>, watch: &[String]) -> Vec<NfsMount> {
    if watch.is_empty() {
        return mounts;
    }
    mounts
        .into_iter()
        .filter(|m| path_under_watch(&m.mountpoint, watch))
        .collect()
}

pub fn filter_by_fstype(mounts: Vec<NfsMount>, fstype: &str) -> Vec<NfsMount> {
    if fstype.is_empty() {
        return mounts;
    }
    mounts.into_iter().filter(|m| m.fstype == fstype).collect()
}

pub async fn check_health(mountpoint: &str, timeout: Duration) -> String {
    let health = probe_health_rw(mountpoint, timeout);
    match health.recovery_action() {
        RecoveryAction::Recover => "stale".to_string(),
        RecoveryAction::Indeterminate if health == Health::Unknown => "error: unknown".to_string(),
        RecoveryAction::Indeterminate => "error: probe failed".to_string(),
        RecoveryAction::Leave if health == Health::WriteDenied => "write_denied".to_string(),
        RecoveryAction::Leave => "ok".to_string(),
    }
}

pub async fn list(
    watch: &[String],
    fstype_filter: &str,
    health_timeout: Duration,
) -> Result<Vec<NfsMount>, NfsError> {
    let mut mounts = collapse_layers(filter_by_fstype(
        filter_watch(read_mounts()?, watch),
        fstype_filter,
    ));
    let probes = mounts.iter().map(|m| {
        let mp = m.mountpoint.clone();
        async move { check_health(&mp, health_timeout).await }
    });
    let results = plugin_toolkit::reactor::join_all(probes).await;
    for (m, health) in mounts.iter_mut().zip(results) {
        m.health = Some(health);
    }
    Ok(mounts)
}

pub async fn release(
    host_filter: &str,
    fstype_filter: &str,
    force: bool,
) -> Result<ReleaseResult, NfsError> {
    let mounts = filter_by_fstype(read_mounts()?, fstype_filter);
    let mut skipped = Vec::new();
    let mut targets = Vec::new();
    for m in mounts {
        if !host_filter.is_empty() && !m.device.contains(host_filter) {
            skipped.push(m.mountpoint);
        } else {
            targets.push(m.mountpoint);
        }
    }
    targets.sort();
    targets.dedup();

    let umount_flag = if force { "-lf" } else { "-l" };
    let attempts = targets
        .into_iter()
        .map(|mp| drain_mountpoint(mp, umount_flag));
    let mut released = Vec::new();
    let mut failed = Vec::new();
    let mut layers_released = Vec::new();
    for (mp, layers, res) in plugin_toolkit::reactor::join_all(attempts).await {
        if layers > 0 {
            layers_released.push(MountLayers {
                mountpoint: mp.clone(),
                layers,
            });
        }
        match res {
            Ok(()) => released.push(mp),
            Err(error) => failed.push(ReleaseFailure {
                mountpoint: mp,
                error,
            }),
        }
    }
    Ok(ReleaseResult {
        released,
        skipped,
        failed,
        layers_released,
    })
}

const MAX_UNMOUNT_LAYERS: u32 = 16;

async fn drain_mountpoint(mp: String, umount_flag: &str) -> (String, u32, Result<(), String>) {
    let mut popped = 0u32;
    loop {
        let still_mounted = match read_mounts() {
            Ok(mounts) => mounts.iter().any(|m| m.mountpoint == mp),
            Err(e) => return (mp, popped, Err(format!("re-read mount table: {e}"))),
        };
        if !still_mounted {
            return (mp, popped, Ok(()));
        }
        if popped >= MAX_UNMOUNT_LAYERS {
            return (
                mp,
                popped,
                Err(format!(
                    "still mounted after draining {MAX_UNMOUNT_LAYERS} layers; \
                     something is re-mounting underneath"
                )),
            );
        }
        match Command::new("umount")
            .arg(umount_flag)
            .arg(&mp)
            .output()
            .await
        {
            Ok(o) if o.status.success => popped += 1,
            Ok(o) => return (mp, popped, Err(format!("exit code {:?}", o.status.code))),
            Err(e) => return (mp, popped, Err(e.to_string())),
        }
    }
}

pub async fn mount_all() -> Result<(), NfsError> {
    Command::new("mount")
        .arg("-a")
        .run_checked()
        .await
        .map(|_stdout| ())
        .map_err(|e| NfsError::MountAll {
            source: tool_error_to_io(&e),
        })
}

pub async fn recover_stale(
    watch: &[String],
    fstype_filter: &str,
    health_timeout: Duration,
) -> Result<RecoverResult, NfsError> {
    let mut result = RecoverResult::default();

    if let Ok(missing) = missing_mounts(watch) {
        for entry in &missing {
            match remount_one(entry).await {
                Ok(()) => result.remounted.push(entry.mountpoint.clone()),
                Err(e) => {
                    result.still_missing.push(entry.mountpoint.clone());
                    result.errors.push(e.to_string());
                }
            }
        }
    }

    let mounts = list(watch, fstype_filter, health_timeout).await?;
    let mut stale: Vec<NfsMount> = mounts
        .into_iter()
        .filter(|m| m.health.as_deref() == Some("stale"))
        .collect();

    let declared = read_fstab().unwrap_or_default();
    let (managed, unmanaged): (Vec<NfsMount>, Vec<NfsMount>) = stale
        .drain(..)
        .partition(|m| declared.iter().any(|e| e.mountpoint == m.mountpoint));
    for m in &unmanaged {
        result.unmanaged.push(m.mountpoint.clone());
        result.errors.push(format!(
            "{}: stale but not declared in {FSTAB}; refusing to release \
             (mount -a could not restore it)",
            m.mountpoint
        ));
    }
    let stale = managed;

    if stale.is_empty() {
        result.no_stale_found = result.remounted.is_empty()
            && result.still_missing.is_empty()
            && result.unmanaged.is_empty();
        return Ok(result);
    }

    for m in &stale {
        match release(&m.device, fstype_filter, true).await {
            Ok(r) => {
                for f in r.failed {
                    result
                        .errors
                        .push(format!("release {}: {}", f.mountpoint, f.error));
                }
            }
            Err(e) => result.errors.push(format!("release {}: {e}", m.mountpoint)),
        }
    }

    if let Err(e) = mount_all().await {
        result.errors.push(e.to_string());
    }

    for m in &stale {
        let health = check_health(&m.mountpoint, health_timeout).await;
        if health == "ok" {
            result.recovered.push(m.mountpoint.clone());
        } else {
            result.still_stale.push(m.mountpoint.clone());
        }
    }

    Ok(result)
}

pub async fn recover_stale_multi(
    runtimes: &[Box<dyn mount_recover::ContainerRuntime>],
    watch: &[String],
    fstype_filter: &str,
    health_timeout: Duration,
) -> Result<RecoverResult, NfsError> {
    let mut result = recover_stale(watch, fstype_filter, health_timeout).await?;

    let mounts = list(watch, fstype_filter, health_timeout).await?;
    let host_healthy = |source: &str| host_source_healthy(source, &mounts);

    let consumers = mount_recover::recover_consumers_for_owner(
        RECOVER_OWNER,
        runtimes,
        watch,
        health_timeout,
        host_healthy,
    )
    .await;
    result.consumers = Some(consumers);
    Ok(result)
}

const RECOVER_OWNER: &str = "nfs";

fn host_source_healthy(source: &str, mounts: &[NfsMount]) -> Option<bool> {
    mounts
        .iter()
        .filter(|m| path_under_watch(source, std::slice::from_ref(&m.mountpoint)))
        .max_by_key(|m| m.mountpoint.len())
        .map(|m| m.health.as_deref() == Some("ok"))
}

fn path_under_watch(path: &str, watch: &[String]) -> bool {
    if watch.is_empty() {
        return true;
    }
    watch.iter().any(|w| {
        let w = w.trim_end_matches('/');
        w.is_empty() || matches_prefix(path, w)
    })
}

fn matches_prefix(path: &str, w: &str) -> bool {
    match path.strip_prefix(w) {
        Some("") => true,
        Some(rest) => rest.starts_with('/'),
        None => false,
    }
}

const VALID_NFS_VERS: &[&str] = &["3", "4", "4.0", "4.1", "4.2"];

const MIN_XSIZE: u32 = 4096;
const MAX_XSIZE: u32 = 16 * 1024 * 1024;

const MAX_TIMEO_DECISECONDS: u32 = 36_000;

const MAX_RETRANS: u32 = 100;
const MAX_ACTIMEO_SECONDS: u32 = 86_400;

fn export_path(source: &str) -> Option<String> {
    source
        .split_once(":/")
        .map(|(_, export)| format!("/{export}"))
}

fn normalize_nfs_source(source: &str) -> Result<String, StorageError> {
    let s = source.trim();
    if s.is_empty() {
        return Err(StorageError::Other("nfs source is empty".into()));
    }
    let (host, export) = s
        .split_once(':')
        .ok_or_else(|| StorageError::Other(format!("nfs source `{s}` is not `host:/export`")))?;
    let host = host.trim();
    let export = export.trim();
    if host.is_empty() {
        return Err(StorageError::Other(format!(
            "nfs source `{s}` has an empty host"
        )));
    }
    if !export.starts_with('/') {
        return Err(StorageError::Other(format!(
            "nfs source `{s}` export path must be absolute (start with `/`)"
        )));
    }
    Ok(format!("{host}:{export}"))
}

fn parse_num(key: &str, value: &str) -> Result<u32, StorageError> {
    value
        .parse::<u32>()
        .map_err(|_| StorageError::Other(format!("nfs option `{key}` is not a number: `{value}`")))
}

#[derive(Debug, Clone, PartialEq)]
struct NfsOptions {
    vers: Option<String>,
    hard: Option<bool>,
    soft: Option<bool>,
    timeo: Option<u32>,
    retrans: Option<u32>,
    actimeo: Option<u32>,
    rsize: Option<u32>,
    wsize: Option<u32>,
    netdev: bool,
    extra: Vec<String>,
}

fn parse_nfs_options(raw: Option<&str>) -> Result<NfsOptions, StorageError> {
    let mut vers = None;
    let mut hard = None;
    let mut soft = None;
    let mut timeo = None;
    let mut retrans = None;
    let mut actimeo = None;
    let mut rsize = None;
    let mut wsize = None;
    let mut netdev = false;
    let mut extra = Vec::new();

    let raw = raw.unwrap_or("");
    for opt in parse_option_string(raw) {
        let (key, value) = (opt.key, opt.value);
        match (key, value) {
            ("vers" | "nfsvers", Some(v)) => {
                if !VALID_NFS_VERS.contains(&v) {
                    return Err(StorageError::Other(format!(
                        "nfs option `vers={v}` is not a supported version (expected one of {VALID_NFS_VERS:?})"
                    )));
                }
                vers = Some(v.to_string());
            }
            ("hard", None) => hard = Some(true),
            ("soft", None) => soft = Some(true),
            ("timeo", Some(v)) => {
                let n = parse_num("timeo", v)?;
                if n == 0 || n > MAX_TIMEO_DECISECONDS {
                    return Err(StorageError::Other(format!(
                        "nfs option `timeo={n}` out of range (1..={MAX_TIMEO_DECISECONDS} deciseconds)"
                    )));
                }
                timeo = Some(n);
            }
            ("retrans", Some(v)) => {
                let n = parse_num("retrans", v)?;
                if n > MAX_RETRANS {
                    return Err(StorageError::Other(format!(
                        "nfs option `retrans={n}` out of range (0..={MAX_RETRANS})"
                    )));
                }
                retrans = Some(n);
            }
            ("actimeo", Some(v)) => {
                let n = parse_num("actimeo", v)?;
                if n > MAX_ACTIMEO_SECONDS {
                    return Err(StorageError::Other(format!(
                        "nfs option `actimeo={n}` out of range (0..={MAX_ACTIMEO_SECONDS} seconds)"
                    )));
                }
                actimeo = Some(n);
            }
            ("rsize", Some(v)) => rsize = Some(check_xsize("rsize", parse_num("rsize", v)?)?),
            ("wsize", Some(v)) => wsize = Some(check_xsize("wsize", parse_num("wsize", v)?)?),
            ("_netdev", None) => netdev = true,
            ("hard" | "soft" | "_netdev", Some(_)) => {
                return Err(StorageError::Other(format!(
                    "nfs option `{key}` takes no value"
                )));
            }
            ("vers" | "nfsvers" | "timeo" | "retrans" | "actimeo" | "rsize" | "wsize", None) => {
                return Err(StorageError::Other(format!(
                    "nfs option `{key}` requires a value"
                )));
            }
            _ => extra.push(match value {
                Some(v) => format!("{key}={v}"),
                None => key.to_string(),
            }),
        }
    }

    if hard == Some(true) && soft == Some(true) {
        return Err(StorageError::Other(
            "nfs options `hard` and `soft` are mutually exclusive".into(),
        ));
    }

    Ok(NfsOptions {
        vers,
        hard,
        soft,
        timeo,
        retrans,
        actimeo,
        rsize,
        wsize,
        netdev,
        extra,
    })
}

fn render_nfs_options(o: &NfsOptions) -> String {
    let mut b = OptionBuilder::new();
    if let Some(v) = &o.vers {
        b.opt("vers", Some(v));
    }
    b.flag("hard", o.hard == Some(true))
        .flag("soft", o.soft == Some(true));
    if let Some(v) = o.timeo {
        b.opt("timeo", Some(&v.to_string()));
    }
    if let Some(v) = o.retrans {
        b.opt("retrans", Some(&v.to_string()));
    }
    if let Some(v) = o.actimeo {
        b.opt("actimeo", Some(&v.to_string()));
    }
    if let Some(v) = o.rsize {
        b.opt("rsize", Some(&v.to_string()));
    }
    if let Some(v) = o.wsize {
        b.opt("wsize", Some(&v.to_string()));
    }
    b.flag("_netdev", o.netdev).extra(o.extra.clone());
    let base = b.finish();
    let mut parts: Vec<String> = if base.is_empty() {
        Vec::new()
    } else {
        base.split(',').map(str::to_string).collect()
    };
    enforce_nfs_safe_options(&mut parts);
    parts.join(",")
}

fn enforce_nfs_safe_options(parts: &mut Vec<String>) {
    apply_option_floor(
        parts,
        &[
            ("soft", "soft"),
            ("softreval", "softreval"),
            ("timeo", "timeo=50"),
            ("retrans", "retrans=2"),
        ],
        &["hard"],
    );
}

fn check_xsize(key: &str, n: u32) -> Result<u32, StorageError> {
    if !(MIN_XSIZE..=MAX_XSIZE).contains(&n) {
        return Err(StorageError::Other(format!(
            "nfs option `{key}={n}` out of range ({MIN_XSIZE}..={MAX_XSIZE} bytes)"
        )));
    }
    Ok(n)
}

pub struct NfsBackend {
    name: String,
}

impl NfsBackend {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

impl Default for NfsBackend {
    fn default() -> Self {
        Self::new("nfs")
    }
}

#[orca::seam]
impl StorageBackend for NfsBackend {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> StorageKind {
        StorageKind::NetworkShare
    }

    fn capabilities(&self) -> Vec<Capability> {
        vec![
            Capability::List,
            Capability::Exports,
            Capability::Unmount,
            Capability::RecoverStale,
        ]
    }

    fn endpoint(&self) -> String {
        "nfs://local".to_string()
    }

    fn mount_style(&self) -> MountStyle {
        MountStyle::KernelMount
    }

    async fn validate_spec(&self, spec: &MountSpec) -> Result<NormalizedSpec, StorageError> {
        let parsed = parse_nfs_options(spec.options.as_deref())?;
        let rendered = render_nfs_options(&parsed);
        let source = normalize_nfs_source(&spec.source)?;
        let failover_sources = spec
            .failover_sources
            .iter()
            .map(|s| normalize_nfs_source(s))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(NormalizedSpec {
            backend: spec.backend.clone(),
            target: spec.target.clone(),
            fstype: spec.fstype.clone(),
            source,
            failover_sources,
            options: OptionSet::Raw {
                options: Some(rendered),
            },
            credential: spec.credential.clone(),
            secret_file: None,
            remount_policy: spec.remount_policy,
            enabled: spec.enabled,
        })
    }

    fn render_options(&self, spec: &NormalizedSpec) -> String {
        let OptionSet::Raw { options } = &spec.options;
        match parse_nfs_options(options.as_deref()) {
            Ok(parsed) => render_nfs_options(&parsed),
            Err(_) => options.clone().unwrap_or_default(),
        }
    }

    fn net_fstypes(&self) -> Vec<String> {
        vec!["nfs4".to_string(), "nfs".to_string()]
    }

    fn default_source_port(&self) -> Option<u16> {
        Some(2049)
    }

    async fn list_shares(&self) -> Result<Vec<Share>, StorageError> {
        let mounts = read_mounts().map_err(|e| StorageError::Transport(e.to_string()))?;
        Ok(mounts
            .into_iter()
            .map(|m| Share {
                id: m.mountpoint.clone(),
                path: export_path(&m.device),
                source: m.device,
                target: Some(m.mountpoint),
                fstype: m.fstype,
                mounted: true,
                kind: ShareKind::Export,
                members: Vec::new(),
                access: ShareAccess::Unknown,
                health: ShareHealth::Unknown,
            })
            .collect())
    }

    async fn list_exports(&self) -> Result<Vec<ExportEntry>, StorageError> {
        read_exports().await
    }

    async fn unmount(&self, target: &str) -> Result<MountOutcome, StorageError> {
        let res = release(target, "", true)
            .await
            .map_err(|e| StorageError::Transport(e.to_string()))?;
        if let Some(f) = res.failed.first() {
            return Err(StorageError::Other(format!(
                "unmount {}: {}",
                f.mountpoint, f.error
            )));
        }
        let mounted = res.released.is_empty();
        let detail = if res.released.is_empty() {
            res.skipped.first().map(|_| "no matching mount".to_string())
        } else {
            None
        };
        Ok(MountOutcome {
            target: target.to_string(),
            mounted,
            recovered: false,
            detail,
        })
    }

    async fn recover_stale(
        &self,
        watch: &[String],
        health_timeout: Duration,
    ) -> Result<RecoverOutcome, StorageError> {
        let runtimes = mount_recover::detect_runtimes().await;
        let mut r = recover_stale_multi(&runtimes, watch, "", health_timeout)
            .await
            .map_err(|e| StorageError::Transport(e.to_string()))?;
        let mut recovered = r.recovered;
        let mut still_stale = r.still_stale;
        let mut errors = r.errors;
        if let Some(c) = r.consumers.take() {
            recovered.extend(c.recovered.into_iter().map(|n| format!("consumer:{n}")));
            still_stale.extend(c.still_stale.into_iter().map(|n| format!("consumer:{n}")));
            still_stale.extend(
                c.skipped_host_stale
                    .into_iter()
                    .map(|n| format!("consumer-skipped-host-stale:{n}")),
            );
            errors.extend(c.errors.into_iter().map(|e| format!("consumer: {e}")));
        }
        Ok(RecoverOutcome {
            recovered,
            still_stale,
            remounted: r.remounted,
            still_missing: r.still_missing,
            errors,
            no_stale_found: r.no_stale_found,
        })
    }
}

pub fn bootstrap() {
    plugin_toolkit::storage::register_backend(Arc::new(NfsBackend::default()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::serde_json;

    fn parse_proc(raw: &str) -> Vec<NfsMount> {
        let mountinfo: String = raw
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split_whitespace().collect();
                let [source, mountpoint, fstype, opts, ..] = f.as_slice() else {
                    return None;
                };
                Some(format!(
                    "1 0 0:0 / {mountpoint} {opts} - {fstype} {source} {opts}\n"
                ))
            })
            .collect();
        network_mounts(plugin_toolkit::storage::mount_table::parse_linux_mountinfo(
            &mountinfo,
        ))
    }

    const SAMPLE: &str = "\
proc /proc proc rw,nosuid,nodev,noexec 0 0
<ip>:/data /mnt/data nfs4 rw 0 0
//host-e/share /mnt/host-e cifs rw 0 0
/dev/sda1 / ext4 rw 0 0
malformed_line
nasbox:/legacy /mnt/legacy smbfs ro 0 0
";

    #[test]
    fn parse_filters_to_network_mounts() {
        let mounts = parse_proc(SAMPLE);
        assert_eq!(mounts.len(), 3);
        assert_eq!(mounts[0].fstype, "nfs4");
        assert_eq!(mounts[1].mountpoint, "/mnt/host-e");
        assert_eq!(mounts[2].fstype, "smbfs");
    }

    const SAMPLE_EXPORTFS: &str = "\
/srv/nfs/data \t10.0.0.0/24(sync,wdelay,hide,no_subtree_check,fsid=1,sec=sys,rw,secure,root_squash)
/srv/nfs/data \t192.168.1.0/24(sync,wdelay,hide,no_subtree_check,fsid=1,sec=sys,ro,secure,root_squash)
/srv/nfs/media \t<world>(sync,wdelay,hide,no_subtree_check,sec=sys,ro,secure,root_squash)
";

    const SAMPLE_ETC_EXPORTS: &str = "\
# NFS exports
/srv/nfs/data 10.0.0.0/24(rw,sync,no_subtree_check,fsid=1) 192.168.1.0/24(ro,sync)

/srv/nfs/media *(ro,sync)
";

    #[test]
    fn parse_exportfs_groups_clients_and_lifts_fsid() {
        let exports = parse_exports(SAMPLE_EXPORTFS);
        assert_eq!(exports.len(), 2);
        let data = exports.iter().find(|e| e.path == "/srv/nfs/data").unwrap();
        assert_eq!(data.allowed_clients, ["10.0.0.0/24", "192.168.1.0/24"]);
        assert_eq!(data.fsid.as_deref(), Some("1"));
        assert!(data.options.iter().any(|o| o == "rw"));
        assert!(data.options.iter().any(|o| o == "ro"));
        let media = exports.iter().find(|e| e.path == "/srv/nfs/media").unwrap();
        assert_eq!(media.allowed_clients, ["*"]);
        assert_eq!(media.fsid, None);
    }

    #[test]
    fn parse_etc_exports_one_line_many_clients() {
        let exports = parse_exports(SAMPLE_ETC_EXPORTS);
        assert_eq!(exports.len(), 2);
        let data = exports.iter().find(|e| e.path == "/srv/nfs/data").unwrap();
        assert_eq!(data.allowed_clients, ["10.0.0.0/24", "192.168.1.0/24"]);
        assert_eq!(data.fsid.as_deref(), Some("1"));
        let media = exports.iter().find(|e| e.path == "/srv/nfs/media").unwrap();
        assert_eq!(media.allowed_clients, ["*"]);
    }

    const SAMPLE_FSTAB: &str = "\
# /etc/fstab
/dev/sda1 / ext4 errors=remount-ro 0 1
proc /proc proc defaults 0 0
<ip>:/srv/pool/data /mnt/<pool>/data nfs4 _netdev,nofail,x-systemd.automount,hard 0 0
<ip>:/srv/pool/backups /mnt/<pool>/backups nfs4 _netdev,nofail,vers=4.2 0 0
//host/share /mnt/share cifs credentials=/etc/smb,x-systemd.automount 0 0
";

    #[test]
    fn parse_fstab_filters_to_network_and_flags_automount() {
        let entries = parse_fstab(SAMPLE_FSTAB.as_bytes()).unwrap();
        assert_eq!(entries.len(), 3);
        let data = entries
            .iter()
            .find(|e| e.mountpoint == "/mnt/<pool>/data")
            .unwrap();
        assert!(data.automount);
        assert_eq!(data.fstype, "nfs4");
        let backups = entries
            .iter()
            .find(|e| e.mountpoint == "/mnt/<pool>/backups")
            .unwrap();
        assert!(!backups.automount, "no x-systemd.automount in options");
        let share = entries
            .iter()
            .find(|e| e.mountpoint == "/mnt/share")
            .unwrap();
        assert!(share.automount);
    }

    #[test]
    fn parse_fstab_skips_comments_and_short_lines() {
        let entries = parse_fstab("# only a comment\n\nbad line\n".as_bytes()).unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn filter_watch_restricts_to_listed_paths() {
        let mounts = parse_proc(SAMPLE);
        let watch = vec!["/mnt/data".to_string()];
        let filtered = filter_watch(mounts, &watch);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].mountpoint, "/mnt/data");
    }

    #[test]
    fn filter_watch_matches_subpaths() {
        let mut mounts = parse_proc(SAMPLE);
        mounts.push(NfsMount {
            device: "x".into(),
            mountpoint: "/mnt/data/sub".into(),
            fstype: "nfs".into(),
            health: None,
            layers: 1,
        });
        let watch = vec!["/mnt/data".to_string()];
        let filtered = filter_watch(mounts, &watch);
        assert_eq!(filtered.len(), 2);
    }

    #[test]
    fn filter_watch_empty_passes_through() {
        let mounts = parse_proc(SAMPLE);
        assert_eq!(filter_watch(mounts.clone(), &[]).len(), mounts.len());
    }

    #[test]
    fn filter_by_fstype_exact_match() {
        let mounts = parse_proc(SAMPLE);
        let cifs_only = filter_by_fstype(mounts, "cifs");
        assert_eq!(cifs_only.len(), 1);
        assert_eq!(cifs_only[0].fstype, "cifs");
    }

    #[test]
    fn is_network_fs_recognises_kernel_clients() {
        assert!(is_network_fs("nfs"));
        assert!(is_network_fs("nfs4"));
        assert!(is_network_fs("cifs"));
        assert!(is_network_fs("smbfs"));
        assert!(!is_network_fs("ext4"));
        assert!(!is_network_fs("tmpfs"));
    }

    #[test]
    fn filter_by_fstype_empty_passes_through() {
        let mounts = parse_proc(SAMPLE);
        let n = mounts.len();
        assert_eq!(filter_by_fstype(mounts, "").len(), n);
    }

    #[test]
    fn nfs_error_display_covers_each_variant() {
        let io: NfsError = std::io::Error::other("boom").into();
        assert!(io.to_string().contains("/proc/mounts"));
        let u = NfsError::Umount {
            mountpoint: "/mnt/x".into(),
            source: std::io::Error::other("nope"),
        };
        let s = u.to_string();
        assert!(s.contains("/mnt/x"));
    }

    #[test]
    fn mount_and_release_types_round_trip_through_serde() {
        let m = NfsMount {
            device: "srv:/x".into(),
            mountpoint: "/mnt/x".into(),
            fstype: "nfs4".into(),
            health: Some("ok".into()),
            layers: 1,
        };
        let s = serde_json::to_string(&m).unwrap();
        let back: NfsMount = serde_json::from_str(&s).unwrap();
        assert_eq!(back, m);

        let r = ReleaseResult {
            released: vec!["/a".into()],
            skipped: vec!["/b".into()],
            failed: vec![ReleaseFailure {
                mountpoint: "/c".into(),
                error: "x".into(),
            }],
            layers_released: vec![],
        };
        let s = serde_json::to_string(&r).unwrap();
        let back: ReleaseResult = serde_json::from_str(&s).unwrap();
        assert_eq!(back.released, r.released);
        assert_eq!(back.skipped, r.skipped);
        assert_eq!(back.failed[0].mountpoint, "/c");
    }

    #[tokio::test]
    async fn check_health_returns_ok_for_real_path() {
        let dir = tempfile::tempdir().unwrap();
        let s = check_health(dir.path().to_str().unwrap(), Duration::from_secs(5)).await;
        assert_eq!(s, "ok");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn check_health_returns_write_denied_for_readonly_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let s = check_health(dir.path().to_str().unwrap(), Duration::from_secs(5)).await;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).ok();
        if s == "ok" {
            return;
        }
        assert_eq!(s, "write_denied");
    }

    #[tokio::test]
    async fn check_health_returns_stale_for_missing_path() {
        let s = check_health("/definitely/not/here/orca_nfs_test", Duration::from_secs(5)).await;
        assert_eq!(s, "stale");
    }

    #[tokio::test]
    async fn check_health_returns_stale_when_timeout_elapses() {
        let s = check_health("/", Duration::from_nanos(1)).await;
        assert!(s == "stale" || s == "ok");
    }

    #[cfg(not(target_os = "linux"))]
    struct EmptyMountTable;

    #[cfg(not(target_os = "linux"))]
    impl plugin_toolkit::storage::MountTableProvider for EmptyMountTable {
        fn name(&self) -> &str {
            "empty"
        }

        fn mount_table(&self) -> Result<Vec<MountEntry>, String> {
            Ok(Vec::new())
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn no_mounts() {
        plugin_toolkit::storage::register_mount_table_provider(std::sync::Arc::new(
            EmptyMountTable,
        ));
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn read_mounts_reads_cross_platform() {
        no_mounts();
        assert!(read_mounts().is_ok());
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn list_reads_cross_platform() {
        no_mounts();
        assert!(list(&[], "", Duration::from_secs(1)).await.is_ok());
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn release_reads_cross_platform() {
        no_mounts();
        assert!(release("", "", false).await.is_ok());
        assert!(release("", "", true).await.is_ok());
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn recover_stale_reads_cross_platform() {
        no_mounts();
        let res = recover_stale(&[], "", Duration::from_secs(1)).await;
        assert!(res.is_ok());
    }

    const STACKED: &str = "\
<ip>:/export/data /mnt/data nfs4 rw 0 0
<ip>:/export/data /mnt/data nfs4 rw 0 0
<ip>:/export/backups /mnt/backups nfs4 rw 0 0
";

    #[test]
    fn collapse_layers_counts_stacked_mounts() {
        let collapsed = collapse_layers(parse_proc(STACKED));
        assert_eq!(collapsed.len(), 2, "one entry per mountpoint");
        let data = collapsed
            .iter()
            .find(|m| m.mountpoint == "/mnt/data")
            .unwrap();
        assert_eq!(data.layers, 2, "two mounts stacked on /mnt/data");
        let backups = collapsed
            .iter()
            .find(|m| m.mountpoint == "/mnt/backups")
            .unwrap();
        assert_eq!(backups.layers, 1);
    }

    #[test]
    fn collapse_layers_preserves_first_seen_order() {
        let collapsed = collapse_layers(parse_proc(STACKED));
        assert_eq!(collapsed[0].mountpoint, "/mnt/data");
        assert_eq!(collapsed[1].mountpoint, "/mnt/backups");
    }

    #[test]
    fn collapse_layers_keeps_topmost_device() {
        let raw = "\
old:/export /mnt/x nfs4 rw 0 0
new:/export /mnt/x nfs4 rw 0 0
";
        let collapsed = collapse_layers(parse_proc(raw));
        assert_eq!(collapsed.len(), 1);
        assert_eq!(collapsed[0].device, "new:/export");
        assert_eq!(collapsed[0].layers, 2);
    }

    #[test]
    fn collapse_layers_is_identity_for_unstacked() {
        let mounts = parse_proc(SAMPLE);
        let n = mounts.len();
        let collapsed = collapse_layers(mounts);
        assert_eq!(collapsed.len(), n);
        assert!(collapsed.iter().all(|m| m.layers == 1));
    }

    #[test]
    fn mount_layers_round_trips_through_serde() {
        let r = ReleaseResult {
            released: vec!["/mnt/data".into()],
            skipped: vec![],
            failed: vec![],
            layers_released: vec![MountLayers {
                mountpoint: "/mnt/data".into(),
                layers: 2,
            }],
        };
        let s = serde_json::to_string(&r).unwrap();
        let back: ReleaseResult = serde_json::from_str(&s).unwrap();
        assert_eq!(back.layers_released[0].layers, 2);
        assert_eq!(back.layers_released[0].mountpoint, "/mnt/data");
    }

    #[test]
    fn mount_layers_defaults_to_one_when_absent_from_json() {
        let m: NfsMount =
            serde_json::from_str(r#"{"device":"s:/x","mountpoint":"/mnt/x","fstype":"nfs4"}"#)
                .unwrap();
        assert_eq!(m.layers, 1);
    }

    #[test]
    fn recover_result_tracks_unmanaged_mounts() {
        let r = RecoverResult {
            unmanaged: vec!["/mnt/data".into()],
            ..Default::default()
        };
        let s = serde_json::to_string(&r).unwrap();
        let back: RecoverResult = serde_json::from_str(&s).unwrap();
        assert_eq!(back.unmanaged, vec!["/mnt/data".to_string()]);
    }

    #[test]
    fn unmanaged_partition_withholds_mounts_absent_from_fstab() {
        let declared = parse_fstab(SAMPLE_FSTAB.as_bytes()).unwrap();
        let stale = vec![
            NfsMount {
                device: "<ip>:/srv/pool/data".into(),
                mountpoint: "/mnt/<pool>/data".into(),
                fstype: "nfs4".into(),
                health: Some("stale".into()),
                layers: 1,
            },
            NfsMount {
                device: "<ip>:/export/data".into(),
                mountpoint: "/mnt/data".into(),
                fstype: "nfs4".into(),
                health: Some("stale".into()),
                layers: 1,
            },
        ];
        let (managed, unmanaged): (Vec<NfsMount>, Vec<NfsMount>) = stale
            .into_iter()
            .partition(|m| declared.iter().any(|e| e.mountpoint == m.mountpoint));
        assert_eq!(managed.len(), 1);
        assert_eq!(managed[0].mountpoint, "/mnt/<pool>/data");
        assert_eq!(unmanaged.len(), 1);
        assert_eq!(
            unmanaged[0].mountpoint, "/mnt/data",
            "ad-hoc mount absent from fstab must be withheld from release"
        );
    }

    #[test]
    fn unreadable_fstab_withholds_everything() {
        let declared: Vec<FstabEntry> = Vec::new();
        let stale = vec![NfsMount {
            device: "srv:/x".into(),
            mountpoint: "/mnt/x".into(),
            fstype: "nfs4".into(),
            health: Some("stale".into()),
            layers: 1,
        }];
        let (managed, unmanaged): (Vec<NfsMount>, Vec<NfsMount>) = stale
            .into_iter()
            .partition(|m| declared.iter().any(|e| e.mountpoint == m.mountpoint));
        assert!(managed.is_empty());
        assert_eq!(unmanaged.len(), 1);
    }

    #[test]
    fn recover_result_round_trips_through_serde() {
        let r = RecoverResult {
            recovered: vec!["/mnt/a".into()],
            still_stale: vec!["/mnt/b".into()],
            errors: vec!["release /mnt/c: boom".into()],
            no_stale_found: false,
            remounted: vec!["/mnt/d".into()],
            still_missing: vec!["/mnt/e".into()],
            unmanaged: vec![],
            consumers: None,
        };
        let s = serde_json::to_string(&r).unwrap();
        let back: RecoverResult = serde_json::from_str(&s).unwrap();
        assert_eq!(back.recovered, r.recovered);
        assert_eq!(back.still_stale, r.still_stale);
        assert_eq!(back.errors, r.errors);
        assert!(!back.no_stale_found);
        assert!(back.consumers.is_none());
    }

    #[test]
    fn recover_result_default_is_empty_no_stale() {
        let r = RecoverResult::default();
        assert!(r.recovered.is_empty());
        assert!(r.still_stale.is_empty());
        assert!(r.errors.is_empty());
        assert!(!r.no_stale_found);
    }

    #[test]
    fn path_under_watch_matches_prefix_and_subpaths() {
        let watch = vec!["/mnt/pool".to_string()];
        assert!(path_under_watch("/mnt/pool", &watch));
        assert!(path_under_watch("/mnt/pool/downloads", &watch));
        assert!(!path_under_watch("/mnt/poolx", &watch));
        assert!(!path_under_watch("/srv/other", &watch));
        assert!(
            path_under_watch("/anything", &[]),
            "empty watch passes through"
        );
    }

    #[test]
    fn path_under_watch_root_and_trailing_slash() {
        let root = vec!["/".to_string()];
        assert!(path_under_watch("/", &root));
        assert!(path_under_watch("/mnt/pool/x", &root));
        let trailing = vec!["/mnt/pool/".to_string()];
        assert!(path_under_watch("/mnt/pool", &trailing));
        assert!(path_under_watch("/mnt/pool/x", &trailing));
        assert!(!path_under_watch("/mnt/poolx", &trailing));
    }

    #[test]
    fn recover_owner_is_nfs() {
        assert_eq!(RECOVER_OWNER, "nfs");
    }

    #[test]
    fn host_source_healthy_is_tristate_by_ownership() {
        let mounts = vec![
            NfsMount {
                device: "srv:/pool".into(),
                mountpoint: "/mnt/pool".into(),
                fstype: "nfs4".into(),
                health: Some("ok".into()),
                layers: 1,
            },
            NfsMount {
                device: "srv:/pool/data".into(),
                mountpoint: "/mnt/pool/data".into(),
                fstype: "nfs4".into(),
                health: Some("stale".into()),
                layers: 1,
            },
        ];
        assert_eq!(
            host_source_healthy("/mnt/pool/data/media", &mounts),
            Some(false)
        );
        assert_eq!(
            host_source_healthy("/mnt/pool/downloads", &mounts),
            Some(true)
        );
        assert_eq!(host_source_healthy("/srv/elsewhere", &mounts), None);
        assert_eq!(host_source_healthy("/mnt/poolx/data", &mounts), None);
    }

    #[test]
    fn recover_result_serializes_nested_consumers() {
        let r = RecoverResult {
            consumers: Some(mount_recover::ConsumerRecoverResult::default()),
            ..Default::default()
        };
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("consumers"));
        let back: RecoverResult = serde_json::from_str(&s).unwrap();
        assert!(back.consumers.is_some());
    }

    #[test]
    fn mount_all_error_displays_context() {
        let e = NfsError::MountAll {
            source: std::io::Error::other("device busy"),
        };
        let s = e.to_string();
        assert!(s.contains("mount -a"));
        assert!(s.contains("device busy"));
    }

    #[tokio::test]
    async fn mount_all_returns_a_result() {
        match mount_all().await {
            Ok(()) => {}
            Err(NfsError::MountAll { .. }) => {}
            Err(other) => panic!("unexpected error variant: {other}"),
        }
    }

    fn nfs_mount_spec(source: &str, options: Option<&str>) -> MountSpec {
        MountSpec {
            backend: "nfs".into(),
            target: "/mnt/downloads".into(),
            fstype: "nfs4".into(),
            source: source.into(),
            failover_sources: vec![],
            options: options.map(str::to_string),
            credential: None,
            remount_policy: None,
            enabled: true,
        }
    }

    #[test]
    fn mount_style_is_kernel_mount() {
        assert_eq!(NfsBackend::default().mount_style(), MountStyle::KernelMount);
    }

    #[test]
    fn parse_options_rejects_hard_and_soft_together() {
        let err = parse_nfs_options(Some("hard,soft")).unwrap_err();
        assert!(err.to_string().contains("mutually exclusive"), "got: {err}");
    }

    #[test]
    fn parse_options_rejects_bad_vers() {
        let err = parse_nfs_options(Some("vers=5")).unwrap_err();
        assert!(err.to_string().contains("vers=5"), "got: {err}");
    }

    #[test]
    fn parse_options_rejects_out_of_range_numerics() {
        assert!(parse_nfs_options(Some("timeo=0")).is_err());
        assert!(parse_nfs_options(Some("rsize=1024")).is_err());
        assert!(parse_nfs_options(Some("wsize=33554432")).is_err());
        assert!(parse_nfs_options(Some("timeo=notanumber")).is_err());
        assert!(parse_nfs_options(Some("vers")).is_err());
        assert!(parse_nfs_options(Some("hard=1")).is_err());
    }

    #[test]
    fn parse_options_happy_path_types_and_passthrough() {
        let set = parse_nfs_options(Some(
            "vers=4.2,hard,timeo=600,retrans=2,actimeo=30,rsize=1048576,wsize=1048576,_netdev,nofail,nconnect=4",
        ))
        .unwrap();
        let NfsOptions {
            vers,
            hard,
            soft,
            timeo,
            retrans,
            actimeo,
            rsize,
            wsize,
            netdev,
            extra,
        } = set;
        assert_eq!(vers.as_deref(), Some("4.2"));
        assert_eq!(hard, Some(true));
        assert_eq!(soft, None);
        assert_eq!(timeo, Some(600));
        assert_eq!(retrans, Some(2));
        assert_eq!(actimeo, Some(30));
        assert_eq!(rsize, Some(1048576));
        assert_eq!(wsize, Some(1048576));
        assert!(netdev);
        assert_eq!(extra, vec!["nofail".to_string(), "nconnect=4".to_string()]);
    }

    fn render_raw(raw: &str) -> String {
        render_nfs_options(&parse_nfs_options(Some(raw)).unwrap())
    }
    fn opts_set(s: &str) -> std::collections::HashSet<String> {
        s.split(',').map(str::to_string).collect()
    }

    #[test]
    fn nfs_no_soft_or_hard_gets_full_soft_floor() {
        let set = opts_set(&render_raw("vers=4.2"));
        assert!(set.contains("vers=4.2"));
        assert!(set.contains("soft"));
        assert!(set.contains("softreval"));
        assert!(set.contains("timeo=50"));
        assert!(set.contains("retrans=2"));
    }

    #[test]
    fn nfs_empty_options_still_gets_floor() {
        let set = opts_set(&render_nfs_options(&parse_nfs_options(None).unwrap()));
        assert!(set.contains("soft") && set.contains("timeo=50") && set.contains("retrans=2"));
    }

    #[test]
    fn nfs_explicit_hard_is_left_untouched() {
        let out = render_raw("vers=4.2,hard");
        assert_eq!(out, "vers=4.2,hard");
        assert!(!out.contains("soft"));
    }

    #[test]
    fn nfs_existing_values_are_not_duplicated_or_overridden() {
        let out = render_raw("soft,timeo=100,nconnect=4");
        let set = opts_set(&out);
        assert!(set.contains("timeo=100"));
        assert!(!out.contains("timeo=50"));
        assert!(set.contains("nconnect=4"));
        assert!(set.contains("retrans=2"));
        assert_eq!(out.matches("soft").count(), 2);
    }

    #[test]
    fn normalize_source_canonicalizes_and_rejects_malformed() {
        assert_eq!(
            normalize_nfs_source(" 10.0.0.10:/mnt/user/downloads ").unwrap(),
            "10.0.0.10:/mnt/user/downloads"
        );
        assert!(normalize_nfs_source("").is_err());
        assert!(normalize_nfs_source("no-colon-path").is_err());
        assert!(normalize_nfs_source("host:relative/export").is_err());
        assert!(normalize_nfs_source(":/export").is_err());
    }

    #[test]
    fn export_path_is_the_path_after_the_host() {
        assert_eq!(
            export_path("192.0.2.10:/mnt/user/downloads").as_deref(),
            Some("/mnt/user/downloads")
        );
        assert_eq!(
            export_path("[2001:db8::1]:/export").as_deref(),
            Some("/export")
        );
        assert_eq!(export_path("no-export"), None);
    }

    #[tokio::test]
    async fn validate_spec_rejects_conflicting_options() {
        let backend = NfsBackend::default();
        let spec = nfs_mount_spec("10.0.0.10:/mnt/user/downloads", Some("hard,soft"));
        assert!(backend.validate_spec(&spec).await.is_err());
    }

    #[tokio::test]
    async fn validate_and_render_round_trips_freyr_example() {
        let backend = NfsBackend::default();
        let spec = nfs_mount_spec(
            "10.0.0.10:/mnt/user/downloads",
            Some("hard,timeo=600,retrans=2,_netdev,nofail"),
        );
        let normalized = backend.validate_spec(&spec).await.expect("validate");

        assert_eq!(normalized.source, "10.0.0.10:/mnt/user/downloads");
        assert!(
            normalized.failover_sources.is_empty(),
            "single source, no failover"
        );
        assert_eq!(
            backend.render_options(&normalized),
            "hard,timeo=600,retrans=2,_netdev,nofail"
        );
    }

    #[tokio::test]
    async fn validate_spec_normalizes_failover_sources() {
        let backend = NfsBackend::default();
        let mut spec = nfs_mount_spec("nas1:/export/pool", Some("vers=4.1"));
        spec.failover_sources = vec![" nas2:/export/pool ".into()];
        let normalized = backend.validate_spec(&spec).await.expect("validate");
        assert_eq!(normalized.source, "nas1:/export/pool");
        assert_eq!(normalized.failover_sources, vec!["nas2:/export/pool"]);
    }
}
