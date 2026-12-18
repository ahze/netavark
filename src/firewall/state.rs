use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

use fs2::FileExt;
use serde::de::DeserializeOwned;

use crate::{
    error::{NetavarkError, NetavarkResult},
    network::internal_types::{PortForwardConfig, PortForwardConfigOwned, SetupNetwork},
    wrap,
};

// File layout looks like this
// $config/firewall/
//                 - firewall-driver -> name of the firewall driver
//                 - networks/$netID -> network config setup
//                 - ports/$netID_$conID -> port config

const FIREWALL_DIR: &str = "firewall";
const FIREWALL_DRIVER_FILE: &str = "firewall-driver";
const FIREWALL_LOCK_FILE: &str = "firewall-reload.lock";
#[cfg(target_os = "freebsd")]
const PF_LOCK_FILE: &str = "pf.lock";
const NETWORK_CONF_DIR: &str = "networks";
const PORT_CONF_DIR: &str = "ports";

struct FilePaths {
    fw_driver_file: PathBuf,
    net_conf_file: PathBuf,
    port_conf_file: PathBuf,
    /// The file is returned locked, it does not need
    /// to be unlocked as rust does it automatically on drop.
    /// This file is required to ensure that remove_fw_config is not racing against
    /// the firewall reload service, i.e. without it would be possible that we read
    /// the config files and then during re-adding the rules the file got removed.
    /// This leaves a chance that the service will add rules that should not be added
    /// anymore.
    lock_file: File,
}

/// macro to quickly wrap the IO error with useful context
/// First argument is the function, second the path, third the extra error message.
/// The full error is "$msg $path: $org_error"
macro_rules! fs_err {
    ($func:expr, $path:expr, $msg:expr) => {
        $func($path).map_err(|err| {
            NetavarkError::wrap(format!("{} {:?}", $msg, $path.display()), err.into())
        })
    };
}

macro_rules! ignore_enoent {
    ($call:expr, $action:expr) => {
        match $call {
            Ok(ok) => Ok(ok),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => $action,
            Err(e) => Err(e),
        }
    };
}

fn remove_file_ignore_enoent<P: AsRef<Path>>(path: P) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(ok) => Ok(ok),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn firewall_config_dir(config_dir: &Path) -> PathBuf {
    Path::new(config_dir).join(FIREWALL_DIR)
}

/// Assemble file paths for the config files, when create_dirs is set to true
/// it will create the parent dirs as well so the caller does not have to.
///
/// As a special case when network_id and container_id is empty it will return
/// the paths for the directories instead which are used to walk the dir for all configs.
fn get_file_paths(
    config_dir: &Path,
    network_id: &str,
    container_id: &str,
    create_dirs: bool,
) -> NetavarkResult<FilePaths> {
    let path = firewall_config_dir(config_dir);
    let fw_driver_file = path.join(FIREWALL_DRIVER_FILE);
    let mut net_conf_file = path.join(NETWORK_CONF_DIR);
    let mut port_conf_file = path.join(PORT_CONF_DIR);

    // we need to always create this for the lockfile
    fs_err!(fs::create_dir_all, &path, "create firewall config dir")?;
    if create_dirs {
        fs_err!(
            fs::create_dir_all,
            &net_conf_file,
            "create network config dir"
        )?;
        fs_err!(
            fs::create_dir_all,
            &port_conf_file,
            "create port config dir"
        )?;
    }
    if !network_id.is_empty() && !container_id.is_empty() {
        #[cfg(target_os = "freebsd")]
        for (label, id) in [("network_id", network_id), ("container_id", container_id)] {
            if id.contains('/') || id.contains('\0') || id == "." || id == ".." {
                return Err(NetavarkError::msg(format!("invalid {label}: {id:?}")));
            }
        }
        net_conf_file.push(network_id);
        port_conf_file.push(network_id.to_string() + "_" + container_id);
    }

    let lock_file = fs_err!(
        File::create,
        &path.join(FIREWALL_LOCK_FILE),
        "create firewall lock file"
    )?;
    wrap!(lock_file.lock_exclusive(), "lock firewall lock file")?;

    Ok(FilePaths {
        fw_driver_file,
        net_conf_file,
        port_conf_file,
        lock_file,
    })
}

/// Store the firewall configs on disk.
/// This should be caller after firewall setup to allow the firewalld reload
/// service to read the configs later and readd the rules.
pub fn write_fw_config(
    config_dir: &Path,
    network_id: &str,
    container_id: &str,
    fw_driver: &str,
    net_conf: &SetupNetwork,
    port_conf: &PortForwardConfig,
) -> NetavarkResult<()> {
    let paths = get_file_paths(config_dir, network_id, container_id, true)?;
    #[cfg(target_os = "freebsd")]
    {
        write_driver_file_atomic(&paths.fw_driver_file, fw_driver)?;
        write_json_atomic(&paths.net_conf_file, &net_conf, "network config")?;
        write_json_atomic(&paths.port_conf_file, &port_conf, "port config")?;
        Ok(())
    }
    #[cfg(not(target_os = "freebsd"))]
    {
        fs_err!(
            File::create,
            &paths.fw_driver_file,
            "create firewall-driver file"
        )?
        .write_all(fw_driver.as_bytes())
        .map_err(|err| NetavarkError::wrap("failed to write firewall-driver file", err.into()))?;

        if !paths.net_conf_file.exists() {
            let json = serde_json::to_vec(&net_conf)?;
            let tmp = paths
                .net_conf_file
                .with_file_name(format!(".{network_id}.tmp"));
            fs_err!(File::create, &tmp, "create network config")?
                .write_all(&json)
                .map_err(|err| {
                    NetavarkError::wrap(
                        format!("write network config {:?}", tmp.display()),
                        err.into(),
                    )
                })?;
            fs::rename(&tmp, &paths.net_conf_file).map_err(|err| {
                NetavarkError::wrap(
                    format!("rename network config {:?}", paths.net_conf_file.display()),
                    err.into(),
                )
            })?;
        }

        let ports_file = fs_err!(File::create, &paths.port_conf_file, "create port config")?;
        serde_json::to_writer(ports_file, &port_conf)?;

        Ok(())
    }
}

/// Store only a per-container port/DNS redirect config without registering a
/// managed network config (used for `mode=unmanaged` DNS port redirects).
#[cfg(target_os = "freebsd")]
pub fn write_port_fw_config(
    config_dir: &Path,
    network_id: &str,
    container_id: &str,
    fw_driver: &str,
    port_conf: &PortForwardConfig,
) -> NetavarkResult<()> {
    let paths = get_file_paths(config_dir, network_id, container_id, true)?;
    write_driver_file_atomic(&paths.fw_driver_file, fw_driver)?;
    write_json_atomic(&paths.port_conf_file, &port_conf, "port config")
}

#[cfg(target_os = "freebsd")]
fn write_driver_file_atomic(dest: &Path, fw_driver: &str) -> NetavarkResult<()> {
    if fs::read_to_string(dest)
        .map(|existing| existing == fw_driver)
        .unwrap_or(false)
    {
        return Ok(());
    }
    let tmp = dest.with_file_name(format!(".{FIREWALL_DRIVER_FILE}.tmp"));
    let mut f = fs_err!(File::create, &tmp, "create firewall-driver file")?;
    f.write_all(fw_driver.as_bytes())
        .map_err(|err| NetavarkError::wrap("failed to write firewall-driver file", err.into()))?;
    let _ = f.sync_all();
    fs::rename(&tmp, dest)
        .map_err(|err| NetavarkError::wrap("failed to rename firewall-driver file", err.into()))
}

#[cfg(target_os = "freebsd")]
fn write_json_atomic<T: serde::Serialize>(dest: &Path, val: &T, label: &str) -> NetavarkResult<()> {
    let json = serde_json::to_vec(val)?;
    let fname = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let tmp = dest.with_file_name(format!(".{fname}.tmp"));
    let mut f = fs_err!(File::create, &tmp, &format!("create {label}"))?;
    f.write_all(&json).map_err(|err| {
        NetavarkError::wrap(format!("write {label} {:?}", tmp.display()), err.into())
    })?;
    let _ = f.sync_all();
    fs::rename(&tmp, dest).map_err(|err| {
        NetavarkError::wrap(format!("rename {label} {:?}", dest.display()), err.into())
    })
}

#[cfg(target_os = "freebsd")]
fn has_remaining_port_configs(ports_dir: &Path, network_id: &str) -> bool {
    let Ok(entries) = fs::read_dir(ports_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if name
            .strip_prefix(network_id)
            .and_then(|s| s.strip_prefix('_'))
            .is_none()
        {
            continue;
        }
        // Confirm `conf.network_id == network_id` so a network named `"net_2"`
        // (`ports/net_2_<cid>`) does not look like a container on `"net"`.
        match fs::read_to_string(&path) {
            Ok(content) => match serde_json::from_str::<PortForwardConfigOwned>(&content) {
                Ok(conf) if conf.network_id == network_id => return true,
                Ok(_) => continue,
                Err(err) => {
                    log::warn!(
                        "ignoring corrupt firewall port config {:?}: {err}",
                        path.display()
                    );
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            // Fail safe: keep the network state if an entry could not be read.
            Err(_) => return true,
        }
    }
    false
}

/// Remove a container's port config and, only if `complete_teardown` was
/// requested AND no concurrent container still has a port config for
/// `network_id` under `firewall-reload.lock`, remove the network config.
/// Returns whether the network itself is now idle and safe to tear down.
#[cfg(target_os = "freebsd")]
pub fn remove_fw_config_if_idle(
    config_dir: &Path,
    network_id: &str,
    container_id: &str,
    complete_teardown: bool,
) -> NetavarkResult<bool> {
    let paths = get_file_paths(config_dir, network_id, container_id, false)?;
    fs_err!(
        remove_file_ignore_enoent,
        &paths.port_conf_file,
        "remove port config"
    )?;
    let ports_dir = paths
        .port_conf_file
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let effective_complete =
        complete_teardown && !has_remaining_port_configs(ports_dir, network_id);
    if effective_complete {
        fs_err!(
            remove_file_ignore_enoent,
            &paths.net_conf_file,
            "remove network config"
        )?;
    }
    Ok(effective_complete)
}

/// Outcome of reading and removing a stored port/DNS redirect config.
#[cfg(target_os = "freebsd")]
#[derive(Debug, PartialEq)]
pub enum PortConfigLookup {
    /// No stored port config file existed (`ENOENT`).
    Missing,
    /// Stored port config was parsed and removed.
    Found(Box<PortForwardConfigOwned>),
    /// A file existed and was removed, but its JSON was corrupt/truncated so
    /// callers should still perform conservative anchor cleanup.
    Corrupt,
}

/// Read and remove a single container's stored port/DNS redirect config if it
/// exists (used by FreeBSD unmanaged DNS redirect teardown).
#[cfg(target_os = "freebsd")]
pub fn take_port_fw_config(
    config_dir: &Path,
    network_id: &str,
    container_id: &str,
) -> NetavarkResult<PortConfigLookup> {
    let paths = get_file_paths(config_dir, network_id, container_id, false)?;
    let parsed = match fs::read_to_string(&paths.port_conf_file) {
        Ok(content) => match serde_json::from_str::<PortForwardConfigOwned>(&content) {
            Ok(cfg) => PortConfigLookup::Found(Box::new(cfg)),
            Err(err) => {
                log::warn!(
                    "removing corrupt firewall port config {:?}: {err}",
                    paths.port_conf_file.display()
                );
                PortConfigLookup::Corrupt
            }
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(PortConfigLookup::Missing),
        Err(e) => {
            return Err(NetavarkError::wrap(
                format!("read port config {:?}", paths.port_conf_file.display()),
                e.into(),
            ));
        }
    };
    fs_err!(
        remove_file_ignore_enoent,
        &paths.port_conf_file,
        "remove port config"
    )?;
    Ok(parsed)
}

/// Remove firewall config files.
/// On firewall teardown remove the specific config files again so the
/// firewalld reload service does not keep using them.
pub fn remove_fw_config(
    config_dir: &Path,
    network_id: &str,
    container_id: &str,
    complete_teardown: bool,
) -> NetavarkResult<()> {
    let paths = get_file_paths(config_dir, network_id, container_id, false)?;
    fs_err!(
        remove_file_ignore_enoent,
        &paths.port_conf_file,
        "remove port config"
    )?;
    if complete_teardown {
        fs_err!(
            remove_file_ignore_enoent,
            &paths.net_conf_file,
            "remove network config"
        )?;
    }
    Ok(())
}

pub struct FirewallConfig {
    /// Name of the firewall driver
    pub driver: String,
    /// All the network firewall configs
    pub net_confs: Vec<SetupNetwork>,
    /// All port forwarding configs
    pub port_confs: Vec<PortForwardConfigOwned>,

    /// Lock file for the firewall code to prevent us from adding rules while the state files
    /// have been removed in the meantime.
    /// We never do anything with it but we need to keep it open as closing it closes the lock
    /// So once this struct is dropped the lock is closed automatically.
    #[allow(dead_code)]
    lock_file: File,
}

/// Read all firewall configs files from the dir.
pub fn read_fw_config(config_dir: &Path) -> NetavarkResult<Option<FirewallConfig>> {
    let paths = get_file_paths(config_dir, "", "", false)?;

    // now it is possible the firewall-reload is started before any containers were started so we just
    // return None in this case.
    let driver = wrap!(
        ignore_enoent!(fs::read_to_string(&paths.fw_driver_file), return Ok(None)),
        format!("read firewall-driver {:?}", &paths.fw_driver_file.display())
    )?;

    let net_confs = read_dir_conf(paths.net_conf_file)?;
    let port_confs = read_dir_conf(paths.port_conf_file)?;

    Ok(Some(FirewallConfig {
        driver,
        net_confs,
        port_confs,
        lock_file: paths.lock_file,
    }))
}

/// Serialize PF anchor and peer-table updates across concurrent Netavark
/// processes. Acquire strictly inside (never outside) `firewall-reload.lock`.
#[cfg(target_os = "freebsd")]
pub fn lock_pf(config_dir: &Path) -> NetavarkResult<File> {
    let dir = firewall_config_dir(config_dir);
    fs_err!(fs::create_dir_all, &dir, "create firewall config dir")?;
    let lock_path = dir.join(PF_LOCK_FILE);
    let lock_file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|err| {
            NetavarkError::wrap(
                format!("open pf lock file {:?}", lock_path.display()),
                err.into(),
            )
        })?;
    wrap!(lock_file.lock_exclusive(), "lock pf lock file")?;
    Ok(lock_file)
}

/// Read all stored network firewall configs without acquiring the reload lock,
/// so firewall drivers can inspect peer networks during `setup`, `teardown`,
/// and `firewall-reload` (which already holds the lock).
#[cfg(target_os = "freebsd")]
pub fn read_network_configs(config_dir: &Path) -> NetavarkResult<Vec<SetupNetwork>> {
    let dir = firewall_config_dir(config_dir).join(NETWORK_CONF_DIR);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    read_dir_conf(dir)
}

fn read_dir_conf<T: DeserializeOwned>(dir: PathBuf) -> NetavarkResult<Vec<T>> {
    let mut confs = Vec::new();
    for entry in fs_err!(fs::read_dir, &dir, "read dir")? {
        let path = ignore_enoent!(entry, continue)?.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with('.'))
        {
            continue;
        }

        let content = wrap!(
            ignore_enoent!(fs::read_to_string(&path), continue),
            format!("read config {:?}", path.display())
        )?;
        // Note one might think we should use from_reader() instead of reading
        // into one string. However the files we act on are small enough that it
        // should't matter to have the content into memory at once and based on
        // https://github.com/serde-rs/json/issues/160 this here is much faster.
        #[cfg(target_os = "freebsd")]
        let conf: T = match serde_json::from_str(&content) {
            Ok(c) => c,
            Err(err) => {
                log::warn!(
                    "ignoring corrupt firewall config {:?}: {err}",
                    path.display()
                );
                continue;
            }
        };
        #[cfg(not(target_os = "freebsd"))]
        let conf: T = serde_json::from_str(&content)?;
        confs.push(conf);
    }
    Ok(confs)
}

/// Enable full bridge SNAT on an already-configured container's published
/// ports, e.g. when a second network is attached via `network connect`.
#[cfg(target_os = "freebsd")]
pub fn enable_container_port_snat(
    config_dir: &Path,
    container_id: &str,
    fw_driver: &dyn crate::firewall::FirewallDriver,
) -> NetavarkResult<()> {
    let paths = get_file_paths(config_dir, "", "", false)?;
    let entries = match fs::read_dir(&paths.port_conf_file) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(NetavarkError::wrap(
                format!("read dir {:?}", paths.port_conf_file.display()),
                e.into(),
            ));
        }
    };
    for entry in entries {
        let path = ignore_enoent!(entry, continue)?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if name
            .strip_suffix(container_id)
            .and_then(|p| p.strip_suffix('_'))
            .is_none()
        {
            continue;
        }
        let content = wrap!(
            ignore_enoent!(fs::read_to_string(&path), continue),
            format!("read config {:?}", path.display())
        )?;
        let mut conf: PortForwardConfigOwned = match serde_json::from_str(&content) {
            Ok(c) => c,
            Err(err) => {
                log::warn!(
                    "ignoring corrupt firewall port config {:?}: {err}",
                    path.display()
                );
                continue;
            }
        };
        if conf.container_id != container_id || conf.snat_all {
            continue;
        }
        conf.snat_all = true;
        write_json_atomic(&path, &conf, "port config")?;
        fw_driver.setup_port_forward((&conf).into())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use crate::network::internal_types::IsolateOption;

    use super::*;
    use tempfile::Builder;

    #[test]
    fn test_fw_config() {
        let network_id = "abc";
        let container_id = "123";
        let driver = "nftables";

        let tmpdir = Builder::new().prefix("netavark-tests").tempdir().unwrap();
        let config_dir = tmpdir.path();

        let net_conf = SetupNetwork {
            subnets: Some(vec!["10.0.0.0/24".parse().unwrap()]),
            network_id: "c2c8a073252874648259997d53b0a1bffa491e21f04bc1bf8609266359931395"
                .to_string(),
            bridge_name: "bridge".to_string(),
            network_hash_name: "hash".to_string(),
            isolation: IsolateOption::Never,
            dns_port: 53,
            internal: false,
            dns_enabled: false,
            outbound_addr4: None,
            outbound_addr6: None,
        };
        let net_conf_json = r#"{"subnets":["10.0.0.0/24"],"bridge_name":"bridge","network_id":"c2c8a073252874648259997d53b0a1bffa491e21f04bc1bf8609266359931395","network_hash_name":"hash","isolation":"Never","dns_port":53,"internal":false,"dns_enabled":false}"#;

        let port_conf = PortForwardConfig {
            container_id: container_id.to_string(),
            network_id: "c2c8a073252874648259997d53b0a1bffa491e21f04bc1bf8609266359931395"
                .to_string(),
            port_mappings: &None,
            network_name: "name".to_string(),
            network_hash_name: "hash".to_string(),
            container_ip_v4: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            subnet_v4: Some("10.0.0.0/24".parse().unwrap()),
            container_ip_v6: None,
            subnet_v6: None,
            dns_port: 53,
            dns_server_ips: &vec![],
            internal: false,
            snat_all: false,
        };
        let port_conf_json = r#"{"container_id":"123","network_id":"c2c8a073252874648259997d53b0a1bffa491e21f04bc1bf8609266359931395","port_mappings":null,"network_name":"name","network_hash_name":"hash","container_ip_v4":"10.0.0.2","subnet_v4":"10.0.0.0/24","container_ip_v6":null,"subnet_v6":null,"dns_port":53,"dns_server_ips":[],"internal":false}"#;

        let res = write_fw_config(
            config_dir,
            network_id,
            container_id,
            driver,
            &net_conf,
            &port_conf,
        );

        assert!(res.is_ok(), "write_fw_config failed");

        let paths = get_file_paths(config_dir, network_id, container_id, false).unwrap();
        drop(paths.lock_file); // unlock to prevent deadlock with other calls

        let res = fs::read_to_string(paths.fw_driver_file).unwrap();
        assert_eq!(res, "nftables", "read fw driver");

        let res = fs::read_to_string(&paths.net_conf_file).unwrap();
        assert_eq!(res, net_conf_json, "read net conf");

        let res = fs::read_to_string(&paths.port_conf_file).unwrap();
        assert_eq!(res, port_conf_json, "read port conf");

        let res = read_fw_config(config_dir)
            .unwrap()
            .expect("no fw config files");
        assert_eq!(res.driver, driver, "correct fw driver");
        assert_eq!(res.net_confs, vec![net_conf], "same net configs");
        let port_confs_ref: Vec<PortForwardConfig> =
            res.port_confs.iter().map(|f| f.into()).collect();
        assert_eq!(port_confs_ref, vec![port_conf], "same port configs");
        // unlock lock file
        drop(res);

        let res = remove_fw_config(config_dir, network_id, container_id, true);
        assert!(res.is_ok(), "remove_fw_config failed");

        assert!(!paths.net_conf_file.exists(), "net conf should not exists");
        assert!(
            !paths.port_conf_file.exists(),
            "port conf should not exists"
        );

        // now again since we ignore ENOENT it should still return no error
        let res = remove_fw_config(config_dir, network_id, container_id, true);
        assert!(res.is_ok(), "remove_fw_config failed second time");
    }

    #[test]
    fn test_read_fw_config_empty() {
        let tmpdir = Builder::new().prefix("netavark-tests").tempdir().unwrap();
        let config_dir = tmpdir.path();

        let res = read_fw_config(config_dir).expect("no read_fw_config error");
        assert!(res.is_none(), "no firewall config should be given");
    }

    #[test]
    fn test_fw_config_snat_all() {
        let tmpdir = Builder::new().prefix("netavark-tests").tempdir().unwrap();
        let config_dir = tmpdir.path();

        let net_conf = SetupNetwork {
            subnets: Some(vec!["10.0.0.0/24".parse().unwrap()]),
            network_id: "net1".to_string(),
            bridge_name: "podman1".to_string(),
            network_hash_name: "hash".to_string(),
            isolation: IsolateOption::Never,
            dns_port: 53,
            internal: false,
            dns_enabled: false,
            outbound_addr4: None,
            outbound_addr6: None,
        };
        let port_conf = PortForwardConfig {
            container_id: "cid1".to_string(),
            network_id: "net1".to_string(),
            port_mappings: &None,
            network_name: "priv".to_string(),
            network_hash_name: "hash".to_string(),
            container_ip_v4: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            subnet_v4: Some("10.0.0.0/24".parse().unwrap()),
            container_ip_v6: None,
            subnet_v6: None,
            dns_port: 53,
            dns_server_ips: &vec![],
            internal: false,
            snat_all: true,
        };

        write_fw_config(config_dir, "net1", "cid1", "pf", &net_conf, &port_conf).unwrap();
        // Hidden staging files must be ignored by dir scans.
        fs::write(
            config_dir.join("firewall/networks/.staging.tmp"),
            b"not-valid-json",
        )
        .unwrap();
        let res = read_fw_config(config_dir).unwrap().unwrap();
        assert_eq!(res.port_confs.len(), 1);
        assert!(res.port_confs[0].snat_all);
        #[cfg(target_os = "freebsd")]
        {
            // Must succeed while read_fw_config holds the exclusive lock.
            assert_eq!(read_network_configs(config_dir).unwrap(), res.net_confs);
            let empty = Builder::new().prefix("netavark-empty").tempdir().unwrap();
            assert!(read_network_configs(empty.path()).unwrap().is_empty());

            // Must acquire pf.lock inside firewall-reload.lock without deadlocking,
            // and exclude a concurrent pf.lock holder until dropped.
            let pf_guard = lock_pf(config_dir).unwrap();
            let second = File::open(config_dir.join("firewall").join(PF_LOCK_FILE)).unwrap();
            assert!(second.try_lock_exclusive().is_err());
            drop(pf_guard);
            assert!(second.try_lock_exclusive().is_ok());
            let _ = second.unlock();
        }
        assert_eq!(res.net_confs, vec![net_conf]);
    }

    #[cfg(target_os = "freebsd")]
    #[test]
    fn test_freebsd_idle_race_and_corrupt_json_resilience() {
        let tmpdir = Builder::new().prefix("netavark-race").tempdir().unwrap();
        let config_dir = tmpdir.path();

        let net_conf = SetupNetwork {
            subnets: Some(vec!["10.10.0.0/24".parse().unwrap()]),
            network_id: "netA".to_string(),
            bridge_name: "podman1".to_string(),
            network_hash_name: "hashA".to_string(),
            isolation: IsolateOption::Strict,
            dns_port: 5353,
            internal: false,
            dns_enabled: true,
            outbound_addr4: None,
            outbound_addr6: None,
        };
        let empty_dns = Vec::new();
        let mk_port = |cid: &str, ip: [u8; 4]| PortForwardConfig {
            container_id: cid.to_string(),
            network_id: "netA".to_string(),
            port_mappings: &None,
            network_name: "netA_name".to_string(),
            network_hash_name: "hashA".to_string(),
            container_ip_v4: Some(IpAddr::V4(Ipv4Addr::from(ip))),
            subnet_v4: Some("10.10.0.0/24".parse().unwrap()),
            container_ip_v6: None,
            subnet_v6: None,
            dns_port: 5353,
            dns_server_ips: &empty_dns,
            internal: false,
            snat_all: false,
        };

        // Path traversal IDs must be rejected upfront.
        assert!(write_fw_config(
            config_dir,
            "../evil",
            "cid1",
            "pf",
            &net_conf,
            &mk_port("cid1", [10, 10, 0, 2]),
        )
        .is_err());

        // Simulate Container 1 tearing down (believing complete_teardown=true)
        // AFTER Container 2 concurrently wrote its config for `netA`.
        write_fw_config(
            config_dir,
            "netA",
            "cid1",
            "pf",
            &net_conf,
            &mk_port("cid1", [10, 10, 0, 2]),
        )
        .unwrap();
        write_fw_config(
            config_dir,
            "netA",
            "cid2",
            "pf",
            &net_conf,
            &mk_port("cid2", [10, 10, 0, 3]),
        )
        .unwrap();

        let idle1 = remove_fw_config_if_idle(config_dir, "netA", "cid1", true).unwrap();
        assert!(!idle1, "network must not tear down while cid2 remains");
        assert!(
            config_dir.join("firewall/networks/netA").exists(),
            "netA state file must remain while cid2 is active"
        );

        // A truncated 0-byte file from a simulated hard crash must not wedge scans.
        fs::write(config_dir.join("firewall/networks/corrupt0"), b"").unwrap();
        fs::write(
            config_dir.join("firewall/ports/netX_corrupt"),
            b"{truncated",
        )
        .unwrap();
        assert_eq!(
            read_network_configs(config_dir).unwrap().as_slice(),
            std::slice::from_ref(&net_conf)
        );
        let loaded = read_fw_config(config_dir).unwrap().unwrap();
        assert_eq!(loaded.net_confs, vec![net_conf]);
        assert_eq!(loaded.port_confs.len(), 1);
        assert_eq!(loaded.port_confs[0].container_id, "cid2");
        drop(loaded);

        let idle2 = remove_fw_config_if_idle(config_dir, "netA", "cid2", true).unwrap();
        assert!(idle2, "network must tear down once last container exits");
        assert!(!config_dir.join("firewall/networks/netA").exists());

        // Unmanaged port config round-trip via take_port_fw_config (including corrupt JSON).
        assert_eq!(
            take_port_fw_config(config_dir, "unmg_net", "cid3").unwrap(),
            PortConfigLookup::Missing
        );
        write_port_fw_config(
            config_dir,
            "unmg_net",
            "cid3",
            "pf",
            &mk_port("cid3", [192, 168, 86, 225]),
        )
        .unwrap();
        match take_port_fw_config(config_dir, "unmg_net", "cid3").unwrap() {
            PortConfigLookup::Found(taken) => assert_eq!(
                taken.container_ip_v4,
                Some(IpAddr::V4(Ipv4Addr::new(192, 168, 86, 225)))
            ),
            other => panic!("expected Found, got {other:?}"),
        }
        assert_eq!(
            take_port_fw_config(config_dir, "unmg_net", "cid3").unwrap(),
            PortConfigLookup::Missing
        );
        fs::write(
            config_dir.join("firewall/ports/unmg_net_cid3"),
            b"{bad_json",
        )
        .unwrap();
        assert_eq!(
            take_port_fw_config(config_dir, "unmg_net", "cid3").unwrap(),
            PortConfigLookup::Corrupt
        );
    }
}
