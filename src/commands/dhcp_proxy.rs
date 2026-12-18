#![cfg_attr(not(unix), allow(unused_imports))]

use std::{
    collections::HashMap,
    env, fs,
    fs::File,
    io::Write,
    os::unix::{io::FromRawFd, net::UnixListener as stdUnixListener},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use clap::Parser;
use log::{debug, error, warn};
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(unix)]
use tokio::signal::unix::{signal, SignalKind};
use tokio::{
    sync::{mpsc, mpsc::Sender, oneshot, oneshot::error::TryRecvError},
    task::AbortHandle,
    time::{timeout, Duration},
};
#[cfg(unix)]
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{
    transport::Server,
    Code,
    Code::{Internal, InvalidArgument},
    Request, Response, Status,
};

use crate::{
    dhcp_proxy::{
        cache::{Clear, LeaseCache},
        dhcp_service::{process_client_stream, DhcpV4Service},
        ip,
        lib::g_rpc::{
            netavark_proxy_server::{NetavarkProxy, NetavarkProxyServer},
            Empty, Lease as NetavarkLease, NetworkConfig, OperationResponse,
        },
        proxy_conf::{
            get_cache_fqname, get_proxy_sock_fqname, DEFAULT_INACTIVITY_TIMEOUT, DEFAULT_TIMEOUT,
        },
    },
    error::{NetavarkError, NetavarkResult},
    network::core_utils,
};

#[cfg(not(target_os = "freebsd"))]
trait ProxyCacheWriter: Write + Clear {}
#[cfg(not(target_os = "freebsd"))]
impl<T: Write + Clear> ProxyCacheWriter for T {}

#[cfg(target_os = "freebsd")]
trait ProxyCacheWriter: Write + Clear + Send + 'static {}
#[cfg(target_os = "freebsd")]
impl<T: Write + Clear + Send + 'static> ProxyCacheWriter for T {}

#[cfg(not(target_os = "freebsd"))]
type TaskData = (Arc<tokio::sync::Mutex<DhcpV4Service>>, AbortHandle);
#[cfg(target_os = "freebsd")]
type TaskData = (
    Arc<tokio::sync::Mutex<DhcpV4Service>>,
    AbortHandle,
    String,
    String,
);

#[derive(Debug)]
/// This is the tonic netavark proxy service that is required to impl the
/// Netavark Proxy trait which includes the gRPC methods defined in
/// proto/proxy.proto. We can store a atomically referenced counted mutex cache
/// in the structure tuple.
///
/// The cache needs to be **safely mutable across multiple threads**. We need to
/// share the lease cache across multiple threads for 2 reasons
/// 1. Each tonic request is spawned in its own new thread.
/// 2. A new thread must be spawned in any request that uses mozim, such as
///    get_lease. This is because tonic creates its own runtime for each request
///    and mozim trys to make its own runtime inside of a runtime.
struct NetavarkProxyService<W: Write + Clear> {
    // cache is the lease hashmap
    cache: Arc<Mutex<LeaseCache<W>>>,
    // the timeout for the dora operation
    dora_timeout: u32,
    // channel send-side for resetting the inactivity timeout
    timeout_sender: Option<Arc<Mutex<Sender<i32>>>>,
    // All dhcp poll will be spawned on a new task, keep track of it so
    // we can remove it on teardown. The key is the container mac.
    task_map: Arc<Mutex<HashMap<String, TaskData>>>,
}

impl<W: Write + Clear> NetavarkProxyService<W> {
    fn reset_inactivity_timeout(&self) {
        if let Some(sender) = &self.timeout_sender {
            let sender_clone = sender.clone();
            let locked_sender = match sender_clone.lock() {
                Ok(v) => v,
                Err(e) => {
                    log::error!("{e}");
                    return;
                }
            };
            match locked_sender.try_send(1) {
                Ok(..) => {}
                Err(e) => log::error!("{e}"),
            }
        }
    }
}

// gRPC request and response methods
#[tonic::async_trait]
impl<W: Write + Clear + Send + 'static> NetavarkProxy for NetavarkProxyService<W> {
    /// gRPC connection to get a lease
    async fn setup(
        &self,
        request: Request<NetworkConfig>,
    ) -> Result<Response<NetavarkLease>, Status> {
        debug!("Request from client {:?}", request.remote_addr());
        // notify server of activity
        self.reset_inactivity_timeout();

        let cache = self.cache.clone();
        let timeout = self.dora_timeout;
        let task_map = self.task_map.clone();

        // setup client side streaming
        let network_config = request.into_inner();
        // _tx will be dropped when the request is dropped, this will trigger
        // rx, which means the client disconnected
        let (_tx, mut rx) = oneshot::channel::<()>();
        let lease = tokio::task::spawn(async move {
            // Check if the connection has been dropped before attempting to get a lease
            if rx.try_recv() == Err(TryRecvError::Closed) {
                log::debug!("Request dropped, aborting DORA");
                return Err(Status::new(Code::Aborted, "client disconnected"));
            }
            #[cfg(target_os = "freebsd")]
            let req_mac = network_config.container_mac_addr.clone();
            let get_lease = process_setup(network_config, timeout, cache.clone(), task_map.clone());
            // watch the client and the lease, which ever finishes first return
            let get_lease: NetavarkLease = tokio::select! {
                _ = &mut rx => {
                    // we never send to tx, so this completing means that the other end, tx, was dropped!
                    log::debug!("Request dropped, aborting DORA");
                    return Err(Status::new(Code::Aborted, "client disconnected"))
                }
                lease = get_lease => {
                    Ok::<NetavarkLease, Status>(lease?)
                }
            }?;
            // check after lease was found that the client is still there
            if rx.try_recv() == Err(TryRecvError::Closed) {
                log::debug!("Request dropped, aborting DORA");
                #[cfg(target_os = "freebsd")]
                {
                    let old_svc =
                        task_map
                            .lock()
                            .expect("lock tasks")
                            .remove(&req_mac)
                            .map(|entry| {
                                entry.1.abort();
                                entry.0
                            });
                    if let Some(svc) = old_svc {
                        let _ = svc.lock().await.release_lease().await;
                    }
                    let _ = cache
                        .lock()
                        .expect("Could not unlock cache. A thread was poisoned")
                        .remove_lease(&req_mac);
                }
                return Err(Status::new(Code::Aborted, "client disconnected"));
            }

            Ok(get_lease)
        })
        .await;
        return match lease {
            Ok(Ok(lease)) => Ok(Response::new(lease)),
            Ok(Err(status)) => Err(status),
            Err(e) => Err(Status::new(Code::Unknown, e.to_string())),
        };
    }

    /// When a container is shut down this method should be called. It will
    /// release the DHCP lease and clear the lease information from the
    /// caching system.
    async fn teardown(
        &self,
        request: Request<NetworkConfig>,
    ) -> Result<Response<NetavarkLease>, Status> {
        // notify server of activity
        self.reset_inactivity_timeout();
        let nc = request.into_inner();

        let cache = self.cache.clone();
        let tasks = self.task_map.clone();

        #[cfg(not(target_os = "freebsd"))]
        let target_mac = nc.container_mac_addr.clone();
        #[cfg(target_os = "freebsd")]
        let dead_netns_teardown = nc.container_mac_addr.is_empty();
        #[cfg(target_os = "freebsd")]
        let mut target_mac = nc.container_mac_addr.clone();

        let maybe_service_arc = {
            // Scope for the std::sync::MutexGuard
            let mut tasks_guard = tasks.lock().expect("lock tasks");

            #[cfg(target_os = "freebsd")]
            if target_mac.is_empty() {
                if let Some(found_mac) = tasks_guard
                    .iter()
                    .find(|(_, (_, _, ns, iface))| {
                        ns == &nc.ns_path && iface == &nc.container_iface
                    })
                    .map(|(m, _)| m.clone())
                {
                    target_mac = found_mac;
                }
            }

            if let Some(entry) = tasks_guard.remove(&target_mac) {
                entry.1.abort();
                Some(entry.0)
            } else {
                None
            }
        };
        if let Some(service_arc) = maybe_service_arc {
            #[cfg(target_os = "freebsd")]
            let should_release = !dead_netns_teardown;
            #[cfg(not(target_os = "freebsd"))]
            let should_release = true;

            if should_release {
                let mut service = service_arc.lock().await;
                if let Err(e) = service.release_lease().await {
                    warn!("Failed to send DHCPRELEASE for {}: {}", target_mac, e);
                }
            }
        }

        // Remove the client from the cache dir
        let lease = cache
            .lock()
            .expect("Could not unlock cache. A thread was poisoned")
            .remove_lease(&target_mac)
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(lease))
    }

    /// On teardown of the proxy the cache will be cleared gracefully.
    async fn clean(&self, request: Request<Empty>) -> Result<Response<OperationResponse>, Status> {
        debug!("Request from client: {:?}", request.remote_addr());
        self.cache
            .clone()
            .lock()
            .expect("Could not unlock cache. A thread was poisoned")
            .teardown()?;
        Ok(Response::new(OperationResponse { success: true }))
    }
}

#[derive(Parser, Debug)]
#[clap(version = env ! ("CARGO_PKG_VERSION"))]
pub struct Opts {
    /// location to store backup files
    #[clap(short, long)]
    dir: Option<String>,
    /// alternative uds location
    #[clap(short, long)]
    uds: Option<String>,
    /// optional time in seconds to time out after looking for a lease
    #[clap(short, long)]
    timeout: Option<u32>,
    /// activity timeout
    #[clap(short, long)]
    activity_timeout: Option<u64>,
}

/// Handle SIGINT signal.
///
/// Will wait until process receives a SIGINT/ ctrl+c signal and then clean up
/// and shut down
async fn handle_signal(uds_path: PathBuf) {
    tokio::spawn(async move {
        // Handle signal hooks with expect, it is important these are setup so
        // data is not corrupted
        let mut sigterm = signal(SignalKind::terminate()).expect("Could not set up SIGTERM hook");
        let mut sigint = signal(SignalKind::interrupt()).expect("Could not set up SIGINT hook");
        // Wait for either a SIGINT or a SIGTERM to clean up
        tokio::select! {
            _ = sigterm.recv() => {
                warn!("Received SIGTERM, cleaning up and exiting");
            }
            _ = sigint.recv() => {
                warn!("Received SIGINT, cleaning up and exiting");
            }
        }
        if let Err(e) = fs::remove_file(uds_path) {
            error!("Could not close uds socket: {e}");
        }

        std::process::exit(0x0100);
    });
}

#[tokio::main]
pub async fn serve(opts: Opts) -> NetavarkResult<()> {
    let optional_run_dir = opts.dir.as_deref();
    let dora_timeout = opts.timeout.unwrap_or(DEFAULT_TIMEOUT);
    let inactivity_timeout =
        Duration::from_secs(opts.activity_timeout.unwrap_or(DEFAULT_INACTIVITY_TIMEOUT));

    let uds_path = get_proxy_sock_fqname(optional_run_dir);
    debug!("socket path: {}", uds_path.display());

    let mut is_systemd_activated = false;

    // check if the UDS is a systemd socket activated service.  if it is,
    // then systemd hands this over to us on FD 3.
    let uds: UnixListener = match env::var("LISTEN_FDS") {
        Ok(effds) => {
            if effds != "1" {
                return Err(NetavarkError::msg("Received more than one FD from systemd"));
            }
            is_systemd_activated = true;
            let systemd_socket = unsafe { stdUnixListener::from_raw_fd(3) };
            systemd_socket.set_nonblocking(true)?;
            UnixListener::from_std(systemd_socket)?
        }
        // Use the standard socket approach
        Err(..) => {
            // Create a new uds socket path
            match Path::new(&uds_path).parent() {
                None => {
                    return Err(NetavarkError::msg("Could not get parent from uds path"));
                }
                Some(f) => tokio::fs::create_dir_all(f).await?,
            }
            #[cfg(target_os = "freebsd")]
            if uds_path.symlink_metadata().is_ok() {
                if let Err(err) = std::os::unix::net::UnixStream::connect(&uds_path) {
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    ) {
                        warn!("Removing stale dhcp-proxy socket {}", uds_path.display());
                        let _ = fs::remove_file(&uds_path);
                    }
                }
            }
            // Watch for signals after the uds path has been created, so that
            // the socket can be closed.
            handle_signal(uds_path.clone()).await;
            UnixListener::bind(&uds_path)?
        }
    };

    let uds_stream = UnixListenerStream::new(uds);

    // Create the cache file
    let fq_cache_path = get_cache_fqname(optional_run_dir);
    let file = match File::create(&fq_cache_path) {
        Ok(file) => {
            debug!("Successfully created leases file: {fq_cache_path:?}");
            file
        }
        Err(e) => {
            return Err(NetavarkError::msg(format!(
                "Exiting. Could not create lease cache file: {e}",
            )));
        }
    };

    let cache = match LeaseCache::new(file) {
        Ok(c) => Arc::new(Mutex::new(c)),
        Err(e) => {
            return Err(NetavarkError::msg(format!(
                "Could not setup the cache: {e}"
            )));
        }
    };

    // Create send and receive channels for activity timeout. If anything is
    // sent by the tx side, the inactivity timeout is reset
    let (activity_timeout_tx, activity_timeout_rx) = if inactivity_timeout.as_secs() > 0 {
        let (tx, rx) = mpsc::channel(5);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let netavark_proxy_service = NetavarkProxyService {
        cache: cache.clone(),
        dora_timeout,
        timeout_sender: activity_timeout_tx
            .clone()
            .map(|tx| Arc::new(Mutex::new(tx))),
        task_map: Arc::new(Mutex::new(HashMap::new())),
    };

    let server = Server::builder()
        .add_service(NetavarkProxyServer::new(netavark_proxy_service))
        .serve_with_incoming(uds_stream);

    tokio::pin!(server);

    tokio::select! {
        //  a timeout duration of 0 means NEVER
        _ = handle_wakeup(activity_timeout_rx, inactivity_timeout, cache.clone()), if inactivity_timeout.as_secs() > 0  => {},
        _ = &mut server => {},
    };

    // Make sure to only remove the socket path when we do not run socket
    // activated, otherwise we delete the socket systemd is using which
    // causes all new connections to fail.
    if !is_systemd_activated {
        fs::remove_file(uds_path)?;
    }
    Ok(())
}

/// manages the timeout lifecycle for the proxy server based on a defined
/// timeout.
///
/// # Arguments
///
/// * `rx`: receive side of channel
/// * `timeout_duration`: time duration in seconds
///
/// returns: ()
///
/// # Examples
///
/// ```
/// ```
async fn handle_wakeup<W: Write + Clear>(
    rx: Option<mpsc::Receiver<i32>>,
    timeout_duration: Duration,
    current_cache: Arc<Mutex<LeaseCache<W>>>,
) {
    if let Some(mut rx) = rx {
        loop {
            match timeout(timeout_duration, rx.recv()).await {
                Ok(Some(_)) => {
                    debug!("timeout timer reset")
                }
                Ok(None) => {
                    println!("timeout channel closed");
                    break;
                }
                Err(_) => {
                    // only 'exit' if the timeout is met AND there are no leases
                    // if we do not exit, the activity_timeout is reset
                    if is_catch_empty(current_cache.clone()) {
                        println!(
                            "timeout met: exiting after {} secs of inactivity",
                            timeout_duration.as_secs()
                        );
                        break;
                    }
                }
            }
        }
    }
}

/// get_cache_len returns the number of leases in the hashmap in memory
///
/// # Arguments
///
/// * `current_cache`:
///
/// returns: usize
///
/// # Examples
///
/// ```
/// ```
fn is_catch_empty<W: Write + Clear>(current_cache: Arc<Mutex<LeaseCache<W>>>) -> bool {
    match current_cache.lock() {
        Ok(v) => {
            debug!("cache_len is {}", v.len());
            v.is_empty()
        }
        Err(e) => {
            log::error!("{e}");
            false
        }
    }
}

/// Process network config into a lease and setup the ip
///
/// # Arguments
///
/// * `network_config`: Network config
/// * `timeout`: dora timeout
/// * `cache`: lease cache
///
/// returns: Result<Lease, Status>
async fn process_setup<W: ProxyCacheWriter>(
    network_config: NetworkConfig,
    timeout: u32,
    cache: Arc<Mutex<LeaseCache<W>>>,
    tasks: Arc<Mutex<HashMap<String, TaskData>>>,
) -> Result<NetavarkLease, Status> {
    let container_network_interface = network_config.container_iface.clone();
    let ns_path = network_config.ns_path.clone();

    // test if mac is valid
    core_utils::CoreUtils::decode_address_from_hex(&network_config.container_mac_addr)
        .map_err(|e| Status::new(InvalidArgument, format!("{e}")))?;
    let mac = &network_config.container_mac_addr.clone();

    let no_default_route = network_config.no_default_route;

    let nv_lease = match network_config.version {
        //V4
        0 => {
            let mut service = DhcpV4Service::new(network_config, timeout).await?;

            let lease = service.get_lease().await?;
            #[cfg(target_os = "freebsd")]
            {
                let lease_for_setup = lease.clone();
                let iface_for_setup = container_network_interface.clone();
                let ns_for_setup = ns_path.clone();
                let setup_res = tokio::task::spawn_blocking(move || {
                    ip::setup(
                        &lease_for_setup,
                        &iface_for_setup,
                        &ns_for_setup,
                        no_default_route,
                    )
                })
                .await
                .map_err(|e| Status::new(Internal, format!("ip setup task join failed: {e}")))?;
                if let Err(err) = setup_res {
                    let _ = service.release_lease().await;
                    return Err(err.into());
                }
                // Abort and remove any prior renewal task for this MAC before
                // writing the new cache entry so an exiting old task cannot
                // mistake itself for current and delete the new lease.
                if let Some(old) = tasks.lock().expect("lock tasks").remove(mac) {
                    old.1.abort();
                }
                let cache_res = cache
                    .lock()
                    .expect("Could not unlock cache. A thread was poisoned")
                    .add_lease(mac, &lease);
                if let Err(e) = cache_res {
                    let _ = service.release_lease().await;
                    return Err(Status::new(
                        Internal,
                        format!("Error caching the lease: {e}"),
                    ));
                }
            }
            let service_arc = Arc::new(tokio::sync::Mutex::new(service));
            let service_arc_clone = service_arc.clone();
            #[cfg(not(target_os = "freebsd"))]
            let task_handle = tokio::spawn(process_client_stream(service_arc_clone));
            #[cfg(target_os = "freebsd")]
            let task_handle = {
                let cache_stream = cache.clone();
                let tasks_cleanup = tasks.clone();
                let mac_cleanup = mac.to_string();
                let service_arc_check = service_arc.clone();
                let on_renew: Box<dyn Fn(&NetavarkLease) + Send> = {
                    let cache_renew = cache.clone();
                    let mac_renew = mac.to_string();
                    Box::new(move |new_lease: &NetavarkLease| {
                        if let Ok(mut guard) = cache_renew.lock() {
                            let _ = guard.update_lease(&mac_renew, new_lease.clone());
                        }
                    })
                };
                tokio::spawn(async move {
                    process_client_stream(service_arc_clone, on_renew).await;
                    let was_current = {
                        let mut guard = tasks_cleanup.lock().expect("lock tasks");
                        if guard
                            .get(&mac_cleanup)
                            .is_some_and(|e| Arc::ptr_eq(&e.0, &service_arc_check))
                        {
                            guard.remove(&mac_cleanup);
                            true
                        } else {
                            false
                        }
                    };
                    if was_current {
                        let _ = cache_stream
                            .lock()
                            .expect("Could not unlock cache. A thread was poisoned")
                            .remove_lease(&mac_cleanup);
                    }
                })
            };
            #[cfg(not(target_os = "freebsd"))]
            tasks
                .lock()
                .expect("lock tasks")
                .insert(mac.to_string(), (service_arc, task_handle.abort_handle()));
            #[cfg(target_os = "freebsd")]
            if let Some(old) = tasks.lock().expect("lock tasks").insert(
                mac.to_string(),
                (
                    service_arc,
                    task_handle.abort_handle(),
                    ns_path.clone(),
                    container_network_interface.clone(),
                ),
            ) {
                old.1.abort();
            }
            lease
        }
        //V6 TODO implement DHCPv6
        1 => {
            return Err(Status::new(InvalidArgument, "ipv6 not yet supported"));
        }
        _ => {
            return Err(Status::new(InvalidArgument, "invalid protocol version"));
        }
    };

    #[cfg(not(target_os = "freebsd"))]
    {
        if let Err(e) = cache
            .lock()
            .expect("Could not unlock cache. A thread was poisoned")
            .add_lease(mac, &nv_lease)
        {
            return Err(Status::new(
                Internal,
                format!("Error caching the lease: {e}"),
            ));
        }

        ip::setup(
            &nv_lease,
            &container_network_interface,
            &ns_path,
            no_default_route,
        )?;
    }
    Ok(nv_lease)
}
