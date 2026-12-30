use super::{
  build_manual_proxy_outbound, build_singbox_config_full,
  build_singbox_config_with_bypass, collect_active_pool_nodes_owned, resolve_relay_outbound,
  ChainedAccountSpec, PoolLocalNode, RelayOutboundSpec, SingboxBypassTarget,
};
use crate::storage::{AccountRecord, ProxyPool, RelayProxyConfig, SubscriptionNode};
use futures_util::{stream, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::{c_char, CStr, CString};
use std::net::TcpListener;
use std::sync::Mutex;
use tauri::AppHandle;
use url::Url;

type Start = unsafe extern "C" fn(*const c_char, *mut c_char, usize) -> usize;
type Stop = unsafe extern "C" fn(usize);
type ValidateOutbound = unsafe extern "C" fn(*const c_char, *mut c_char, usize) -> i32;
type DelayTest = unsafe extern "C" fn(usize, *const c_char, *const c_char, i32, *mut c_char, usize) -> i32;
#[cfg(target_os = "android")]
type SetBypassNetwork = unsafe extern "C" fn(u64);
#[cfg(target_os = "android")]
type EnsureProtectServer = unsafe extern "C" fn(*const c_char, *mut c_char, usize) -> i32;
#[cfg(target_os = "android")]
type ProtectFailCount = unsafe extern "C" fn() -> u64;
#[cfg(target_os = "android")]
type ProbeProtect = unsafe extern "C" fn(*const c_char) -> i32;
type NodeProbe = (String, String, Result<(u64, String), String>);

#[cfg(target_os = "ios")]
extern "C" {
  fn DiehaoSingBoxStart(config: *const c_char, error: *mut c_char, capacity: usize) -> usize;
  fn DiehaoSingBoxStop(handle: usize);
  fn DiehaoSingBoxValidateOutbound(config: *const c_char, error: *mut c_char, capacity: usize) -> i32;
  fn DiehaoSingBoxDelayTest(
    handle: usize,
    outbound_tag: *const c_char,
    probe_url: *const c_char,
    timeout_ms: i32,
    error: *mut c_char,
    capacity: usize,
  ) -> i32;
}

#[cfg(target_os = "ios")]
fn engine_api() -> Result<(Start, Stop), String> {
  Ok((DiehaoSingBoxStart, DiehaoSingBoxStop))
}

#[cfg(target_os = "ios")]
fn validate_outbound_fn() -> Option<ValidateOutbound> {
  Some(DiehaoSingBoxValidateOutbound)
}

#[cfg(target_os = "ios")]
fn delay_test_fn() -> Option<DelayTest> {
  Some(DiehaoSingBoxDelayTest)
}

#[cfg(target_os = "ios")]
pub fn update_android_bypass_network(_network_handle: u64) {}

#[cfg(target_os = "android")]
struct AndroidEngineApi {
  _library: libloading::Library,
  start: Start,
  stop: Stop,
  validate_outbound: Option<ValidateOutbound>,
  delay_test: Option<DelayTest>,
  set_bypass_network: Option<SetBypassNetwork>,
  ensure_protect_server: Option<EnsureProtectServer>,
  protect_fail_count: Option<ProtectFailCount>,
  probe_protect: Option<ProbeProtect>,
}

#[cfg(target_os = "android")]
fn android_engine_api() -> Result<&'static AndroidEngineApi, String> {
  use libloading::Library;
  use std::sync::OnceLock;
  static API: OnceLock<Result<AndroidEngineApi, String>> = OnceLock::new();
  API.get_or_init(|| unsafe {
    let load_error = |error| format!("加载移动端 sing-box 失败: {error}");
    let library = Library::new("libdiehao_sing_box.so").map_err(load_error)?;
    let start = *library
      .get::<Start>(b"DiehaoSingBoxStart\0")
      .map_err(load_error)?;
    let stop = *library.get::<Stop>(b"DiehaoSingBoxStop\0").map_err(load_error)?;
    let validate_outbound = library
      .get::<ValidateOutbound>(b"DiehaoSingBoxValidateOutbound\0")
      .ok()
      .map(|s| *s);
    let delay_test = library
      .get::<DelayTest>(b"DiehaoSingBoxDelayTest\0")
      .ok()
      .map(|s| *s);
    let set_bypass_network = library
      .get::<SetBypassNetwork>(b"DiehaoSingBoxSetBypassNetwork\0")
      .ok()
      .map(|s| *s);
    let ensure_protect_server = library
      .get::<EnsureProtectServer>(b"DiehaoSingBoxEnsureProtectServer\0")
      .ok()
      .map(|s| *s);
    let protect_fail_count = library
      .get::<ProtectFailCount>(b"DiehaoSingBoxProtectFailCount\0")
      .ok()
      .map(|s| *s);
    let probe_protect = library
      .get::<ProbeProtect>(b"DiehaoSingBoxProbeProtect\0")
      .ok()
      .map(|s| *s);
    Ok(AndroidEngineApi {
      _library: library,
      start,
      stop,
      validate_outbound,
      delay_test,
      set_bypass_network,
      ensure_protect_server,
      protect_fail_count,
      probe_protect,
    })
  })
  .as_ref()
  .map_err(Clone::clone)
}

#[cfg(target_os = "android")]
fn engine_api() -> Result<(Start, Stop), String> {
  let api = android_engine_api()?;
  Ok((api.start, api.stop))
}

#[cfg(target_os = "android")]
fn validate_outbound_fn() -> Option<ValidateOutbound> {
  android_engine_api().ok().and_then(|api| api.validate_outbound)
}

#[cfg(target_os = "android")]
fn delay_test_fn() -> Option<DelayTest> {
  android_engine_api().ok().and_then(|api| api.delay_test)
}

#[cfg(target_os = "android")]
#[allow(dead_code)]
fn protect_fail_count_fn() -> u64 {
  android_engine_api()
    .ok()
    .and_then(|api| api.protect_fail_count)
    .map(|f| unsafe { f() })
    .unwrap_or(0)
}

#[cfg(target_os = "android")]
fn probe_protect_fn(path: &str) -> Option<bool> {
  let f = android_engine_api().ok().and_then(|api| api.probe_protect)?;
  let c = CString::new(path).ok()?;
  Some(unsafe { f(c.as_ptr()) } == 0)
}

#[cfg(target_os = "android")]
pub fn update_android_bypass_network(network_handle: u64) {
  if let Ok(api) = android_engine_api() {
    if let Some(f) = api.set_bypass_network {
      unsafe { f(network_handle) };
    }
  }
}

async fn prepare_mobile_bypass_protect_path(app: &AppHandle) -> Option<String> {
  #[cfg(target_os = "android")]
  {
    use tauri::Manager;
    let info = crate::platform::mobile::get_bypass_network(app).await.ok()?;
    if !info.vpn_active || info.network_handle == 0 {
      return None;
    }
    let api = android_engine_api().ok()?;
    let ensure_fn = api.ensure_protect_server?;
    update_android_bypass_network(info.network_handle);
    let cache_dir = app.path().app_cache_dir().ok()?;
    let _ = std::fs::create_dir_all(&cache_dir);
    let sock_path = cache_dir.join("singbox-bypass.sock");
    let sock_str = sock_path.to_str()?.to_string();
    let sock_c = CString::new(sock_str.as_str()).ok()?;
    let mut err_buf = [0 as c_char; 512];
    let ok = unsafe { ensure_fn(sock_c.as_ptr(), err_buf.as_mut_ptr(), err_buf.len()) };
    if ok == 1 {
      Some(sock_str)
    } else {
      let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }.to_string_lossy();
      eprintln!("[sing-box-mobile] protect socket failed: {msg}");
      None
    }
  }
  #[cfg(not(target_os = "android"))]
  {
    let _ = app;
    None
  }
}

pub struct ChildGuard {
  #[allow(dead_code)]
  engine: Engine,
}

impl ChildGuard {
  fn new(engine: Engine) -> Self {
    Self { engine }
  }
}

struct Engine {
  handle: usize,
  stop: Stop,
}

unsafe impl Send for Engine {}
unsafe impl Sync for Engine {}

impl Engine {
  fn start(
    entries: &[(u16, &SubscriptionNode, bool)],
    relay: Option<&RelayOutboundSpec>,
    relay_port: Option<u16>,
    chained: &[(u16, &ChainedAccountSpec)],
    bypass_protect_path: Option<&str>,
    enable_ipv6: bool,
  ) -> Result<Self, String> {
    Self::start_config(build_singbox_config_with_bypass(
      entries,
      relay,
      relay_port,
      chained,
      bypass_protect_path.map(SingboxBypassTarget::ProtectPath),
      enable_ipv6,
    ))
  }

  fn start_config(config: Value) -> Result<Self, String> {
    let config = CString::new(config.to_string()).map_err(|err| err.to_string())?;
    let (start, stop) = engine_api()?;
    let mut error = [0 as c_char; 1024];
    let handle = unsafe { start(config.as_ptr(), error.as_mut_ptr(), error.len()) };
    if handle == 0 {
      let error = unsafe { CStr::from_ptr(error.as_ptr()) }.to_string_lossy();
      return Err(format!("启动移动端 sing-box 失败: {error}"));
    }
    Ok(Self { handle, stop })
  }
}

impl Drop for Engine {
  fn drop(&mut self) {
    unsafe { (self.stop)(self.handle) };
  }
}

struct Runtime {
  _engine: Engine,
  signature: [u8; 32],
  pools: HashMap<String, Vec<PoolLocalNode>>,
  chained: HashMap<String, Url>,
  relay_url: Option<Url>,
}

struct RuntimeState {
  current: Option<Runtime>,
  generation: u64,
  closed: bool,
}

impl RuntimeState {
  const fn new() -> Self {
    Self {
      current: None,
      generation: 0,
      closed: false,
    }
  }
}

static RUNTIME: Mutex<RuntimeState> = Mutex::new(RuntimeState::new());
static MOBILE_POOL_SKIPPED_NODES: Mutex<Option<HashMap<(String, String), String>>> =
  Mutex::new(None);
static LAST_SYNC_ERROR: Mutex<Option<String>> = Mutex::new(None);
static MOBILE_PROBE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn last_sync_error() -> Option<String> {
  LAST_SYNC_ERROR.lock().ok().and_then(|g| g.clone())
}

fn set_last_sync_error(err: Option<String>) {
  if let Ok(mut guard) = LAST_SYNC_ERROR.lock() {
    *guard = err;
  }
}

fn is_runtime_listening(runtime: &Runtime) -> bool {
  let probe_url = runtime
    .pools
    .values()
    .flat_map(|nodes| nodes.iter().map(|n| &n.url))
    .chain(runtime.relay_url.as_ref())
    .chain(runtime.chained.values())
    .next();
  let Some(url) = probe_url else {
    return true;
  };
  let Some(port) = url.port() else {
    return false;
  };
  let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
  std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(120)).is_ok()
}

fn allocate_ports(count: usize) -> Result<Vec<u16>, String> {
  let listeners = (0..count)
    .map(|_| TcpListener::bind("127.0.0.1:0"))
    .collect::<std::io::Result<Vec<_>>>();
  listeners
    .and_then(|listeners| {
      listeners
        .iter()
        .map(|listener| listener.local_addr().map(|address| address.port()))
        .collect()
    })
    .map_err(|error| format!("分配订阅节点本地端口失败: {error}"))
}

fn standalone_node(node: &SubscriptionNode) -> SubscriptionNode {
  let mut node = node.clone();
  if let Some(outbound) = node.outbound.as_object_mut() {
    super::sanitize_singbox_outbound(outbound);
  }
  node
}

fn check_nodes_subset_mobile(
  nodes: &[&SubscriptionNode],
  enable_ipv6: bool,
) -> Result<(), String> {
  if nodes.is_empty() {
    return Ok(());
  }
  let entries: Vec<_> = nodes.iter().map(|node| (0, *node, false)).collect();
  let mut config = build_singbox_config_full(&entries, None, None, &[], None, enable_ipv6);
  config["inbounds"] = json!([]);
  if let Some(route) = config.get_mut("route").and_then(|r| r.as_object_mut()) {
    route.insert("rules".to_string(), json!([]));
    route.insert("final".to_string(), json!("direct"));
  } else {
    config["route"] = json!({ "final": "direct" });
  }
  if let Some(validate_fn) = validate_outbound_fn() {
    let cfg_c = CString::new(config.to_string()).map_err(|err| err.to_string())?;
    let mut error = [0 as c_char; 1024];
    let ok = unsafe { validate_fn(cfg_c.as_ptr(), error.as_mut_ptr(), error.len()) };
    if ok == 1 {
      return Ok(());
    }
    let msg = unsafe { CStr::from_ptr(error.as_ptr()) }.to_string_lossy();
    return Err(msg.into_owned());
  }
  Engine::start_config(config).map(drop)
}

fn partition_valid_nodes_mobile_recursive(
  nodes: &[&SubscriptionNode],
  indices: &[usize],
  enable_ipv6: bool,
  valid: &mut Vec<usize>,
  invalid: &mut Vec<(usize, String)>,
) {
  if indices.is_empty() {
    return;
  }
  let subset: Vec<&SubscriptionNode> = indices.iter().map(|&i| nodes[i]).collect();
  match check_nodes_subset_mobile(&subset, enable_ipv6) {
    Ok(()) => valid.extend_from_slice(indices),
    Err(err) => {
      if indices.len() == 1 {
        invalid.push((indices[0], err));
      } else {
        let mid = indices.len() / 2;
        partition_valid_nodes_mobile_recursive(
          nodes,
          &indices[..mid],
          enable_ipv6,
          valid,
          invalid,
        );
        partition_valid_nodes_mobile_recursive(
          nodes,
          &indices[mid..],
          enable_ipv6,
          valid,
          invalid,
        );
      }
    }
  }
}

fn partition_valid_nodes_mobile(
  nodes: &[&SubscriptionNode],
  enable_ipv6: bool,
) -> (Vec<usize>, Vec<(usize, String)>) {
  let all: Vec<usize> = (0..nodes.len()).collect();
  let mut valid = Vec::with_capacity(nodes.len());
  let mut invalid = Vec::new();
  partition_valid_nodes_mobile_recursive(nodes, &all, enable_ipv6, &mut valid, &mut invalid);
  (valid, invalid)
}

fn loopback_url(port: u16) -> Url {
  Url::parse(&format!("http://127.0.0.1:{port}")).expect("valid loopback proxy URL")
}

pub fn get_pool_local_nodes(pool_id: &str) -> Vec<PoolLocalNode> {
  RUNTIME
    .lock()
    .ok()
    .and_then(|state| state.current.as_ref()?.pools.get(pool_id).cloned())
    .unwrap_or_default()
}

pub fn get_skipped_pool_node_reason(pool_id: &str, node_id: &str) -> Option<String> {
  MOBILE_POOL_SKIPPED_NODES
    .lock()
    .ok()
    .and_then(|guard| {
      guard
        .as_ref()
        .and_then(|map| map.get(&(pool_id.to_string(), node_id.to_string())).cloned())
    })
}

pub fn get_pool_local_proxies(pool_id: &str) -> Vec<Url> {
  get_pool_local_nodes(pool_id)
    .into_iter()
    .map(|node| node.url)
    .collect()
}

pub fn get_chained_account_proxy(account_uuid: &str) -> Option<Url> {
  RUNTIME
    .lock()
    .ok()
    .and_then(|state| state.current.as_ref()?.chained.get(account_uuid).cloned())
}

#[allow(dead_code)]
pub fn get_relay_local_proxy() -> Option<Url> {
  RUNTIME
    .lock()
    .ok()
    .and_then(|state| state.current.as_ref()?.relay_url.clone())
}

pub fn is_runtime_alive() -> bool {
  RUNTIME
    .lock()
    .ok()
    .and_then(|state| state.current.as_ref().map(is_runtime_listening))
    .unwrap_or(false)
}

pub fn is_managed_local_port(port: u16) -> bool {
  RUNTIME
    .lock()
    .ok()
    .and_then(|state| {
      let rt = state.current.as_ref()?;
      Some(
        rt.pools
          .values()
          .flat_map(|nodes| nodes.iter().map(|n| &n.url))
          .chain(rt.relay_url.as_ref())
          .chain(rt.chained.values())
          .any(|u| u.port() == Some(port)),
      )
    })
    .unwrap_or(false)
}

pub fn shutdown_all() {
  let previous = RUNTIME.lock().ok().and_then(|mut state| {
    state.closed = true;
    state.generation = state.generation.wrapping_add(1);
    state.current.take()
  });
  drop(previous);
}

pub async fn validate_subscription_nodes(
  nodes: &[SubscriptionNode],
  enable_ipv6: bool,
) -> Result<(), String> {
  let nodes: Vec<_> = nodes
    .iter()
    .filter(|node| node.enabled)
    .map(standalone_node)
    .collect();
  if nodes.is_empty() {
    return Ok(());
  }
  tokio::task::spawn_blocking(move || {
    let entries: Vec<_> = nodes.iter().map(|node| (0, node, false)).collect();
    let mut config = build_singbox_config_full(&entries, None, None, &[], None, enable_ipv6);
    config["inbounds"] = json!([]);
    config["route"] = json!({ "final": "direct" });
    Engine::start_config(config).map(drop)
  })
  .await
  .map_err(|error| format!("校验订阅节点失败: {error}"))?
}

pub async fn sync_runtime(
  app: &AppHandle,
  pools: &[ProxyPool],
  relay: &RelayProxyConfig,
  accounts: &[AccountRecord],
) -> Result<(), String> {
  sync_runtime_with_options(app, pools, relay, accounts, false).await
}

pub async fn sync_runtime_with_options(
  app: &AppHandle,
  pools: &[ProxyPool],
  relay: &RelayProxyConfig,
  accounts: &[AccountRecord],
  force_restart: bool,
) -> Result<(), String> {
  let enable_ipv6 = relay.enable_ipv6;
  let owned_pool_nodes: Vec<(&String, Vec<SubscriptionNode>, bool)> = pools
    .iter()
    .map(|pool| {
      (
        &pool.id,
        collect_active_pool_nodes_owned(pool, accounts),
        pool.bypass_tun,
      )
    })
    .collect();
  let entries: Vec<_> = owned_pool_nodes
    .iter()
    .flat_map(|(pool_id, nodes, bypass_tun)| {
      nodes.iter().map(move |node| (*pool_id, node, *bypass_tun))
    })
    .collect();
  let relay_spec = resolve_relay_outbound(relay, pools);
  let chained_specs: Vec<ChainedAccountSpec> = accounts
    .iter()
    .filter(|a| a.proxy_pool_id.is_none() && a.proxy_via_relay)
    .filter_map(|a| {
      let raw = a.proxy_url.as_deref()?.trim();
      if raw.is_empty() {
        return None;
      }
      let resolved = crate::platform::resolve_proxy_url_template_with_session(
        raw,
        a.provider_id.as_str(),
        &a.uuid,
        Some(&a.alias),
        a.proxy_session_nonce.as_deref(),
        false,
      );
      if build_manual_proxy_outbound(&resolved, "check", Some("out_relay"), None).is_err() {
        return None;
      }
      let relay_override = match a
        .proxy_relay_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        Some(custom_relay) => {
          let (ob, label) = super::parse_manual_relay_outbound(custom_relay, "out_relay").ok()?;
          Some(RelayOutboundSpec {
            outbound: ob,
            bypass_tun: relay.bypass_tun,
            label,
            dns_servers: Vec::new(),
          })
        }
        None => {
          if relay_spec.is_none() {
            return None;
          }
          None
        }
      };
      Some(ChainedAccountSpec {
        account_uuid: a.uuid.clone(),
        landing_url: resolved,
        relay_override,
      })
    })
    .collect();

  let any_bypass = entries.iter().any(|(_, _, bypass)| *bypass)
    || relay_spec.as_ref().is_some_and(|r| r.bypass_tun)
    || chained_specs
      .iter()
      .any(|cs| cs.relay_override.as_ref().is_some_and(|r| r.bypass_tun));
  let bypass_protect_path = if any_bypass {
    prepare_mobile_bypass_protect_path(app).await
  } else {
    None
  };

  let mut hasher = Sha256::new();
  hasher.update(if enable_ipv6 { b"v6:1" } else { b"v6:0" });
  hasher.update(if super::has_ipv4_route() { b"v4:1" } else { b"v4:0" });
  hasher.update(bypass_protect_path.as_deref().unwrap_or("").as_bytes());
  for (pool_id, node, bypass) in &entries {
    hasher.update(serde_json::to_vec(&(pool_id, node)).map_err(|error| error.to_string())?);
    hasher.update(if *bypass { b"b1" } else { b"b0" });
  }
  if let Some(ref rs) = relay_spec {
    hasher.update(b"RELAY|");
    hasher.update(if rs.bypass_tun { b"1" } else { b"0" });
    hasher.update(rs.outbound.to_string().as_bytes());
  }
  for cs in &chained_specs {
    hasher.update(b"|CHAIN|");
    hasher.update(cs.account_uuid.as_bytes());
    hasher.update(b"|");
    hasher.update(cs.landing_url.as_bytes());
    if let Some(ref ov) = cs.relay_override {
      hasher.update(b"|OV|");
      hasher.update(if ov.bypass_tun { b"1" } else { b"0" });
      hasher.update(ov.outbound.to_string().as_bytes());
    }
  }
  let signature: [u8; 32] = hasher.finalize().into();
  let gen = {
    let mut state = RUNTIME
      .lock()
      .map_err(|_| "移动端 sing-box 状态锁异常".to_string())?;
    if state.closed {
      return Ok(());
    }
    if entries.is_empty() && relay_spec.is_none() && chained_specs.is_empty() && state.current.is_none() {
      return Ok(());
    }
    if !force_restart
      && state.current.as_ref().map(|runtime| runtime.signature) == Some(signature)
      && state.current.as_ref().is_some_and(is_runtime_listening)
    {
      set_last_sync_error(None);
      return Ok(());
    }
    state.generation = state.generation.wrapping_add(1);
    state.generation
  };
  let entries: Vec<_> = entries
    .into_iter()
    .map(|(pool_id, node, bypass)| (pool_id.clone(), standalone_node(node), bypass))
    .collect();
  tokio::task::spawn_blocking(move || {
    if entries.is_empty() && relay_spec.is_none() && chained_specs.is_empty() {
      let mut state = RUNTIME
        .lock()
        .map_err(|_| "移动端 sing-box 状态锁异常".to_string())?;
      if state.closed || state.generation != gen {
        return Ok(());
      }
      let previous = state.current.take();
      drop(state);
      drop(previous);
      if let Ok(mut guard) = MOBILE_POOL_SKIPPED_NODES.lock() {
        if let Some(ref mut map) = *guard {
          map.clear();
        }
      }
      return Ok(());
    }
    let next = (|| {
      engine_api()?;
      let mut active_entries = entries;
      let mut next_skipped: HashMap<(String, String), String> = HashMap::new();
      if !active_entries.is_empty() {
        let node_refs: Vec<_> = active_entries.iter().map(|(_, node, _)| node).collect();
        if check_nodes_subset_mobile(&node_refs, enable_ipv6).is_err() {
          let (valid_idx, invalid_idx) = partition_valid_nodes_mobile(&node_refs, enable_ipv6);
          for (idx, reason) in &invalid_idx {
            let (pid, n, _) = &active_entries[*idx];
            eprintln!(
              "[sing-box-mobile] skipped invalid node {} ({}): {}",
              n.name, n.protocol, reason
            );
            next_skipped.insert((pid.clone(), n.id.clone()), reason.clone());
          }
          active_entries = valid_idx
            .into_iter()
            .map(|i| active_entries[i].clone())
            .collect();
          if let Ok(mut guard) = MOBILE_POOL_SKIPPED_NODES.lock() {
            *guard = Some(next_skipped.clone());
          }
          if active_entries.is_empty() && relay_spec.is_none() && chained_specs.is_empty() {
            let first_reason = invalid_idx
              .first()
              .map(|(_, r)| r.as_str())
              .unwrap_or("节点配置无效");
            return Err(format!("订阅节点均未通过移动端 sing-box 校验: {first_reason}"));
          }
        }
      }
      if let Ok(mut guard) = MOBILE_POOL_SKIPPED_NODES.lock() {
        *guard = Some(next_skipped);
      }
      let total_ports = active_entries.len()
        + if relay_spec.is_some() { 1 } else { 0 }
        + chained_specs.len();
      let mut last_err = None;
      let mut started = None;
      for _ in 0..3 {
        let ports = allocate_ports(total_ports)?;
        let pool_ports = ports[..active_entries.len()].to_vec();
        let mut cursor = active_entries.len();
        let relay_port = if relay_spec.is_some() {
          let p = ports[cursor];
          cursor += 1;
          Some(p)
        } else {
          None
        };
        let chain_ports = ports[cursor..].to_vec();
        let start_entries: Vec<(u16, &SubscriptionNode, bool)> = pool_ports
          .iter()
          .zip(active_entries.iter())
          .map(|(&p, (_, n, bypass))| (p, n, *bypass))
          .collect();
        let chained_entries: Vec<(u16, &ChainedAccountSpec)> = chain_ports
          .iter()
          .zip(chained_specs.iter())
          .map(|(p, s)| (*p, s))
          .collect();
        match Engine::start(
          &start_entries,
          relay_spec.as_ref(),
          relay_port,
          &chained_entries,
          bypass_protect_path.as_deref(),
          enable_ipv6,
        ) {
          Ok(engine) => {
            started = Some((pool_ports, relay_port, chain_ports, engine));
            break;
          }
          Err(err) => {
            last_err = Some(err);
          }
        }
      }
      let (pool_ports, relay_port, chain_ports, engine) = match started {
        Some(quad) => quad,
        None => return Err(last_err.unwrap_or_else(|| "启动移动端 sing-box 失败".to_string())),
      };
      let mut pools = HashMap::<String, Vec<PoolLocalNode>>::new();
      for ((pool_id, node, _), port) in active_entries.into_iter().zip(pool_ports) {
        pools.entry(pool_id).or_default().push(PoolLocalNode {
          node_id: node.id,
          name: node.name,
          url: loopback_url(port),
        });
      }
      let relay_url = relay_port.map(loopback_url);
      let mut chained = HashMap::<String, Url>::new();
      for (spec, port) in chained_specs.into_iter().zip(chain_ports) {
        chained.insert(spec.account_uuid, loopback_url(port));
      }
      Ok(Runtime {
        _engine: engine,
        signature,
        pools,
        chained,
        relay_url,
      })
    })();
    match next {
      Ok(next) => {
        let mut state = RUNTIME
          .lock()
          .map_err(|_| "移动端 sing-box 状态锁异常".to_string())?;
        if state.closed || state.generation != gen {
          drop(state);
          drop(next);
          return Ok(());
        }
        let previous = state.current.replace(next);
        drop(state);
        drop(previous);
        set_last_sync_error(None);
        Ok(())
      }
      Err(error) => {
        set_last_sync_error(Some(error.clone()));
        Err(error)
      }
    }
  })
  .await
  .map_err(|error| {
    let msg = format!("移动端 sing-box 任务失败: {error}");
    set_last_sync_error(Some(msg.clone()));
    msg
  })?
}

pub async fn evaluate_bypass_diag(
  app: &AppHandle,
  want_bypass: bool,
  _enable_ipv6: bool,
) -> (Option<String>, Option<String>, crate::platform::NetworkDiag) {
  #[cfg(target_os = "ios")]
  {
    let _ = app;
    let mut warnings = Vec::new();
    let status = if want_bypass {
      warnings.push("iOS 系统限制无法绕过系统 VPN".to_string());
      "unsupported"
    } else {
      "no_tun"
    };
    let diag = crate::platform::NetworkDiag {
      detected_tun_iface: None,
      physical_iface: None,
      tun_bypass_status: status.to_string(),
      system_proxy_url: None,
      dns_mode: Some("local".to_string()),
      node_endpoint: None,
      warnings,
    };
    return (None, None, diag);
  }
  #[cfg(target_os = "android")]
  {
    let info = crate::platform::mobile::get_bypass_network(app).await.ok();
    let vpn_active = info.as_ref().is_some_and(|i| i.vpn_active);
    let mut warnings = Vec::new();
    let (protect_path, status) = if !vpn_active {
      (None, "no_tun")
    } else if !want_bypass {
      warnings.push("检测到本机 VPN 未绕过，可能二次套娃导致延迟偏高".to_string());
      (None, "tun_not_bypassed")
    } else {
      let path = prepare_mobile_bypass_protect_path(app).await;
      let probe_ok = path.as_deref().is_some_and(|p| probe_protect_fn(p).unwrap_or(true));
      if path.is_some() && probe_ok {
        (path, "bypassed")
      } else {
        warnings.push("绑定物理网卡失败已回退系统路由".to_string());
        (None, "bypass_fallback")
      }
    };
    let diag = crate::platform::NetworkDiag {
      detected_tun_iface: vpn_active.then(|| "tun".to_string()),
      physical_iface: None,
      tun_bypass_status: status.to_string(),
      system_proxy_url: None,
      dns_mode: Some(if protect_path.is_some() {
        "bypass-udp(223.5.5.5)".to_string()
      } else {
        "udp(223.5.5.5)".to_string()
      }),
      node_endpoint: None,
      warnings,
    };
    return (protect_path, None, diag);
  }
  #[cfg(not(any(target_os = "ios", target_os = "android")))]
  {
    let _ = (app, want_bypass);
    (
      None,
      None,
      crate::platform::NetworkDiag {
        detected_tun_iface: None,
        physical_iface: None,
        tun_bypass_status: "no_tun".to_string(),
        system_proxy_url: None,
        dns_mode: Some("local".to_string()),
        node_endpoint: None,
        warnings: Vec::new(),
      },
    )
  }
}

fn emit_mobile_pool_node_item(
  app: &AppHandle,
  progress: Option<&super::PoolTestProgressCtx>,
  node_id: &str,
  label: &str,
  outcome: &Result<(u64, String), String>,
) {
  let Some(ctx) = progress else {
    return;
  };
  use tauri::Emitter;
  let done = ctx.completed.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
  let out_node_id = if node_id.starts_with("manual:") {
    Value::Null
  } else {
    json!(node_id)
  };
  let (ok, ms, msg) = match outcome {
    Ok((latency, m)) => (true, *latency, m.as_str()),
    Err(err) => (false, 0u64, err.as_str()),
  };
  let _ = app.emit_to(
    "manager",
    "proxy-pool-test-progress",
    json!({
      "runId": ctx.run_id,
      "phase": "item",
      "total": ctx.total,
      "completed": done.min(ctx.total),
      "nodeId": out_node_id,
      "proxy": label,
      "ok": ok,
      "latencyMs": ms,
      "message": msg,
    }),
  );
}

async fn run_mobile_delay_test_batch(
  app: &AppHandle,
  nodes: &[SubscriptionNode],
  protect_path: Option<&str>,
  enable_ipv6: bool,
  progress: Option<&super::PoolTestProgressCtx>,
) -> Result<Vec<NodeProbe>, String> {
  let delay_fn = delay_test_fn().ok_or_else(|| "移动端内核不支持直连延迟测速".to_string())?;
  let batch = nodes.to_vec();
  let protect_owned = protect_path.map(ToString::to_string);
  let app_clone = app.clone();
  let progress_clone = progress.cloned();
  let (engine_opt, valid_batch, invalid_probes) = tokio::task::spawn_blocking(move || {
    let node_refs: Vec<_> = batch.iter().collect();
    let mut invalid_probes: Vec<NodeProbe> = Vec::new();
    let valid_batch: Vec<SubscriptionNode> =
      if check_nodes_subset_mobile(&node_refs, enable_ipv6).is_ok() {
        batch
      } else {
        let (valid_idx, invalid_idx) = partition_valid_nodes_mobile(&node_refs, enable_ipv6);
        for (idx, reason) in invalid_idx {
          let n = &batch[idx];
          let outcome = Err(format!("节点配置无效: {reason}"));
          emit_mobile_pool_node_item(&app_clone, progress_clone.as_ref(), &n.id, &n.name, &outcome);
          invalid_probes.push((n.id.clone(), n.name.clone(), outcome));
        }
        valid_idx.into_iter().map(|i| batch[i].clone()).collect()
      };
    if valid_batch.is_empty() {
      return Ok::<_, String>((None, Vec::new(), invalid_probes));
    }
    let use_bypass = protect_owned.is_some();
    let start_entries: Vec<(u16, &SubscriptionNode, bool)> = valid_batch
      .iter()
      .map(|n| (0, n, use_bypass))
      .collect();
    let mut cfg = build_singbox_config_with_bypass(
      &start_entries,
      None,
      None,
      &[],
      protect_owned.as_deref().map(SingboxBypassTarget::ProtectPath),
      enable_ipv6,
    );
    cfg["inbounds"] = json!([]);
    cfg["route"]["rules"] = json!([]);
    let engine = Engine::start_config(cfg)?;
    Ok::<_, String>((Some(std::sync::Arc::new(engine)), valid_batch, invalid_probes))
  })
  .await
  .map_err(|e| format!("移动端延迟测速任务失败: {e}"))??;

  let mut results = invalid_probes;
  if let Some(engine_arc) = engine_opt {
    let probe_url_c = CString::new(crate::platform::PROXY_LATENCY_PROBE_URL).unwrap();
    let bypass_tag = if protect_path.is_some() {
      "（已绕过 VPN）"
    } else {
      ""
    };
    let indexed: Vec<(usize, SubscriptionNode)> = valid_batch.into_iter().enumerate().collect();
    let probed = stream::iter(indexed)
      .map(|(idx, node)| {
        let eng = std::sync::Arc::clone(&engine_arc);
        let url_c = probe_url_c.clone();
        let app_item = app.clone();
        let progress_item = progress.cloned();
        let suffix = bypass_tag.to_string();
        async move {
          let tag = format!("out_{idx}");
          let outcome = tokio::task::spawn_blocking(move || {
            let tag_c = CString::new(tag).unwrap();
            let mut err_buf = [0 as c_char; 512];
            let ms = unsafe {
              delay_fn(
                eng.handle,
                tag_c.as_ptr(),
                url_c.as_ptr(),
                4500,
                err_buf.as_mut_ptr(),
                err_buf.len(),
              )
            };
            if ms > 0 {
              Ok((ms as u64, format!("节点连通 · 延迟 {ms}ms{suffix}")))
            } else {
              let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }.to_string_lossy();
              let trimmed = msg.trim();
              Err(if trimmed.is_empty() {
                "节点连接超时".to_string()
              } else {
                format!("节点不可用: {trimmed}")
              })
            }
          })
          .await
          .unwrap_or_else(|e| Err(format!("测速异常: {e}")));
          emit_mobile_pool_node_item(&app_item, progress_item.as_ref(), &node.id, &node.name, &outcome);
          (node.id, node.name, outcome)
        }
      })
      .buffer_unordered(8)
      .collect::<Vec<_>>()
      .await;
    results.extend(probed);
    let _ = tokio::task::spawn_blocking(move || drop(engine_arc)).await;
  }
  Ok(results)
}

async fn run_mobile_subscription_test_batches(
  app: &AppHandle,
  nodes: &[SubscriptionNode],
  protect_path: Option<&str>,
  enable_ipv6: bool,
  target_url: Option<&str>,
  progress: Option<&super::PoolTestProgressCtx>,
) -> Result<Vec<NodeProbe>, String> {
  if target_url.map(str::trim).filter(|s| !s.is_empty()).is_none() && delay_test_fn().is_some() {
    return run_mobile_delay_test_batch(app, nodes, protect_path, enable_ipv6, progress).await;
  }
  #[cfg(target_os = "ios")]
  const MOBILE_TEST_BATCH_SIZE: usize = 12;
  #[cfg(not(target_os = "ios"))]
  const MOBILE_TEST_BATCH_SIZE: usize = 20;
  #[cfg(target_os = "ios")]
  const MOBILE_TEST_CONCURRENCY: usize = 4;
  #[cfg(not(target_os = "ios"))]
  const MOBILE_TEST_CONCURRENCY: usize = 8;
  let mut results = Vec::new();
  for batch in nodes.chunks(MOBILE_TEST_BATCH_SIZE) {
    let batch = batch.to_vec();
    let protect_owned = protect_path.map(ToString::to_string);
    let app_clone = app.clone();
    let progress_clone = progress.cloned();
    let (engine_opt, endpoints, invalid_probes) = tokio::task::spawn_blocking(move || {
      let node_refs: Vec<_> = batch.iter().collect();
      let mut invalid_probes: Vec<NodeProbe> = Vec::new();
      let valid_batch: Vec<SubscriptionNode> =
        if check_nodes_subset_mobile(&node_refs, enable_ipv6).is_ok() {
          batch
        } else {
          let (valid_idx, invalid_idx) = partition_valid_nodes_mobile(&node_refs, enable_ipv6);
          for (idx, reason) in invalid_idx {
            let n = &batch[idx];
            let outcome = Err(format!("节点配置无效: {reason}"));
            emit_mobile_pool_node_item(&app_clone, progress_clone.as_ref(), &n.id, &n.name, &outcome);
            invalid_probes.push((n.id.clone(), n.name.clone(), outcome));
          }
          valid_idx.into_iter().map(|i| batch[i].clone()).collect()
        };
      if valid_batch.is_empty() {
        return Ok::<_, String>((None, Vec::new(), invalid_probes));
      }
      let ports = allocate_ports(valid_batch.len())?;
      let use_bypass = protect_owned.is_some();
      let start_entries: Vec<(u16, &SubscriptionNode, bool)> = ports
        .iter()
        .zip(valid_batch.iter())
        .map(|(&p, n)| (p, n, use_bypass))
        .collect();
      let engine = Engine::start(
        &start_entries,
        None,
        None,
        &[],
        protect_owned.as_deref(),
        enable_ipv6,
      )?;
      let endpoints: Vec<_> = valid_batch.into_iter().zip(ports).collect();
      Ok::<_, String>((Some(engine), endpoints, invalid_probes))
    })
    .await
    .map_err(|error| format!("订阅节点测速任务失败: {error}"))??;
    results.extend(invalid_probes);
    if !endpoints.is_empty() {
      let target_owned = target_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
      results.extend(
        stream::iter(endpoints)
          .map(|(node, port)| {
            let target_ref = target_owned.clone();
            let app_item = app.clone();
            let progress_item = progress.cloned();
            async move {
              let outcome = crate::platform::test_proxy_node_for_target_with_options(
                loopback_url(port).as_str(),
                target_ref.as_deref(),
                true,
              )
              .await
              .and_then(|result| {
                if result.ok {
                  Ok((result.latency_ms, result.message))
                } else {
                  Err(result.message)
                }
              });
              emit_mobile_pool_node_item(&app_item, progress_item.as_ref(), &node.id, &node.name, &outcome);
              (node.id, node.name, outcome)
            }
          })
          .buffer_unordered(MOBILE_TEST_CONCURRENCY)
          .collect::<Vec<_>>()
          .await,
      );
    }
    if let Some(engine) = engine_opt {
      let _ = tokio::task::spawn_blocking(move || drop(engine)).await;
    }
  }
  Ok(results)
}

pub async fn test_subscription_nodes_temp_with_diag(
  app: &AppHandle,
  nodes: &[SubscriptionNode],
  bypass_protect_path: Option<&str>,
  _bypass_dns_server: Option<&str>,
  enable_ipv6: bool,
  target_url: Option<&str>,
  progress: Option<&super::PoolTestProgressCtx>,
) -> Result<Vec<NodeProbe>, String> {
  let _guard = MOBILE_PROBE_LOCK.lock().await;
  let nodes: Vec<_> = nodes
    .iter()
    .filter(|node| node.enabled)
    .map(standalone_node)
    .collect();
  run_mobile_subscription_test_batches(
    app,
    &nodes,
    bypass_protect_path,
    enable_ipv6,
    target_url,
    progress,
  )
  .await
}

pub async fn test_subscription_nodes_temp_with_progress(
  app: &AppHandle,
  nodes: &[SubscriptionNode],
  bypass_tun: bool,
  enable_ipv6: bool,
  target_url: Option<&str>,
  progress: Option<&super::PoolTestProgressCtx>,
) -> Result<Vec<NodeProbe>, String> {
  let (protect_path, _dns, _diag) = evaluate_bypass_diag(app, bypass_tun, enable_ipv6).await;
  test_subscription_nodes_temp_with_diag(
    app,
    nodes,
    protect_path.as_deref(),
    None,
    enable_ipv6,
    target_url,
    progress,
  )
  .await
}

pub async fn test_subscription_nodes_temp(
  app: &AppHandle,
  nodes: &[SubscriptionNode],
  bypass_tun: bool,
  enable_ipv6: bool,
  target_url: Option<&str>,
) -> Result<Vec<NodeProbe>, String> {
  test_subscription_nodes_temp_with_progress(app, nodes, bypass_tun, enable_ipv6, target_url, None)
    .await
}

fn emit_mobile_pool_test_item(
  app: &AppHandle,
  progress: Option<&super::PoolTestProgressCtx>,
  raw: &str,
  outcome: &Result<(u64, String), String>,
) {
  let Some(ctx) = progress else {
    return;
  };
  use tauri::Emitter;
  let done = ctx.completed.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
  let (ok, ms, msg) = match outcome {
    Ok((latency, m)) => (true, *latency, m.as_str()),
    Err(err) => (false, 0u64, err.as_str()),
  };
  let _ = app.emit_to(
    "manager",
    "proxy-pool-test-progress",
    json!({
      "runId": ctx.run_id,
      "phase": "item",
      "total": ctx.total,
      "completed": done.min(ctx.total),
      "nodeId": Value::Null,
      "proxy": raw,
      "ok": ok,
      "latencyMs": ms,
      "message": msg,
    }),
  );
}

async fn run_mobile_chained_test_batch(
  relay_spec: &RelayOutboundSpec,
  batch: &[(String, String)],
  protect_path: Option<&str>,
  enable_ipv6: bool,
  target_url: Option<&str>,
) -> Result<Vec<(String, Result<(u64, String), String>)>, String> {
  #[cfg(target_os = "ios")]
  const MOBILE_TEST_CONCURRENCY: usize = 4;
  #[cfg(not(target_os = "ios"))]
  const MOBILE_TEST_CONCURRENCY: usize = 6;
  let relay_cloned = relay_spec.clone();
  let batch_owned = batch.to_vec();
  let protect_owned = protect_path.map(ToString::to_string);
  let (engine, endpoints) = tokio::task::spawn_blocking(move || {
    engine_api()?;
    let ports = allocate_ports(batch_owned.len())?;
    let chain_specs: Vec<ChainedAccountSpec> = batch_owned
      .iter()
      .enumerate()
      .map(|(idx, (_, resolved))| ChainedAccountSpec {
        account_uuid: format!("mobile-probe-{idx}"),
        landing_url: resolved.clone(),
        relay_override: None,
      })
      .collect();
    let chained_entries: Vec<(u16, &ChainedAccountSpec)> = ports
      .iter()
      .copied()
      .zip(chain_specs.iter())
      .collect();
    let cfg = build_singbox_config_with_bypass(
      &[],
      Some(&relay_cloned),
      None,
      &chained_entries,
      protect_owned.as_deref().map(SingboxBypassTarget::ProtectPath),
      enable_ipv6,
    );
    let engine = Engine::start_config(cfg)?;
    let endpoints: Vec<(String, u16)> = batch_owned
      .into_iter()
      .map(|(raw, _)| raw)
      .zip(ports)
      .collect();
    Ok::<_, String>((engine, endpoints))
  })
  .await
  .map_err(|e| format!("移动端链式代理测速任务失败: {e}"))??;

  let target_owned = target_url
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string);
  let relay_label = relay_spec.label.clone();
  let out = stream::iter(endpoints)
    .map(|(raw, port)| {
      let target_ref = target_owned.clone();
      let label_ref = relay_label.clone();
      async move {
        let outcome = crate::platform::test_proxy_node_for_target(
          loopback_url(port).as_str(),
          target_ref.as_deref(),
        )
        .await
        .and_then(|res| {
          if res.ok {
            Ok((res.latency_ms, format!("{} · 经前置({label_ref})", res.message)))
          } else {
            Err(format!("{} · 经前置({label_ref})", res.message))
          }
        });
        (raw, outcome)
      }
    })
    .buffer_unordered(MOBILE_TEST_CONCURRENCY)
    .collect::<Vec<_>>()
    .await;
  let _ = tokio::task::spawn_blocking(move || drop(engine)).await;
  Ok(out)
}

pub async fn test_chained_proxies_temp_with_diag(
  app: &AppHandle,
  relay_spec: &RelayOutboundSpec,
  proxies: &[(String, String)],
  bypass_protect_path: Option<&str>,
  _bypass_dns_server: Option<&str>,
  enable_ipv6: bool,
  target_url: Option<&str>,
  progress: Option<&super::PoolTestProgressCtx>,
) -> Result<Vec<(String, Result<(u64, String), String>)>, String> {
  if proxies.is_empty() {
    return Ok(Vec::new());
  }
  let _guard = MOBILE_PROBE_LOCK.lock().await;
  #[cfg(target_os = "ios")]
  const MOBILE_TEST_BATCH_SIZE: usize = 12;
  #[cfg(not(target_os = "ios"))]
  const MOBILE_TEST_BATCH_SIZE: usize = 20;

  let mut chainable: Vec<(String, String)> = Vec::new();
  let mut direct_items: Vec<(String, String)> = Vec::new();
  for (raw, resolved) in proxies {
    let is_local = Url::parse(resolved)
      .ok()
      .and_then(|u| u.host_str().map(crate::proxy_bridge::is_loopback_or_private_host))
      .unwrap_or(false);
    let is_self_relay = super::proxy_matches_relay_endpoint(resolved, relay_spec);
    if !is_local
      && !is_self_relay
      && build_manual_proxy_outbound(resolved, "check", Some("out_relay"), None).is_ok()
    {
      chainable.push((raw.clone(), resolved.clone()));
    } else {
      direct_items.push((raw.clone(), resolved.clone()));
    }
  }
  let mut results: Vec<(String, Result<(u64, String), String>)> =
    Vec::with_capacity(proxies.len());
  for (raw, resolved) in direct_items {
    let outcome = crate::platform::test_proxy_node_for_target_with_options(&resolved, target_url, false)
      .await
      .and_then(|res| {
        if res.ok {
          Ok((res.latency_ms, res.message))
        } else {
          Err(res.message)
        }
      });
    emit_mobile_pool_test_item(app, progress, &raw, &outcome);
    results.push((raw, outcome));
  }
  if chainable.is_empty() {
    return Ok(results);
  }
  for batch in chainable.chunks(MOBILE_TEST_BATCH_SIZE) {
    let batch_res = match run_mobile_chained_test_batch(
      relay_spec,
      batch,
      bypass_protect_path,
      enable_ipv6,
      target_url,
    )
    .await
    {
      Ok(res) => res,
      Err(_) => {
        let mut direct_batch_res = Vec::with_capacity(batch.len());
        for (raw, resolved) in batch {
          let outcome = crate::platform::test_proxy_node_for_target_with_options(resolved, target_url, false)
            .await
            .and_then(|res| {
              if res.ok {
                Ok((res.latency_ms, res.message))
              } else {
                Err(res.message)
              }
            });
          emit_mobile_pool_test_item(app, progress, raw, &outcome);
          direct_batch_res.push((raw.clone(), outcome));
        }
        results.extend(direct_batch_res);
        continue;
      }
    };
    for (raw, outcome) in &batch_res {
      emit_mobile_pool_test_item(app, progress, raw, outcome);
    }
    results.extend(batch_res);
  }
  Ok(results)
}

pub async fn test_chained_proxies_temp_with_progress(
  app: &AppHandle,
  relay_spec: &RelayOutboundSpec,
  proxies: &[(String, String)],
  enable_ipv6: bool,
  target_url: Option<&str>,
  progress: Option<&super::PoolTestProgressCtx>,
) -> Result<Vec<(String, Result<(u64, String), String>)>, String> {
  let (protect_path, _dns, _diag) =
    evaluate_bypass_diag(app, relay_spec.bypass_tun, enable_ipv6).await;
  test_chained_proxies_temp_with_diag(
    app,
    relay_spec,
    proxies,
    protect_path.as_deref(),
    None,
    enable_ipv6,
    target_url,
    progress,
  )
  .await
}

pub async fn probe_chained_proxy_temp_with_guard(
  _app: &AppHandle,
  relay_spec: &RelayOutboundSpec,
  landing_url: &str,
  entry_url: &str,
  enable_ipv6: bool,
  bypass_protect_path: Option<&str>,
  _bypass_dns_server: Option<&str>,
) -> Result<(crate::platform::ProxyTestResult, String, Option<ChildGuard>), String> {
  let _ = build_manual_proxy_outbound(landing_url, "out_chain_0", Some("out_relay"), None)?;
  let relay_cloned = relay_spec.clone();
  let landing_owned = landing_url.to_string();
  let protect_owned = bypass_protect_path.map(ToString::to_string);
  let (port, engine) = tokio::task::spawn_blocking(move || {
    engine_api()?;
    let port = *allocate_ports(1)?
      .first()
      .ok_or_else(|| "分配本地链式测速端口失败".to_string())?;
    let chain_spec = ChainedAccountSpec {
      account_uuid: "probe".to_string(),
      landing_url: landing_owned,
      relay_override: None,
    };
    let chained = [(port, &chain_spec)];
    let cfg = build_singbox_config_with_bypass(
      &[],
      Some(&relay_cloned),
      None,
      &chained,
      protect_owned.as_deref().map(SingboxBypassTarget::ProtectPath),
      enable_ipv6,
    );
    let engine = Engine::start_config(cfg)?;
    Ok::<_, String>((port, engine))
  })
  .await
  .map_err(|e| format!("链式代理测速任务失败: {e}"))??;

  let local_proxy = loopback_url(port).to_string();
  let mut result = crate::platform::test_account_proxy(entry_url, &local_proxy).await?;
  let route_tag = format!("中转({}) → 落地代理", relay_spec.label);
  result.route_label = Some(route_tag.clone());
  result.relay_label = Some(relay_spec.label.clone());
  result.message = format!("{route_tag} · {}", result.message);
  let guard = if result.ok { Some(ChildGuard::new(engine)) } else { None };
  Ok((result, local_proxy, guard))
}

pub async fn probe_chained_proxy_temp(
  app: &AppHandle,
  relay_spec: &RelayOutboundSpec,
  landing_url: &str,
  entry_url: &str,
  enable_ipv6: bool,
) -> Result<crate::platform::ProxyTestResult, String> {
  let (protect_path, dns, diag) =
    evaluate_bypass_diag(app, relay_spec.bypass_tun, enable_ipv6).await;
  let (mut result, local_proxy, guard) = probe_chained_proxy_temp_with_guard(
    app,
    relay_spec,
    landing_url,
    entry_url,
    enable_ipv6,
    protect_path.as_deref(),
    dns.as_deref(),
  )
  .await?;
  if result.ok {
    if let Some((ip, loc)) = crate::platform::probe_proxy_exit_ip(&local_proxy).await {
      result.exit_ip = Some(ip);
      result.exit_location = loc;
    }
  }
  drop(guard);
  result.network_diag = Some(diag);
  Ok(result)
}

pub async fn probe_subscription_node_temp_with_guard(
  _app: &AppHandle,
  node: &SubscriptionNode,
  entry_url: &str,
  bypass_protect_path: Option<&str>,
  _bypass_dns_server: Option<&str>,
  enable_ipv6: bool,
  route_tag: &str,
) -> Result<(crate::platform::ProxyTestResult, String, Option<ChildGuard>), String> {
  let node_owned = standalone_node(node);
  let protect_owned = bypass_protect_path.map(ToString::to_string);
  let (port, engine) = tokio::task::spawn_blocking(move || {
    engine_api()?;
    let port = *allocate_ports(1)?
      .first()
      .ok_or_else(|| "分配本地测速端口失败".to_string())?;
    let use_bypass = protect_owned.is_some();
    let cfg = build_singbox_config_with_bypass(
      &[(port, &node_owned, use_bypass)],
      None,
      None,
      &[],
      protect_owned.as_deref().map(SingboxBypassTarget::ProtectPath),
      enable_ipv6,
    );
    let engine = Engine::start_config(cfg)?;
    Ok::<_, String>((port, engine))
  })
  .await
  .map_err(|e| format!("节点测速任务失败: {e}"))??;

  let local_proxy = loopback_url(port).to_string();
  let mut result = crate::platform::test_account_proxy(entry_url, &local_proxy).await?;
  result.route_label = Some(route_tag.to_string());
  result.landing_label = Some(node.name.clone());
  result.message = format!("{route_tag} · {}", result.message);
  let guard = if result.ok { Some(ChildGuard::new(engine)) } else { None };
  Ok((result, local_proxy, guard))
}

pub async fn probe_subscription_node_temp(
  app: &AppHandle,
  node: &SubscriptionNode,
  entry_url: &str,
  bypass_tun: bool,
  enable_ipv6: bool,
  route_tag: &str,
) -> Result<crate::platform::ProxyTestResult, String> {
  let (protect_path, dns, diag) = evaluate_bypass_diag(app, bypass_tun, enable_ipv6).await;
  let (mut result, local_proxy, guard) = probe_subscription_node_temp_with_guard(
    app,
    node,
    entry_url,
    protect_path.as_deref(),
    dns.as_deref(),
    enable_ipv6,
    route_tag,
  )
  .await?;
  if result.ok {
    if let Some((ip, loc)) = crate::platform::probe_proxy_exit_ip(&local_proxy).await {
      result.exit_ip = Some(ip);
      result.exit_location = loc;
    }
  }
  drop(guard);
  result.network_diag = Some(diag);
  Ok(result)
}
