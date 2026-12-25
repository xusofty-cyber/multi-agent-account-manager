//! Muse Local Protocol Bus, Peer Graph Cache & Hub-and-Spoke Batch Connector.
//!
//! Unifies three high-efficiency cross-Muse communication strategies:
//! - Plan A: Local persistent `MusePeerGraph` cache + `/bus/ensure-pair` for lazy on-demand
//!   WebView `@Muse` auto-pairing before sending.
//! - Plan B: Background hub-and-spoke concurrent batch connector (`MuseHubBatchManager`) with
//!   pre-sync skip of already-connected peers, concurrency=2 throttling, and cancel support.
//! - Plan C: Loopback HTTP protocol bus (`127.0.0.1:<port>` + per-process random Bearer token)
//!   exposing `GET /bus/accounts`, `POST /bus/ask`, `POST /bus/broadcast`, and `POST /bus/ensure-pair`
//!   so any Muse PC Node (`shell.exec`) or local script can talk to all 100+ local Muse/Cue/Hark
//!   accounts with zero manual friend-adding.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, Manager};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::session_manager::SessionManager;
use crate::storage::AuthState;

const PEER_GRAPH_TTL_SECS: u64 = 7 * 86_400;
const MAX_HTTP_REQ_BYTES: usize = 512 * 1024;

fn now_unix_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

pub fn canonical_pair_key(a: &str, b: &str) -> String {
  let ca = a.trim().to_ascii_lowercase();
  let cb = b.trim().to_ascii_lowercase();
  if ca <= cb {
    format!("{ca}::{cb}")
  } else {
    format!("{cb}::{ca}")
  }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PeerGraphDisk {
  #[serde(default)]
  pairs: HashMap<String, u64>,
}

pub struct MusePeerGraph {
  pairs: Mutex<HashMap<String, u64>>,
  disk_path: Mutex<Option<PathBuf>>,
}

impl MusePeerGraph {
  pub fn global() -> &'static Arc<Self> {
    static INSTANCE: OnceLock<Arc<MusePeerGraph>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
      Arc::new(Self {
        pairs: Mutex::new(HashMap::new()),
        disk_path: Mutex::new(None),
      })
    })
  }

  pub fn init_storage(&self, app_data_dir: &Path) {
    let path = app_data_dir.join("muse-peer-graph.json");
    if let Ok(raw) = std::fs::read_to_string(&path) {
      if let Ok(parsed) = serde_json::from_str::<PeerGraphDisk>(&raw) {
        let now = now_unix_secs();
        let mut guard = self.pairs.lock().unwrap();
        for (k, ts) in parsed.pairs {
          if now.saturating_sub(ts) <= PEER_GRAPH_TTL_SECS {
            guard.insert(k, ts);
          }
        }
      }
    }
    *self.disk_path.lock().unwrap() = Some(path);
  }

  fn persist_locked(&self, map: &HashMap<String, u64>) {
    let path_opt = self.disk_path.lock().unwrap().clone();
    let Some(path) = path_opt else {
      return;
    };
    let disk = PeerGraphDisk { pairs: map.clone() };
    if let Ok(bytes) = serde_json::to_vec(&disk) {
      let tmp = path.with_extension("json.tmp");
      if std::fs::write(&tmp, &bytes).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
      }
    }
  }

  pub fn is_connected(&self, a: &str, b: &str) -> bool {
    let key = canonical_pair_key(a, b);
    let now = now_unix_secs();
    let guard = self.pairs.lock().unwrap();
    guard
      .get(&key)
      .is_some_and(|ts| now.saturating_sub(*ts) <= PEER_GRAPH_TTL_SECS)
  }

  pub fn mark_connected(&self, a: &str, b: &str) {
    if a.trim().eq_ignore_ascii_case(b.trim()) {
      return;
    }
    let key = canonical_pair_key(a, b);
    let mut guard = self.pairs.lock().unwrap();
    guard.insert(key, now_unix_secs());
    self.persist_locked(&guard);
  }

  pub fn mark_many_connected(&self, host_uuid: &str, peer_uuids: &[String]) {
    if peer_uuids.is_empty() {
      return;
    }
    let now = now_unix_secs();
    let mut guard = self.pairs.lock().unwrap();
    let mut changed = false;
    for p in peer_uuids {
      if !host_uuid.trim().eq_ignore_ascii_case(p.trim()) {
        guard.insert(canonical_pair_key(host_uuid, p), now);
        changed = true;
      }
    }
    if changed {
      self.persist_locked(&guard);
    }
  }

  pub fn cached_pair_count(&self) -> usize {
    self.pairs.lock().unwrap().len()
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MuseTopologyEdge {
  pub host_uuid: String,
  #[serde(default)]
  pub host_alias: String,
  pub peer_uuid: String,
  #[serde(default)]
  pub peer_alias: String,
  #[serde(default)]
  pub layer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MuseHubBatchStatus {
  pub running: bool,
  pub hub_uuid: String,
  pub hub_alias: String,
  pub total: usize,
  pub skipped: usize,
  pub succeeded: usize,
  pub failed: usize,
  pub completed: usize,
  pub current_alias: String,
  pub stop_requested: bool,
  pub recent_errors: Vec<String>,
}

pub struct MuseHubBatchManager {
  status: Mutex<MuseHubBatchStatus>,
}

impl MuseHubBatchManager {
  pub fn global() -> &'static Arc<Self> {
    static INSTANCE: OnceLock<Arc<MuseHubBatchManager>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
      Arc::new(Self {
        status: Mutex::new(MuseHubBatchStatus::default()),
      })
    })
  }

  pub fn status(&self) -> MuseHubBatchStatus {
    self.status.lock().unwrap().clone()
  }

  pub fn request_stop(&self) -> MuseHubBatchStatus {
    let mut st = self.status.lock().unwrap();
    if st.running {
      st.stop_requested = true;
    }
    st.clone()
  }

  fn is_stop_requested(&self) -> bool {
    self.status.lock().unwrap().stop_requested
  }

  pub async fn start_hub_batch(
    self: &Arc<Self>,
    app: AppHandle,
    mgr: Arc<SessionManager>,
    hub_uuid: String,
    peer_uuids: Vec<String>,
    concurrency: usize,
    interval_ms: u64,
  ) -> Result<MuseHubBatchStatus, String> {
    let snap = mgr.get_snapshot().await;
    let hub_acc = snap
      .accounts
      .iter()
      .find(|a| a.provider_id.is_muse() && a.uuid == hub_uuid)
      .cloned()
      .ok_or_else(|| "未找到指定的中枢 Muse 账号".to_string())?;
    if hub_acc.auth_state == AuthState::LoggedOut {
      return Err(format!("中枢账号「{}」未登录", hub_acc.alias));
    }

    let mut seen = HashSet::new();
    let targets: Vec<(String, String, Option<String>)> = peer_uuids
      .into_iter()
      .filter(|u| u != &hub_uuid && seen.insert(u.clone()))
      .filter_map(|u| {
        snap
          .accounts
          .iter()
          .find(|a| a.provider_id.is_muse() && a.uuid == u && a.auth_state != AuthState::LoggedOut)
          .map(|a| (a.uuid.clone(), a.alias.clone(), a.remote_user_id.clone()))
      })
      .collect();
    if targets.is_empty() {
      return Err("没有可互连的在线目标 Muse 账号".to_string());
    }

    {
      let mut st = self.status.lock().unwrap();
      if st.running {
        return Err("已有星型批量互连任务正在运行，请先等待或停止".to_string());
      }
      *st = MuseHubBatchStatus {
        running: true,
        hub_uuid: hub_acc.uuid.clone(),
        hub_alias: hub_acc.alias.clone(),
        total: targets.len(),
        skipped: 0,
        succeeded: 0,
        failed: 0,
        completed: 0,
        current_alias: "正在同步中枢已有好友列表...".to_string(),
        stop_requested: false,
        recent_errors: vec![],
      };
    }

    let batch_mgr = Arc::clone(self);
    let hub_id_owned = hub_acc.uuid.clone();
    let max_conc = concurrency.clamp(1, 3);
    let delay_ms = interval_ms.clamp(500, 10_000);

    tokio::spawn(async move {
      // Pre-sync existing verified peers once to skip already-connected accounts
      if let Ok(existing) = mgr.get_muse_network_peers(&app, &hub_id_owned).await {
        let active_ids: HashSet<String> = existing
          .iter()
          .filter(|c| c.status == "verified" || c.status == "confirmed_local")
          .map(|c| c.muse_id.trim().to_string())
          .filter(|s| !s.is_empty())
          .collect();
        let active_names: HashSet<String> = existing
          .iter()
          .filter(|c| c.status == "verified" || c.status == "confirmed_local")
          .map(|c| c.agent_name.trim().to_ascii_lowercase())
          .filter(|s| !s.is_empty())
          .collect();
        let matched_uuids: Vec<String> = targets
          .iter()
          .filter(|(_, alias, ruid)| {
            ruid
              .as_deref()
              .map(str::trim)
              .is_some_and(|id| active_ids.contains(id))
              || active_names.contains(&alias.trim().to_ascii_lowercase())
          })
          .map(|(u, _, _)| u.clone())
          .collect();
        MusePeerGraph::global().mark_many_connected(&hub_id_owned, &matched_uuids);
      }

      let sem = Arc::new(Semaphore::new(max_conc));
      let mut handles = Vec::new();

      for (peer_uuid, peer_alias, _) in targets {
        if batch_mgr.is_stop_requested() {
          break;
        }
        if MusePeerGraph::global().is_connected(&hub_id_owned, &peer_uuid) {
          let mut st = batch_mgr.status.lock().unwrap();
          st.skipped += 1;
          st.completed += 1;
          continue;
        }

        let permit = match sem.clone().acquire_owned().await {
          Ok(p) => p,
          Err(_) => break,
        };
        if batch_mgr.is_stop_requested() {
          drop(permit);
          break;
        }

        let app_c = app.clone();
        let mgr_c = Arc::clone(&mgr);
        let hub_c = hub_id_owned.clone();
        let bm_c = Arc::clone(&batch_mgr);

        handles.push(tokio::spawn(async move {
          let _p = permit;
          if bm_c.is_stop_requested() {
            return;
          }
          {
            bm_c.status.lock().unwrap().current_alias = peer_alias.clone();
          }
          let pair_outcome = tokio::time::timeout(
            Duration::from_secs(90),
            mgr_c.connect_muse_network_pair(&app_c, &hub_c, &peer_uuid),
          )
          .await
          .unwrap_or_else(|_| Err("单条互连超时 (90s)".to_string()));
          match pair_outcome {
            Ok(val) => {
              let already = val
                .get("status")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s == "already_connected");
              let mut st = bm_c.status.lock().unwrap();
              if already {
                st.skipped += 1;
              } else {
                st.succeeded += 1;
              }
              st.completed += 1;
            }
            Err(err) => {
              let mut st = bm_c.status.lock().unwrap();
              st.failed += 1;
              st.completed += 1;
              st.recent_errors.push(format!("{peer_alias}: {err}"));
              if st.recent_errors.len() > 12 {
                st.recent_errors.remove(0);
              }
            }
          }
          tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }));
      }

      for h in handles {
        let _ = h.await;
      }

      let mut st = batch_mgr.status.lock().unwrap();
      st.running = false;
      st.current_alias = String::new();
    });

    Ok(self.status())
  }

  pub async fn start_topology_batch(
    self: &Arc<Self>,
    app: AppHandle,
    mgr: Arc<SessionManager>,
    edges: Vec<MuseTopologyEdge>,
    concurrency: usize,
    interval_ms: u64,
  ) -> Result<MuseHubBatchStatus, String> {
    if edges.is_empty() {
      return Err("拓扑边列表为空".to_string());
    }
    let mut seen_pairs = HashSet::new();
    let dedup_edges: Vec<MuseTopologyEdge> = edges
      .into_iter()
      .filter(|e| {
        !e.host_uuid.trim().is_empty()
          && !e.peer_uuid.trim().is_empty()
          && e.host_uuid.trim() != e.peer_uuid.trim()
          && seen_pairs.insert(canonical_pair_key(&e.host_uuid, &e.peer_uuid))
      })
      .collect();
    if dedup_edges.is_empty() {
      return Err("没有有效的拓扑互连边".to_string());
    }

    {
      let mut st = self.status.lock().unwrap();
      if st.running {
        return Err("已有批量互连任务正在运行，请先等待或停止".to_string());
      }
      *st = MuseHubBatchStatus {
        running: true,
        hub_uuid: "topology".to_string(),
        hub_alias: format!("分层星型拓扑 ({} 条边)", dedup_edges.len()),
        total: dedup_edges.len(),
        skipped: 0,
        succeeded: 0,
        failed: 0,
        completed: 0,
        current_alias: "准备开始...".to_string(),
        stop_requested: false,
        recent_errors: vec![],
      };
    }

    let batch_mgr = Arc::clone(self);
    let max_conc = concurrency.clamp(1, 3);
    let delay_ms = interval_ms.clamp(500, 10_000);

    let log_path = app
      .path()
      .app_data_dir()
      .ok()
      .map(|d| d.join("muse-topology-run.log"));
    if let Some(ref lp) = log_path {
      let _ = std::fs::write(
        lp,
        format!(
          "=== 123-Muse Topology Run ({} edges, conc={}, interval={}ms) ===\n",
          dedup_edges.len(),
          max_conc,
          delay_ms
        ),
      );
    }

    tauri::async_runtime::spawn(async move {
      let sem = Arc::new(Semaphore::new(max_conc));
      let mut handles = Vec::new();

      for edge in dedup_edges {
        if batch_mgr.is_stop_requested() {
          break;
        }
        if MusePeerGraph::global().is_connected(&edge.host_uuid, &edge.peer_uuid) {
          let mut st = batch_mgr.status.lock().unwrap();
          st.skipped += 1;
          st.completed += 1;
          continue;
        }

        let permit = match sem.clone().acquire_owned().await {
          Ok(p) => p,
          Err(_) => break,
        };
        if batch_mgr.is_stop_requested() {
          drop(permit);
          break;
        }

        let app_c = app.clone();
        let mgr_c = Arc::clone(&mgr);
        let bm_c = Arc::clone(&batch_mgr);
        let lp_c = log_path.clone();
        let edge_label = format!(
          "{} {} ↔ {}",
          if edge.layer.is_empty() { "" } else { edge.layer.as_str() },
          if edge.host_alias.is_empty() { &edge.host_uuid[..8.min(edge.host_uuid.len())] } else { &edge.host_alias },
          if edge.peer_alias.is_empty() { &edge.peer_uuid[..8.min(edge.peer_uuid.len())] } else { &edge.peer_alias },
        )
        .trim()
        .to_string();

        handles.push(tauri::async_runtime::spawn(async move {
          let _p = permit;
          if bm_c.is_stop_requested() {
            return;
          }
          {
            bm_c.status.lock().unwrap().current_alias = edge_label.clone();
          }
          let pair_outcome = tokio::time::timeout(
            Duration::from_secs(90),
            mgr_c.connect_muse_network_pair(&app_c, &edge.host_uuid, &edge.peer_uuid),
          )
          .await
          .unwrap_or_else(|_| Err("单条互连超时 (90s)".to_string()));
          let log_line = match pair_outcome {
            Ok(val) => {
              let already = val
                .get("status")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s == "already_connected");
              let mut st = bm_c.status.lock().unwrap();
              if already {
                st.skipped += 1;
                st.completed += 1;
                format!("[SKIP] {edge_label}\n")
              } else {
                st.succeeded += 1;
                st.completed += 1;
                format!("[OK]   {edge_label}\n")
              }
            }
            Err(err) => {
              let mut st = bm_c.status.lock().unwrap();
              st.failed += 1;
              st.completed += 1;
              st.recent_errors.push(format!("{edge_label}: {err}"));
              if st.recent_errors.len() > 15 {
                st.recent_errors.remove(0);
              }
              format!("[ERR]  {edge_label} => {err}\n")
            }
          };
          if let Some(ref lp) = lp_c {
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(lp) {
              let _ = std::io::Write::write_all(&mut f, log_line.as_bytes());
            }
          }
          tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }));
      }

      for h in handles {
        let _ = h.await;
      }

      let mut st = batch_mgr.status.lock().unwrap();
      st.running = false;
      st.current_alias = String::new();
    });

    Ok(self.status())
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MuseBusInfo {
  pub running: bool,
  pub url: String,
  pub token: String,
  pub cached_pairs: usize,
}

pub struct MuseLocalBus {
  info: Mutex<Option<(String, String)>>,
}

impl MuseLocalBus {
  pub fn global() -> &'static Arc<Self> {
    static INSTANCE: OnceLock<Arc<MuseLocalBus>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
      Arc::new(Self {
        info: Mutex::new(None),
      })
    })
  }

  pub fn info(&self) -> MuseBusInfo {
    let guard = self.info.lock().unwrap();
    match guard.as_ref() {
      Some((url, token)) => MuseBusInfo {
        running: true,
        url: url.clone(),
        token: token.clone(),
        cached_pairs: MusePeerGraph::global().cached_pair_count(),
      },
      None => MuseBusInfo {
        running: false,
        url: String::new(),
        token: String::new(),
        cached_pairs: MusePeerGraph::global().cached_pair_count(),
      },
    }
  }

  pub fn url_and_token(&self) -> Option<(String, String)> {
    self.info.lock().unwrap().clone()
  }

  pub fn start(&self, app: AppHandle, mgr: Arc<SessionManager>) {
    if self.info.lock().unwrap().is_some() {
      return;
    }
    let token = format!(
      "{}{}",
      Uuid::new_v4().simple(),
      Uuid::new_v4().simple()
    );
    let bus_arc = Arc::clone(Self::global());
    tauri::async_runtime::spawn(async move {
      let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        return;
      };
      let Ok(addr) = listener.local_addr() else {
        return;
      };
      let base_url = format!("http://127.0.0.1:{}", addr.port());
      *bus_arc.info.lock().unwrap() = Some((base_url, token.clone()));

      loop {
        let Ok((stream, _)) = listener.accept().await else {
          continue;
        };
        let app_c = app.clone();
        let mgr_c = Arc::clone(&mgr);
        let tok_c = token.clone();
        tauri::async_runtime::spawn(async move {
          handle_bus_connection(stream, app_c, mgr_c, tok_c).await;
        });
      }
    });
  }
}

async fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
  let mut buf = Vec::with_capacity(4096);
  let mut tmp = [0u8; 4096];
  let header_end = loop {
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
      .await
      .ok()?
      .ok()?;
    if n == 0 {
      return None;
    }
    buf.extend_from_slice(&tmp[..n]);
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos;
    }
    if buf.len() > 64 * 1024 {
      return None;
    }
  };

  let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
  let mut lines = head_str.lines();
  let req_line = lines.next()?;
  let mut parts = req_line.split_whitespace();
  let method = parts.next()?.to_string();
  let path = parts.next()?.to_string();

  let mut headers = HashMap::new();
  for line in lines {
    if let Some((k, v)) = line.split_once(':') {
      headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
    }
  }

  let content_len = headers
    .get("content-length")
    .and_then(|s| s.parse::<usize>().ok())
    .unwrap_or(0)
    .min(MAX_HTTP_REQ_BYTES);

  let mut body = buf[(header_end + 4)..].to_vec();
  while body.len() < content_len {
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
      .await
      .ok()?
      .ok()?;
    if n == 0 {
      break;
    }
    body.extend_from_slice(&tmp[..n]);
    if body.len() > MAX_HTTP_REQ_BYTES {
      body.truncate(MAX_HTTP_REQ_BYTES);
      break;
    }
  }
  if body.len() > content_len && content_len > 0 {
    body.truncate(content_len);
  }
  Some((method, path, headers, body))
}

async fn write_json_response(stream: &mut TcpStream, status: u16, body: &Value) {
  let status_text = match status {
    200 => "OK",
    204 => "No Content",
    400 => "Bad Request",
    401 => "Unauthorized",
    404 => "Not Found",
    _ => "Internal Server Error",
  };
  let payload = if status == 204 {
    Vec::new()
  } else {
    serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec())
  };
  let resp = format!(
    "HTTP/1.1 {status} {status_text}\r\n\
     Content-Type: application/json; charset=utf-8\r\n\
     Access-Control-Allow-Origin: *\r\n\
     Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
     Access-Control-Allow-Headers: Content-Type, Authorization, X-Diehao-Bus-Token\r\n\
     Content-Length: {}\r\n\
     Connection: close\r\n\r\n",
    payload.len()
  );
  let _ = stream.write_all(resp.as_bytes()).await;
  if !payload.is_empty() {
    let _ = stream.write_all(&payload).await;
  }
  let _ = stream.shutdown().await;
}

fn verify_bus_token(headers: &HashMap<String, String>, expected: &str) -> bool {
  if let Some(v) = headers.get("x-diehao-bus-token") {
    if v.trim() == expected {
      return true;
    }
  }
  if let Some(auth) = headers.get("authorization") {
    if let Some(rest) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
      if rest.trim() == expected {
        return true;
      }
    }
  }
  false
}

async fn handle_bus_connection(
  mut stream: TcpStream,
  app: AppHandle,
  mgr: Arc<SessionManager>,
  expected_token: String,
) {
  let Some((method, raw_path, headers, body)) = read_http_request(&mut stream).await else {
    return;
  };
  if method.eq_ignore_ascii_case("OPTIONS") {
    write_json_response(&mut stream, 204, &Value::Null).await;
    return;
  }
  if !verify_bus_token(&headers, &expected_token) {
    write_json_response(&mut stream, 401, &json!({ "ok": false, "error": "unauthorized" })).await;
    return;
  }

  let path = raw_path.split('?').next().unwrap_or(raw_path.as_str());

  match (method.as_str(), path) {
    ("GET", "/bus/accounts") => {
      let snap = mgr.get_snapshot().await;
      let items: Vec<Value> = snap
        .accounts
        .iter()
        .filter(|a| a.auth_state != AuthState::LoggedOut)
        .map(|a| {
          json!({
            "uuid": a.uuid,
            "alias": a.alias,
            "provider_id": a.provider_id.as_str(),
            "remote_user_id": a.remote_user_id,
            "email": a.account_email,
            "quota_text": a.quota_text,
            "authenticated": a.auth_state == AuthState::Authenticated,
          })
        })
        .collect();
      write_json_response(
        &mut stream,
        200,
        &json!({ "ok": true, "count": items.len(), "accounts": items }),
      )
      .await;
    }
    ("POST", "/bus/ensure-pair") => {
      let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
      let host_uuid = parsed
        .get("host_uuid")
        .or_else(|| parsed.get("hostUuid"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
      let peer_uuid = parsed
        .get("peer_uuid")
        .or_else(|| parsed.get("peerUuid"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
      if host_uuid.is_empty() || peer_uuid.is_empty() {
        write_json_response(
          &mut stream,
          400,
          &json!({ "ok": false, "error": "missing host_uuid or peer_uuid" }),
        )
        .await;
        return;
      }
      if MusePeerGraph::global().is_connected(host_uuid, peer_uuid) {
        write_json_response(
          &mut stream,
          200,
          &json!({ "ok": true, "status": "cached_connected" }),
        )
        .await;
        return;
      }
      match mgr.connect_muse_network_pair(&app, host_uuid, peer_uuid).await {
        Ok(res) => {
          write_json_response(&mut stream, 200, &json!({ "ok": true, "result": res })).await;
        }
        Err(err) => {
          write_json_response(&mut stream, 500, &json!({ "ok": false, "error": err })).await;
        }
      }
    }
    ("POST", "/bus/ask") => {
      let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
      let target = parsed
        .get("target")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
      let message = parsed
        .get("message")
        .or_else(|| parsed.get("prompt"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
      let from_uuid = parsed
        .get("from_uuid")
        .or_else(|| parsed.get("fromUuid"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
      let timeout_secs = parsed
        .get("timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(120)
        .clamp(15, 300);

      if target.is_empty() || message.is_empty() {
        write_json_response(
          &mut stream,
          400,
          &json!({ "ok": false, "error": "missing target or message" }),
        )
        .await;
        return;
      }

      match mgr
        .ask_local_account_via_bus(&app, from_uuid, target, message, timeout_secs)
        .await
      {
        Ok(res) => write_json_response(&mut stream, 200, &res).await,
        Err(err) => {
          write_json_response(&mut stream, 500, &json!({ "ok": false, "error": err })).await;
        }
      }
    }
    ("POST", "/bus/broadcast") => {
      let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
      let targets: Vec<String> = parsed
        .get("targets")
        .and_then(|v| v.as_array())
        .map(|arr| {
          arr
            .iter()
            .filter_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string))
            .collect()
        })
        .unwrap_or_default();
      let message = parsed
        .get("message")
        .or_else(|| parsed.get("prompt"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
      let from_uuid = parsed
        .get("from_uuid")
        .or_else(|| parsed.get("fromUuid"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
      let timeout_secs = parsed
        .get("timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(120)
        .clamp(15, 300);

      if targets.is_empty() || message.is_empty() {
        write_json_response(
          &mut stream,
          400,
          &json!({ "ok": false, "error": "missing targets or message" }),
        )
        .await;
        return;
      }

      let sem = Arc::new(Semaphore::new(4));
      let mut handles = Vec::new();
      for t in targets.into_iter().take(20) {
        let app_c = app.clone();
        let mgr_c = Arc::clone(&mgr);
        let from_c = from_uuid.clone();
        let msg_c = message.clone();
        let sem_c = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
          let _p = sem_c.acquire_owned().await;
          match mgr_c
            .ask_local_account_via_bus(&app_c, &from_c, &t, &msg_c, timeout_secs)
            .await
          {
            Ok(v) => v,
            Err(e) => json!({ "ok": false, "target": t, "error": e }),
          }
        }));
      }

      let mut results = Vec::new();
      for h in handles {
        if let Ok(r) = h.await {
          results.push(r);
        }
      }
      write_json_response(
        &mut stream,
        200,
        &json!({ "ok": true, "count": results.len(), "results": results }),
      )
      .await;
    }
    _ => {
      write_json_response(
        &mut stream,
        404,
        &json!({ "ok": false, "error": format!("unknown route: {method} {path}") }),
      )
      .await;
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn peer_graph_canonical_key_is_order_independent() {
    assert_eq!(canonical_pair_key("B-id", "a-id"), "a-id::b-id");
    assert_eq!(canonical_pair_key("a-id", "B-id"), "a-id::b-id");
  }

  #[test]
  fn peer_graph_marks_and_queries_pairs() {
    let g = MusePeerGraph {
      pairs: Mutex::new(HashMap::new()),
      disk_path: Mutex::new(None),
    };
    assert!(!g.is_connected("u1", "u2"));
    g.mark_connected("u1", "u2");
    assert!(g.is_connected("u1", "u2"));
    assert!(g.is_connected("u2", "u1"));
    assert!(!g.is_connected("u1", "u1"));
  }

  #[test]
  fn bus_token_verification_accepts_custom_header_and_bearer() {
    let mut h1 = HashMap::new();
    h1.insert("x-diehao-bus-token".to_string(), "tok123".to_string());
    assert!(verify_bus_token(&h1, "tok123"));
    assert!(!verify_bus_token(&h1, "wrong"));

    let mut h2 = HashMap::new();
    h2.insert("authorization".to_string(), "Bearer tok123".to_string());
    assert!(verify_bus_token(&h2, "tok123"));
  }
}
