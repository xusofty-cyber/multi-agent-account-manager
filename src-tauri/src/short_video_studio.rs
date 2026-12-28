//! Built-in Short-Video Automation Studio & `muse2api`-compatible Muse Pool Dispatcher.
//!
//! - Plan A: Powers OpenAI / `muse2api`-compatible `/v1/chat/completions`,
//!   `/v1/images/generations`, `/v1/videos`, and `GET /v1/videos/{id}` routes on `MuseLocalBus`,
//!   rotating across all authenticated Muse accounts with automatic failover & cooldown avoidance.
//! - Plan B: End-to-end 4-stage short-video pipeline (Script -> Keyframes -> Image-to-Video -> FFmpeg)
//!   that leverages star-network groups (e.g. `视频策划` / `视频产能工厂`) and local `ffmpeg`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, Manager as _};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::protocol_client::DirectUploadAttachment;
use crate::session_manager::SessionManager;
use crate::storage::{AccountRecord, AuthState, GroupMediaAttachment, GroupReplyStatus};

const MAX_STUDIO_JOBS: usize = 20;
const MAX_VIDEO_API_TASKS: usize = 64;
const MAX_ATTACHMENT_BYTES: u64 = 20 * 1024 * 1024;

static POOL_RR_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn now_unix_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

fn now_unix_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct MusePoolDispatchResult {
  pub account_uuid: String,
  pub account_alias: String,
  pub reply_text: String,
  pub image_paths: Vec<String>,
  pub video_paths: Vec<String>,
  pub other_media_paths: Vec<String>,
  pub elapsed_ms: u64,
}

fn is_ignored_studio_media(m: &GroupMediaAttachment) -> bool {
  let name_low = m
    .name
    .as_deref()
    .map(str::trim)
    .unwrap_or("")
    .to_ascii_lowercase();
  if matches!(
    name_low.as_str(),
    "crons.png"
      | "avatars.png"
      | "goals.png"
      | "artifact.png"
      | "gmail"
      | "google calendar"
      | "google drive"
  ) {
    return true;
  }
  let url_low = m.url.to_ascii_lowercase();
  if url_low.contains("scontent.") && url_low.contains("t39.82052-6/") && url_low.contains("s200x200") {
    return true;
  }
  false
}

fn classify_media_files(app: &AppHandle, media: &[GroupMediaAttachment]) -> (Vec<String>, Vec<String>, Vec<String>) {
  let mut images = Vec::new();
  let mut videos = Vec::new();
  let mut others = Vec::new();
  let Some(cache_dir) = app.path().app_data_dir().ok().map(|d| d.join("media_cache")) else {
    return (images, videos, others);
  };
  for m in media {
    if is_ignored_studio_media(m) {
      continue;
    }
    let Some(lp) = m.local_path.as_deref() else {
      continue;
    };
    let abs = cache_dir.join(lp);
    if !abs.exists() {
      continue;
    }
    let abs_str = abs.to_string_lossy().into_owned();
    let low = abs_str.to_ascii_lowercase();
    let kind_low = m.kind.to_ascii_lowercase();
    if kind_low.contains("video")
      || low.ends_with(".mp4")
      || low.ends_with(".webm")
      || low.ends_with(".mov")
    {
      videos.push(abs_str);
    } else if kind_low.contains("image")
      || low.ends_with(".png")
      || low.ends_with(".jpg")
      || low.ends_with(".jpeg")
      || low.ends_with(".webp")
    {
      images.push(abs_str);
    } else {
      others.push(abs_str);
    }
  }
  (images, videos, others)
}

pub fn load_attachment_from_path(path: &Path) -> Option<DirectUploadAttachment> {
  let meta = std::fs::metadata(path).ok()?;
  if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_ATTACHMENT_BYTES {
    return None;
  }
  let bytes = std::fs::read(path).ok()?;
  let name = path
    .file_name()
    .and_then(|s| s.to_str())
    .unwrap_or("keyframe.png")
    .to_string();
  let mime_type = SessionManager::mime_from_cache_filename(&name).to_string();
  let data_base64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
  Some(DirectUploadAttachment {
    name,
    mime_type,
    data_base64,
    size: bytes.len(),
    local_path: None,
    extracted_text: None,
  })
}

pub fn load_attachment_from_base64(name: &str, raw_b64: &str) -> Option<DirectUploadAttachment> {
  let cleaned = raw_b64
    .trim()
    .split_once("base64,")
    .map(|(_, b)| b)
    .unwrap_or(raw_b64.trim());
  let bytes = base64::engine::general_purpose::STANDARD
    .decode(cleaned)
    .ok()?;
  if bytes.is_empty() || bytes.len() as u64 > MAX_ATTACHMENT_BYTES {
    return None;
  }
  let mime_type = SessionManager::mime_from_cache_filename(name).to_string();
  Some(DirectUploadAttachment {
    name: name.to_string(),
    mime_type,
    data_base64: cleaned.to_string(),
    size: bytes.len(),
    local_path: None,
    extracted_text: None,
  })
}

/// Rank authenticated Muse accounts for pool dispatch.
/// Prefers matching `group_filter` (if provided), excludes video-cooldown accounts when `for_video` is true,
/// sorts by lowest `quota_percent`, and rotates start offset via `POOL_RR_COUNTER` for load distribution.
pub fn select_muse_pool_candidates(
  accounts: &[AccountRecord],
  group_filter: Option<&str>,
  for_video: bool,
  exclude_uuids: &HashSet<String>,
) -> Vec<AccountRecord> {
  let now_ms = now_unix_ms();
  let gf = group_filter
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(|s| s.to_ascii_lowercase());

  let mut primary: Vec<AccountRecord> = Vec::new();
  let mut fallback: Vec<AccountRecord> = Vec::new();
  let mut high_quota_fallback: Vec<AccountRecord> = Vec::new();

  for acc in accounts {
    if !acc.provider_id.is_muse() || acc.auth_state != AuthState::Authenticated {
      continue;
    }
    if exclude_uuids.contains(&acc.uuid) {
      continue;
    }
    if for_video
      && acc
        .video_quota_cooldown_until_ms
        .is_some_and(|until| until > now_ms)
    {
      continue;
    }
    if for_video && acc.quota_percent.is_some_and(|q| q >= 95) {
      high_quota_fallback.push(acc.clone());
      continue;
    }
    if let Some(ref filter) = gf {
      let grp_match = acc
        .group_name
        .as_deref()
        .map(|g| g.to_ascii_lowercase().contains(filter))
        .unwrap_or(false)
        || acc.alias.to_ascii_lowercase().contains(filter);
      if grp_match {
        primary.push(acc.clone());
      } else {
        fallback.push(acc.clone());
      }
    } else {
      primary.push(acc.clone());
    }
  }

  let sort_and_rotate = |list: &mut Vec<AccountRecord>| {
    list.sort_by_key(|a| a.quota_percent.unwrap_or(50));
    if list.len() > 1 {
      // Rotate within the top healthy tier so concurrent calls spread across distinct Muse accounts
      let tier_len = list.len().min(12);
      let shift = POOL_RR_COUNTER.fetch_add(1, Ordering::Relaxed) % tier_len;
      list[..tier_len].rotate_left(shift);
    }
  };
  sort_and_rotate(&mut primary);
  sort_and_rotate(&mut fallback);
  high_quota_fallback.sort_by_key(|a| a.quota_percent.unwrap_or(100));
  primary.extend(fallback);
  primary.extend(high_quota_fallback);
  primary
}

fn account_dispatch_lock(account_uuid: &str) -> Arc<tokio::sync::Mutex<()>> {
  static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
  let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
  let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
  Arc::clone(
    guard
      .entry(account_uuid.to_string())
      .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
  )
}

fn sanitize_edge_tts_voice(raw: &str) -> String {
  let trimmed = raw.trim();
  if !trimmed.is_empty()
    && trimmed.len() <= 64
    && trimmed
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
  {
    trimmed.to_string()
  } else {
    "zh-CN-YunxiNeural".to_string()
  }
}

fn ps_single_quote(s: &str) -> String {
  format!("'{}'", s.replace('\'', "''"))
}

fn is_muse_auth_error_text(err: &str) -> bool {
  let low = err.to_ascii_lowercase();
  low.contains("auth")
    || err.contains("失效")
    || err.contains("过期")
    || err.contains("登录授权")
    || err.contains("重新登录")
}

/// Dispatch a prompt (with optional attachment) to the Muse account pool with automatic failover.
pub async fn dispatch_muse_pool_task(
  app: &AppHandle,
  mgr: &Arc<SessionManager>,
  prompt: &str,
  attachments: Option<Vec<DirectUploadAttachment>>,
  group_filter: Option<&str>,
  for_video: bool,
  timeout_secs: u64,
  preferred_uuid: Option<&str>,
) -> Result<MusePoolDispatchResult, String> {
  let snap = mgr.get_snapshot().await;
  let mut tried = HashSet::new();
  let mut candidates = Vec::new();
  if let Some(pu) = preferred_uuid.map(str::trim).filter(|s| !s.is_empty()) {
    if let Some(acc) = snap
      .accounts
      .iter()
      .find(|a| a.provider_id.is_muse() && a.uuid == pu && a.auth_state == AuthState::Authenticated)
    {
      candidates.push(acc.clone());
      tried.insert(acc.uuid.clone());
    }
  }
  candidates.extend(select_muse_pool_candidates(
    &snap.accounts,
    group_filter,
    for_video,
    &tried,
  ));
  if candidates.is_empty() {
    return Err("没有可用的已登录 Muse 账号（或全部处于视频限额冷却中）".to_string());
  }

  const MAX_REAL_ATTEMPTS: usize = 3;
  const MAX_AUTH_SKIPS: usize = 12;
  let mut real_attempts = 0usize;
  let mut auth_skips = 0usize;
  let mut last_err = String::new();

  for acc in candidates {
    if real_attempts >= MAX_REAL_ATTEMPTS {
      break;
    }
    let started = Instant::now();
    // Serialize snap_before -> send_direct_message -> msg_id per account UUID so concurrent
    // pool workers sharing an account never race on prev_ids and swap replies.
    let send_lock = account_dispatch_lock(&acc.uuid);
    let _send_guard = send_lock.lock().await;
    let snap_before = mgr.get_snapshot().await;
    let live_auth_ok = snap_before.accounts.iter().any(|a| {
      a.provider_id.is_muse()
        && a.uuid == acc.uuid
        && a.auth_state == AuthState::Authenticated
    });
    if !live_auth_ok {
      drop(_send_guard);
      last_err = format!("{} 登录态已失效，已跳过并触发自动重登", acc.alias);
      mgr.maybe_spawn_muse_auto_relogin(app.clone(), acc.uuid.clone());
      auth_skips += 1;
      if auth_skips >= MAX_AUTH_SKIPS {
        break;
      }
      continue;
    }
    let prev_ids: HashSet<String> = snap_before
      .cue_direct_chats
      .iter()
      .find(|c| {
        c.provider_id.as_ref().map(|p| p.as_str()).unwrap_or("cue") == "muse"
          && c.account_uuid == acc.uuid
      })
      .map(|c| c.messages.iter().map(|m| m.id.clone()).collect())
      .unwrap_or_default();

    let send_res = mgr
      .send_direct_message(app, "muse", &acc.uuid, prompt, attachments.clone())
      .await;
    let msg_id = match send_res {
      Ok(snap_after) => snap_after
        .cue_direct_chats
        .iter()
        .find(|c| {
          c.provider_id.as_ref().map(|p| p.as_str()).unwrap_or("cue") == "muse"
            && c.account_uuid == acc.uuid
        })
        .and_then(|c| {
          c.messages
            .iter()
            .rev()
            .find(|m| m.role != "user" && !prev_ids.contains(&m.id))
            .or_else(|| c.messages.iter().rev().find(|m| m.role != "user"))
            .map(|m| m.id.clone())
        }),
      Err(err) => {
        drop(_send_guard);
        last_err = format!("{} 发送失败: {err}", acc.alias);
        let is_auth_err = is_muse_auth_error_text(&err);
        if is_auth_err {
          mgr.maybe_spawn_muse_auto_relogin(app.clone(), acc.uuid.clone());
          auth_skips += 1;
          if auth_skips >= MAX_AUTH_SKIPS {
            break;
          }
        } else {
          real_attempts += 1;
        }
        continue;
      }
    };
    drop(_send_guard);
    real_attempts += 1;

    let Some(assistant_msg_id) = msg_id else {
      last_err = format!("{} 未找到回复消息记录", acc.alias);
      continue;
    };

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs.clamp(30, 360));
    let mut done_reply: Option<MusePoolDispatchResult> = None;
    let mut attempt_err: Option<String> = None;

    loop {
      let cur = mgr.get_snapshot().await;
      if let Some(m) = cur
        .cue_direct_chats
        .iter()
        .find(|c| {
          c.provider_id.as_ref().map(|p| p.as_str()).unwrap_or("cue") == "muse"
            && c.account_uuid == acc.uuid
        })
        .and_then(|c| c.messages.iter().find(|m| m.id == assistant_msg_id))
      {
        if !matches!(
          m.status,
          GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
        ) {
          if m.status == GroupReplyStatus::Done {
            let (image_paths, video_paths, other_media_paths) = classify_media_files(app, &m.media);
            done_reply = Some(MusePoolDispatchResult {
              account_uuid: acc.uuid.clone(),
              account_alias: acc.alias.clone(),
              reply_text: m.content.clone(),
              image_paths,
              video_paths,
              other_media_paths,
              elapsed_ms: started.elapsed().as_millis() as u64,
            });
          } else {
            if m.status == GroupReplyStatus::NeedsAuth {
              mgr.maybe_spawn_muse_auto_relogin(app.clone(), acc.uuid.clone());
            }
            attempt_err = Some(
              m.error
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("{} 返回异常状态: {:?}", acc.alias, m.status)),
            );
          }
          break;
        }
      }
      if tokio::time::Instant::now() >= deadline {
        attempt_err = Some(format!("{} 生成超时 ({timeout_secs}s)", acc.alias));
        break;
      }
      tokio::time::sleep(Duration::from_millis(600)).await;
    }

    if let Some(res) = done_reply {
      return Ok(res);
    }
    if let Some(err) = attempt_err {
      last_err = err;
    }
  }

  Err(if last_err.is_empty() {
    "Muse 账号池调度失败".to_string()
  } else {
    last_err
  })
}

// ---------------------------------------------------------------------------
// Plan A: Async `/v1/videos` Task Store (compatible with muse2api / MoonReel)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MuseVideoApiTask {
  pub id: String,
  pub object: String,
  pub status: String, // "queued" | "in_progress" | "completed" | "failed"
  pub prompt: String,
  pub account_uuid: Option<String>,
  pub account_alias: Option<String>,
  pub reply_text: Option<String>,
  pub video_path: Option<String>,
  pub image_paths: Vec<String>,
  pub error: Option<String>,
  pub created_at: u64,
  pub finished_at: Option<u64>,
}

struct VideoApiStoreInner {
  tasks: HashMap<String, MuseVideoApiTask>,
  order: Vec<String>,
}

pub struct MuseVideoApiManager {
  inner: Mutex<VideoApiStoreInner>,
}

impl MuseVideoApiManager {
  pub fn global() -> &'static Arc<Self> {
    static INSTANCE: OnceLock<Arc<MuseVideoApiManager>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
      Arc::new(Self {
        inner: Mutex::new(VideoApiStoreInner {
          tasks: HashMap::new(),
          order: Vec::new(),
        }),
      })
    })
  }

  pub fn get(&self, id: &str) -> Option<MuseVideoApiTask> {
    self
      .inner
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .tasks
      .get(id)
      .cloned()
  }

  pub fn list(&self) -> Vec<MuseVideoApiTask> {
    let locked = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    locked
      .order
      .iter()
      .rev()
      .filter_map(|id| locked.tasks.get(id).cloned())
      .collect()
  }

  pub fn spawn_video_task(
    &self,
    app: AppHandle,
    mgr: Arc<SessionManager>,
    prompt: String,
    image_b64: Option<String>,
    image_path: Option<String>,
    aspect_ratio: Option<String>,
    group_filter: Option<String>,
  ) -> MuseVideoApiTask {
    let id = format!("vid_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let task = MuseVideoApiTask {
      id: id.clone(),
      object: "video".to_string(),
      status: "queued".to_string(),
      prompt: prompt.clone(),
      account_uuid: None,
      account_alias: None,
      reply_text: None,
      video_path: None,
      image_paths: vec![],
      error: None,
      created_at: now_unix_secs(),
      finished_at: None,
    };
    {
      let mut locked = self.inner.lock().unwrap_or_else(|e| e.into_inner());
      locked.tasks.insert(id.clone(), task.clone());
      locked.order.push(id.clone());
      while locked.order.len() > MAX_VIDEO_API_TASKS {
        let old = locked.order.remove(0);
        locked.tasks.remove(&old);
      }
    }

    let store = Arc::clone(Self::global());
    let id_bg = id.clone();
    tauri::async_runtime::spawn(async move {
      {
        let mut locked = store.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(t) = locked.tasks.get_mut(&id_bg) {
          t.status = "in_progress".to_string();
        }
      }
      let mut attachments = Vec::new();
      if let Some(ref b64) = image_b64 {
        if let Some(att) = load_attachment_from_base64("reference.png", b64) {
          attachments.push(att);
        }
      } else if let Some(ref p) = image_path {
        if let Some(att) = load_attachment_from_path(Path::new(p)) {
          attachments.push(att);
        }
      }
      let ratio_hint = aspect_ratio
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("9:16");
      let full_prompt = if attachments.is_empty() {
        format!("请根据以下画面描述直接生成一段高清视频（画面比例 {ratio_hint}）：\n{prompt}")
      } else {
        format!("请基于这张参考图，直接生成一段流畅的高清图生视频（画面比例 {ratio_hint}），保持主角与画风一致：\n{prompt}")
      };
      let res = dispatch_muse_pool_task(
        &app,
        &mgr,
        &full_prompt,
        if attachments.is_empty() {
          None
        } else {
          Some(attachments)
        },
        group_filter.as_deref(),
        true,
        240,
        None,
      )
      .await;
      let mut locked = store.inner.lock().unwrap_or_else(|e| e.into_inner());
      if let Some(t) = locked.tasks.get_mut(&id_bg) {
        t.finished_at = Some(now_unix_secs());
        match res {
          Ok(r) => {
            t.account_uuid = Some(r.account_uuid);
            t.account_alias = Some(r.account_alias);
            t.reply_text = Some(r.reply_text);
            t.video_path = r.video_paths.first().cloned();
            t.image_paths = r.image_paths;
            if t.video_path.is_some() {
              t.status = "completed".to_string();
            } else {
              t.status = "failed".to_string();
              t.error = Some("Muse 回复未包含可下载的视频文件".to_string());
            }
          }
          Err(err) => {
            t.status = "failed".to_string();
            t.error = Some(err);
          }
        }
      }
    });

    task
  }
}

// ---------------------------------------------------------------------------
// Plan B: Built-in 4-Stage Short-Video Automation Studio
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortVideoJobConfig {
  pub idea: String,
  #[serde(default = "default_aspect_ratio")]
  pub aspect_ratio: String,
  #[serde(default = "default_scene_count")]
  pub scene_count: usize,
  #[serde(default)]
  pub style_hint: String,
  #[serde(default)]
  pub planner_group: String,
  #[serde(default)]
  pub worker_group: String,
  #[serde(default = "default_true")]
  pub burn_subtitles: bool,
  #[serde(default = "default_narrator_voice")]
  pub narrator_voice: String,
  #[serde(default)]
  pub bgm_path: String,
  #[serde(default = "default_true")]
  pub industrial_spec_v2: bool,
  #[serde(default)]
  pub local_media_dir: String,
  #[serde(default = "default_local_media_mode")]
  pub local_media_mode: String,
}

fn default_local_media_mode() -> String {
  "direct".to_string()
}

fn default_aspect_ratio() -> String {
  "9:16".to_string()
}

fn default_scene_count() -> usize {
  6
}

fn default_true() -> bool {
  true
}

fn default_narrator_voice() -> String {
  "zh-CN-YunjianNeural".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortVideoDialogueLine {
  pub speaker: String,
  #[serde(default)]
  pub tone: String,
  pub text: String,
  #[serde(default)]
  pub voice: String,
  #[serde(default)]
  pub audio_path: Option<String>,
  #[serde(default)]
  pub start_secs: f32,
  #[serde(default)]
  pub end_secs: f32,
  #[serde(default)]
  pub duration_secs: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortVideoVoiceCastEntry {
  pub role: String,
  pub voice: String,
  #[serde(default)]
  pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortVideoSceneState {
  pub index: usize,
  pub narration: String,
  #[serde(default)]
  pub lines: Vec<ShortVideoDialogueLine>,
  #[serde(default)]
  pub emotion: String,
  #[serde(default)]
  pub emotion_transition: String,
  pub image_prompt: String,
  pub video_prompt: String,
  pub duration_secs: f32,
  #[serde(default)]
  pub actual_duration_secs: Option<f32>,
  #[serde(default)]
  pub tts_status: String,
  pub keyframe_account: Option<String>,
  pub keyframe_path: Option<String>,
  pub keyframe_status: String,
  pub video_account: Option<String>,
  pub video_path: Option<String>,
  pub video_status: String,
  pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortVideoJobStatus {
  pub job_id: String,
  pub title: String,
  #[serde(default)]
  pub source: String,
  pub idea: String,
  pub aspect_ratio: String,
  pub character_sheet: String,
  #[serde(default)]
  pub char_ref_path: Option<String>,
  #[serde(default)]
  pub voice_cast: Vec<ShortVideoVoiceCastEntry>,
  pub stage: String, // "scripting" | "tts" | "keyframes" | "videos" | "rendering" | "done" | "failed" | "stopped"
  pub running: bool,
  pub stop_requested: bool,
  pub output_dir: String,
  pub final_video_path: Option<String>,
  #[serde(default)]
  pub light_video_path: Option<String>,
  pub subtitle_path: Option<String>,
  pub render_script_path: Option<String>,
  pub planner_account: Option<String>,
  pub scenes: Vec<ShortVideoSceneState>,
  pub logs: Vec<String>,
  pub error: Option<String>,
  pub started_at_secs: u64,
  pub finished_at_secs: Option<u64>,
}

struct StudioStoreInner {
  jobs: HashMap<String, ShortVideoJobStatus>,
  order: Vec<String>,
}

pub struct ShortVideoStudioManager {
  inner: Mutex<StudioStoreInner>,
}

impl ShortVideoStudioManager {
  pub fn global() -> &'static Arc<Self> {
    static INSTANCE: OnceLock<Arc<ShortVideoStudioManager>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
      Arc::new(Self {
        inner: Mutex::new(StudioStoreInner {
          jobs: HashMap::new(),
          order: Vec::new(),
        }),
      })
    })
  }

  pub fn list(&self) -> Vec<ShortVideoJobStatus> {
    let locked = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    locked
      .order
      .iter()
      .rev()
      .filter_map(|id| locked.jobs.get(id).cloned())
      .collect()
  }

  pub fn get(&self, job_id: &str) -> Option<ShortVideoJobStatus> {
    self
      .inner
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .jobs
      .get(job_id)
      .cloned()
  }

  pub fn stop(&self, job_id: &str) -> Result<ShortVideoJobStatus, String> {
    let mut locked = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    let job = locked
      .jobs
      .get_mut(job_id)
      .ok_or_else(|| format!("未找到短视频任务: {job_id}"))?;
    job.stop_requested = true;
    job.logs.push("已收到手动停止请求".to_string());
    Ok(job.clone())
  }

  fn update_job<F: FnOnce(&mut ShortVideoJobStatus)>(&self, job_id: &str, f: F) {
    let mut locked = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(job) = locked.jobs.get_mut(job_id) {
      f(job);
    }
  }

  fn is_stopped(&self, job_id: &str) -> bool {
    self
      .inner
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .jobs
      .get(job_id)
      .map(|j| j.stop_requested)
      .unwrap_or(true)
  }

  pub async fn start_job(
    &self,
    app: AppHandle,
    mgr: Arc<SessionManager>,
    cfg: ShortVideoJobConfig,
  ) -> Result<ShortVideoJobStatus, String> {
    let idea = cfg.idea.trim().to_string();
    if idea.is_empty() {
      return Err("短视频主题/创意不能为空".to_string());
    }
    let scene_count = cfg.scene_count.clamp(2, 8);
    let aspect_ratio = if cfg.aspect_ratio.trim() == "16:9" {
      "16:9".to_string()
    } else {
      "9:16".to_string()
    };

    let job_id = format!("reel_{}", &Uuid::new_v4().simple().to_string()[..10]);
    let base_dir = app
      .path()
      .app_data_dir()
      .unwrap_or_else(|_| std::env::temp_dir())
      .join("short-video-studio")
      .join(&job_id);
    let _ = std::fs::create_dir_all(&base_dir);

    let initial = ShortVideoJobStatus {
      job_id: job_id.clone(),
      title: idea.chars().take(24).collect(),
      source: String::new(),
      idea: idea.clone(),
      aspect_ratio: aspect_ratio.clone(),
      character_sheet: String::new(),
      char_ref_path: None,
      voice_cast: vec![],
      stage: "scripting".to_string(),
      running: true,
      stop_requested: false,
      output_dir: base_dir.to_string_lossy().into_owned(),
      final_video_path: None,
      light_video_path: None,
      subtitle_path: None,
      render_script_path: None,
      planner_account: None,
      scenes: vec![],
      logs: vec![format!("已创建短视频任务 {job_id}（{scene_count} 个分镜，{aspect_ratio}，AI解华章 v2.3.12 工业管线）")],
      error: None,
      started_at_secs: now_unix_secs(),
      finished_at_secs: None,
    };
    {
      let mut locked = self.inner.lock().unwrap_or_else(|e| e.into_inner());
      locked.jobs.insert(job_id.clone(), initial.clone());
      locked.order.push(job_id.clone());
      while locked.order.len() > MAX_STUDIO_JOBS {
        let old = locked.order.remove(0);
        locked.jobs.remove(&old);
      }
    }

    let studio = Arc::clone(Self::global());
    let job_id_bg = job_id.clone();
    tauri::async_runtime::spawn(async move {
      run_short_video_pipeline(
        app,
        mgr,
        studio,
        job_id_bg,
        base_dir,
        idea,
        aspect_ratio,
        scene_count,
        cfg.style_hint.trim().to_string(),
        cfg.planner_group.trim().to_string(),
        cfg.worker_group.trim().to_string(),
        cfg.burn_subtitles,
        cfg.narrator_voice.trim().to_string(),
        cfg.bgm_path.trim().to_string(),
        cfg.industrial_spec_v2,
        cfg.local_media_dir.trim().to_string(),
        cfg.local_media_mode.trim().to_string(),
      )
      .await;
    });

    Ok(initial)
  }
}

#[cfg(target_os = "windows")]
fn no_window_cmd<S: AsRef<std::ffi::OsStr>>(program: S) -> std::process::Command {
  use std::os::windows::process::CommandExt as _;
  let mut cmd = std::process::Command::new(program);
  cmd.creation_flags(0x08000000);
  cmd
}

#[cfg(not(target_os = "windows"))]
fn no_window_cmd<S: AsRef<std::ffi::OsStr>>(program: S) -> std::process::Command {
  std::process::Command::new(program)
}

#[cfg(target_os = "windows")]
fn expand_win_env_vars(input: &str) -> String {
  let mut out = String::with_capacity(input.len());
  let bytes = input.as_bytes();
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%' {
      if let Some(rel_end) = input[i + 1..].find('%') {
        let end = i + 1 + rel_end;
        let var_name = &input[i + 1..end];
        if !var_name.is_empty() {
          if let Ok(val) = std::env::var(var_name) {
            out.push_str(&val);
            i = end + 1;
            continue;
          }
        }
      }
    }
    if let Some(ch) = input[i..].chars().next() {
      out.push(ch);
      i += ch.len_utf8();
    } else {
      break;
    }
  }
  out
}

#[cfg(target_os = "windows")]
fn read_windows_registry_path(reg_key: &str) -> Vec<PathBuf> {
  let Ok(out) = no_window_cmd("reg")
    .args(["query", reg_key, "/v", "Path"])
    .output()
  else {
    return Vec::new();
  };
  if !out.status.success() {
    return Vec::new();
  }
  let stdout = String::from_utf8_lossy(&out.stdout);
  for line in stdout.lines() {
    let trimmed = line.trim();
    for marker in ["REG_EXPAND_SZ", "REG_SZ"] {
      if let Some((_, val)) = trimmed.split_once(marker) {
        let expanded = expand_win_env_vars(val.trim());
        return expanded
          .split(';')
          .map(|s| s.trim().trim_matches('"'))
          .filter(|s| !s.is_empty())
          .map(PathBuf::from)
          .collect();
      }
    }
  }
  Vec::new()
}

fn probe_ffmpeg_version(bin: &Path) -> Option<String> {
  let out = no_window_cmd(bin).arg("-version").output().ok()?;
  if !out.status.success() {
    return None;
  }
  let first_line = String::from_utf8_lossy(&out.stdout)
    .lines()
    .next()
    .unwrap_or("ffmpeg available")
    .trim()
    .to_string();
  Some(first_line)
}

pub fn resolve_ffmpeg_binary() -> Option<(PathBuf, String)> {
  // 1. Try inherited process PATH first
  let default_bin = PathBuf::from("ffmpeg");
  if let Some(ver) = probe_ffmpeg_version(&default_bin) {
    return Some((default_bin, ver));
  }

  // 2. Dynamically inspect live registry PATH + common install directories on Windows
  #[cfg(target_os = "windows")]
  {
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    candidate_dirs.extend(read_windows_registry_path(r"HKCU\Environment"));
    candidate_dirs.extend(read_windows_registry_path(
      r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
    ));
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
      candidate_dirs.push(PathBuf::from(local).join("Microsoft").join("WinGet").join("Links"));
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
      candidate_dirs.push(PathBuf::from(profile).join("scoop").join("shims"));
    }
    for extra in [
      r"C:\ffmpeg\bin",
      r"D:\ffmpeg\bin",
      r"C:\Program Files\ffmpeg\bin",
      r"D:\Programs\ffmpeg\bin",
    ] {
      candidate_dirs.push(PathBuf::from(extra));
    }

    let mut seen = HashSet::new();
    for dir in candidate_dirs {
      let key = dir.to_string_lossy().to_ascii_lowercase();
      if !seen.insert(key) {
        continue;
      }
      let exe = dir.join("ffmpeg.exe");
      if exe.is_file() {
        if let Some(ver) = probe_ffmpeg_version(&exe) {
          return Some((exe, ver));
        }
      }
    }
  }

  #[cfg(not(target_os = "windows"))]
  {
    for candidate in ["/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg", "/usr/bin/ffmpeg"] {
      let p = PathBuf::from(candidate);
      if p.is_file() {
        if let Some(ver) = probe_ffmpeg_version(&p) {
          return Some((p, ver));
        }
      }
    }
  }

  None
}

pub fn resolve_ffprobe_binary(ffmpeg_bin: &Path) -> PathBuf {
  let probe_name = if cfg!(target_os = "windows") {
    "ffprobe.exe"
  } else {
    "ffprobe"
  };
  if let Some(parent) = ffmpeg_bin.parent().filter(|p| !p.as_os_str().is_empty()) {
    let sibling = parent.join(probe_name);
    if sibling.is_file() {
      return sibling;
    }
  }
  PathBuf::from("ffprobe")
}

fn probe_media_duration_secs(ffprobe_bin: &Path, media_path: &Path) -> Option<f32> {
  let out = no_window_cmd(ffprobe_bin)
    .args([
      "-v",
      "error",
      "-show_entries",
      "format=duration",
      "-of",
      "csv=p=0",
      &media_path.to_string_lossy(),
    ])
    .output()
    .ok()?;
  if !out.status.success() {
    return None;
  }
  String::from_utf8_lossy(&out.stdout)
    .trim()
    .parse::<f32>()
    .ok()
    .filter(|d| d.is_finite() && *d > 0.05)
}

pub fn resolve_edge_tts_binary() -> Option<PathBuf> {
  let direct = PathBuf::from(if cfg!(target_os = "windows") {
    "edge-tts.exe"
  } else {
    "edge-tts"
  });
  if matches!(
    no_window_cmd(&direct).arg("--version").output(),
    Ok(o) if o.status.success()
  ) {
    return Some(direct);
  }
  #[cfg(target_os = "windows")]
  {
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    candidate_dirs.extend(read_windows_registry_path(r"HKCU\Environment"));
    candidate_dirs.extend(read_windows_registry_path(
      r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
    ));
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
      let py_root = PathBuf::from(local).join("Programs").join("Python");
      if let Ok(entries) = std::fs::read_dir(&py_root) {
        for e in entries.flatten() {
          candidate_dirs.push(e.path().join("Scripts"));
        }
      }
    }
    let mut seen = HashSet::new();
    for dir in candidate_dirs {
      let key = dir.to_string_lossy().to_ascii_lowercase();
      if !seen.insert(key) {
        continue;
      }
      let exe = dir.join("edge-tts.exe");
      if exe.is_file() {
        return Some(exe);
      }
    }
  }
  None
}

pub fn check_ffmpeg_available() -> Value {
  let edge_tts = resolve_edge_tts_binary();
  match resolve_ffmpeg_binary() {
    Some((path, version)) => json!({
      "available": true,
      "version": version,
      "path": path.to_string_lossy(),
      "edgeTtsAvailable": edge_tts.is_some(),
      "edgeTtsPath": edge_tts.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
    }),
    None => json!({
      "available": false,
      "version": "",
      "path": "",
      "edgeTtsAvailable": edge_tts.is_some(),
      "edgeTtsPath": edge_tts.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
    }),
  }
}

pub fn open_output_path(app: &AppHandle, raw_path: &str) -> Result<(), String> {
  let trimmed = raw_path.trim();
  if trimmed.is_empty() {
    return Err("输出路径为空".to_string());
  }
  let studio_root = app
    .path()
    .app_data_dir()
    .map_err(|e| format!("无法获取应用数据目录: {e}"))?
    .join("short-video-studio");
  let canonical_root = std::fs::canonicalize(&studio_root)
    .map_err(|e| format!("短视频输出根目录不存在: {e}"))?;

  let raw = PathBuf::from(trimmed);
  let target = if raw.exists() {
    raw
  } else if let Some(parent) = raw.parent().filter(|p| p.exists()) {
    parent.to_path_buf()
  } else {
    return Err("目标目录或文件不存在".to_string());
  };
  let canonical_target =
    std::fs::canonicalize(&target).map_err(|e| format!("解析输出路径失败: {e}"))?;
  if !canonical_target.starts_with(&canonical_root) {
    return Err("仅允许打开短视频自动化工坊的输出目录".to_string());
  }

  #[cfg(target_os = "windows")]
  {
    let clean = canonical_target
      .to_string_lossy()
      .trim_start_matches(r"\\?\")
      .to_string();
    let mut cmd = std::process::Command::new("explorer.exe");
    if canonical_target.is_file() {
      cmd.arg(format!("/select,{clean}"));
    } else {
      cmd.arg(&clean);
    }
    cmd.spawn().map_err(|e| format!("打开资源管理器失败: {e}"))?;
    Ok(())
  }
  #[cfg(target_os = "macos")]
  {
    let mut cmd = std::process::Command::new("open");
    if canonical_target.is_file() {
      cmd.arg("-R").arg(&canonical_target);
    } else {
      cmd.arg(&canonical_target);
    }
    cmd.spawn().map_err(|e| format!("打开 Finder 失败: {e}"))?;
    Ok(())
  }
  #[cfg(all(unix, not(target_os = "macos")))]
  {
    let dir = if canonical_target.is_file() {
      canonical_target.parent().unwrap_or(&canonical_target)
    } else {
      &canonical_target
    };
    std::process::Command::new("xdg-open")
      .arg(dir)
      .spawn()
      .map_err(|e| format!("打开文件管理器失败: {e}"))?;
    Ok(())
  }
}

const V2_MASTER_STYLE_PREFIX: &str = "3D animated feature film style, Disney Pixar quality, stylized rounded chibi-style cartoon character design, big expressive eyes, rosy cheeks, clay and subsurface scattering skin texture, cinematic volumetric lighting, rich color saturation, masterpiece, Unreal Engine 5 render, Chinese facial features";
const V2_MASTER_NEGATIVE: &str = "--no text, no words, no watermark, no typography, no letters, no Chinese characters, no deformed fingers, no distorted hands, no realistic live-action face, photorealistic, realistic human face, live-action look, no stone lanterns, no Japanese-style elements, no text on paper, no text on book spines, no face drift, no body proportion change, no clothing deformation";

const ROLE_VOICE_POOL: &[&str] = &[
  "zh-CN-YunxiNeural",
  "zh-CN-YunyangNeural",
  "zh-CN-XiaoxiaoNeural",
  "zh-CN-XiaoyiNeural",
  "zh-CN-YunxiaNeural",
  "zh-CN-liaoning-XiaobeiNeural",
  "zh-CN-shaanxi-XiaoniNeural",
];

fn is_narrator_role(role: &str) -> bool {
  let r = role.trim();
  r.is_empty() || r == "旁白" || r == "叙述者" || r.eq_ignore_ascii_case("narrator")
}

/// Strip leading `【角色名】` and `（语气）` annotations (v2.3.12 §3.4 #8 & #9).
pub fn parse_narration_to_lines(raw: &str) -> Vec<ShortVideoDialogueLine> {
  let mut out = Vec::new();
  for chunk in raw.split('\n') {
    let mut s = chunk.trim();
    if s.is_empty() {
      continue;
    }
    let mut speaker = "旁白".to_string();
    let mut tone = String::new();
    if let Some(rest) = s.strip_prefix('【') {
      if let Some((sp, after)) = rest.split_once('】') {
        let sp_clean = sp.trim();
        if !sp_clean.is_empty() {
          speaker = sp_clean.to_string();
        }
        s = after.trim();
      }
    }
    if let Some(rest) = s.strip_prefix('（') {
      if let Some((tn, after)) = rest.split_once('）') {
        tone = tn.trim().to_string();
        s = after.trim();
      }
    } else if let Some(rest) = s.strip_prefix('(') {
      if let Some((tn, after)) = rest.split_once(')') {
        tone = tn.trim().to_string();
        s = after.trim();
      }
    }
    let clean_text = s
      .trim_matches(|c| c == '"' || c == '“' || c == '”' || c == '「' || c == '」')
      .replace('/', "")
      .trim()
      .to_string();
    if !clean_text.is_empty() {
      out.push(ShortVideoDialogueLine {
        speaker,
        tone,
        text: clean_text,
        voice: String::new(),
        audio_path: None,
        start_secs: 0.0,
        end_secs: 0.0,
        duration_secs: 0.0,
      });
    }
  }
  out
}

pub fn assign_voice_cast(
  narrator_voice: &str,
  scenes: &mut [ShortVideoSceneState],
) -> Vec<ShortVideoVoiceCastEntry> {
  let base_narrator = if narrator_voice.trim().is_empty() {
    default_narrator_voice()
  } else {
    narrator_voice.trim().to_string()
  };
  let mut role_map: HashMap<String, String> = HashMap::new();
  let mut used_voices: HashSet<String> = HashSet::new();
  let mut cast: Vec<ShortVideoVoiceCastEntry> = Vec::new();

  role_map.insert("旁白".to_string(), base_narrator.clone());
  used_voices.insert(base_narrator.clone());
  cast.push(ShortVideoVoiceCastEntry {
    role: "旁白".to_string(),
    voice: base_narrator.clone(),
    signature: "沉稳叙事主声".to_string(),
  });

  for sc in scenes.iter_mut() {
    for line in sc.lines.iter_mut() {
      let role_key = if is_narrator_role(&line.speaker) {
        "旁白".to_string()
      } else {
        line.speaker.trim().to_string()
      };
      let voice = if let Some(v) = role_map.get(&role_key) {
        v.clone()
      } else {
        let prefer_female = ["女", "娘", "婆", "妹", "姐", "妻", "狐", "兔", "猫", "童"]
          .iter()
          .any(|kw| role_key.contains(kw));
        let picked = if prefer_female {
          ["zh-CN-XiaoxiaoNeural", "zh-CN-XiaoyiNeural", "zh-CN-YunxiaNeural"]
            .iter()
            .find(|v| !used_voices.contains(**v))
            .copied()
        } else {
          None
        }
        .or_else(|| {
          ROLE_VOICE_POOL
            .iter()
            .find(|v| !used_voices.contains(**v))
            .copied()
        })
        .unwrap_or("zh-CN-YunxiNeural")
        .to_string();
        used_voices.insert(picked.clone());
        role_map.insert(role_key.clone(), picked.clone());
        cast.push(ShortVideoVoiceCastEntry {
          role: role_key.clone(),
          voice: picked.clone(),
          signature: if line.tone.is_empty() {
            "角色专属音色".to_string()
          } else {
            line.tone.clone()
          },
        });
        picked
      };
      line.voice = voice;
    }
  }
  cast
}

#[derive(Debug, Clone)]
struct ParsedSceneSpec {
  narration: String,
  lines: Vec<ShortVideoDialogueLine>,
  emotion: String,
  emotion_transition: String,
  image_prompt: String,
  video_prompt: String,
  duration_secs: f32,
}

#[derive(Debug, Clone)]
struct ParsedScript {
  title: String,
  source: String,
  character_sheet: String,
  scenes: Vec<ParsedSceneSpec>,
}

fn parse_script_json(raw: &str, fallback_idea: &str, scene_count: usize) -> ParsedScript {
  let trimmed = raw.trim();
  let json_slice = if let (Some(s), Some(e)) = (trimmed.find('{'), trimmed.rfind('}')) {
    if e > s {
      &trimmed[s..=e]
    } else {
      trimmed
    }
  } else {
    trimmed
  };

  if let Ok(val) = serde_json::from_str::<Value>(json_slice) {
    let title = val
      .get("title")
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .unwrap_or(fallback_idea)
      .to_string();
    let source = val
      .get("source")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    let character_sheet = val
      .get("characterLockTokens")
      .or_else(|| val.get("characterSheet"))
      .or_else(|| val.get("character_sheet"))
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    if let Some(arr) = val.get("scenes").and_then(|v| v.as_array()) {
      let mut scenes = Vec::new();
      for item in arr.iter().take(scene_count) {
        let mut lines: Vec<ShortVideoDialogueLine> = Vec::new();
        if let Some(line_arr) = item.get("lines").and_then(|v| v.as_array()) {
          for l in line_arr {
            let speaker = l
              .get("speaker")
              .and_then(|v| v.as_str())
              .unwrap_or("旁白")
              .trim()
              .to_string();
            let tone = l
              .get("tone")
              .and_then(|v| v.as_str())
              .unwrap_or("")
              .trim()
              .to_string();
            let text = l
              .get("text")
              .and_then(|v| v.as_str())
              .unwrap_or("")
              .replace('/', "")
              .trim()
              .to_string();
            if !text.is_empty() {
              lines.push(ShortVideoDialogueLine {
                speaker: if speaker.is_empty() {
                  "旁白".to_string()
                } else {
                  speaker
                },
                tone,
                text,
                voice: String::new(),
                audio_path: None,
                start_secs: 0.0,
                end_secs: 0.0,
                duration_secs: 0.0,
              });
            }
          }
        }
        let raw_narration = item
          .get("narration")
          .or_else(|| item.get("subtitle"))
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .trim()
          .to_string();
        if lines.is_empty() && !raw_narration.is_empty() {
          lines = parse_narration_to_lines(&raw_narration);
        }
        let narration = if !raw_narration.is_empty() {
          raw_narration
        } else {
          lines
            .iter()
            .map(|l| {
              if is_narrator_role(&l.speaker) {
                l.text.clone()
              } else {
                format!("【{}】{}", l.speaker, l.text)
              }
            })
            .collect::<Vec<_>>()
            .join(" ")
        };
        let emotion = item
          .get("emotion")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .trim()
          .to_string();
        let emotion_transition = item
          .get("emotionTransition")
          .or_else(|| item.get("emotion_transition"))
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .trim()
          .to_string();
        let image_prompt = item
          .get("imagePrompt")
          .or_else(|| item.get("image_prompt"))
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .trim()
          .to_string();
        let video_prompt = item
          .get("videoPrompt")
          .or_else(|| item.get("video_prompt"))
          .and_then(|v| v.as_str())
          .unwrap_or(&image_prompt)
          .trim()
          .to_string();
        let duration = item
          .get("durationSecs")
          .or_else(|| item.get("duration_secs"))
          .and_then(|v| v.as_f64())
          .map(|d| (d as f32).clamp(3.0, 12.0))
          .unwrap_or(5.0);
        if !image_prompt.is_empty() || !narration.is_empty() {
          let final_narration = if narration.is_empty() {
            format!("镜头 {}", scenes.len() + 1)
          } else {
            narration
          };
          if lines.is_empty() {
            lines = parse_narration_to_lines(&final_narration);
          }
          scenes.push(ParsedSceneSpec {
            narration: final_narration,
            lines,
            emotion,
            emotion_transition,
            image_prompt: if image_prompt.is_empty() {
              fallback_idea.to_string()
            } else {
              image_prompt
            },
            video_prompt: if video_prompt.is_empty() {
              fallback_idea.to_string()
            } else {
              video_prompt
            },
            duration_secs: duration,
          });
        }
      }
      if !scenes.is_empty() {
        return ParsedScript {
          title,
          source,
          character_sheet,
          scenes,
        };
      }
    }
  }

  let mut scenes = Vec::with_capacity(scene_count);
  for i in 0..scene_count {
    let text = format!(
      "{}，第 {} 幕。",
      fallback_idea.chars().take(12).collect::<String>(),
      i + 1
    );
    scenes.push(ParsedSceneSpec {
      narration: text.clone(),
      lines: parse_narration_to_lines(&text),
      emotion: "生动鲜明".to_string(),
      emotion_transition: "情绪自然递进".to_string(),
      image_prompt: format!("{fallback_idea}, scene {}, cinematic 3D cartoon shot", i + 1),
      video_prompt: format!("{fallback_idea}, scene {}, smooth camera push-in", i + 1),
      duration_secs: 5.0,
    });
  }
  ParsedScript {
    title: fallback_idea.chars().take(24).collect(),
    source: String::new(),
    character_sheet: String::new(),
    scenes,
  }
}

fn is_leading_forbidden_punct(c: char) -> bool {
  matches!(
    c,
    '，' | '。' | '！' | '？' | '；' | '：' | '、' | '”' | '’' | '》' | '）' | ',' | '.' | '!' | '?' | ';' | ':' | ')'
  )
}

/// Wrap Chinese/mixed subtitle text to ≤14 glyphs per line without leading punctuation (v2.3.12 §3.4 #4 & #7).
pub fn wrap_subtitle_lines(text: &str, max_chars: usize) -> Vec<String> {
  let limit = max_chars.max(6);
  let chars: Vec<char> = text.trim().chars().collect();
  if chars.is_empty() {
    return Vec::new();
  }
  let mut lines: Vec<String> = Vec::new();
  let mut start = 0;
  while start < chars.len() {
    let remaining = chars.len() - start;
    if remaining <= limit {
      lines.push(chars[start..].iter().collect());
      break;
    }
    let hard_end = start + limit;
    // Prefer breaking right after a punctuation mark within [start + limit/2, hard_end]
    let mut split_at = hard_end;
    let search_lo = start + (limit / 2);
    for idx in (search_lo..hard_end).rev() {
      if is_leading_forbidden_punct(chars[idx]) {
        split_at = idx + 1;
        break;
      }
    }
    // Never leave leading punctuation on the next line
    while split_at < chars.len() && is_leading_forbidden_punct(chars[split_at]) {
      split_at += 1;
    }
    lines.push(chars[start..split_at].iter().collect());
    start = split_at;
  }
  lines
}

fn format_ass_timestamp(secs: f32) -> String {
  let total_cs = (secs.max(0.0) * 100.0).round() as u64;
  let cs = total_cs % 100;
  let total_s = total_cs / 100;
  let s = total_s % 60;
  let m = (total_s / 60) % 60;
  let h = total_s / 3600;
  format!("{h}:{m:02}:{s:02}.{cs:02}")
}

/// Build v2.3.12 compliant ASS karaoke subtitles:
/// - PrimaryColour = &H002BD4FF (gold, sung), SecondaryColour = &H00FFFFFF (white, unsung)
/// - MarginL/R = 60, MarginV = 400 (9:16 platform safe zone)
/// - Max 14 glyphs/line, max 2 lines per Dialogue event, speaker/tone stripped.
pub fn build_ass_karaoke_content(scenes: &[ShortVideoSceneState], aspect_ratio: &str) -> String {
  // 720p output (720x1280 for 9:16 with proportional 267px bottom safe zone = 400/1920; 1280x720 for 16:9)
  let (res_x, res_y, font_size, margin_l, margin_r, margin_v) = if aspect_ratio == "16:9" {
    (1280, 720, 38, 40, 40, 54)
  } else {
    (720, 1280, 42, 40, 40, 267)
  };
  let mut out = format!(
    "[Script Info]\n\
     Title: AI Jie Hua Zhang v2.3.12 Karaoke Subtitles (720p)\n\
     ScriptType: v4.00+\n\
     WrapStyle: 0\n\
     ScaledBorderAndShadow: yes\n\
     YCbCr Matrix: TV.601\n\
     PlayResX: {res_x}\n\
     PlayResY: {res_y}\n\n\
     [V4+ Styles]\n\
     Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding\n\
     Style: IdiomKaraoke,Microsoft YaHei,{font_size},&H002BD4FF,&H00FFFFFF,&H00101010,&H80000000,-1,0,0,0,100,100,2,0,1,4,2,2,{margin_l},{margin_r},{margin_v},1\n\n\
     [Events]\n\
     Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text\n"
  );

  for sc in scenes {
    for line in &sc.lines {
      let clean = line.text.trim();
      if clean.is_empty() || line.end_secs <= line.start_secs {
        continue;
      }
      let wrapped = wrap_subtitle_lines(clean, 14);
      if wrapped.is_empty() {
        continue;
      }
      let total_chars: usize = wrapped.iter().map(|l| l.chars().count()).sum::<usize>().max(1);
      let line_dur = (line.end_secs - line.start_secs).max(0.2);
      let mut cursor = line.start_secs;

      // Split into events of at most 2 lines each (v2.3.12 §3.4 #7)
      for chunk in wrapped.chunks(2) {
        let chunk_chars: usize = chunk.iter().map(|l| l.chars().count()).sum::<usize>().max(1);
        let chunk_dur = line_dur * (chunk_chars as f32 / total_chars as f32);
        let ev_start = cursor;
        let ev_end = (cursor + chunk_dur).min(line.end_secs);
        cursor = ev_end;

        let total_cs = ((ev_end - ev_start).max(0.1) * 100.0).round() as usize;
        let base_cs = (total_cs / chunk_chars).max(1);
        let mut rem_cs = total_cs.saturating_sub(base_cs * chunk_chars);

        let mut k_lines = Vec::with_capacity(chunk.len());
        for sub_line in chunk {
          let mut buf = String::new();
          for ch in sub_line.chars() {
            let extra = if rem_cs > 0 {
              rem_cs -= 1;
              1
            } else {
              0
            };
            let cs = base_cs + extra;
            buf.push_str(&format!("{{\\k{cs}}}{ch}"));
          }
          k_lines.push(buf);
        }
        let body = k_lines.join("\\N");
        out.push_str(&format!(
          "Dialogue: 0,{},{},IdiomKaraoke,,0,0,0,,{}\n",
          format_ass_timestamp(ev_start),
          format_ass_timestamp(ev_end),
          body
        ));
      }
    }
  }
  out
}

fn format_srt_timestamp(secs: f32) -> String {
  let total_ms = (secs.max(0.0) * 1000.0).round() as u64;
  let ms = total_ms % 1000;
  let total_s = total_ms / 1000;
  let s = total_s % 60;
  let m = (total_s / 60) % 60;
  let h = total_s / 3600;
  format!("{h:02}:{m:02}:{s:02},{ms:03}")
}

fn build_srt_content(scenes: &[ShortVideoSceneState]) -> String {
  let mut out = String::new();
  let mut idx = 1usize;
  let mut fallback_cursor = 0.0f32;
  for sc in scenes {
    if !sc.lines.is_empty() && sc.lines.iter().any(|l| l.end_secs > l.start_secs) {
      for line in &sc.lines {
        if line.text.trim().is_empty() || line.end_secs <= line.start_secs {
          continue;
        }
        out.push_str(&format!(
          "{idx}\n{} --> {}\n{}\n\n",
          format_srt_timestamp(line.start_secs),
          format_srt_timestamp(line.end_secs),
          line.text.trim()
        ));
        idx += 1;
      }
    } else {
      let dur = sc.actual_duration_secs.unwrap_or(sc.duration_secs).max(2.0);
      out.push_str(&format!(
        "{idx}\n{} --> {}\n{}\n\n",
        format_srt_timestamp(fallback_cursor),
        format_srt_timestamp(fallback_cursor + dur - 0.15),
        sc.narration.trim()
      ));
      fallback_cursor += dur;
      idx += 1;
    }
  }
  out
}

fn make_silence_wav(ffmpeg_bin: &Path, out_path: &Path, secs: f32) -> bool {
  let dur = format!("{:.3}", secs.max(0.05));
  matches!(
    no_window_cmd(ffmpeg_bin)
      .args([
        "-y",
        "-f",
        "lavfi",
        "-i",
        "anullsrc=r=48000:cl=stereo",
        "-t",
        &dur,
        "-c:a",
        "pcm_s16le",
        &out_path.to_string_lossy(),
      ])
      .output(),
    Ok(o) if o.status.success() && out_path.is_file()
  )
}

fn render_ken_burns_clip(
  ffmpeg_bin: &Path,
  image_path: &Path,
  out_path: &Path,
  w: u32,
  h: u32,
  duration_secs: f32,
) -> bool {
  let dur = duration_secs.max(0.5);
  let frames = ((dur * 30.0).round() as u32).max(15);
  let vf = format!(
    "scale={w}:{h}:force_original_aspect_ratio=increase,crop={w}:{h},zoompan=z='min(zoom+0.0005,1.12)':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':d={frames}:s={w}x{h}:fps=30,format=yuv420p"
  );
  matches!(
    no_window_cmd(ffmpeg_bin)
      .args([
        "-y",
        "-loop",
        "1",
        "-i",
        &image_path.to_string_lossy(),
        "-t",
        &format!("{dur:.3}"),
        "-vf",
        &vf,
        "-an",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        "-r",
        "30",
        &out_path.to_string_lossy(),
      ])
      .output(),
    Ok(o) if o.status.success() && out_path.is_file()
  )
}

fn normalize_silent_video_segment(
  ffmpeg_bin: &Path,
  ffprobe_bin: &Path,
  src_clip: &Path,
  out_path: &Path,
  w: u32,
  h: u32,
  target_secs: f32,
) -> bool {
  let target = target_secs.max(0.5);
  let src_dur = probe_media_duration_secs(ffprobe_bin, src_clip).unwrap_or(target);
  let pad_secs = (target - src_dur).max(0.0);
  let vf = if pad_secs > 0.05 {
    format!(
      "scale={w}:{h}:force_original_aspect_ratio=increase,crop={w}:{h},fps=30,tpad=stop_mode=clone:stop_duration={pad_secs:.3},format=yuv420p"
    )
  } else {
    format!(
      "scale={w}:{h}:force_original_aspect_ratio=increase,crop={w}:{h},fps=30,format=yuv420p"
    )
  };
  matches!(
    no_window_cmd(ffmpeg_bin)
      .args([
        "-y",
        "-i",
        &src_clip.to_string_lossy(),
        "-t",
        &format!("{target:.3}"),
        "-vf",
        &vf,
        "-an",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        "-r",
        "30",
        &out_path.to_string_lossy(),
      ])
      .output(),
    Ok(o) if o.status.success() && out_path.is_file()
  )
}

pub fn scan_local_image_files(dir: &Path) -> Vec<PathBuf> {
  let Ok(rd) = std::fs::read_dir(dir) else {
    return Vec::new();
  };
  let mut files: Vec<PathBuf> = rd
    .flatten()
    .map(|e| e.path())
    .filter(|p| {
      if !p.is_file() {
        return false;
      }
      let ext = p
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
      matches!(ext.as_str(), "jpg" | "jpeg" | "png" | "webp" | "bmp")
        && std::fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false)
    })
    .collect();
  files.sort_by(|a, b| {
    a.file_name()
      .and_then(|s| s.to_str())
      .unwrap_or("")
      .to_ascii_lowercase()
      .cmp(
        &b.file_name()
          .and_then(|s| s.to_str())
          .unwrap_or("")
          .to_ascii_lowercase(),
      )
  });
  files
}

pub fn sample_evenly<T: Clone>(items: &[T], count: usize) -> Vec<T> {
  if count == 0 || items.is_empty() {
    return Vec::new();
  }
  if items.len() <= count {
    return items.to_vec();
  }
  if count == 1 {
    return vec![items[0].clone()];
  }
  let n = items.len();
  let mut out = Vec::with_capacity(count);
  for i in 0..count {
    let idx = (i * (n - 1)) / (count - 1);
    out.push(items[idx].clone());
  }
  out
}

#[allow(clippy::too_many_arguments)]
async fn run_short_video_pipeline(
  app: AppHandle,
  mgr: Arc<SessionManager>,
  studio: Arc<ShortVideoStudioManager>,
  job_id: String,
  base_dir: PathBuf,
  idea: String,
  aspect_ratio: String,
  scene_count: usize,
  style_hint: String,
  planner_group: String,
  worker_group: String,
  burn_subtitles: bool,
  narrator_voice: String,
  bgm_path: String,
  industrial_spec_v2: bool,
  local_media_dir: String,
  local_media_mode: String,
) {
  let ffmpeg_bin = resolve_ffmpeg_binary().map(|(p, _)| p);
  let ffprobe_bin = ffmpeg_bin.as_ref().map(|p| resolve_ffprobe_binary(p));
  let edge_tts_bin = resolve_edge_tts_binary();

  // Scan optional local photo directory (e.g. D:\xSoft\photos\婚纱\精修)
  let local_all_images = if !local_media_dir.is_empty() {
    scan_local_image_files(Path::new(&local_media_dir))
  } else {
    Vec::new()
  };
  let is_local_direct = !local_all_images.is_empty() && local_media_mode != "reference";
  let is_local_ref = !local_all_images.is_empty() && local_media_mode == "reference";
  let sampled_local_images = if is_local_direct {
    sample_evenly(&local_all_images, scene_count)
  } else {
    Vec::new()
  };
  let effective_scene_count = if is_local_direct {
    sampled_local_images.len().max(1)
  } else {
    scene_count
  };
  if !local_media_dir.is_empty() {
    studio.update_job(&job_id, |j| {
      if local_all_images.is_empty() {
        j.logs.push(format!("提示：本地素材目录「{local_media_dir}」未发现可用图片，将自动走 AI 生图流程"));
      } else if is_local_direct {
        j.logs.push(format!(
          "已从本地目录读取 {} 张照片，均匀抽样 {} 张直接作为分镜关键帧（跳过 AI 生图，节省 Token）",
          local_all_images.len(),
          sampled_local_images.len()
        ));
      } else {
        j.logs.push(format!(
          "已从本地目录读取 {} 张照片，将使用首张作为角色基准锚点参考图 char_ref",
          local_all_images.len()
        ));
      }
    });
  }

  // Stage 1: v2.3.12 Golden 3-Act Scriptwriting + Voice Cast + Emotion & Visual Lock Tokens
  let style_line = if style_hint.is_empty() {
    if is_local_direct {
      "实拍精修写真电影质感、保留原图真实人物面容与服饰细节、自然柔光微动".to_string()
    } else if industrial_spec_v2 {
      "AI解华章 v2.3.12：皮克斯精修 3D Q版卡通（大眼粉腮、圆润面部、中国人物面孔、严禁写实真人感）".to_string()
    } else {
      "电影级 3D 动画、画面稳定、角色外观高度一致".to_string()
    }
  } else {
    style_hint.clone()
  };

  let script_prompt = if is_local_direct {
    let file_hints = sampled_local_images
      .iter()
      .enumerate()
      .map(|(i, p)| {
        format!(
          "#{} {}",
          i + 1,
          p.file_name().and_then(|s| s.to_str()).unwrap_or("photo")
        )
      })
      .collect::<Vec<_>>()
      .join("、");
    format!(
      "你是一名专业实拍写真/婚纱/故事短视频导演。用户已提供 {effective_scene_count} 张本地实拍精修照片（{file_hints}），请为这 {effective_scene_count} 个镜头撰写连贯动人的口播脚本与微动运镜提示词，严格只输出纯 JSON，不要多余解释。\n\
       主题/创意：{idea}\n\
       画幅比例：{aspect_ratio}\n\
       风格要求：{style_line}\n\
       【强制规范】：\n\
       1. 标题 title 简洁有感染力；共生成恰好 {effective_scene_count} 个 scenes，一一对应这 {effective_scene_count} 张实拍照片。\n\
       2. 每镜 lines 数组含 speaker（旁白或角色名）、tone（≤8字语气）、text（纯中文温暖走心短句，每小句≤14字，自然逗号断句）。\n\
       3. videoPrompt 用英文描述基于实拍照片的自然细腻动态（如微风轻拂头纱/发丝、眼神温柔微动、缓慢电影感推拉摇镜、光斑流转），严禁改变人物真实面貌或转成卡通，必须含 preserve exact real faces and outfit from photo, no text, no watermark, no lip movement。\n\
       JSON 格式：\n\
       {{\"title\":\"短视频标题\",\"source\":\"\",\"characterLockTokens\":\"real photography, preserve original subjects\",\"scenes\":[{{\"index\":1,\"emotion\":\"温柔幸福\",\"emotionTransition\":\"微笑渐浓\",\"lines\":[{{\"speaker\":\"旁白\",\"tone\":\"温柔深情\",\"text\":\"从这一刻起，往后余生皆是你。\"}}],\"imagePrompt\":\"local photo\",\"videoPrompt\":\"gentle breeze flowing veil, soft golden light shimmer, slow cinematic push-in, preserve exact real faces and outfit from photo, no text, no watermark, no lip movement\",\"durationSecs\":5}}]}}"
    )
  } else if industrial_spec_v2 {
    format!(
      "你是一名严格执行《AI解华章 v2.3.12 工业化制作规范》的短视频分镜导演。请根据以下创意生成 {effective_scene_count} 个连贯镜头的脚本，严格只输出纯 JSON，不要任何解释文字。\n\
       创意：{idea}\n\
       画幅比例：{aspect_ratio}\n\
       画风要求：{style_line}\n\
       【强制规范】：\n\
       1. 标题 title 必须带结论/金句（如：成语名｜一句话道理）；source 填写典籍出处。\n\
       2. 黄金三段结构：第1镜为开场3秒现实痛点/冲突钩子；中间镜为故事还原（以角色对白驱动为主，动物拟人化也要自己说话，旁白过渡句≤2句）；末镜为当代哲理升华（严禁复述历史生平）。\n\
       3. 对白必须拆进每镜的 lines 数组：每条含 speaker（旁白或具体角色名）、tone（≤8字语气提示）、text（纯中文台词，年份数字写汉字，每小句≤14字，自然逗号断句）。\n\
       4. characterLockTokens 用英文钉死所有主角外观：必须含 Chinese facial features, chibi-style 3D cartoon character, big expressive eyes, rosy cheeks, rounded face，以及每个主角一眼可认的标志性配饰与服饰主色（视觉签名）。\n\
       5. 每镜必须写明 emotion（具体情绪+可见表情姿态，相邻两镜情绪必须变化）和 emotionTransition（动效情绪起止，如从疑惑到惊恐）。\n\
       6. imagePrompt 用英文描述该镜 LOC 场景与 SHOT 构图：表现前后顺序时必须用正面/侧面构图写明谁在前景谁在后景；手部隐匿或握持道具；严禁画面文字与日式元素。\n\
       7. videoPrompt 用英文描述真实动态（人物动作+环境动态+情绪推进+镜头运动），对白镜头用听者反应/动作/中远景，必须含 no face close-up, no dialogue, no lip movement。\n\
       JSON 格式：\n\
       {{\"title\":\"成语｜一句话道理\",\"source\":\"《典籍出处》\",\"characterLockTokens\":\"English fixed visual tokens for all characters...\",\"scenes\":[{{\"index\":1,\"emotion\":\"具体情绪与表情\",\"emotionTransition\":\"情绪起止\",\"lines\":[{{\"speaker\":\"旁白\",\"tone\":\"沉稳悬念\",\"text\":\"你有没有想过，盲目心软会酿成大祸？\"}}],\"imagePrompt\":\"English LOC and SHOT prompt...\",\"videoPrompt\":\"English dynamic motion prompt...\",\"durationSecs\":5}}]}}"
    )
  } else {
    format!(
      "你是一名专业短视频分镜导演。请根据以下创意生成 {effective_scene_count} 个连贯镜头的短视频分镜脚本，严格只输出 JSON，不要输出多余解释。\n\
       创意：{idea}\n\
       画幅比例：{aspect_ratio}\n\
       视觉风格与角色要求：{style_line}\n\
       JSON 格式：\n\
       {{\"title\":\"短视频标题\",\"source\":\"\",\"characterLockTokens\":\"固定主角外貌、服饰、画风英文描述\",\"scenes\":[{{\"index\":1,\"emotion\":\"情绪\",\"emotionTransition\":\"情绪推进\",\"lines\":[{{\"speaker\":\"旁白\",\"tone\":\"自然\",\"text\":\"本镜头台词（≤28字）\"}}],\"imagePrompt\":\"高清画面提示词\",\"videoPrompt\":\"运镜与动作提示词\",\"durationSecs\":5}}]}}"
    )
  };

  let planner_filter = if planner_group.is_empty() {
    None
  } else {
    Some(planner_group.as_str())
  };
  let script_res = dispatch_muse_pool_task(
    &app,
    &mgr,
    &script_prompt,
    None,
    planner_filter,
    false,
    120,
    None,
  )
  .await;

  let parsed = match script_res {
    Ok(r) => {
      studio.update_job(&job_id, |j| {
        j.planner_account = Some(r.account_alias.clone());
        j.logs
          .push(format!("阶段1完成：由「{}」生成 v2.3.12 分镜脚本与对白", r.account_alias));
      });
      parse_script_json(&r.reply_text, &idea, effective_scene_count)
    }
    Err(err) => {
      studio.update_job(&job_id, |j| {
        j.stage = "failed".to_string();
        j.running = false;
        j.error = Some(format!("分镜脚本生成失败: {err}"));
        j.finished_at_secs = Some(now_unix_secs());
        j.logs.push(format!("阶段1失败：{err}"));
      });
      return;
    }
  };

  if studio.is_stopped(&job_id) {
    studio.update_job(&job_id, |j| {
      j.stage = "stopped".to_string();
      j.running = false;
      j.finished_at_secs = Some(now_unix_secs());
    });
    return;
  }

  let mut scenes: Vec<ShortVideoSceneState> = parsed
    .scenes
    .into_iter()
    .enumerate()
    .map(|(i, s)| ShortVideoSceneState {
      index: i + 1,
      narration: s.narration,
      lines: s.lines,
      emotion: s.emotion,
      emotion_transition: s.emotion_transition,
      image_prompt: s.image_prompt,
      video_prompt: s.video_prompt,
      duration_secs: s.duration_secs,
      actual_duration_secs: None,
      tts_status: "queued".to_string(),
      keyframe_account: None,
      keyframe_path: None,
      keyframe_status: "queued".to_string(),
      video_account: None,
      video_path: None,
      video_status: "queued".to_string(),
      error: None,
    })
    .collect();

  let voice_cast = assign_voice_cast(&narrator_voice, &mut scenes);
  let cast_summary = voice_cast
    .iter()
    .map(|c| format!("{}={}", c.role, c.voice.replace("zh-CN-", "")))
    .collect::<Vec<_>>()
    .join(" | ");

  studio.update_job(&job_id, |j| {
    j.title = parsed.title.clone();
    j.source = parsed.source.clone();
    j.character_sheet = parsed.character_sheet.clone();
    j.voice_cast = voice_cast.clone();
    j.scenes = scenes.clone();
    j.stage = "tts".to_string();
    j.logs.push(format!("已锁定角色配音表：{cast_summary}"));
    j.logs.push("阶段2开始：旁白先行——多音色 TTS 分角色合成并测量音频驱动时间轴...".to_string());
  });

  // Stage 2: Multi-Voice TTS First (Audio-Driven Timeline, v2.3.12 §3.5 & §3.6)
  let audio_dir = base_dir.join("audio");
  let _ = std::fs::create_dir_all(&audio_dir);
  let intro_silence_secs: f32 = 1.0; // v2.3.12 §3.10 1s title card / intro hold
  let outro_silence_secs: f32 = 1.2; // v2.3.12 §3.13 >= 1.0s outro hold
  let line_gap_secs: f32 = 0.22;
  let scene_gap_secs: f32 = 0.28;
  let mut tts_master_wav: Option<PathBuf> = None;

  if let (Some(ref ff_exe), Some(ref fp_exe), Some(ref tts_exe)) =
    (&ffmpeg_bin, &ffprobe_bin, &edge_tts_bin)
  {
      let tts_exe_b = tts_exe.clone();
      let ff_exe_b = ff_exe.clone();
      let fp_exe_b = fp_exe.clone();
      let audio_dir_b = audio_dir.clone();
      let bgm_path_b = bgm_path.clone();
      let studio_b = Arc::clone(&studio);
      let job_id_b = job_id.clone();
      let mut scenes_b = scenes.clone();

      let (scenes_out, wav_out, total_tts_secs) = tokio::task::spawn_blocking(move || {
        let mut wav_parts: Vec<PathBuf> = Vec::new();
        let mut timeline_cursor = 0.0f32;
        let intro_wav = audio_dir_b.join("00_intro_silence.wav");
        if make_silence_wav(&ff_exe_b, &intro_wav, intro_silence_secs) {
          wav_parts.push(intro_wav);
          timeline_cursor += intro_silence_secs;
        }

        for sc in scenes_b.iter_mut() {
          if studio_b.is_stopped(&job_id_b) {
            break;
          }
          sc.tts_status = "running".to_string();
          let scene_start = timeline_cursor;
          let mut scene_ok = 0usize;

          for (li, line) in sc.lines.iter_mut().enumerate() {
            if studio_b.is_stopped(&job_id_b) {
              break;
            }
            let clean = line.text.trim();
            if clean.is_empty() {
              continue;
            }
            let safe_voice = sanitize_edge_tts_voice(&line.voice);
            let text_arg = format!("--text={clean}");
            let mp3_path = audio_dir_b.join(format!("s{:02}_l{:02}.mp3", sc.index, li + 1));
            let wav_path = audio_dir_b.join(format!("s{:02}_l{:02}.wav", sc.index, li + 1));
            let tts_out = no_window_cmd(&tts_exe_b)
              .args([
                "--voice",
                &safe_voice,
                &text_arg,
                "--write-media",
                &mp3_path.to_string_lossy(),
              ])
              .output();
            if matches!(tts_out, Ok(o) if o.status.success()) && mp3_path.is_file() {
              let conv_ok = matches!(
                no_window_cmd(&ff_exe_b)
                  .args([
                    "-y",
                    "-i",
                    &mp3_path.to_string_lossy(),
                    "-ar",
                    "48000",
                    "-ac",
                    "2",
                    "-c:a",
                    "pcm_s16le",
                    &wav_path.to_string_lossy(),
                  ])
                  .output(),
                Ok(o) if o.status.success() && wav_path.is_file()
              );
              if conv_ok {
                let dur = probe_media_duration_secs(&fp_exe_b, &wav_path).unwrap_or(2.5);
                line.audio_path = Some(wav_path.to_string_lossy().into_owned());
                line.start_secs = timeline_cursor;
                line.end_secs = timeline_cursor + dur;
                line.duration_secs = dur;
                timeline_cursor += dur;
                wav_parts.push(wav_path);
                scene_ok += 1;

                let gap_wav = audio_dir_b.join(format!("s{:02}_l{:02}_gap.wav", sc.index, li + 1));
                if make_silence_wav(&ff_exe_b, &gap_wav, line_gap_secs) {
                  wav_parts.push(gap_wav);
                  timeline_cursor += line_gap_secs;
                }
              }
            }
          }

          if studio_b.is_stopped(&job_id_b) {
            break;
          }

          if scene_ok > 0 {
            let s_gap = audio_dir_b.join(format!("s{:02}_end_gap.wav", sc.index));
            if make_silence_wav(&ff_exe_b, &s_gap, scene_gap_secs) {
              wav_parts.push(s_gap);
              timeline_cursor += scene_gap_secs;
            }
            let actual_dur = (timeline_cursor - scene_start).max(1.5);
            sc.actual_duration_secs = Some(actual_dur);
            sc.duration_secs = actual_dur;
            sc.tts_status = format!("done({actual_dur:.1}s)");
          } else {
            let est = sc.duration_secs.max(3.0);
            let fb_wav = audio_dir_b.join(format!("s{:02}_fallback_silence.wav", sc.index));
            if make_silence_wav(&ff_exe_b, &fb_wav, est) {
              wav_parts.push(fb_wav);
            }
            let mut c = timeline_cursor;
            let per = est / (sc.lines.len().max(1) as f32);
            for line in sc.lines.iter_mut() {
              line.start_secs = c;
              line.end_secs = c + per;
              line.duration_secs = per;
              c += per;
            }
            timeline_cursor += est;
            sc.actual_duration_secs = Some(est);
            sc.tts_status = "fallback".to_string();
          }
        }

        let mut master_wav = None;
        if !studio_b.is_stopped(&job_id_b) {
          let outro_wav = audio_dir_b.join("99_outro_silence.wav");
          if make_silence_wav(&ff_exe_b, &outro_wav, outro_silence_secs) {
            wav_parts.push(outro_wav);
          }

          if !wav_parts.is_empty() {
            let audio_list = audio_dir_b.join("audio_concat.txt");
            let list_body = wav_parts
              .iter()
              .map(|p| format!("file '{}'", p.to_string_lossy().replace('\'', "'\\''")))
              .collect::<Vec<_>>()
              .join("\n");
            let _ = std::fs::write(&audio_list, list_body);
            let raw_mix = audio_dir_b.join("raw_narration.wav");
            let mixed_wav = audio_dir_b.join("mixed_audio.wav");
            let concat_ok = matches!(
              no_window_cmd(&ff_exe_b)
                .args([
                  "-y",
                  "-f",
                  "concat",
                  "-safe",
                  "0",
                  "-i",
                  &audio_list.to_string_lossy(),
                  "-c:a",
                  "pcm_s16le",
                  "-ar",
                  "48000",
                  "-ac",
                  "2",
                  &raw_mix.to_string_lossy(),
                ])
                .output(),
              Ok(o) if o.status.success() && raw_mix.is_file()
            );
            if concat_ok {
              let pre_loudnorm = if !bgm_path_b.is_empty() && Path::new(&bgm_path_b).is_file() {
                let bgm_mixed = audio_dir_b.join("bgm_ducked.wav");
                let duck_ok = matches!(
                  no_window_cmd(&ff_exe_b)
                    .args([
                      "-y",
                      "-i",
                      &raw_mix.to_string_lossy(),
                      "-stream_loop",
                      "-1",
                      "-i",
                      &bgm_path_b,
                      "-filter_complex",
                      "[1:a]volume=-20dB,aresample=48000[bgm];[bgm][0:a]sidechaincompress=threshold=0.03:ratio=4:attack=200:release=500[duck];[0:a][duck]amix=inputs=2:duration=first:dropout_transition=2[out]",
                      "-map",
                      "[out]",
                      "-c:a",
                      "pcm_s16le",
                      "-ar",
                      "48000",
                      "-ac",
                      "2",
                      &bgm_mixed.to_string_lossy(),
                    ])
                    .output(),
                  Ok(o) if o.status.success() && bgm_mixed.is_file()
                );
                if duck_ok { bgm_mixed } else { raw_mix.clone() }
              } else {
                raw_mix.clone()
              };

              let norm_ok = matches!(
                no_window_cmd(&ff_exe_b)
                  .args([
                    "-y",
                    "-i",
                    &pre_loudnorm.to_string_lossy(),
                    "-af",
                    "loudnorm=I=-14:TP=-1.0:LRA=11",
                    "-ar",
                    "48000",
                    "-ac",
                    "2",
                    "-c:a",
                    "pcm_s16le",
                    &mixed_wav.to_string_lossy(),
                  ])
                  .output(),
                Ok(o) if o.status.success() && mixed_wav.is_file()
              );
              master_wav = Some(if norm_ok { mixed_wav } else { pre_loudnorm });
            }
          }
        }
        (scenes_b, master_wav, timeline_cursor + outro_silence_secs)
      })
      .await
      .unwrap_or_else(|_| (scenes.clone(), None, 0.0));
      scenes = scenes_out;
      tts_master_wav = wav_out;
      studio.update_job(&job_id, |j| {
        j.scenes = scenes.clone();
        j.logs.push(format!(
          "阶段2完成：多音色 TTS 合成完毕（总时长 {total_tts_secs:.1}s，含 1.0s 片头与 1.2s 片尾，已归一化至 -14 LUFS）"
        ));
      });
  } else {
    // No edge-tts or ffmpeg: build estimated line timeline
    let mut cursor = 0.0f32;
    for sc in scenes.iter_mut() {
      let dur = sc.duration_secs.max(3.0);
      let per = dur / (sc.lines.len().max(1) as f32);
      for line in sc.lines.iter_mut() {
        line.start_secs = cursor;
        line.end_secs = cursor + per;
        line.duration_secs = per;
        cursor += per;
      }
      sc.actual_duration_secs = Some(dur);
      sc.tts_status = "skipped".to_string();
    }
    studio.update_job(&job_id, |j| {
      j.scenes = scenes.clone();
      j.logs.push("阶段2跳过：未检测到 edge-tts 或 ffmpeg，将按预估时长推进".to_string());
    });
  }

  if studio.is_stopped(&job_id) {
    studio.update_job(&job_id, |j| {
      j.stage = "stopped".to_string();
      j.running = false;
      j.finished_at_secs = Some(now_unix_secs());
    });
    return;
  }

  // Stage 3: Local Direct Photos OR Single-Episode Character Ref + Parallel AI Keyframes
  let worker_filter_opt = if worker_group.is_empty() {
    None
  } else {
    Some(worker_group.clone())
  };
  let mut char_ref_file: Option<PathBuf> = None;

  if is_local_direct {
    studio.update_job(&job_id, |j| {
      j.stage = "keyframes".to_string();
      j.logs.push("阶段3（实拍直出模式）：直接载入本地目录精修照片作为各镜关键帧，跳过 AI 生图...".to_string());
    });
    for (i, sc) in scenes.iter_mut().enumerate() {
      if let Some(src) = sampled_local_images.get(i).or_else(|| sampled_local_images.last()) {
        let ext = src.extension().and_then(|e| e.to_str()).unwrap_or("jpg");
        let dst = base_dir.join(format!("scene_{:02}.{ext}", sc.index));
        if std::fs::copy(src, &dst).is_ok() {
          sc.keyframe_account = Some("本地实拍".to_string());
          sc.keyframe_path = Some(dst.to_string_lossy().into_owned());
          sc.keyframe_status = "done".to_string();
        }
      }
    }
    studio.update_job(&job_id, |j| {
      j.scenes = scenes.clone();
      j.logs.push(format!("阶段3完成：已载入 {} 张本地照片，零生图 Token 消耗", scenes.len()));
    });
  } else {
    studio.update_job(&job_id, |j| {
      j.stage = "keyframes".to_string();
      j.logs.push(if is_local_ref {
        "阶段3A：使用本地目录首张照片作为角色基准锚点图 char_ref...".to_string()
      } else {
        "阶段3A开始：先生成单期角色与画风基准锚点图 char_ref.png（用于全片垫图锁脸锁服饰）...".to_string()
      });
    });

    if is_local_ref {
      if let Some(src) = local_all_images.first() {
        let ext = src.extension().and_then(|e| e.to_str()).unwrap_or("jpg");
        let dst = base_dir.join(format!("char_ref.{ext}"));
        if std::fs::copy(src, &dst).is_ok() {
          char_ref_file = Some(dst.clone());
          studio.update_job(&job_id, |j| {
            j.char_ref_path = Some(dst.to_string_lossy().into_owned());
            j.logs.push("阶段3A完成：已载入本地照片作为 char_ref 垫图参考".to_string());
          });
        }
      }
    } else if !parsed.character_sheet.is_empty() {
      let ref_prompt = format!(
        "请直接生成一张高清角色设定与风格基准参考图（画幅 {aspect_ratio}，纯色简洁背景，人物正视中景全身/半身定妆照，用于后续分镜保持角色高度一致，严禁任何文字水印）：\n\
         {V2_MASTER_STYLE_PREFIX}, {aspect_ratio} orientation,\n\
         [CHAR_REF]: {},\n\
         clean neutral studio background, clear face, iconic outfit colors and signature accessories clearly visible, hands naturally resting or hidden in sleeves,\n\
         {V2_MASTER_NEGATIVE}",
        parsed.character_sheet
      );
      if let Ok(r) =
        dispatch_muse_pool_task(&app, &mgr, &ref_prompt, None, worker_filter_opt.as_deref(), false, 180, None).await
      {
        if let Some(src) = r.image_paths.last() {
          let ext = Path::new(src).extension().and_then(|e| e.to_str()).unwrap_or("png");
          let dst = base_dir.join(format!("char_ref.{ext}"));
          if std::fs::copy(src, &dst).is_ok() {
            char_ref_file = Some(dst.clone());
            studio.update_job(&job_id, |j| {
              j.char_ref_path = Some(dst.to_string_lossy().into_owned());
              j.logs.push(format!(
                "阶段3A完成：已锁定角色基准锚点图 char_ref（{}），全部分镜将挂载垫图",
                r.account_alias
              ));
            });
          }
        }
      }
    }

    // Stage 3B: Parallel Keyframe Generation with char_ref.png attached + 4-layer master prompt
    studio.update_job(&job_id, |j| {
      j.logs.push(format!(
        "阶段3B开始：并发生成 {} 张角色一致关键帧（已启用四层母模板与情绪锚定）...",
        scenes.len()
      ));
    });
    let img_sem = Arc::new(Semaphore::new(3));
    let mut img_handles = Vec::new();
    for sc in &scenes {
      let app_c = app.clone();
      let mgr_c = Arc::clone(&mgr);
      let studio_c = Arc::clone(&studio);
      let jid = job_id.clone();
      let sem_c = Arc::clone(&img_sem);
      let idx = sc.index;
      let char_sheet = parsed.character_sheet.clone();
      let img_prompt = sc.image_prompt.clone();
      let emotion = sc.emotion.clone();
      let ratio = aspect_ratio.clone();
      let wf = worker_filter_opt.clone();
      let out_dir = base_dir.clone();
      let ref_path_opt = char_ref_file.clone();
      img_handles.push(tokio::spawn(async move {
        let _permit = sem_c.acquire_owned().await;
        if studio_c.is_stopped(&jid) {
          return;
        }
        studio_c.update_job(&jid, |j| {
          if let Some(s) = j.scenes.iter_mut().find(|x| x.index == idx) {
            s.keyframe_status = "running".to_string();
          }
        });
        let attachments = ref_path_opt
          .as_deref()
          .and_then(load_attachment_from_path)
          .map(|a| vec![a]);
        let ref_scope = if attachments.is_some() {
          "【参考图范围声明】：严格参考附件基准图中的角色面部特征、标志性配饰与服饰配色，不要照搬参考图背景与构图。\n"
        } else {
          ""
        };
        let full_prompt = format!(
          "请直接生成一张高清关键帧图片（画幅 {ratio}，严禁任何文字水印）：\n\
           {ref_scope}\
           {V2_MASTER_STYLE_PREFIX}, {ratio} orientation,\n\
           [CHAR/PROP]: {char_sheet},\n\
           [EMOTION]: {emotion},\n\
           [SHOT]: {img_prompt},\n\
           {V2_MASTER_NEGATIVE}"
        );
        match dispatch_muse_pool_task(
          &app_c,
          &mgr_c,
          &full_prompt,
          attachments,
          wf.as_deref(),
          false,
          180,
          None,
        )
        .await
        {
          Ok(r) => {
            let saved_path = r.image_paths.last().and_then(|src| {
              let ext = Path::new(src).extension().and_then(|e| e.to_str()).unwrap_or("png");
              let dst = out_dir.join(format!("scene_{idx:02}.{ext}"));
              std::fs::copy(src, &dst).ok()?;
              Some(dst.to_string_lossy().into_owned())
            });
            studio_c.update_job(&jid, |j| {
              if let Some(s) = j.scenes.iter_mut().find(|x| x.index == idx) {
                s.keyframe_account = Some(r.account_alias.clone());
                s.keyframe_path = saved_path.clone();
                s.keyframe_status = if saved_path.is_some() {
                  "done".to_string()
                } else {
                  "no_image".to_string()
                };
              }
              j.logs.push(format!(
                "镜头 {idx} 关键帧完成（{}）{}",
                r.account_alias,
                if saved_path.is_some() { "" } else { "（未返回图片附件）" }
              ));
            });
          }
          Err(err) => {
            studio_c.update_job(&jid, |j| {
              if let Some(s) = j.scenes.iter_mut().find(|x| x.index == idx) {
                s.keyframe_status = "error".to_string();
                s.error = Some(err.clone());
              }
              j.logs.push(format!("镜头 {idx} 关键帧失败：{err}"));
            });
          }
        }
      }));
    }
    for h in img_handles {
      let _ = h.await;
    }
  }

  if studio.is_stopped(&job_id) {
    studio.update_job(&job_id, |j| {
      j.stage = "stopped".to_string();
      j.running = false;
      j.finished_at_secs = Some(now_unix_secs());
    });
    return;
  }

  // Stage 4: Parallel Image-to-Video Generation (v2.3.12 §3.9: real motion + emotion transition + no lip movement)
  studio.update_job(&job_id, |j| {
    j.stage = "videos".to_string();
    j.logs.push("阶段4开始：多号并行图生视频（禁用口型特写，渲染阶段统一静音并按 TTS 时长对齐）...".to_string());
  });
  let scenes_after_kf = studio.get(&job_id).map(|j| j.scenes).unwrap_or_default();
  let vid_sem = Arc::new(Semaphore::new(2));
  let mut vid_handles = Vec::new();
  for sc in scenes_after_kf {
    let app_c = app.clone();
    let mgr_c = Arc::clone(&mgr);
    let studio_c = Arc::clone(&studio);
    let jid = job_id.clone();
    let sem_c = Arc::clone(&vid_sem);
    let idx = sc.index;
    let kf_path = sc.keyframe_path.clone();
    let vid_prompt = sc.video_prompt.clone();
    let emotion_tr = sc.emotion_transition.clone();
    let ratio = aspect_ratio.clone();
    let wf = worker_filter_opt.clone();
    let out_dir = base_dir.clone();
    vid_handles.push(tokio::spawn(async move {
      let _permit = sem_c.acquire_owned().await;
      if studio_c.is_stopped(&jid) {
        return;
      }
      studio_c.update_job(&jid, |j| {
        if let Some(s) = j.scenes.iter_mut().find(|x| x.index == idx) {
          s.video_status = "running".to_string();
        }
      });
      let attachments = kf_path
        .as_deref()
        .and_then(|p| load_attachment_from_path(Path::new(p)))
        .map(|a| vec![a]);
      let full_prompt = if is_local_direct {
        format!(
          "请基于这张本地实拍照片直接生成一段 720p 电影感微动视频（画幅 {ratio}，720p 即可节省算力）：\n\
           Gently animate this real photograph into a cinematic living moment: {vid_prompt}.\n\
           Emotion progression: {emotion_tr}.\n\
           Strictly preserve the exact real human faces, skin texture, hair, wedding/portrait outfits, lighting, and photographic realism from the attached photo. Do NOT cartoonize. No text, no watermark, no dialogue, no lip movement."
        )
      } else {
        format!(
          "请基于这张关键帧直接生成一段 720p 流畅 3D 动画视频（画幅 {ratio}，720p 即可节省算力）：\n\
           Animate this 3D Disney Pixar chibi-style cartoon still into a living scene: {vid_prompt}.\n\
           Emotion progression: {emotion_tr}.\n\
           Keep exact character appearance, outfit colors, and Chinese 3D cartoon style from the keyframe. No text, no watermark, no face close-up, no dialogue, no lip movement, no realistic human face."
        )
      };
      match dispatch_muse_pool_task(&app_c, &mgr_c, &full_prompt, attachments, wf.as_deref(), true, 240, None).await {
        Ok(r) => {
          let saved_vid = r.video_paths.last().and_then(|src| {
            let ext = Path::new(src).extension().and_then(|e| e.to_str()).unwrap_or("mp4");
            let dst = out_dir.join(format!("clip_{idx:02}.{ext}"));
            std::fs::copy(src, &dst).ok()?;
            Some(dst.to_string_lossy().into_owned())
          });
          studio_c.update_job(&jid, |j| {
            if let Some(s) = j.scenes.iter_mut().find(|x| x.index == idx) {
              s.video_account = Some(r.account_alias.clone());
              s.video_path = saved_vid.clone();
              s.video_status = if saved_vid.is_some() {
                "done".to_string()
              } else {
                "no_video".to_string()
              };
            }
            j.logs.push(format!(
              "镜头 {idx} 视频片段完成（{}）{}",
              r.account_alias,
              if saved_vid.is_some() {
                ""
              } else {
                "（未返回视频附件，合成时将自动用关键帧 Ken Burns 缓推补齐）"
              }
            ));
          });
        }
        Err(err) => {
          studio_c.update_job(&jid, |j| {
            if let Some(s) = j.scenes.iter_mut().find(|x| x.index == idx) {
              s.video_status = "error".to_string();
              s.error = Some(err.clone());
            }
            j.logs.push(format!("镜头 {idx} 视频生成失败（合成时自动关键帧兜底）：{err}"));
          });
        }
      }
    }));
  }
  for h in vid_handles {
    let _ = h.await;
  }

  // Stage 5: Audio-Driven 720p Video Normalization (-an) + ASS Karaoke Render
  if studio.is_stopped(&job_id) {
    studio.update_job(&job_id, |j| {
      j.stage = "stopped".to_string();
      j.running = false;
      j.finished_at_secs = Some(now_unix_secs());
      j.logs.push("任务已手动停止（跳过阶段5渲染）".to_string());
    });
    return;
  }

  studio.update_job(&job_id, |j| {
    j.stage = "rendering".to_string();
    j.logs.push("阶段5开始：剥离AI原声、按TTS实测时长对齐各镜、生成卡拉OK ASS字幕并压制 720p 成片...".to_string());
  });

  let final_scenes = studio.get(&job_id).map(|j| j.scenes).unwrap_or_default();
  let ass_path = base_dir.join("subtitles.ass");
  let srt_path = base_dir.join("subtitles.srt");
  let _ = std::fs::write(&ass_path, build_ass_karaoke_content(&final_scenes, &aspect_ratio));
  let _ = std::fs::write(&srt_path, build_srt_content(&final_scenes));

  let (w, h): (u32, u32) = if aspect_ratio == "16:9" { (1280, 720) } else { (720, 1280) };
  let norm_dir = base_dir.join("norm_clips");
  let _ = std::fs::create_dir_all(&norm_dir);

  let ps_script = base_dir.join("render.ps1");
  let ps_ffmpeg = ffmpeg_bin
    .as_ref()
    .map(|p| format!("& {}", ps_single_quote(&p.to_string_lossy())))
    .unwrap_or_else(|| "ffmpeg".to_string());

  let (final_video_out, light_video_out, render_log) = {
    let ff_opt = ffmpeg_bin.clone();
    let fp_opt = ffprobe_bin.clone();
    let final_scenes_b = final_scenes.clone();
    let base_dir_b = base_dir.clone();
    let norm_dir_b = norm_dir.clone();
    let ass_path_b = ass_path.clone();
    let ps_script_b = ps_script.clone();
    let ps_ffmpeg_b = ps_ffmpeg.clone();
    let tts_master_b = tts_master_wav.clone();
    let studio_b = Arc::clone(&studio);
    let job_id_b = job_id.clone();

    tokio::task::spawn_blocking(move || {
      let mut norm_segments: Vec<PathBuf> = Vec::new();
      let mut final_video_out: Option<String> = None;
      let light_video_out: Option<String> = None;
      let render_log: String;

      if let (Some(ref ff_exe), Some(ref fp_exe)) = (&ff_opt, &fp_opt) {
        if tts_master_b.is_some() && !studio_b.is_stopped(&job_id_b) {
          if let Some(first_kf) = final_scenes_b.iter().find_map(|s| s.keyframe_path.as_deref()) {
            let intro_seg = norm_dir_b.join("00_intro.mp4");
            if render_ken_burns_clip(ff_exe, Path::new(first_kf), &intro_seg, w, h, intro_silence_secs) {
              norm_segments.push(intro_seg);
            }
          }
        }

        for sc in &final_scenes_b {
          if studio_b.is_stopped(&job_id_b) {
            break;
          }
          let target_dur = sc.actual_duration_secs.unwrap_or(sc.duration_secs).max(1.5);
          let out_seg = norm_dir_b.join(format!("seg_{:02}.mp4", sc.index));
          let mut ok = false;
          if let Some(ref vp) = sc.video_path {
            if Path::new(vp).is_file() {
              ok = normalize_silent_video_segment(ff_exe, fp_exe, Path::new(vp), &out_seg, w, h, target_dur);
            }
          }
          if !ok {
            if let Some(ref kp) = sc.keyframe_path {
              if Path::new(kp).is_file() {
                ok = render_ken_burns_clip(ff_exe, Path::new(kp), &out_seg, w, h, target_dur);
              }
            }
          }
          if ok {
            norm_segments.push(out_seg);
          }
        }

        if tts_master_b.is_some() && !studio_b.is_stopped(&job_id_b) {
          if let Some(last_kf) = final_scenes_b.iter().rev().find_map(|s| s.keyframe_path.as_deref()) {
            let outro_seg = norm_dir_b.join("99_outro.mp4");
            if render_ken_burns_clip(ff_exe, Path::new(last_kf), &outro_seg, w, h, outro_silence_secs) {
              norm_segments.push(outro_seg);
            }
          }
        }

        if studio_b.is_stopped(&job_id_b) {
          return (None, None, "任务已在渲染阶段手动停止".to_string());
        }

        let concat_path = base_dir_b.join("concat.txt");
        let concat_body = norm_segments
          .iter()
          .map(|p| format!("file '{}'", p.to_string_lossy().replace('\'', "'\\''")))
          .collect::<Vec<_>>()
          .join("\n");
        let _ = std::fs::write(&concat_path, concat_body);

        let video_only = base_dir_b.join("video_silent.mp4");
        let muxed_path = base_dir_b.join("muxed.mp4");
        let final_mp4 = base_dir_b.join("final.mp4");
        let ps_content = format!(
          "{ps_ffmpeg_b} -y -f concat -safe 0 -i {} -c copy {}\n",
          ps_single_quote(&concat_path.to_string_lossy()),
          ps_single_quote(&video_only.to_string_lossy())
        );
        let _ = std::fs::write(&ps_script_b, ps_content);

        if norm_segments.is_empty() {
          render_log = "未获取到任何可用视频或关键帧素材，已保留脚本与音频文件".to_string();
        } else {
          let concat_ok = matches!(
            no_window_cmd(ff_exe)
              .args([
                "-y",
                "-f",
                "concat",
                "-safe",
                "0",
                "-i",
                &concat_path.to_string_lossy(),
                "-c:v",
                "libx264",
                "-pix_fmt",
                "yuv420p",
                "-r",
                "30",
                "-an",
                &video_only.to_string_lossy(),
              ])
              .output(),
            Ok(o) if o.status.success() && video_only.is_file()
          );

          if !concat_ok {
            render_log = "FFmpeg 视频轨拼接失败（已保留所有归一化片段与音频）".to_string();
          } else {
            let mux_ok = if let Some(ref master_wav) = tts_master_b {
              matches!(
                no_window_cmd(ff_exe)
                  .args([
                    "-y",
                    "-i",
                    &video_only.to_string_lossy(),
                    "-i",
                    &master_wav.to_string_lossy(),
                    "-map",
                    "0:v:0",
                    "-map",
                    "1:a:0",
                    "-c:v",
                    "copy",
                    "-c:a",
                    "aac",
                    "-b:a",
                    "192k",
                    "-ar",
                    "48000",
                    "-shortest",
                    &muxed_path.to_string_lossy(),
                  ])
                  .output(),
                Ok(o) if o.status.success() && muxed_path.is_file()
              )
            } else {
              std::fs::copy(&video_only, &muxed_path).is_ok()
            };

            let pre_sub = if mux_ok { &muxed_path } else { &video_only };
            if burn_subtitles && ass_path_b.is_file() {
              // Run with base_dir as cwd so filtergraph uses relative `ass=subtitles.ass` without path/quote escaping pitfalls
              let sub_out = no_window_cmd(ff_exe)
                .current_dir(&base_dir_b)
                .args([
                  "-y",
                  "-i",
                  &pre_sub.to_string_lossy(),
                  "-vf",
                  "ass=subtitles.ass",
                  "-c:v",
                  "libx264",
                  "-crf",
                  "23",
                  "-maxrate",
                  "4M",
                  "-bufsize",
                  "8M",
                  "-pix_fmt",
                  "yuv420p",
                  "-c:a",
                  "copy",
                  &final_mp4.to_string_lossy(),
                ])
                .output();
              if matches!(sub_out, Ok(so) if so.status.success()) && final_mp4.is_file() {
                final_video_out = Some(final_mp4.to_string_lossy().into_owned());
                render_log = "720p 成片合成与卡拉OK ASS字幕烧录成功（已剥离AI原声、音画对齐、-14 LUFS）".to_string();
              } else {
                let _ = std::fs::copy(pre_sub, &final_mp4);
                final_video_out = Some(final_mp4.to_string_lossy().into_owned());
                render_log = "720p 成片合成成功（ASS字幕烧录降级，已保留 subtitles.ass 与 final.mp4）".to_string();
              }
            } else {
              let _ = std::fs::copy(pre_sub, &final_mp4);
              final_video_out = Some(final_mp4.to_string_lossy().into_owned());
              render_log = "720p 成片合成成功，已输出 final.mp4".to_string();
            }
          }
        }
      } else {
        render_log = "本机未检测到 ffmpeg，已完整保存所有关键帧、视频片段、subtitles.ass 与脚本".to_string();
      }
      (final_video_out, light_video_out, render_log)
    })
    .await
    .unwrap_or_else(|_| (None, None, "FFmpeg 渲染线程异常中断".to_string()))
  };

  if studio.is_stopped(&job_id) {
    studio.update_job(&job_id, |j| {
      j.stage = "stopped".to_string();
      j.running = false;
      j.finished_at_secs = Some(now_unix_secs());
      j.logs.push(render_log);
    });
    return;
  }

  // Write REVIEW.md (v2.3.12 §3.14)
  let review_path = base_dir.join("REVIEW.md");
  let mut review_md = format!(
    "# 单期制作复盘：{}\n\n- 规范版本：AI解华章 v2.3.12\n- 典籍出处：{}\n- 角色配音表：{cast_summary}\n- 角色基准锚点图：{}\n- 1080p 母版：{}\n- 720p 轻量版：{}\n\n## 分镜验收记录\n\n| 镜号 | 实测时长 | TTS | 关键帧 | 视频 | 情绪 |\n|---|---|---|---|---|---|\n",
    parsed.title,
    parsed.source,
    char_ref_file.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "未生成".to_string()),
    final_video_out.as_deref().unwrap_or("无"),
    light_video_out.as_deref().unwrap_or("无"),
  );
  for sc in &final_scenes {
    review_md.push_str(&format!(
      "| #{} | {:.2}s | {} | {} | {} | {} |\n",
      sc.index,
      sc.actual_duration_secs.unwrap_or(sc.duration_secs),
      sc.tts_status,
      sc.keyframe_status,
      sc.video_status,
      sc.emotion.replace('|', " ")
    ));
  }
  let _ = std::fs::write(&review_path, review_md);

  studio.update_job(&job_id, |j| {
    j.stage = "done".to_string();
    j.running = false;
    j.subtitle_path = Some(ass_path.to_string_lossy().into_owned());
    j.render_script_path = Some(ps_script.to_string_lossy().into_owned());
    j.final_video_path = final_video_out;
    j.light_video_path = light_video_out;
    j.finished_at_secs = Some(now_unix_secs());
    j.logs.push(render_log);
  });
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parse_script_json_handles_fenced_markdown_and_dialogue_lines() {
    let raw = "```json\n{\"title\":\"引狼入室｜盲目心软，终酿大祸\",\"source\":\"《东郭先生与狼》\",\"characterLockTokens\":\"Chinese facial features, chibi-style 3D cartoon\",\"scenes\":[{\"index\":1,\"emotion\":\"惊恐\",\"emotionTransition\":\"从犹豫到惊恐\",\"lines\":[{\"speaker\":\"老农\",\"tone\":\"颤抖\",\"text\":\"快躲进柴房！\"},{\"speaker\":\"灰狼\",\"tone\":\"狡黠\",\"text\":\"多谢老人家！\"}],\"imagePrompt\":\"ancient cottage\",\"videoPrompt\":\"pan shot\",\"durationSecs\":4}]}\n```";
    let parsed = parse_script_json(raw, "fallback", 3);
    assert_eq!(parsed.title, "引狼入室｜盲目心软，终酿大祸");
    assert_eq!(parsed.source, "《东郭先生与狼》");
    assert_eq!(parsed.scenes.len(), 1);
    assert_eq!(parsed.scenes[0].lines.len(), 2);
    assert_eq!(parsed.scenes[0].lines[0].speaker, "老农");
    assert_eq!(parsed.scenes[0].lines[1].speaker, "灰狼");

    let fb = parse_script_json("not json at all", "测试创意", 2);
    assert_eq!(fb.scenes.len(), 2);
  }

  #[test]
  fn wrap_subtitle_lines_enforces_14_chars_and_no_leading_punct() {
    let lines = wrap_subtitle_lines("你有没有想过，盲目心软竟然会给自己招来杀身之祸！", 14);
    assert!(lines.len() >= 2);
    for l in &lines {
      assert!(l.chars().count() <= 15);
      let first = l.chars().next().unwrap();
      assert!(!is_leading_forbidden_punct(first), "leading punct in: {l}");
    }
  }

  #[test]
  fn build_ass_karaoke_uses_gold_primary_white_secondary_and_400_margin() {
    let scenes = vec![ShortVideoSceneState {
      index: 1,
      narration: "【老农】（急切）快躲进柴房！".to_string(),
      lines: vec![ShortVideoDialogueLine {
        speaker: "老农".to_string(),
        tone: "急切".to_string(),
        text: "快躲进柴房，猎人马上追来了！".to_string(),
        voice: "zh-CN-YunxiNeural".to_string(),
        audio_path: None,
        start_secs: 1.0,
        end_secs: 3.4,
        duration_secs: 2.4,
      }],
      emotion: "急切".to_string(),
      emotion_transition: "急切到紧张".to_string(),
      image_prompt: String::new(),
      video_prompt: String::new(),
      duration_secs: 2.4,
      actual_duration_secs: Some(2.4),
      tts_status: "done".to_string(),
      keyframe_account: None,
      keyframe_path: None,
      keyframe_status: "done".to_string(),
      video_account: None,
      video_path: None,
      video_status: "done".to_string(),
      error: None,
    }];
    let ass = build_ass_karaoke_content(&scenes, "9:16");
    assert!(ass.contains("&H002BD4FF,&H00FFFFFF"));
    assert!(ass.contains(",40,40,267,1"));
    assert!(ass.contains("{\\k"));
    assert!(!ass.contains("【老农】"));
    assert!(!ass.contains("（急切）"));
  }

  #[test]
  fn sample_evenly_picks_first_last_and_middle() {
    let items: Vec<usize> = (1..=10).collect();
    assert_eq!(sample_evenly(&items, 4), vec![1, 4, 7, 10]);
    assert_eq!(sample_evenly(&items, 15).len(), 10);
    assert_eq!(sample_evenly(&items, 1), vec![1]);
  }
}

#[cfg(test)]
mod hardening_tests {
  use super::*;

  #[test]
  fn edge_tts_voice_rejects_flag_injection() {
    assert_eq!(sanitize_edge_tts_voice("zh-CN-XiaoxiaoNeural"), "zh-CN-XiaoxiaoNeural");
    assert_eq!(sanitize_edge_tts_voice("--write-media=C:/x"), "zh-CN-YunxiNeural");
    assert_eq!(sanitize_edge_tts_voice("voice name; calc"), "zh-CN-YunxiNeural");
    assert_eq!(sanitize_edge_tts_voice(""), "zh-CN-YunxiNeural");
  }

  #[test]
  fn powershell_single_quote_escapes_embedded_quotes_and_dollars() {
    assert_eq!(ps_single_quote("C:\\a b\\c.mp4"), "'C:\\a b\\c.mp4'");
    assert_eq!(ps_single_quote("it's $x `y`"), "'it''s $x `y`'");
  }

  #[test]
  fn ignored_studio_media_filters_muse_onboarding_and_connector_icons() {
    let mk = |name: Option<&str>, url: &str| GroupMediaAttachment {
      kind: "image".to_string(),
      url: url.to_string(),
      mime_type: Some("image/png".to_string()),
      name: name.map(ToString::to_string),
      local_path: Some("abc.png".to_string()),
      text_preview: None,
      size_bytes: Some(345826),
      sync_blob_sha256: None,
    };
    assert!(is_ignored_studio_media(&mk(Some("crons.png"), "")));
    assert!(is_ignored_studio_media(&mk(Some("avatars.png"), "")));
    assert!(is_ignored_studio_media(&mk(
      Some("Gmail"),
      "https://scontent.xx.fbcdn.net/v/t39.82052-6/727276654_n.png?stp=dst-png_s200x200"
    )));
    assert!(!is_ignored_studio_media(&mk(
      Some("muse1mtwmhjz-e97d4290.webp"),
      ""
    )));
  }

  #[test]
  fn muse_auth_error_text_matches_login_authorization_prompt() {
    assert!(is_muse_auth_error_text("请先完成该 Muse 账号的登录授权"));
    assert!(is_muse_auth_error_text("Muse 登录已过期"));
    assert!(is_muse_auth_error_text("auth required"));
    assert!(!is_muse_auth_error_text("生成超时 (240s)"));
  }
}
