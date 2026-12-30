//! Multi-Muse Relay & Collaborative Conversation Engine.
//!
//! Enables 2..=6 Muse (or other provider) accounts to hold structured multi-round
//! relay conversations (e.g. Planner -> Reviewer -> Executor -> Summarizer) over
//! the pure protocol channel, automatically forwarding each turn's reply and
//! generated media attachments to the next participant.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager as _};
use uuid::Uuid;

use crate::protocol_client::DirectUploadAttachment;
use crate::session_manager::SessionManager;
use crate::storage::{AuthState, GroupMediaAttachment, GroupReplyStatus};

const MAX_RELAY_HISTORY: usize = 16;
const MAX_FORWARDED_MEDIA_BYTES: u64 = 20 * 1024 * 1024;
const MAX_FORWARDED_MEDIA_COUNT: usize = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayParticipantInput {
  #[serde(default)]
  pub account_uuid: String,
  #[serde(default)]
  pub remote_user_id: Option<String>,
  #[serde(default)]
  pub role: Option<String>,
  #[serde(default)]
  pub system_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayParticipant {
  pub account_uuid: String,
  pub remote_user_id: Option<String>,
  pub alias: String,
  pub provider_id: String,
  pub role: String,
  pub system_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayTurnRecord {
  pub round: u32,
  pub step: usize,
  pub account_uuid: String,
  pub alias: String,
  pub role: String,
  pub prompt_sent: String,
  pub reply: String,
  pub media_paths: Vec<String>,
  pub status: String,
  pub error: Option<String>,
  pub elapsed_ms: u64,
  pub finished_at_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayRunStatus {
  pub run_id: String,
  pub topic: String,
  pub max_rounds: u32,
  pub current_round: u32,
  pub current_step: usize,
  pub running: bool,
  pub stop_requested: bool,
  pub participants: Vec<RelayParticipant>,
  pub turns: Vec<RelayTurnRecord>,
  pub final_reply: Option<String>,
  pub error: Option<String>,
  pub started_at_secs: u64,
  pub finished_at_secs: Option<u64>,
}

struct RelayStore {
  runs: HashMap<String, RelayRunStatus>,
  order: Vec<String>,
}

pub struct MuseRelayManager {
  inner: Mutex<RelayStore>,
}

impl MuseRelayManager {
  pub fn global() -> &'static Arc<Self> {
    static INSTANCE: OnceLock<Arc<MuseRelayManager>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
      Arc::new(Self {
        inner: Mutex::new(RelayStore {
          runs: HashMap::new(),
          order: Vec::new(),
        }),
      })
    })
  }

  pub fn list(&self) -> Vec<RelayRunStatus> {
    let locked = self.inner.lock().unwrap();
    locked
      .order
      .iter()
      .rev()
      .filter_map(|id| locked.runs.get(id).cloned())
      .collect()
  }

  pub fn get(&self, run_id: &str) -> Option<RelayRunStatus> {
    self.inner.lock().unwrap().runs.get(run_id).cloned()
  }

  pub fn stop(&self, run_id: &str) -> Result<RelayRunStatus, String> {
    let mut locked = self.inner.lock().unwrap();
    let run = locked
      .runs
      .get_mut(run_id)
      .ok_or_else(|| format!("未找到接力会话: {run_id}"))?;
    run.stop_requested = true;
    Ok(run.clone())
  }

  fn insert_run(&self, status: RelayRunStatus) {
    let mut locked = self.inner.lock().unwrap();
    let id = status.run_id.clone();
    locked.runs.insert(id.clone(), status);
    locked.order.push(id);
    while locked.order.len() > MAX_RELAY_HISTORY {
      let evict_idx = locked
        .order
        .iter()
        .position(|rid| locked.runs.get(rid).is_some_and(|r| !r.running));
      let Some(idx) = evict_idx else {
        break;
      };
      let oldest = locked.order.remove(idx);
      locked.runs.remove(&oldest);
    }
  }

  fn update_run<F>(&self, run_id: &str, f: F)
  where
    F: FnOnce(&mut RelayRunStatus),
  {
    let mut locked = self.inner.lock().unwrap();
    if let Some(run) = locked.runs.get_mut(run_id) {
      f(run);
    }
  }

  fn is_stop_requested(&self, run_id: &str) -> bool {
    self
      .inner
      .lock()
      .unwrap()
      .runs
      .get(run_id)
      .map(|r| r.stop_requested)
      .unwrap_or(true)
  }
}

fn now_unix_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

fn is_reply_in_flight(status: GroupReplyStatus) -> bool {
  matches!(
    status,
    GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
  )
}

fn reply_status_label(status: GroupReplyStatus) -> &'static str {
  match status {
    GroupReplyStatus::Queued => "queued",
    GroupReplyStatus::Sending => "sending",
    GroupReplyStatus::Streaming => "streaming",
    GroupReplyStatus::Reconciling => "reconciling",
    GroupReplyStatus::WaitingApproval => "waiting_approval",
    GroupReplyStatus::Done => "done",
    GroupReplyStatus::NeedsAuth => "needs_auth",
    GroupReplyStatus::Error => "error",
  }
}

pub fn build_relay_turn_prompt(
  topic: &str,
  participant: &RelayParticipant,
  round: u32,
  max_rounds: u32,
  all_participants: &[RelayParticipant],
  previous_turns: &[RelayTurnRecord],
) -> String {
  let roster = all_participants
    .iter()
    .enumerate()
    .map(|(idx, p)| format!("{}. {}（角色：{}）", idx + 1, p.alias, p.role))
    .collect::<Vec<_>>()
    .join(" → ");

  let mut out = String::new();
  out.push_str(&format!(
    "【多 Muse 接力协作 · 第 {round}/{max_rounds} 轮】\n协作顺序：{roster}\n你的身份：{}（角色：{}）\n",
    participant.alias, participant.role
  ));
  if !participant.system_hint.trim().is_empty() {
    out.push_str(&format!("角色要求：{}\n", participant.system_hint.trim()));
  }
  out.push_str(&format!("\n【总任务主题】\n{}\n", topic.trim()));

  if previous_turns.is_empty() {
    out.push_str("\n你是本轮接力的第 1 位发言者，请直接围绕总任务主题给出你的高质量输出，供下一位成员继续推进。");
  } else {
    let tail_start = previous_turns.len().saturating_sub(4);
    out.push_str("\n【前序成员接力记录】\n");
    for t in &previous_turns[tail_start..] {
      let body: String = t.reply.chars().take(2400).collect();
      out.push_str(&format!(
        "--- 第 {} 轮 · {}（{}） ---\n{}\n",
        t.round, t.alias, t.role, body
      ));
    }
    out.push_str(
      "\n请基于以上前序成员的输出，结合你的角色职责继续补充、审核、优化或给出最终结论；不要重复寒暄，直接输出实质内容。",
    );
  }
  out
}

fn resolve_media_local_paths(app: &AppHandle, media: &[GroupMediaAttachment]) -> Vec<String> {
  let Some(cache_dir) = app.path().app_data_dir().ok().map(|d| d.join("media_cache")) else {
    return vec![];
  };
  media
    .iter()
    .filter_map(|m| {
      let lp = m.local_path.as_deref()?;
      let abs = cache_dir.join(lp);
      abs.exists().then(|| abs.to_string_lossy().into_owned())
    })
    .collect()
}

fn load_attachments_from_paths(paths: &[String]) -> Option<Vec<DirectUploadAttachment>> {
  let mut out = Vec::new();
  for raw in paths.iter().take(MAX_FORWARDED_MEDIA_COUNT) {
    let p = std::path::Path::new(raw);
    let Ok(meta) = std::fs::metadata(p) else {
      continue;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_FORWARDED_MEDIA_BYTES {
      continue;
    }
    let Ok(bytes) = std::fs::read(p) else {
      continue;
    };
    let name = p
      .file_name()
      .and_then(|s| s.to_str())
      .unwrap_or("attachment")
      .to_string();
    let mime_type = SessionManager::mime_from_cache_filename(&name).to_string();
    let data_base64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
    out.push(DirectUploadAttachment {
      name,
      mime_type,
      data_base64,
      size: bytes.len(),
      local_path: None,
      extracted_text: None,
    });
  }
  if out.is_empty() {
    None
  } else {
    Some(out)
  }
}

pub async fn start_muse_relay(
  app: AppHandle,
  mgr: Arc<SessionManager>,
  topic: String,
  participant_inputs: Vec<RelayParticipantInput>,
  max_rounds: u32,
  per_turn_timeout_secs: u64,
  initial_attachment_paths: Vec<String>,
) -> Result<RelayRunStatus, String> {
  let clean_topic = topic.trim().to_string();
  if clean_topic.is_empty() {
    return Err("接力主题不能为空".to_string());
  }
  if participant_inputs.len() < 2 {
    return Err("多 Muse 接力对话至少需要选择 2 个账号".to_string());
  }
  if participant_inputs.len() > 6 {
    return Err("单次接力对话最多支持 6 个参与账号".to_string());
  }

  let snap = mgr.get_snapshot().await;
  let mut participants = Vec::with_capacity(participant_inputs.len());
  for (idx, inp) in participant_inputs.into_iter().enumerate() {
    let target_uuid = inp.account_uuid.trim();
    let target_uid = inp
      .remote_user_id
      .as_deref()
      .map(str::trim)
      .filter(|s| !s.is_empty());
    let acc = snap
      .accounts
      .iter()
      .find(|a| {
        (!target_uuid.is_empty() && a.uuid == target_uuid)
          || target_uid.is_some_and(|uid| {
            a.remote_user_id
              .as_deref()
              .map(str::trim)
              .is_some_and(|u| u == uid)
          })
      })
      .ok_or_else(|| {
        format!(
          "未找到参与接力的账号: {}",
          if !target_uuid.is_empty() {
            target_uuid
          } else {
            target_uid.unwrap_or("")
          }
        )
      })?;
    if acc.auth_state == AuthState::LoggedOut {
      return Err(format!("参与接力的账号「{}」已掉线，请先重新登录", acc.alias));
    }
    let role = inp
      .role
      .as_deref()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(ToString::to_string)
      .unwrap_or_else(|| format!("成员{}", idx + 1));
    let system_hint = inp
      .system_hint
      .unwrap_or_default()
      .trim()
      .to_string();
    participants.push(RelayParticipant {
      account_uuid: acc.uuid.clone(),
      remote_user_id: acc.remote_user_id.clone(),
      alias: if acc.alias.trim().is_empty() {
        acc.uuid.chars().take(8).collect()
      } else {
        acc.alias.clone()
      },
      provider_id: acc.provider_id.as_str().to_string(),
      role,
      system_hint,
    });
  }

  let clamped_rounds = max_rounds.clamp(1, 5);
  let turn_timeout = Duration::from_secs(per_turn_timeout_secs.clamp(20, 300));
  let run_id = format!("relay_{}", &Uuid::new_v4().simple().to_string()[..12]);
  let initial_status = RelayRunStatus {
    run_id: run_id.clone(),
    topic: clean_topic.clone(),
    max_rounds: clamped_rounds,
    current_round: 1,
    current_step: 0,
    running: true,
    stop_requested: false,
    participants: participants.clone(),
    turns: vec![],
    final_reply: None,
    error: None,
    started_at_secs: now_unix_secs(),
    finished_at_secs: None,
  };

  let relay_mgr = MuseRelayManager::global();
  relay_mgr.insert_run(initial_status.clone());

  let run_id_bg = run_id.clone();
  tokio::spawn(async move {
    let mut turns: Vec<RelayTurnRecord> = Vec::new();
    let mut carry_attachments = load_attachments_from_paths(&initial_attachment_paths);
    let mut run_error: Option<String> = None;

    'outer: for round in 1..=clamped_rounds {
      for (step_idx, p) in participants.iter().enumerate() {
        if relay_mgr.is_stop_requested(&run_id_bg) {
          break 'outer;
        }
        relay_mgr.update_run(&run_id_bg, |r| {
          r.current_round = round;
          r.current_step = step_idx + 1;
        });

        let prompt = build_relay_turn_prompt(
          &clean_topic,
          p,
          round,
          clamped_rounds,
          &participants,
          &turns,
        );
        let turn_started = Instant::now();

        let snap_before = mgr.get_snapshot().await;
        let prev_ids: HashSet<String> = snap_before
          .cue_direct_chats
          .iter()
          .find(|c| {
            c.provider_id
              .as_ref()
              .map(|pid| pid.as_str())
              .unwrap_or("cue")
              == p.provider_id
              && c.account_uuid == p.account_uuid
          })
          .map(|c| c.messages.iter().map(|m| m.id.clone()).collect())
          .unwrap_or_default();

        let send_attachments = carry_attachments.take();
        let retry_delays_secs = [0u64, 3, 8, 15];
        let mut send_res: Result<crate::ManagerSnapshot, String> =
          Err("未执行发送".to_string());
        for (attempt, delay) in retry_delays_secs.iter().enumerate() {
          if *delay > 0 {
            if relay_mgr.is_stop_requested(&run_id_bg) {
              break;
            }
            tokio::time::sleep(Duration::from_secs(*delay)).await;
          }
          let res = mgr
            .send_direct_message(
              &app,
              &p.provider_id,
              &p.account_uuid,
              &prompt,
              if attempt == 0 {
                send_attachments.clone()
              } else {
                send_attachments.clone()
              },
            )
            .await;
          match res {
            Ok(snap_after) => {
              send_res = Ok(snap_after);
              break;
            }
            Err(err) => {
              let lower = err.to_ascii_lowercase();
              let is_transient = lower.contains("429")
                || lower.contains("503")
                || lower.contains("too many requests")
                || lower.contains("noise")
                || lower.contains("timeout")
                || lower.contains("连接失败")
                || lower.contains("reset");
              send_res = Err(err);
              if !is_transient || attempt + 1 >= retry_delays_secs.len() {
                break;
              }
            }
          }
        }

        let assistant_msg_id = match send_res {
          Ok(snap_after) => snap_after
            .cue_direct_chats
            .iter()
            .find(|c| {
              c.provider_id
                .as_ref()
                .map(|pid| pid.as_str())
                .unwrap_or("cue")
                == p.provider_id
                && c.account_uuid == p.account_uuid
            })
            .and_then(|c| {
              c.messages
                .iter()
                .rev()
                .find(|m| m.role != "user" && !prev_ids.contains(&m.id))
                .or_else(|| c.messages.iter().rev().find(|m| m.role != "user"))
                .map(|m| m.id.clone())
            }),
          Err(e) => {
            let rec = RelayTurnRecord {
              round,
              step: step_idx + 1,
              account_uuid: p.account_uuid.clone(),
              alias: p.alias.clone(),
              role: p.role.clone(),
              prompt_sent: prompt,
              reply: String::new(),
              media_paths: vec![],
              status: "error".to_string(),
              error: Some(e.clone()),
              elapsed_ms: turn_started.elapsed().as_millis() as u64,
              finished_at_secs: now_unix_secs(),
            };
            turns.push(rec.clone());
            relay_mgr.update_run(&run_id_bg, |r| r.turns.push(rec));
            run_error = Some(format!("{} 发送失败: {e}", p.alias));
            break 'outer;
          }
        };

        let Some(msg_id) = assistant_msg_id else {
          run_error = Some(format!("{} 未找到回复消息记录", p.alias));
          break 'outer;
        };

        let deadline = tokio::time::Instant::now() + turn_timeout;
        let mut final_reply = String::new();
        let mut final_media: Vec<String> = Vec::new();
        let mut final_status = "timeout".to_string();
        let mut final_err: Option<String> = None;

        loop {
          if relay_mgr.is_stop_requested(&run_id_bg) {
            final_status = "stopped".to_string();
            break;
          }
          let cur_snap = mgr.get_snapshot().await;
          if let Some(m) = cur_snap
            .cue_direct_chats
            .iter()
            .find(|c| {
              c.provider_id
                .as_ref()
                .map(|pid| pid.as_str())
                .unwrap_or("cue")
                == p.provider_id
                && c.account_uuid == p.account_uuid
            })
            .and_then(|c| c.messages.iter().find(|m| m.id == msg_id))
          {
            final_reply = m.content.clone();
            final_status = reply_status_label(m.status).to_string();
            final_err = m.error.clone();
            if !is_reply_in_flight(m.status) {
              final_media = resolve_media_local_paths(&app, &m.media);
              break;
            }
          }
          if tokio::time::Instant::now() >= deadline {
            final_err = Some(format!("等待 {} 回复超时", p.alias));
            break;
          }
          tokio::time::sleep(Duration::from_millis(450)).await;
        }

        if !final_media.is_empty() {
          carry_attachments = load_attachments_from_paths(&final_media);
        }

        let rec = RelayTurnRecord {
          round,
          step: step_idx + 1,
          account_uuid: p.account_uuid.clone(),
          alias: p.alias.clone(),
          role: p.role.clone(),
          prompt_sent: prompt,
          reply: final_reply.clone(),
          media_paths: final_media,
          status: final_status.clone(),
          error: final_err.clone(),
          elapsed_ms: turn_started.elapsed().as_millis() as u64,
          finished_at_secs: now_unix_secs(),
        };
        turns.push(rec.clone());
        relay_mgr.update_run(&run_id_bg, |r| {
          r.turns.push(rec);
          if !final_reply.trim().is_empty() {
            r.final_reply = Some(final_reply);
          }
        });

        if final_status != "done" {
          if final_status != "stopped" {
            run_error = Some(
              final_err.unwrap_or_else(|| format!("{} 结束状态异常: {final_status}", p.alias)),
            );
          }
          break 'outer;
        }
      }
    }

    relay_mgr.update_run(&run_id_bg, |r| {
      r.running = false;
      r.finished_at_secs = Some(now_unix_secs());
      if let Some(e) = run_error {
        r.error = Some(e);
      }
    });
  });

  Ok(initial_status)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn build_relay_prompt_includes_roster_role_and_history() {
    let participants = vec![
      RelayParticipant {
        account_uuid: "u1".to_string(),
        remote_user_id: None,
        alias: "云路".to_string(),
        provider_id: "muse".to_string(),
        role: "策划".to_string(),
        system_hint: "给出可执行步骤".to_string(),
      },
      RelayParticipant {
        account_uuid: "u2".to_string(),
        remote_user_id: None,
        alias: "云镜".to_string(),
        provider_id: "muse".to_string(),
        role: "审核".to_string(),
        system_hint: "指出漏洞并优化".to_string(),
      },
    ];
    let first = build_relay_turn_prompt("设计登录风控方案", &participants[0], 1, 2, &participants, &[]);
    assert!(first.contains("第 1/2 轮"));
    assert!(first.contains("云路（角色：策划） → 2. 云镜（角色：审核）"));
    assert!(first.contains("第 1 位发言者"));

    let turns = vec![RelayTurnRecord {
      round: 1,
      step: 1,
      account_uuid: "u1".to_string(),
      alias: "云路".to_string(),
      role: "策划".to_string(),
      prompt_sent: first,
      reply: "方案初稿：隔离代理 + 多指纹".to_string(),
      media_paths: vec![],
      status: "done".to_string(),
      error: None,
      elapsed_ms: 1200,
      finished_at_secs: 100,
    }];
    let second = build_relay_turn_prompt("设计登录风控方案", &participants[1], 1, 2, &participants, &turns);
    assert!(second.contains("前序成员接力记录"));
    assert!(second.contains("方案初稿：隔离代理 + 多指纹"));
    assert!(second.contains("指出漏洞并优化"));
  }
}
