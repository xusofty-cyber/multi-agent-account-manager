use super::*;
use std::sync::{Mutex as StdMutex, OnceLock};

static DISPATCH_DEDUPE_CACHE: OnceLock<StdMutex<HashMap<String, u64>>> = OnceLock::new();

fn check_and_record_dispatch_dedupe(group_id: &str, items: &[BatchDispatchItemInput]) -> Result<(), String> {
  const DEDUPE_WINDOW_MS: u64 = 5_000;
  let now = now_ms();
  let mut sig = String::with_capacity(256);
  sig.push_str(group_id);
  for it in items {
    sig.push('|');
    sig.push_str(it.target_member.provider_id.as_str());
    sig.push(':');
    sig.push_str(&it.target_member.uuid);
    sig.push('=');
    sig.push_str(it.instruction.trim());
  }
  let cache = DISPATCH_DEDUPE_CACHE.get_or_init(|| StdMutex::new(HashMap::new()));
  let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
  map.retain(|_, ts| now.saturating_sub(*ts) < 60_000);
  if let Some(&prev_ts) = map.get(&sig) {
    if now.saturating_sub(prev_ts) < DEDUPE_WINDOW_MS {
      return Err("5 秒内已派发过完全相同的任务，已自动幂等防重拦截".to_string());
    }
  }
  map.insert(sig, now);
  Ok(())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchWorkerInfo {
  pub key: AccountKey,
  pub slot: String,
  pub alias: String,
  pub display_tag: String,
  pub role: Option<String>,
  pub quota_remaining_pct: Option<u8>,
  pub quota_depleted: bool,
  pub busy: bool,
  pub in_cooldown: bool,
  pub video_cooldown: bool,
  pub completed_count: usize,
  pub activity_state: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewDispatchItem {
  pub id: String,
  pub target_member: AccountKey,
  pub target_alias: String,
  pub instruction: String,
  pub depends_on: Vec<String>,
  pub collision_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommanderDispatchPreview {
  pub commander_key: Option<AccountKey>,
  pub commander_alias: String,
  pub source_msg_id: Option<String>,
  pub source_reply_preview: String,
  pub workers: Vec<DispatchWorkerInfo>,
  pub parsed_items: Vec<PreviewDispatchItem>,
  pub active_ledger: Vec<GroupTaskCard>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchDispatchItemInput {
  #[serde(default)]
  pub id: Option<String>,
  pub target_member: AccountKey,
  pub instruction: String,
  #[serde(default)]
  pub title: Option<String>,
  #[serde(default)]
  pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupPatrolReport {
  pub running_count: usize,
  pub waiting_approval_count: usize,
  pub done_count: usize,
  pub error_count: usize,
  pub active_card_count: usize,
  pub reconciled_count: usize,
  pub quota_warn_members: Vec<String>,
  pub summary_msg_id: Option<String>,
  pub snapshot: Option<ManagerSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalSkillEntry {
  pub name: String,
  pub description: String,
  pub path: String,
  pub content: String,
}

fn detect_topic_collision(candidate: &str, active_cards: &[GroupTaskCard]) -> Option<String> {
  let clean_cand: String = candidate
    .chars()
    .filter(|c| !c.is_whitespace() && !c.is_ascii_punctuation())
    .collect::<String>()
    .to_lowercase();
  if clean_cand.chars().count() < 4 {
    return None;
  }
  for card in active_cards {
    if !matches!(card.status, GroupTaskCardStatus::Todo | GroupTaskCardStatus::InProgress) {
      continue;
    }
    let clean_title: String = card
      .title
      .chars()
      .filter(|c| !c.is_whitespace() && !c.is_ascii_punctuation())
      .collect::<String>()
      .to_lowercase();
    if clean_title.chars().count() < 4 {
      continue;
    }
    let title_prefix: String = clean_title.chars().take(12).collect();
    let cand_prefix: String = clean_cand.chars().take(12).collect();
    if clean_cand.contains(&title_prefix) || clean_title.contains(&cand_prefix) {
      return Some(format!(
        "疑似与进行中任务撞车：「{}」（负责：{}）",
        card.title.trim(),
        if card.current_owner_name.trim().is_empty() {
          "未指派"
        } else {
          card.current_owner_name.trim()
        }
      ));
    }
  }
  None
}

fn parse_skill_frontmatter(raw: &str, fallback_name: &str) -> (String, String) {
  let mut name = fallback_name.to_string();
  let mut desc = String::new();
  let trimmed = raw.trim_start();
  if let Some(after_open) = trimmed.strip_prefix("---") {
    if let Some(end_idx) = after_open.find("\n---") {
      let header = &after_open[..end_idx];
      for line in header.lines() {
        let l = line.trim();
        if let Some(v) = l.strip_prefix("name:") {
          let clean = v.trim().trim_matches(['"', '\'']).trim();
          if !clean.is_empty() {
            name = clean.to_string();
          }
        } else if let Some(v) = l.strip_prefix("description:") {
          let clean = v.trim().trim_matches(['"', '\'']).trim();
          if !clean.is_empty() {
            desc = clean.to_string();
          }
        }
      }
    }
  }
  (name, desc)
}

impl SessionManager {
  pub async fn preview_commander_dispatch_from_last_reply(
    &self,
    group_id: String,
  ) -> Result<CommanderDispatchPreview, String> {
    let locked = self.inner.lock().await;
    let g_idx = locked
      .store
      .group_chats
      .iter()
      .position(|g| g.id == group_id)
      .ok_or_else(|| "未找到对应的群聊".to_string())?;
    let group = &locked.store.group_chats[g_idx];
    let commander_key = group
      .commander
      .clone()
      .or_else(|| group.members.first().cloned());
    let commander_alias = commander_key
      .as_ref()
      .and_then(|ck| Self::resolve_member_alias_locked(&locked, ck))
      .unwrap_or_else(|| "总管".to_string());

    let workers_raw = if let Some(ref ck) = commander_key {
      Self::commander_workers(&locked, g_idx, ck)
    } else {
      Vec::new()
    };

    let workers: Vec<DispatchWorkerInfo> = workers_raw
      .iter()
      .map(|w| DispatchWorkerInfo {
        key: w.key.clone(),
        slot: w.slot.clone(),
        alias: w.alias.clone(),
        display_tag: w.display_tag.clone(),
        role: w.role.clone(),
        quota_remaining_pct: w.status.quota_remaining_pct,
        quota_depleted: w.status.quota_depleted,
        busy: w.status.busy,
        in_cooldown: w.status.in_cooldown,
        video_cooldown: w.status.video_cooldown,
        completed_count: w.status.completed_count,
        activity_state: w.status.activity_state.clone(),
      })
      .collect();

    let active_ledger: Vec<GroupTaskCard> = group
      .task_cards
      .iter()
      .filter(|c| !matches!(c.status, GroupTaskCardStatus::Done))
      .rev()
      .take(24)
      .cloned()
      .collect();

    let source_msg = group.messages.iter().rev().find(|m| {
      m.role == "assistant"
        && m.status == GroupReplyStatus::Done
        && !m.content.trim().is_empty()
        && (commander_key.as_ref().is_some_and(|ck| m.sender.as_ref() == Some(ck))
          || m.task.as_ref().is_some_and(|t| {
            matches!(t.kind, GroupTaskKind::CommanderPlan | GroupTaskKind::CommanderSummary)
          }))
    });

    let mut parsed_items = Vec::new();
    let (source_msg_id, source_reply_preview) = if let Some(msg) = source_msg {
      if let Some(ref ck) = commander_key {
        if let crate::group_orchestrator::CommanderPlan::Dispatch { tasks, .. } =
          crate::group_orchestrator::parse_commander_plan(&msg.content, &workers_raw, ck)
        {
          for t in tasks {
            let warn = detect_topic_collision(&t.instruction, &group.task_cards);
            parsed_items.push(PreviewDispatchItem {
              id: t.id,
              target_member: t.target_member,
              target_alias: t.target_alias,
              instruction: t.instruction,
              depends_on: t.depends_on,
              collision_warning: warn,
            });
          }
        }
      }
      (
        Some(msg.id.clone()),
        msg.content.trim().chars().take(400).collect(),
      )
    } else {
      (None, String::new())
    };

    Ok(CommanderDispatchPreview {
      commander_key,
      commander_alias,
      source_msg_id,
      source_reply_preview,
      workers,
      parsed_items,
      active_ledger,
    })
  }

  pub async fn batch_dispatch_group_tasks(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: String,
    items: Vec<BatchDispatchItemInput>,
    attach_anti_collision: bool,
    register_task_cards: bool,
  ) -> Result<ManagerSnapshot, String> {
    if items.is_empty() {
      return Err("派单列表不能为空".to_string());
    }
    if items.len() > 12 {
      return Err("单次批量拆单最多支持 12 条任务".to_string());
    }

    let (snap, user_msg_id, commander_alias, summary_prompt, resolved_dispatches, card_id_map) = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先处理冲突后再派单".to_string());
      }
      let g_idx = locked
        .store
        .group_chats
        .iter()
        .position(|g| g.id == group_id)
        .ok_or_else(|| "未找到对应的群聊".to_string())?;
      let eligible = Self::collect_group_eligible_members_locked(&locked, g_idx);
      let ts = now_ms();
      let commander_alias = locked.store.group_chats[g_idx]
        .commander
        .as_ref()
        .and_then(|ck| Self::resolve_member_alias_locked(&locked, ck))
        .unwrap_or_else(|| "总管".to_string());

      let mut dispatches: Vec<crate::group_orchestrator::CommanderDispatch> = Vec::new();
      let mut target_keys: Vec<AccountKey> = Vec::new();
      let mut summary_lines: Vec<String> = Vec::new();
      let mut title_map: HashMap<String, String> = HashMap::new();
      let mut used_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

      for (idx, item) in items.iter().enumerate() {
        let inst = item.instruction.trim().to_string();
        if inst.is_empty() {
          continue;
        }
        let norm_key = Self::normalize_group_member_key(&item.target_member)
          .ok_or_else(|| "目标成员标识格式非法".to_string())?;
        let Some((_, alias)) = eligible.iter().find(|(ek, _)| ek == &norm_key) else {
          return Err("所选派单成员当前未登录或不可用，请检查成员状态".to_string());
        };
        let mut tid = item
          .id
          .as_deref()
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string)
          .unwrap_or_else(|| format!("t{}", idx + 1));
        let mut next_seq = idx + 1;
        while !used_ids.insert(tid.clone()) {
          next_seq += 1;
          tid = format!("t{next_seq}");
        }
        let display_tag =
          Self::format_disambiguated_member_mention_token(&norm_key, alias, &eligible);
        if !target_keys.contains(&norm_key) {
          target_keys.push(norm_key.clone());
        }
        let card_title = item
          .title
          .as_deref()
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string)
          .unwrap_or_else(|| inst.chars().take(48).collect());
        title_map.insert(tid.clone(), card_title);
        summary_lines.push(format!("- @{alias}: {}", inst.chars().take(80).collect::<String>()));
        dispatches.push(crate::group_orchestrator::CommanderDispatch {
          id: tid,
          target_member: norm_key,
          target_slot: crate::group_orchestrator::slot_label(idx),
          target_alias: alias.clone(),
          target_display_tag: display_tag,
          instruction: inst,
          depends_on: item.depends_on.clone(),
        });
      }

      if dispatches.is_empty() {
        return Err("没有有效的派单内容".to_string());
      }
      // Record dedupe signature ONLY after validation succeeds so invalid attempts don't block retries.
      check_and_record_dispatch_dedupe(&group_id, &items)?;

      let user_msg_id = Uuid::new_v4().hyphenated().to_string();
      let summary_prompt = format!(
        "[总管派单台 · 共 {} 项]\n{}",
        dispatches.len(),
        summary_lines.join("\n")
      );
      locked.store.group_chats[g_idx].messages.push(GroupChatMessage {
        id: user_msg_id.clone(),
        role: "user".to_string(),
        sender: None,
        sender_name: "派单台".to_string(),
        content: summary_prompt.clone(),
        created_at_ms: ts,
        status: GroupReplyStatus::Done,
        targets: target_keys,
        error: None,
        stage_label: Some("批量拆单".to_string()),
        hop_depth: 0,
        auto_routed_channel: None,
        media: Vec::new(),
        pending_approval: None,
        remote_id: None,
        note_actions: Vec::new(),
        reply_to_id: None,
        task: None,
      });

      let mut card_id_map: HashMap<String, String> = HashMap::new();
      if register_task_cards {
        for d in &dispatches {
          if locked.store.group_chats[g_idx].task_cards.len() >= 100 {
            locked.store.group_chats[g_idx].task_cards.remove(0);
          }
          let cid = Uuid::new_v4().hyphenated().to_string();
          let title = title_map
            .get(&d.id)
            .cloned()
            .unwrap_or_else(|| d.instruction.chars().take(48).collect());
          locked.store.group_chats[g_idx].task_cards.push(GroupTaskCard {
            id: cid.clone(),
            title,
            status: GroupTaskCardStatus::InProgress,
            root_user_msg_id: Some(user_msg_id.clone()),
            current_owner: Some(d.target_member.clone()),
            current_owner_name: d.target_alias.clone(),
            step_label: "总管拆单执行中".to_string(),
            hop_count: 1,
            template_id: None,
            template_step_index: None,
            deliverables: Vec::new(),
            last_error: None,
            created_at_ms: ts,
            updated_at_ms: ts,
            last_nudged_at_ms: None,
            escalated_at_ms: None,
          });
          card_id_map.insert(d.id.clone(), cid);
        }
      }

      locked.persist_metadata()?;
      self.mark_store_dirty();
      (
        Self::snapshot_from_locked(&locked),
        user_msg_id,
        commander_alias,
        summary_prompt,
        dispatches,
        card_id_map,
      )
    };

    self.emit_snapshot(app, &snap);
    #[cfg(desktop)]
    crate::desktop_tools::reset_chat_desktop_sessions_with_prefix(&format!("group:{group_id}"));

    let mgr = Arc::clone(self);
    let app_h = app.clone();
    let gid = group_id.clone();
    let stop_ver = self.group_stop_version(&gid);

    tauri::async_runtime::spawn(async move {
      let layers = crate::group_orchestrator::partition_dispatch_layers(&resolved_dispatches);
      let total_layers = layers.len();
      let mut upstream_outputs: HashMap<String, (String, String)> = HashMap::new();
      let batch_summaries: Vec<(String, String)> = resolved_dispatches
        .iter()
        .map(|d| (d.id.clone(), format!("{}：{}", d.target_alias, d.instruction.chars().take(60).collect::<String>())))
        .collect();

      let mut remaining_card_ids: std::collections::HashSet<String> =
        card_id_map.values().cloned().collect();
      let mut aborted_reason: Option<&'static str> = None;

      for (layer_idx, layer_tasks) in layers.into_iter().enumerate() {
        if mgr.group_stop_version(&gid) != stop_ver {
          aborted_reason = Some("派单已手动停止，后续分层未执行");
          break;
        }
        let layer_jobs = {
          let mut locked = mgr.inner.lock().await;
          let Some(g_idx) = locked.store.group_chats.iter().position(|g| g.id == gid) else {
            return;
          };
          let prev_msg_len = locked.store.group_chats[g_idx].messages.len();
          let ledger_topics = if attach_anti_collision {
            Self::active_group_ledger_topics_locked(&locked.store.group_chats[g_idx])
          } else {
            Vec::new()
          };
          let ts = now_ms();
          let stage_label = if total_layers > 1 {
            format!("拆单派发 · L{}", layer_idx + 1)
          } else {
            "拆单派发".to_string()
          };
          let mut created = Vec::with_capacity(layer_tasks.len());
          for (offset, task) in layer_tasks.into_iter().enumerate() {
            let msg_id = Uuid::new_v4().hyphenated().to_string();
            let rendered = crate::group_orchestrator::render_task_instruction_with_upstream(
              &task,
              &upstream_outputs,
            );
            let peer_topics: Vec<String> = if attach_anti_collision {
              let mut list: Vec<String> = batch_summaries
                .iter()
                .filter(|(tid, _)| tid != &task.id)
                .map(|(_, s)| s.clone())
                .collect();
              for lt in &ledger_topics {
                if !list.contains(lt) {
                  list.push(lt.clone());
                }
              }
              list
            } else {
              Vec::new()
            };
            let inst = crate::group_orchestrator::build_worker_task_instruction_with_ledger(
              &commander_alias,
              &summary_prompt,
              &rendered,
              &peer_topics,
              task.target_member.provider_id.is_hark(),
            );
            let mut reply_task =
              GroupReplyTask::new(&user_msg_id, &summary_prompt, GroupTaskKind::CommanderWorker);
            reply_task.instruction = Some(inst.clone());
            reply_task.worker_label = Some((task.target_slot.clone(), task.target_display_tag.clone()));
            reply_task.task_card_id = card_id_map.get(&task.id).cloned();

            locked.store.group_chats[g_idx].messages.push(GroupChatMessage {
              id: msg_id.clone(),
              role: "assistant".to_string(),
              sender: Some(task.target_member.clone()),
              sender_name: task.target_alias.clone(),
              content: String::new(),
              created_at_ms: ts + (offset as u64) + 1,
              status: GroupReplyStatus::Queued,
              targets: Vec::new(),
              error: None,
              stage_label: Some(stage_label.clone()),
              hop_depth: 1,
              auto_routed_channel: None,
              media: Vec::new(),
              pending_approval: None,
              remote_id: None,
              note_actions: Vec::new(),
              reply_to_id: None,
              task: Some(Box::new(reply_task)),
            });
            created.push((
              task.id.clone(),
              task.target_alias.clone(),
              task.target_member,
              msg_id,
              inst,
              card_id_map.get(&task.id).cloned(),
            ));
          }
          if locked.persist_metadata().is_err() {
            locked.store.group_chats[g_idx].messages.truncate(prev_msg_len);
            aborted_reason = Some("派单消息落盘失败，未继续执行后续分层");
            None
          } else {
            mgr.mark_store_dirty();
            Some((Self::snapshot_from_locked(&locked), created))
          }
        };

        let Some((layer_snap, jobs)) = layer_jobs else {
          break;
        };
        mgr.emit_snapshot(&app_h, &layer_snap);
        let futs = jobs.into_iter().enumerate().map(|(idx, (tid, alias, member, msg_id, inst, card_id))| {
          let mgr_ref = &mgr;
          let app_ref = &app_h;
          let gid_ref = &gid;
          let uid_ref = &user_msg_id;
          let prompt_ref = &summary_prompt;
          async move {
            if idx > 0 {
              tokio::time::sleep(std::time::Duration::from_millis((idx as u64) * 150)).await;
            }
            let res = Box::pin(mgr_ref.run_group_member_turn_with_failover(
              app_ref,
              gid_ref,
              &member,
              &msg_id,
              uid_ref,
              prompt_ref,
              Some(&inst),
              None,
              None,
              1,
              None,
            ))
            .await;
            (tid, alias, card_id, res)
          }
        });
        let results = futures_util::future::join_all(futs).await;

        let mut cards_updated = false;
        {
          let mut locked = mgr.inner.lock().await;
          if let Some(g) = locked.store.group_chats.iter_mut().find(|g| g.id == gid) {
            let ts = now_ms();
            for (tid, alias, card_id, res) in results {
              if let Some(ref cid) = card_id {
                remaining_card_ids.remove(cid);
              }
              if let Some((_, reply_text)) = res {
                upstream_outputs.insert(tid, (alias, reply_text));
                if let Some(cid) = card_id {
                  if let Some(card) = g.task_cards.iter_mut().find(|c| c.id == cid) {
                    card.status = GroupTaskCardStatus::Done;
                    card.step_label = "已完成".to_string();
                    card.last_error = None;
                    card.updated_at_ms = ts;
                    cards_updated = true;
                  }
                }
              } else if let Some(cid) = card_id {
                if let Some(card) = g.task_cards.iter_mut().find(|c| c.id == cid) {
                  card.status = GroupTaskCardStatus::Blocked;
                  card.step_label = "执行失败或待处理".to_string();
                  card.last_error = Some("成员执行未完成，可在派单台重试或换号重派".to_string());
                  card.updated_at_ms = ts;
                  cards_updated = true;
                }
              }
            }
            if cards_updated && locked.persist_metadata().is_ok() {
              mgr.mark_store_dirty();
              let updated_snap = Self::snapshot_from_locked(&locked);
              drop(locked);
              mgr.emit_snapshot(&app_h, &updated_snap);
            }
          }
        }
      }

      if let Some(reason) = aborted_reason {
        if !remaining_card_ids.is_empty() {
          let mut locked = mgr.inner.lock().await;
          if let Some(g) = locked.store.group_chats.iter_mut().find(|g| g.id == gid) {
            let ts = now_ms();
            let mut touched = false;
            for card in g.task_cards.iter_mut() {
              if remaining_card_ids.contains(&card.id)
                && card.status == GroupTaskCardStatus::InProgress
              {
                card.status = GroupTaskCardStatus::Blocked;
                card.step_label = "未执行".to_string();
                card.last_error = Some(reason.to_string());
                card.updated_at_ms = ts;
                touched = true;
              }
            }
            if touched && locked.persist_metadata().is_ok() {
              mgr.mark_store_dirty();
              let updated_snap = Self::snapshot_from_locked(&locked);
              drop(locked);
              mgr.emit_snapshot(&app_h, &updated_snap);
            }
          }
        }
      }
    });

    Ok(snap)
  }

  pub async fn reassign_group_task_message(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: String,
    msg_id: String,
    new_member: AccountKey,
    new_instruction: Option<String>,
  ) -> Result<ManagerSnapshot, String> {
    let norm_member = Self::normalize_group_member_key(&new_member)
      .ok_or_else(|| "目标成员标识格式非法".to_string())?;
    let (snap, task, hop_depth) = {
      let mut locked = self.inner.lock().await;
      let g_idx = locked
        .store
        .group_chats
        .iter()
        .position(|g| g.id == group_id)
        .ok_or_else(|| "未找到对应的群聊".to_string())?;
      let eligible = Self::collect_group_eligible_members_locked(&locked, g_idx);
      let Some((_, new_alias)) = eligible.iter().find(|(ek, _)| ek == &norm_member) else {
        return Err("目标成员当前未登录或不可用，无法换号重派".to_string());
      };
      let new_display_tag =
        Self::format_disambiguated_member_mention_token(&norm_member, new_alias, &eligible);
      let msg_idx = locked.store.group_chats[g_idx]
        .messages
        .iter()
        .position(|m| m.id == msg_id && m.role == "assistant")
        .ok_or_else(|| "未找到目标任务消息".to_string())?;

      let msg = &mut locked.store.group_chats[g_idx].messages[msg_idx];
      if matches!(
        msg.status,
        GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
      ) {
        return Err("该任务正在执行中，请先停止后再换号重派".to_string());
      }
      let mut next_task = msg
        .task
        .as_deref()
        .cloned()
        .unwrap_or_else(|| GroupReplyTask::new(&msg_id, "", GroupTaskKind::CommanderWorker));
      if let Some(inst) = new_instruction.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        next_task.instruction = Some(inst.to_string());
      }
      next_task.submission_unconfirmed = false;
      next_task.dot_receipt = None;
      next_task.submitted_prompt = None;
      if let Some((slot, _)) = next_task.worker_label.clone() {
        next_task.worker_label = Some((slot, new_display_tag));
      }

      msg.sender = Some(norm_member.clone());
      msg.sender_name = new_alias.clone();
      msg.content.clear();
      msg.error = None;
      msg.pending_approval = None;
      msg.status = GroupReplyStatus::Queued;
      msg.stage_label = Some("换号重派".to_string());
      let hop_depth = msg.hop_depth;
      msg.task = Some(Box::new(next_task.clone()));

      if let Some(ref cid) = next_task.task_card_id {
        if let Some(card) = locked.store.group_chats[g_idx]
          .task_cards
          .iter_mut()
          .find(|c| &c.id == cid)
        {
          card.current_owner = Some(norm_member.clone());
          card.current_owner_name = new_alias.clone();
          card.status = GroupTaskCardStatus::InProgress;
          card.last_error = None;
          card.updated_at_ms = now_ms();
        }
      }

      locked.persist()?;
      self.mark_store_dirty();
      (Self::snapshot_from_locked(&locked), next_task, hop_depth)
    };

    self.emit_snapshot(app, &snap);

    let mgr = Arc::clone(self);
    let app_h = app.clone();
    let card_id_opt = task.task_card_id.clone();
    tauri::async_runtime::spawn(async move {
      let res = mgr
        .run_group_member_turn_with_failover(
          &app_h,
          &group_id,
          &norm_member,
          &msg_id,
          &task.user_msg_id,
          &task.prompt,
          task.instruction.as_deref(),
          task.fallback_instruction.as_deref(),
          task.attachment.as_ref(),
          hop_depth,
          None,
        )
        .await;
      if let Some(cid) = card_id_opt {
        let mut locked = mgr.inner.lock().await;
        if let Some(g) = locked.store.group_chats.iter_mut().find(|g| g.id == group_id) {
          if let Some(card) = g.task_cards.iter_mut().find(|c| c.id == cid) {
            if res.is_some() {
              card.status = GroupTaskCardStatus::Done;
              card.step_label = "已完成".to_string();
              card.last_error = None;
            } else {
              card.status = GroupTaskCardStatus::Blocked;
              card.step_label = "换号重派失败".to_string();
              card.last_error = Some("换号重派未完成，可在派单台重试".to_string());
            }
            card.updated_at_ms = now_ms();
            if locked.persist_metadata().is_ok() {
              mgr.mark_store_dirty();
              let updated_snap = Self::snapshot_from_locked(&locked);
              drop(locked);
              mgr.emit_snapshot(&app_h, &updated_snap);
            }
          }
        }
      }
    });

    Ok(snap)
  }

  pub async fn patrol_and_nudge_group_tasks(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: String,
    summarize_to_commander: bool,
  ) -> Result<GroupPatrolReport, String> {
    let (
      running_count,
      waiting_approval_count,
      done_count,
      error_count,
      active_card_count,
      reconciled_count,
      quota_warn_members,
      summary_spawn,
      reconciled_snap,
    ) = {
      let mut locked = self.inner.lock().await;
      let g_idx = locked
        .store
        .group_chats
        .iter()
        .position(|g| g.id == group_id)
        .ok_or_else(|| "未找到对应的群聊".to_string())?;
      let now = now_ms();

      // Reconcile zombie InProgress task cards whose underlying messages already finished/failed or timed out (>30m).
      let mut reconciled_count = 0usize;
      {
        const STALE_CARD_MS: u64 = 30 * 60 * 1000;
        let messages_snapshot = locked.store.group_chats[g_idx].messages.clone();
        for card in &mut locked.store.group_chats[g_idx].task_cards {
          if card.status != GroupTaskCardStatus::InProgress {
            continue;
          }
          let related: Vec<&GroupChatMessage> = messages_snapshot
            .iter()
            .filter(|m| {
              m.role == "assistant"
                && (m.task.as_ref().and_then(|t| t.task_card_id.as_deref()) == Some(card.id.as_str())
                  || (card.root_user_msg_id.is_some()
                    && m.task.as_ref().map(|t| t.user_msg_id.as_str()) == card.root_user_msg_id.as_deref()
                    && m.sender == card.current_owner))
            })
            .collect();
          let still_active = related.iter().any(|m| {
            matches!(
              m.status,
              GroupReplyStatus::Queued
                | GroupReplyStatus::Sending
                | GroupReplyStatus::Streaming
                | GroupReplyStatus::WaitingApproval
            )
          });
          if still_active {
            continue;
          }
          if related.iter().any(|m| m.status == GroupReplyStatus::Done) {
            card.status = GroupTaskCardStatus::Done;
            card.step_label = "巡检对账·已完成".to_string();
            card.last_error = None;
            card.updated_at_ms = now;
            reconciled_count += 1;
          } else if let Some(err_msg) = related
            .iter()
            .find(|m| matches!(m.status, GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth))
          {
            card.status = GroupTaskCardStatus::Blocked;
            card.step_label = "巡检对账·执行失败".to_string();
            card.last_error = err_msg
              .error
              .clone()
              .or_else(|| Some("关联任务执行失败".to_string()));
            card.updated_at_ms = now;
            reconciled_count += 1;
          } else if now.saturating_sub(card.updated_at_ms) > STALE_CARD_MS {
            card.status = GroupTaskCardStatus::Blocked;
            card.step_label = "巡检对账·超时未回写".to_string();
            card.last_error = Some("超过 30 分钟无活跃执行记录，已自动结束卡死状态".to_string());
            card.updated_at_ms = now;
            reconciled_count += 1;
          }
        }
      }
      let reconciled_snap = if reconciled_count > 0 && !summarize_to_commander {
        if locked.persist_metadata().is_ok() {
          self.mark_store_dirty();
          Some(Self::snapshot_from_locked(&locked))
        } else {
          None
        }
      } else {
        None
      };

      let mut quota_warn_members = Vec::new();
      for member in &locked.store.group_chats[g_idx].members {
        if member.provider_id.is_external() {
          continue;
        }
        if let Some(acc) = Self::find_group_member_account_locked(&locked, member) {
          let q = evaluate_account_quota(acc);
          let vcool = acc.video_quota_cooldown_until_ms.is_some_and(|u| u > now);
          if q.depleted || q.effective_used_pct >= 85 || vcool {
            let alias = Self::resolve_member_alias_locked(&locked, member)
              .unwrap_or_else(|| acc.alias.clone());
            let tag = if q.depleted {
              format!("{alias}(额度耗尽)")
            } else if vcool {
              format!("{alias}(视频冷却)")
            } else {
              format!("{alias}(已用{}%)", q.effective_used_pct)
            };
            quota_warn_members.push(tag);
          }
        }
      }

      let group = &locked.store.group_chats[g_idx];
      let latest_user_id = group
        .messages
        .iter()
        .rev()
        .find(|m| m.role == "user")
        .map(|m| m.id.clone());

      let mut running_count = 0usize;
      let mut waiting_approval_count = 0usize;
      let mut done_count = 0usize;
      let mut error_count = 0usize;
      let mut worker_results: Vec<(String, String, Result<String, String>)> = Vec::new();
      let mut base_prompt = String::new();

      if let Some(ref uid) = latest_user_id {
        if let Some(um) = group.messages.iter().find(|m| &m.id == uid) {
          base_prompt = um.content.clone();
        }
        for m in &group.messages {
          if m.role != "assistant" {
            continue;
          }
          let belongs = m
            .task
            .as_ref()
            .is_some_and(|t| &t.user_msg_id == uid);
          if !belongs {
            continue;
          }
          match m.status {
            GroupReplyStatus::Queued
            | GroupReplyStatus::Sending
            | GroupReplyStatus::Streaming
            | GroupReplyStatus::Reconciling => {
              running_count += 1;
            }
            GroupReplyStatus::WaitingApproval => {
              waiting_approval_count += 1;
            }
            GroupReplyStatus::Done => {
              done_count += 1;
              if m.task.as_ref().is_some_and(|t| t.kind == GroupTaskKind::CommanderWorker) {
                let slot = crate::group_orchestrator::slot_label(worker_results.len());
                worker_results.push((slot, m.sender_name.clone(), Ok(m.content.clone())));
              }
            }
            GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth => {
              error_count += 1;
              if m.task.as_ref().is_some_and(|t| t.kind == GroupTaskKind::CommanderWorker) {
                let slot = crate::group_orchestrator::slot_label(worker_results.len());
                let err = m.error.clone().unwrap_or_else(|| "执行失败".to_string());
                worker_results.push((slot, m.sender_name.clone(), Err(err)));
              }
            }
          }
        }
      }

      let active_card_count = group
        .task_cards
        .iter()
        .filter(|c| matches!(c.status, GroupTaskCardStatus::Todo | GroupTaskCardStatus::InProgress))
        .count();

      let summary_spawn = if summarize_to_commander {
        let Some(cmd_key) = group.commander.clone().or_else(|| group.members.first().cloned()) else {
          if let Some(ref rsnap) = reconciled_snap {
            self.mark_store_dirty();
            let rsnap_clone = rsnap.clone();
            drop(locked);
            self.emit_snapshot(app, &rsnap_clone);
          }
          return Err("该群聊尚未设置总管成员".to_string());
        };
        if worker_results.is_empty() {
          if let Some(ref rsnap) = reconciled_snap {
            self.mark_store_dirty();
            let rsnap_clone = rsnap.clone();
            drop(locked);
            self.emit_snapshot(app, &rsnap_clone);
          }
          return Err("最近一轮暂无可汇总的副号执行结果".to_string());
        }
        let cmd_alias = Self::resolve_member_alias_locked(&locked, &cmd_key)
          .unwrap_or_else(|| "总管".to_string());
        let synth_inst = crate::group_orchestrator::build_commander_synthesis_instruction(
          1,
          1,
          &base_prompt,
          &worker_results,
          cmd_key.provider_id.is_hark(),
        );
        let sid = Uuid::new_v4().hyphenated().to_string();
        let uid = latest_user_id.unwrap_or_else(|| sid.clone());
        let mut task = GroupReplyTask::new(&uid, &base_prompt, GroupTaskKind::CommanderSummary);
        task.instruction = Some(synth_inst.clone());
        task.commander_round_limit = Some(1);
        locked.store.group_chats[g_idx].messages.push(GroupChatMessage {
          id: sid.clone(),
          role: "assistant".to_string(),
          sender: Some(cmd_key.clone()),
          sender_name: cmd_alias,
          content: String::new(),
          created_at_ms: now_ms(),
          status: GroupReplyStatus::Queued,
          targets: Vec::new(),
          error: None,
          stage_label: Some("巡检汇总".to_string()),
          hop_depth: 1,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          remote_id: None,
          note_actions: Vec::new(),
          reply_to_id: None,
          task: Some(Box::new(task)),
        });
        locked.persist_metadata()?;
        self.mark_store_dirty();
        let snap = Self::snapshot_from_locked(&locked);
        Some((sid, uid, base_prompt, cmd_key, synth_inst, snap))
      } else {
        if reconciled_snap.is_some() {
          self.mark_store_dirty();
        }
        None
      };

      (
        running_count,
        waiting_approval_count,
        done_count,
        error_count,
        active_card_count,
        reconciled_count,
        quota_warn_members,
        summary_spawn,
        reconciled_snap,
      )
    };

    if let Some(ref rsnap) = reconciled_snap {
      self.emit_snapshot(app, rsnap);
    }

    let (summary_msg_id, snapshot) = if let Some((sid, uid, prompt, cmd_key, synth_inst, snap)) =
      summary_spawn
    {
      self.emit_snapshot(app, &snap);
      let mgr = Arc::clone(self);
      let app_h = app.clone();
      let gid = group_id.clone();
      let sid_clone = sid.clone();
      tauri::async_runtime::spawn(async move {
        let _ = mgr
          .run_group_member_turn_with_failover(
            &app_h,
            &gid,
            &cmd_key,
            &sid_clone,
            &uid,
            &prompt,
            Some(&synth_inst),
            None,
            None,
            1,
            None,
          )
          .await;
      });
      (Some(sid), Some(snap))
    } else {
      (None, reconciled_snap)
    };

    Ok(GroupPatrolReport {
      running_count,
      waiting_approval_count,
      done_count,
      error_count,
      active_card_count,
      reconciled_count,
      quota_warn_members,
      summary_msg_id,
      snapshot,
    })
  }

  pub fn scan_local_skills() -> Result<Vec<LocalSkillEntry>, String> {
    let home = std::env::var_os("USERPROFILE")
      .or_else(|| std::env::var_os("HOME"))
      .map(PathBuf::from)
      .ok_or_else(|| "无法定位用户主目录".to_string())?;
    let roots = [
      home.join(".gemini").join("config").join("skills"),
      home.join(".agents").join("skills"),
      home.join(".gemini").join("antigravity").join("builtin").join("skills"),
    ];
    let mut entries = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();

    for root in &roots {
      let Ok(read_dir) = std::fs::read_dir(root) else {
        continue;
      };
      for item in read_dir.flatten() {
        let path = item.path();
        let skill_md = if path.is_dir() {
          path.join("SKILL.md")
        } else {
          continue;
        };
        if !skill_md.is_file() {
          continue;
        }
        let path_str = skill_md.to_string_lossy().to_string();
        if !seen_paths.insert(path_str.clone()) {
          continue;
        }
        let Ok(raw) = std::fs::read_to_string(&skill_md) else {
          continue;
        };
        let fallback_name = path
          .file_name()
          .and_then(|s| s.to_str())
          .unwrap_or("skill");
        let (name, description) = parse_skill_frontmatter(&raw, fallback_name);
        let content: String = raw.chars().take(12_000).collect();
        entries.push(LocalSkillEntry {
          name,
          description,
          path: path_str,
          content,
        });
        if entries.len() >= 80 {
          break;
        }
      }
      if entries.len() >= 80 {
        break;
      }
    }
    entries.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(entries)
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn batch_deploy_skill_to_members(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: String,
    members: Vec<AccountKey>,
    skill_name: String,
    skill_description: String,
    skill_content: String,
    notify_members: bool,
  ) -> Result<ManagerSnapshot, String> {
    let clean_name = skill_name.trim().to_string();
    let clean_content = skill_content.trim().to_string();
    if clean_name.is_empty() || clean_content.is_empty() {
      return Err("技能名称和内容不能为空".to_string());
    }

    let (snap, notify_jobs, user_msg_id, deploy_prompt) = {
      let mut locked = self.inner.lock().await;
      let g_idx = locked
        .store
        .group_chats
        .iter()
        .position(|g| g.id == group_id)
        .ok_or_else(|| "未找到对应的群聊".to_string())?;
      let group = &mut locked.store.group_chats[g_idx];
      if let Some(existing) = group
        .shared_skills
        .iter_mut()
        .find(|s| s.name.eq_ignore_ascii_case(&clean_name))
      {
        existing.description = skill_description.trim().to_string();
        existing.content = clean_content.clone();
        existing.enabled = true;
      } else {
        group.shared_skills.push(GroupSharedSkill {
          id: Uuid::new_v4().hyphenated().to_string(),
          name: clean_name.clone(),
          description: skill_description.trim().to_string(),
          content: clean_content.clone(),
          enabled: true,
        });
      }

      let mut jobs = Vec::new();
      let uid = Uuid::new_v4().hyphenated().to_string();
      let clipped_skill: String = clean_content.chars().take(4000).collect();
      let deploy_prompt = format!(
        "请加载并确认遵循以下团队共享技能《{clean_name}》，后续任务按此规范执行（确认即可，无需展开长文）：\n\n{clipped_skill}"
      );

      if notify_members && !members.is_empty() {
        let eligible = Self::collect_group_eligible_members_locked(&locked, g_idx);
        let ts = now_ms();
        let mut target_keys = Vec::new();
        for raw_m in members {
          let Some(nk) = Self::normalize_group_member_key(&raw_m) else {
            continue;
          };
          let Some((_, alias)) = eligible.iter().find(|(ek, _)| ek == &nk) else {
            continue;
          };
          if target_keys.contains(&nk) {
            continue;
          }
          target_keys.push(nk.clone());
          let mid = Uuid::new_v4().hyphenated().to_string();
          let mut rtask = GroupReplyTask::new(&uid, &deploy_prompt, GroupTaskKind::Reply);
          rtask.instruction = Some(deploy_prompt.clone());
          jobs.push((nk, alias.clone(), mid, rtask));
        }
        if !jobs.is_empty() {
          locked.store.group_chats[g_idx].messages.push(GroupChatMessage {
            id: uid.clone(),
            role: "user".to_string(),
            sender: None,
            sender_name: "技能中心".to_string(),
            content: format!("批量下发共享技能《{clean_name}》（{} 个成员）", jobs.len()),
            created_at_ms: ts,
            status: GroupReplyStatus::Done,
            targets: target_keys,
            error: None,
            stage_label: Some("技能下发".to_string()),
            hop_depth: 0,
            auto_routed_channel: None,
            media: Vec::new(),
            pending_approval: None,
            remote_id: None,
            note_actions: Vec::new(),
            reply_to_id: None,
            task: None,
          });
          for (offset, (nk, alias, mid, rtask)) in jobs.iter().enumerate() {
            locked.store.group_chats[g_idx].messages.push(GroupChatMessage {
              id: mid.clone(),
              role: "assistant".to_string(),
              sender: Some(nk.clone()),
              sender_name: alias.clone(),
              content: String::new(),
              created_at_ms: ts + (offset as u64) + 1,
              status: GroupReplyStatus::Queued,
              targets: Vec::new(),
              error: None,
              stage_label: Some(format!("加载技能·{clean_name}")),
              hop_depth: 0,
              auto_routed_channel: None,
              media: Vec::new(),
              pending_approval: None,
              remote_id: None,
              note_actions: Vec::new(),
              reply_to_id: None,
              task: Some(Box::new(rtask.clone())),
            });
          }
        }
      }

      locked.persist_metadata()?;
      self.mark_store_dirty();
      let snap = Self::snapshot_from_locked(&locked);
      (
        snap,
        jobs.into_iter().map(|(k, _, mid, _)| (k, mid)).collect::<Vec<_>>(),
        uid,
        deploy_prompt,
      )
    };

    self.emit_snapshot(app, &snap);

    for (idx, (member_key, msg_id)) in notify_jobs.into_iter().enumerate() {
      let mgr = Arc::clone(self);
      let app_h = app.clone();
      let gid = group_id.clone();
      let uid = user_msg_id.clone();
      let prompt = deploy_prompt.clone();
      tauri::async_runtime::spawn(async move {
        if idx > 0 {
          tokio::time::sleep(std::time::Duration::from_millis((idx as u64) * 150)).await;
        }
        let _ = mgr
          .run_group_member_turn_with_failover(
            &app_h,
            &gid,
            &member_key,
            &msg_id,
            &uid,
            &prompt,
            Some(&prompt),
            None,
            None,
            0,
            None,
          )
          .await;
      });
    }

    Ok(snap)
  }
}
