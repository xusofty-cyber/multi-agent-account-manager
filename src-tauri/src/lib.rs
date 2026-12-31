mod agent_backend;
#[cfg(desktop)]
mod browser_bridge;
mod cookie_vault;
mod desktop_tools;
mod doc_extract;
mod extensions;
mod group_orchestrator;
mod group_transport;
mod hot_update;
#[cfg(desktop)]
mod im_channel;
#[cfg(desktop)]
mod dispatch_tunnel;
mod mcp_bridge;
mod protocol_hermes;
mod protocol_orca;
mod workspace_guard;
#[cfg_attr(not(desktop), allow(dead_code))]
mod memory_pressure;
mod note_agent;
mod observability;
mod platform;
mod protocol_client;
mod protocol_cue;
mod protocol_dot;
mod protocol_gemini;
mod protocol_pickle;
mod protocol_telegram;
mod protocol_hark;
mod muse_auto_relogin;
mod muse_bus;
mod muse_node;
mod muse_relay;
mod short_video_studio;
mod protocol_muse;
mod protocol_xiaodou;
mod providers;
mod proxy_bridge;
mod self_hosted_sync;
mod session_manager;
mod singbox_sidecar;
mod site_adapters;
mod storage;
mod sync_bundle;
mod updater;
mod welfare;

use platform::ProxyTestResult;
use session_manager::{
  CachedMediaPayload, ImportSyncBundleResponse, ManagerSnapshot, ScanQrResult, SessionManager,
  APP_TITLE,
};
use site_adapters::SiteAdaptersSnapshot;
use storage::{
  AccountKey, BrowserBridgeStatus, ComputerUseSettings, ExternalAgentKind,
  GroupMemberRole, GroupSharedSkill, GroupWorkflowMode, ImChannelConfig, ImChannelRuntimeStatus,
  ImWechatQrPollResult, ImWechatQrStartResult, LocalMcpStatus, McpServerConfig, McpToolTestResult,
  SubscriptionNode,
};
use sync_bundle::{
  CloudSyncConfigQrResult, CloudSyncPushResult, CloudSyncRequestConfig, CloudSyncTestResult,
  ExportSyncBundleResponse, LanSyncShareInfo, WebDavPushResult, WebDavTestResult,
};
#[cfg(desktop)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Manager, State};
use updater::{InstallUpdateOutcome, InstallUpdateRequest, UpdateCheckResult};

#[cfg(desktop)]
static QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(desktop)]
static MANAGER_UI_MOUNTED: AtomicBool = AtomicBool::new(false);

#[cfg(desktop)]
struct TrayItems {
  toggle: tauri::menu::MenuItem<tauri::Wry>,
  quit: tauri::menu::MenuItem<tauri::Wry>,
}

#[tauri::command]
async fn get_manager_state(mgr: State<'_, Arc<SessionManager>>) -> Result<ManagerSnapshot, String> {
  if let Some(error) = mgr.storage_error().await {
    return Err(error);
  }
  Ok(mgr.get_snapshot().await)
}

#[tauri::command]
fn mark_manager_ui_painted(app: AppHandle) {
  #[cfg(desktop)]
  MANAGER_UI_MOUNTED.store(true, Ordering::SeqCst);
  if let Ok(dir) = app.path().app_data_dir() {
    hot_update::mark_hot_bundle_boot_ok(&dir);
  }
}

#[tauri::command]
async fn select_provider(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  mgr.select_provider(&app, &provider_id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn add_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  alias: String,
  proxy_url: Option<String>,
  timezone: Option<String>,
  raw_cookies: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
  proxy_relay_url: Option<String>,
  proxy_skip_system_proxy: Option<bool>,
  group_name: Option<String>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .add_account(
      &app,
      &provider_id,
      &alias,
      proxy_url.as_deref(),
      timezone.as_deref(),
      raw_cookies.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
      proxy_relay_url.as_deref(),
      proxy_skip_system_proxy,
      group_name.as_deref(),
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn batch_import_accounts(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  items: Vec<crate::session_manager::BatchImportAccountItem>,
  proxy_url: Option<String>,
  timezone: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
  proxy_relay_url: Option<String>,
  proxy_skip_system_proxy: Option<bool>,
) -> Result<crate::session_manager::BatchImportAccountsResult, String> {
  mgr
    .batch_import_accounts(
      &app,
      &provider_id,
      items,
      proxy_url.as_deref(),
      timezone.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
      proxy_relay_url.as_deref(),
      proxy_skip_system_proxy,
    )
    .await
}

#[tauri::command]
async fn trim_webview_caches(
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<crate::session_manager::TrimWebviewCachesResult, String> {
  mgr.trim_webview_caches().await
}

#[tauri::command]
async fn get_custom_profiles_dir(
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<crate::session_manager::CustomProfilesDirStatus, String> {
  Ok(mgr.get_custom_profiles_dir().await)
}

#[tauri::command]
async fn set_custom_profiles_dir(
  mgr: State<'_, Arc<SessionManager>>,
  custom_dir: Option<String>,
) -> Result<crate::session_manager::CustomProfilesDirStatus, String> {
  mgr.set_custom_profiles_dir(custom_dir.as_deref()).await
}

#[tauri::command]
async fn start_muse_pc_node(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  account_uuid: String,
) -> Result<crate::muse_node::MuseNodeStatus, String> {
  mgr.start_muse_pc_node(&app, &account_uuid).await
}

#[tauri::command]
async fn stop_muse_pc_node(
  mgr: State<'_, Arc<SessionManager>>,
  account_uuid: Option<String>,
) -> Result<crate::muse_node::MuseNodeStatus, String> {
  Ok(mgr.stop_muse_pc_node(account_uuid.as_deref()))
}

#[tauri::command]
async fn get_muse_pc_node_status(
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<crate::muse_node::MuseNodeStatus, String> {
  Ok(mgr.get_muse_pc_node_status())
}

#[tauri::command]
async fn list_muse_pc_nodes(
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<Vec<crate::muse_node::MuseNodeStatus>, String> {
  Ok(mgr.list_muse_pc_nodes())
}

#[tauri::command]
async fn preview_commander_dispatch_from_last_reply(
  mgr: State<'_, Arc<SessionManager>>,
  group_id: String,
) -> Result<crate::session_manager::CommanderDispatchPreview, String> {
  mgr.preview_commander_dispatch_from_last_reply(group_id).await
}

#[tauri::command]
async fn batch_dispatch_group_tasks(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  group_id: String,
  items: Vec<crate::session_manager::BatchDispatchItemInput>,
  attach_anti_collision: bool,
  register_task_cards: bool,
) -> Result<ManagerSnapshot, String> {
  mgr
    .batch_dispatch_group_tasks(&app, group_id, items, attach_anti_collision, register_task_cards)
    .await
}

#[tauri::command]
async fn reassign_group_task_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  group_id: String,
  msg_id: String,
  new_member: AccountKey,
  new_instruction: Option<String>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .reassign_group_task_message(&app, group_id, msg_id, new_member, new_instruction)
    .await
}

#[tauri::command]
async fn patrol_and_nudge_group_tasks(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  group_id: String,
  summarize_to_commander: bool,
) -> Result<crate::session_manager::GroupPatrolReport, String> {
  mgr
    .patrol_and_nudge_group_tasks(&app, group_id, summarize_to_commander)
    .await
}

#[tauri::command]
async fn scan_local_skills() -> Result<Vec<crate::session_manager::LocalSkillEntry>, String> {
  SessionManager::scan_local_skills()
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn batch_deploy_skill_to_members(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  group_id: String,
  members: Vec<AccountKey>,
  skill_name: String,
  skill_description: String,
  skill_content: String,
  notify_members: bool,
) -> Result<ManagerSnapshot, String> {
  mgr
    .batch_deploy_skill_to_members(
      &app,
      group_id,
      members,
      skill_name,
      skill_description,
      skill_content,
      notify_members,
    )
    .await
}

#[tauri::command]
async fn list_proxy_pool_regions(
  mgr: State<'_, Arc<SessionManager>>,
  pool_id: String,
) -> Result<Vec<crate::session_manager::ProxyRegionSummary>, String> {
  mgr.list_proxy_pool_regions(pool_id).await
}

#[tauri::command]
async fn assign_proxy_pool_by_regions(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  pool_id: String,
  provider_id: String,
  regions: Vec<String>,
  only_unassigned: bool,
  align_timezone: bool,
) -> Result<crate::session_manager::RegionAssignResult, String> {
  mgr
    .assign_proxy_pool_by_regions(
      &app,
      pool_id,
      provider_id,
      regions,
      only_unassigned,
      align_timezone,
    )
    .await
}

#[tauri::command]
async fn align_account_timezones_from_proxies(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: Option<String>,
) -> Result<crate::session_manager::TimezoneAlignResult, String> {
  mgr
    .align_account_timezones_from_proxies(&app, provider_id)
    .await
}

#[tauri::command]
async fn update_aihub_guard_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  shared_ip_warning_enabled: Option<bool>,
  shared_ip_warning_threshold: Option<u8>,
  fingerprint_guard_enabled: Option<bool>,
  webrtc_leak_guard_enabled: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .update_aihub_guard_settings(
      &app,
      shared_ip_warning_enabled,
      shared_ip_warning_threshold,
      fingerprint_guard_enabled,
      webrtc_leak_guard_enabled,
    )
    .await
}

#[tauri::command]
async fn open_detached_tool_window(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  view: String,
  group_id: Option<String>,
  title: Option<String>,
) -> Result<String, String> {
  mgr
    .open_detached_tool_window(&app, view, group_id, title)
    .await
}

#[tauri::command]
async fn list_desktop_ai_targets() -> Result<Vec<crate::session_manager::DesktopAiTarget>, String> {
  Ok(SessionManager::list_desktop_ai_targets())
}

#[tauri::command]
async fn send_text_to_desktop_ai(app_id: String, text: String) -> Result<String, String> {
  SessionManager::send_text_to_desktop_ai(app_id, text)
}

#[tauri::command]
async fn set_extra_desktop_webviews(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  specs: Vec<crate::session_manager::DesktopWebviewRectSpec>,
  hidden: bool,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可配置多宫格视图".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.set_extra_desktop_webviews(&app, specs, hidden).await
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, specs, hidden);
    Ok(())
  }
}

#[tauri::command]
async fn set_muse_auto_relogin_config(
  mgr: State<'_, Arc<SessionManager>>,
  config: crate::muse_auto_relogin::MuseAutoReloginConfig,
) -> Result<crate::muse_auto_relogin::MuseAutoReloginStatus, String> {
  Ok(mgr.set_muse_auto_relogin_config(config))
}

#[tauri::command]
async fn get_muse_auto_relogin_status(
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<crate::muse_auto_relogin::MuseAutoReloginStatus, String> {
  Ok(mgr.get_muse_auto_relogin_status())
}

#[tauri::command]
async fn relogin_muse_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  account_uuid: String,
) -> Result<crate::muse_auto_relogin::MuseReloginAttempt, String> {
  mgr.relogin_muse_account(&app, &account_uuid, true).await
}

#[tauri::command]
async fn test_muse_mail_connection(
  mgr: State<'_, Arc<SessionManager>>,
  config: Option<crate::muse_auto_relogin::MuseAutoReloginConfig>,
) -> Result<crate::muse_auto_relogin::MuseMailTestResult, String> {
  Ok(mgr.test_muse_mail_connection(config).await)
}

#[tauri::command]
async fn relogin_all_expired_muse_accounts(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<usize, String> {
  mgr.relogin_all_expired_muse_accounts(&app).await
}

#[tauri::command]
async fn start_muse_relay(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  topic: String,
  participants: Vec<crate::muse_relay::RelayParticipantInput>,
  max_rounds: Option<u32>,
  per_turn_timeout_secs: Option<u64>,
  attachment_paths: Option<Vec<String>>,
) -> Result<crate::muse_relay::RelayRunStatus, String> {
  mgr
    .start_muse_relay(
      &app,
      topic,
      participants,
      max_rounds.unwrap_or(2),
      per_turn_timeout_secs.unwrap_or(120),
      attachment_paths.unwrap_or_default(),
    )
    .await
}

#[tauri::command]
async fn stop_muse_relay(
  mgr: State<'_, Arc<SessionManager>>,
  run_id: String,
) -> Result<crate::muse_relay::RelayRunStatus, String> {
  mgr.stop_muse_relay(&run_id)
}

#[tauri::command]
async fn get_muse_relay_status(
  mgr: State<'_, Arc<SessionManager>>,
  run_id: String,
) -> Result<crate::muse_relay::RelayRunStatus, String> {
  mgr.get_muse_relay_status(&run_id)
}

#[tauri::command]
async fn list_muse_relays(
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<Vec<crate::muse_relay::RelayRunStatus>, String> {
  Ok(mgr.list_muse_relays())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn rename_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
  alias: String,
  proxy_url: Option<String>,
  timezone: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
  proxy_relay_url: Option<String>,
  proxy_skip_system_proxy: Option<bool>,
  group_name: Option<String>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .update_account_settings(
      &app,
      &provider_id,
      &uuid,
      &alias,
      proxy_url.as_deref(),
      timezone.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
      proxy_relay_url.as_deref(),
      proxy_skip_system_proxy,
      group_name.as_deref(),
    )
    .await
}

#[tauri::command]
async fn batch_set_account_group(
  mgr: State<'_, Arc<SessionManager>>,
  account_keys: Vec<storage::AccountKey>,
  group_name: Option<String>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .batch_set_account_group(&account_keys, group_name.as_deref())
    .await
}

#[tauri::command]
async fn rename_account_group(
  mgr: State<'_, Arc<SessionManager>>,
  old_name: String,
  new_name: Option<String>,
  provider_id: Option<String>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .rename_account_group(&old_name, new_name.as_deref(), provider_id.as_deref())
    .await
}

#[tauri::command]
async fn copy_account_cookie(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以复制 Cookie".to_string());
  }
  mgr.copy_account_cookie(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn import_account_cookies(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  raw_cookies: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入 Cookie".to_string());
  }
  mgr
    .import_account_cookies(&app, &provider_id, &uuid, &raw_cookies)
    .await
}

#[tauri::command]
async fn start_cue_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起 Cue 登录".to_string());
  }
  mgr.start_cue_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn import_cue_token_or_cookies(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  raw_input: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入 Cue 凭据".to_string());
  }
  mgr.import_cue_token_or_cookies(&app, &uuid, &raw_input).await
}

#[tauri::command]
async fn refresh_cue_account_status(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.refresh_cue_account_status(&app, &uuid).await
}

#[tauri::command]
async fn get_cue_agent_overview(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<protocol_cue::CueAgentOverview, String> {
  if !webview.label().starts_with("cue-screen-") && webview.label() != "manager" {
    return Err("仅 Cue 对话页可以读取 Agent 信息".to_string());
  }
  mgr.get_cue_agent_overview(&app, &uuid).await
}

#[tauri::command]
async fn update_cue_account_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  patch: protocol_cue::CueAccountSettingsPatch,
) -> Result<protocol_cue::CueAccountPreferences, String> {
  if webview.label() != "manager" {
    return Err("仅 Cue 对话页可以更新账户设置".to_string());
  }
  mgr.update_cue_account_settings(&app, &uuid, patch).await
}

#[tauri::command]
async fn restart_cue_screen_live(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  device_id: String,
  device_name: String,
  session_id: String,
) -> Result<protocol_cue::CueScreenLiveConnection, String> {
  if !webview.label().starts_with("cue-screen-") {
    return Err("仅 Cue 云电脑窗口可以重建实时连接".to_string());
  }
  mgr
    .restart_cue_screen_live(&app, &uuid, &device_id, &device_name, &session_id)
    .await
}

#[tauri::command]
async fn sync_cue_agents(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.sync_cue_agents(&app, &uuid).await
}

#[tauri::command]
async fn select_cue_agent(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
  agent_uid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.select_cue_agent(&app, &uuid, &agent_uid).await
}

#[tauri::command]
async fn save_cue_custom_role(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
  role_id: Option<String>,
  name: String,
  session_uid: Option<String>,
  role_prompt: Option<String>,
) -> Result<ManagerSnapshot, String> {
  mgr
    .save_cue_custom_role(
      &app,
      &uuid,
      role_id.as_deref(),
      &name,
      session_uid.as_deref(),
      role_prompt.as_deref(),
    )
    .await
}

#[tauri::command]
async fn keep_cue_screen_live(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  target_device_id: String,
  viewer_id: String,
  session_id: String,
) -> Result<(), String> {
  if !webview.label().starts_with("cue-screen-") {
    return Err("仅 Cue 云电脑窗口可以维持实时连接".to_string());
  }
  mgr
    .keep_cue_screen_live(&app, &uuid, &target_device_id, &viewer_id, &session_id)
    .await
}

#[tauri::command]
async fn stop_cue_screen_live(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  target_device_id: String,
  viewer_id: String,
  session_id: String,
) -> Result<(), String> {
  if !webview.label().starts_with("cue-screen-") {
    return Err("仅 Cue 云电脑窗口可以结束实时连接".to_string());
  }
  mgr
    .stop_cue_screen_live(&app, &uuid, &target_device_id, &viewer_id, &session_id)
    .await
}

#[tauri::command]
async fn open_cue_cloud_computer(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅 Cue 对话页可以打开云电脑".to_string());
  }
  #[cfg(desktop)]
  {
    return mgr.open_cue_cloud_computer(&app, &uuid).await;
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, uuid);
    Err("当前平台暂不支持独立云电脑窗口".to_string())
  }
}

#[tauri::command]
async fn delete_cue_custom_role(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
  role_id: String,
) -> Result<ManagerSnapshot, String> {
  mgr.delete_cue_custom_role(&app, &uuid, &role_id).await
}

#[tauri::command]
async fn logout_cue_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.logout_cue_account(&app, &uuid).await
}

#[tauri::command]
async fn start_xiaodou_qr_login(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<session_manager::XiaodouQrStartResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起小豆扫码登录".to_string());
  }
  mgr.start_xiaodou_qr_login(&uuid).await
}

#[tauri::command]
async fn poll_xiaodou_qr_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  token: String,
) -> Result<session_manager::XiaodouQrPollResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以轮询小豆扫码状态".to_string());
  }
  mgr.poll_xiaodou_qr_login(&app, &uuid, &token).await
}

#[tauri::command]
async fn logout_xiaodou_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以退出小豆账号".to_string());
  }
  mgr.logout_xiaodou_account(&app, &uuid).await
}

#[tauri::command]
async fn start_dot_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起 ChatGPT Dot 授权登录".to_string());
  }
  mgr.start_dot_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn cancel_dot_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以取消 ChatGPT Dot 登录等待".to_string());
  }
  mgr.cancel_dot_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn complete_dot_oauth_callback(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  input: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入 ChatGPT Dot 授权凭据".to_string());
  }
  mgr.complete_dot_oauth_callback(&app, &uuid, &input).await
}

#[tauri::command]
async fn logout_dot_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以退出 ChatGPT Dot 账号".to_string());
  }
  mgr.logout_dot_account(&app, &uuid).await
}

#[tauri::command]
async fn start_gemini_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起 Gemini 外部浏览器登录".to_string());
  }
  mgr.start_gemini_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn cancel_gemini_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以取消 Gemini 登录等待".to_string());
  }
  mgr.cancel_gemini_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn start_pickle_google_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  mode: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起 Pickle Google 登录".to_string());
  }
  mgr.start_pickle_google_login(&app, &uuid, mode).await
}

#[tauri::command]
async fn start_pickle_oauth_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  provider: String,
  mode: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起 Pickle OAuth 登录".to_string());
  }
  mgr.start_pickle_oauth_login(&app, &uuid, &provider, mode).await
}

#[tauri::command]
async fn send_pickle_phone_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  phone: String,
  region: String,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送 Pickle 手机验证码".to_string());
  }
  mgr.send_pickle_phone_code(&app, &uuid, &phone, &region).await
}

#[tauri::command]
async fn verify_pickle_phone_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  pending_id: String,
  code: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以提交 Pickle 手机验证码".to_string());
  }
  mgr.verify_pickle_phone_code(&app, &uuid, &pending_id, &code).await
}

#[tauri::command]
async fn launch_local_pickle_client(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以启动本机 Pickle 客户端".to_string());
  }
  mgr.launch_local_pickle_client(&app, uuid).await
}

#[tauri::command]
async fn import_pickle_from_local_client(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入本机 Pickle 会话".to_string());
  }
  mgr.import_pickle_from_local_client(&app, &uuid).await
}

#[tauri::command]
async fn verify_pickle_second_factor(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  method: String,
  code: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以提交 Pickle 2FA 验证".to_string());
  }
  mgr.verify_pickle_second_factor(&app, &uuid, &method, &code).await
}

#[tauri::command]
async fn send_pickle_second_factor_sms(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送 Pickle 2FA 短信".to_string());
  }
  mgr.send_pickle_second_factor_sms(&app, &uuid).await
}

#[tauri::command]
async fn cancel_pickle_second_factor(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以取消 Pickle 2FA".to_string());
  }
  mgr.cancel_pickle_second_factor(&app, &uuid).await
}

#[tauri::command]
async fn import_pickle_session_tokens(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  raw_input: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入 Pickle 凭据".to_string());
  }
  mgr.import_pickle_session_tokens(&app, &uuid, &raw_input).await
}

#[tauri::command]
async fn refresh_pickle_account_status(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以刷新 Pickle 状态".to_string());
  }
  mgr.refresh_pickle_account_status(&app, &uuid).await
}

#[tauri::command]
async fn logout_pickle_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以退出 Pickle 账号".to_string());
  }
  mgr.logout_pickle_account(&app, &uuid).await
}

#[tauri::command]
async fn get_tdlib_runtime_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<protocol_telegram::TdlibRuntimeStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查询 TDLib 运行时状态".to_string());
  }
  mgr.get_tdlib_runtime_status_cmd().await
}

#[tauri::command]
async fn install_tdlib_runtime(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: Option<String>,
) -> Result<protocol_telegram::TdlibRuntimeStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以安装 TDLib 运行时".to_string());
  }
  mgr.install_tdlib_runtime_cmd(uuid).await
}

#[tauri::command]
async fn start_telegram_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<protocol_telegram::TelegramAccountSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以启动 Telegram 账号".to_string());
  }
  mgr.start_telegram_account(&app, &uuid).await
}

#[tauri::command]
async fn get_telegram_account_state(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<protocol_telegram::TelegramAccountSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以读取 Telegram 会话状态".to_string());
  }
  mgr.get_telegram_account_state(&app, &uuid).await
}

#[tauri::command]
async fn request_telegram_qr_login(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起 Telegram 扫码登录".to_string());
  }
  mgr.request_telegram_qr_login(&uuid).await
}

#[tauri::command]
async fn send_telegram_phone_number(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  phone_number: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以提交 Telegram 手机号".to_string());
  }
  mgr.send_telegram_phone_number(&uuid, &phone_number).await
}

#[tauri::command]
async fn submit_telegram_auth_code(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  code: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以提交 Telegram 验证码".to_string());
  }
  mgr.submit_telegram_auth_code(&uuid, &code).await
}

#[tauri::command]
async fn submit_telegram_auth_password(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  password: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以提交 Telegram 两步验证密码".to_string());
  }
  mgr.submit_telegram_auth_password(&uuid, &password).await
}

#[tauri::command]
async fn logout_telegram_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以退出 Telegram 账号".to_string());
  }
  mgr.logout_telegram_account(&app, &uuid).await
}

#[tauri::command]
async fn stop_telegram_account(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止 Telegram 账号".to_string());
  }
  mgr.stop_telegram_account(&uuid).await
}

#[tauri::command]
async fn load_telegram_chats(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  limit: Option<i32>,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以加载 Telegram 会话列表".to_string());
  }
  mgr.load_telegram_chats(&uuid, limit).await
}

#[tauri::command]
async fn get_telegram_chat_history(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  chat_id: i64,
  limit: Option<i32>,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以读取 Telegram 聊天记录".to_string());
  }
  mgr.get_telegram_chat_history(&uuid, chat_id, limit).await
}

#[tauri::command]
async fn send_telegram_message(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  chat_id: i64,
  text: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送 Telegram 消息".to_string());
  }
  mgr.send_telegram_message(&uuid, chat_id, &text).await
}

#[tauri::command]
async fn update_telegram_fingerprint(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  fingerprint: storage::TelegramFingerprint,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改 Telegram 指纹".to_string());
  }
  mgr.update_telegram_fingerprint(&app, &uuid, fingerprint).await
}

#[tauri::command]
async fn regenerate_telegram_fingerprint(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重新生成 Telegram 指纹".to_string());
  }
  mgr.regenerate_telegram_fingerprint(&app, &uuid).await
}

#[tauri::command]
async fn fetch_telegram_settings_data(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以读取 Telegram 设置".to_string());
  }
  mgr.fetch_telegram_settings_data(&uuid).await
}

#[tauri::command]
async fn update_telegram_profile(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  first_name: String,
  last_name: String,
  bio: String,
  username: Option<String>,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改 Telegram 个人资料".to_string());
  }
  mgr
    .update_telegram_profile(&uuid, &first_name, &last_name, &bio, username.as_deref())
    .await
}

#[tauri::command]
async fn terminate_telegram_device_session(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  session_id: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以管理 Telegram 登录设备".to_string());
  }
  mgr.terminate_telegram_device_session(&uuid, &session_id).await
}

#[tauri::command]
async fn terminate_other_telegram_sessions(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以管理 Telegram 登录设备".to_string());
  }
  mgr.terminate_other_telegram_sessions(&uuid).await
}

#[tauri::command]
async fn optimize_telegram_storage(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以清理 Telegram 本地缓存".to_string());
  }
  mgr.optimize_telegram_storage(&uuid).await
}

#[tauri::command]
async fn send_xiaodou_sms_code(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  mobile: String,
) -> Result<session_manager::XiaodouSmsSendResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送小豆短信验证码".to_string());
  }
  mgr.send_xiaodou_sms_code(&uuid, &mobile).await
}

#[tauri::command]
async fn login_xiaodou_sms_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  mobile: String,
  code: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以登录小豆账号".to_string());
  }
  mgr.login_xiaodou_sms_code(&app, &uuid, &mobile, &code).await
}

#[tauri::command]
async fn open_xiaodou_sso_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开小豆认证窗口".to_string());
  }
  mgr.open_xiaodou_sso_login(&app, &uuid).await
}

#[tauri::command]
async fn check_xiaodou_login_status(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以同步小豆登录态".to_string());
  }
  mgr.check_xiaodou_login_status(&app, &uuid).await
}

#[tauri::command]
async fn cancel_cue_browser_waiting(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以取消浏览器等待".to_string());
  }
  mgr.cancel_cue_browser_waiting(&app, &uuid).await
}

#[tauri::command]
async fn reopen_hark_browser_login(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉起 Hark 登录".to_string());
  }
  mgr.reopen_hark_browser_login(&app, &uuid).await
}

#[tauri::command]
async fn cancel_hark_browser_waiting(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以取消浏览器等待".to_string());
  }
  mgr.cancel_hark_browser_waiting(&app, &uuid).await
}

#[tauri::command]
async fn send_cue_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  content: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送 Cue 单聊消息".to_string());
  }
  mgr.send_cue_direct_message(&app, &uuid, &content).await
}

#[tauri::command]
async fn clear_cue_direct_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启 Cue 新对话".to_string());
  }
  mgr.clear_cue_direct_chat(&app, &uuid).await
}

#[tauri::command]
async fn set_account_lightweight_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换轻量单聊模式".to_string());
  }
  mgr
    .set_account_lightweight_chat(&app, &provider_id, &uuid, enabled)
    .await
}

#[tauri::command]
async fn prewarm_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以预热账号".to_string());
  }
  mgr.prewarm_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn batch_set_lightweight_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以批量切换轻量模式".to_string());
  }
  mgr.batch_set_lightweight_chat(&app, enabled).await
}

#[tauri::command]
async fn send_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  content: String,
  attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送单聊消息".to_string());
  }
  mgr
    .send_direct_message(&app, &provider_id, &uuid, &content, attachments)
    .await
}

#[tauri::command]
async fn resolve_direct_approval(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
  decision: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以处理单聊授权".to_string());
  }
  mgr
    .resolve_direct_approval(&app, &provider_id, &uuid, &msg_id, &decision)
    .await
}

#[tauri::command]
async fn clear_direct_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启新对话".to_string());
  }
  mgr.clear_direct_chat(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn switch_plugin_direct_mode_topic(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  mode: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换对话模式".to_string());
  }
  mgr
    .switch_plugin_direct_mode_topic(&app, &provider_id, &uuid, &mode)
    .await
}

#[tauri::command]
async fn cancel_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止单聊回复".to_string());
  }
  mgr
    .cancel_direct_message(&app, &provider_id, &uuid, &msg_id)
    .await
}

#[tauri::command]
async fn retry_direct_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重试单聊回复".to_string());
  }
  mgr
    .retry_direct_message(&app, &provider_id, &uuid, &msg_id)
    .await
}

#[tauri::command]
async fn export_chat_markdown(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  filename: String,
  content: String,
) -> Result<session_manager::ExportChatMarkdownResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出对话记录".to_string());
  }
  mgr.export_chat_markdown(&app, &filename, &content).await
}

#[tauri::command]
async fn set_protocol_capture_enabled(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换协议抓包诊断".to_string());
  }
  mgr.set_protocol_capture_enabled(&app, enabled).await
}

#[tauri::command]
async fn export_protocol_capture(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<session_manager::ExportProtocolCaptureResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出协议抓包日志".to_string());
  }
  mgr.export_protocol_capture(&app).await
}

#[tauri::command]
async fn remove_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.remove_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn batch_remove_accounts(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  account_keys: Vec<storage::AccountKey>,
) -> Result<ManagerSnapshot, String> {
  mgr.batch_remove_accounts(&app, &account_keys).await
}

#[tauri::command]
async fn reorder_accounts(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  ordered_uuids: Vec<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调整账号顺序".to_string());
  }
  mgr.reorder_accounts(&provider_id, ordered_uuids).await
}

#[tauri::command]
async fn reorder_providers(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  ordered_provider_ids: Vec<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调整服务顺序".to_string());
  }
  mgr.reorder_providers(ordered_provider_ids).await
}

#[tauri::command]
async fn reorder_group_chats(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  ordered_group_ids: Vec<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调整群聊顺序".to_string());
  }
  mgr.reorder_group_chats(ordered_group_ids).await
}

#[tauri::command]
async fn reveal_downloaded_file(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  download_id: u64,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开下载文件夹".to_string());
  }
  mgr.reveal_downloaded_file(download_id).await
}

#[tauri::command]
async fn pick_download_directory(
  app: AppHandle,
  webview: tauri::Webview,
  current_directory: Option<std::path::PathBuf>,
) -> Result<Option<String>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以选择下载目录".to_string());
  }
  #[cfg(desktop)]
  {
    use tauri_plugin_dialog::DialogExt;

    let mut dialog = app.dialog().file().set_parent(&webview.window());
    if let Some(directory) = current_directory
      .filter(|path| path.is_absolute() && path.is_dir())
      .or_else(|| app.path().download_dir().ok())
    {
      dialog = dialog.set_directory(directory);
    }
    let (sender, receiver) = tokio::sync::oneshot::channel();
    dialog.pick_folder(move |path| {
      let _ = sender.send(path);
    });
    receiver
      .await
      .map_err(|_| "无法打开目录选择器".to_string())?
      .map(|path| {
        path.into_path()
          .map_err(|err| err.to_string())?
          .into_os_string()
          .into_string()
          .map_err(|_| "下载目录路径包含不支持的字符".to_string())
      })
      .transpose()
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, current_directory);
    Err("当前平台不支持选择下载目录".to_string())
  }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct PickedLocalAttachment {
  name: String,
  mime_type: String,
  size: u64,
  is_binary: bool,
  #[serde(skip_serializing_if = "Option::is_none")]
  text_content: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  data_base64: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  preview_data_url: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  local_path: Option<String>,
}

#[cfg(desktop)]
fn infer_picked_mime(path: &std::path::Path) -> &'static str {
  let ext = path
    .extension()
    .and_then(|s| s.to_str())
    .map(|s| s.to_ascii_lowercase())
    .unwrap_or_default();
  match ext.as_str() {
    "png" => "image/png",
    "jpg" | "jpeg" => "image/jpeg",
    "webp" => "image/webp",
    "gif" => "image/gif",
    "bmp" => "image/bmp",
    "svg" => "image/svg+xml",
    "avif" => "image/avif",
    "heic" => "image/heic",
    "heif" => "image/heif",
    "ico" => "image/x-icon",
    "mp4" | "m4v" => "video/mp4",
    "webm" => "video/webm",
    "mov" => "video/quicktime",
    "mkv" => "video/x-matroska",
    "avi" => "video/x-msvideo",
    "mp3" => "audio/mpeg",
    "wav" => "audio/wav",
    "ogg" | "opus" => "audio/ogg",
    "m4a" => "audio/mp4",
    "flac" => "audio/flac",
    "aac" => "audio/aac",
    "pdf" => "application/pdf",
    "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "doc" => "application/msword",
    "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "xls" => "application/vnd.ms-excel",
    "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "ppt" => "application/vnd.ms-powerpoint",
    "zip" => "application/zip",
    "7z" => "application/x-7z-compressed",
    "tar" => "application/x-tar",
    "gz" | "tgz" => "application/gzip",
    "json" => "application/json",
    "md" | "markdown" => "text/markdown",
    "csv" => "text/csv",
    "xml" => "application/xml",
    "html" | "htm" => "text/html",
    "txt" | "log" | "py" | "rs" | "ts" | "tsx" | "js" | "jsx" | "css" | "sql" | "sh"
    | "yaml" | "yml" | "toml" | "ini" => "text/plain",
    _ => "application/octet-stream",
  }
}

#[cfg(desktop)]
fn is_heic_mime_or_name(mime: &str, name: &str) -> bool {
  let m = mime.trim().to_ascii_lowercase();
  if m == "image/heic" || m == "image/heif" || m == "image/heic-sequence" || m == "image/heif-sequence" {
    return true;
  }
  let lower = name.trim().to_ascii_lowercase();
  lower.ends_with(".heic") || lower.ends_with(".heif")
}

#[cfg(desktop)]
fn run_cmd_with_timeout(cmd: &mut std::process::Command, timeout: std::time::Duration) -> bool {
  let Ok(mut child) = cmd
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::null())
    .spawn()
  else {
    return false;
  };
  let deadline = std::time::Instant::now() + timeout;
  loop {
    match child.try_wait() {
      Ok(Some(status)) => return status.success(),
      Ok(None) => {
        if std::time::Instant::now() >= deadline {
          let _ = child.kill();
          let _ = child.wait();
          return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
      }
      Err(_) => {
        let _ = child.kill();
        let _ = child.wait();
        return false;
      }
    }
  }
}

#[cfg(desktop)]
fn convert_heic_bytes_to_jpeg(bytes: &[u8]) -> Option<Vec<u8>> {
  let tmp_dir = std::env::temp_dir();
  let token = uuid::Uuid::new_v4().simple().to_string();
  let in_path = tmp_dir.join(format!("maam-heic-{token}.heic"));
  let out_path = tmp_dir.join(format!("maam-heic-{token}.jpg"));
  if std::fs::write(&in_path, bytes).is_err() {
    return None;
  }

  let cmd_timeout = std::time::Duration::from_secs(15);
  #[allow(unused_assignments)]
  let mut converted = false;
  #[cfg(target_os = "macos")]
  {
    let mut cmd = std::process::Command::new("/usr/bin/sips");
    cmd
      .args(["-s", "format", "jpeg", "-s", "formatOptions", "90"])
      .arg(&in_path)
      .arg("--out")
      .arg(&out_path);
    converted = run_cmd_with_timeout(&mut cmd, cmd_timeout);
  }
  #[cfg(windows)]
  {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new("ffmpeg");
    cmd
      .args(["-y", "-i"])
      .arg(&in_path)
      .args(["-frames:v", "1", "-q:v", "2"])
      .arg(&out_path)
      .creation_flags(CREATE_NO_WINDOW);
    converted = run_cmd_with_timeout(&mut cmd, cmd_timeout);
    if !converted {
      let ps = r#"
$ErrorActionPreference='Stop'
$src = $env:MAAM_HEIC_SRC
$dst = $env:MAAM_HEIC_DST
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
$asTaskAction = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' })[0]
function Await($op,$t){ $m=$asTaskGeneric.MakeGenericMethod($t); $task=$m.Invoke($null,@($op)); $task.Wait(); $task.Result }
function AwaitAction($op){ $task=$asTaskAction.Invoke($null,@($op)); $task.Wait() }
[Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime] | Out-Null
[Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics.Imaging,ContentType=WindowsRuntime] | Out-Null
[Windows.Graphics.Imaging.BitmapEncoder,Windows.Graphics.Imaging,ContentType=WindowsRuntime] | Out-Null
$inFile = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($src)) ([Windows.Storage.StorageFile])
$inStream = Await ($inFile.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
$decoder = Await ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($inStream)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bmp = Await ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$outDir = Split-Path -Parent $dst
$outName = Split-Path -Leaf $dst
$folder = Await ([Windows.Storage.StorageFolder]::GetFolderFromPathAsync($outDir)) ([Windows.Storage.StorageFolder])
$outFile = Await ($folder.CreateFileAsync($outName, [Windows.Storage.CreationCollisionOption]::ReplaceExisting)) ([Windows.Storage.StorageFile])
$outStream = Await ($outFile.OpenAsync([Windows.Storage.FileAccessMode]::ReadWrite)) ([Windows.Storage.Streams.IRandomAccessStream])
$encoder = Await ([Windows.Graphics.Imaging.BitmapEncoder]::CreateAsync([Windows.Graphics.Imaging.BitmapEncoder]::JpegEncoderId, $outStream)) ([Windows.Graphics.Imaging.BitmapEncoder])
$encoder.SetSoftwareBitmap($bmp)
AwaitAction ($encoder.FlushAsync())
$inStream.Dispose(); $outStream.Dispose()
"#;
      let mut ps_cmd = std::process::Command::new("powershell");
      ps_cmd
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .env("MAAM_HEIC_SRC", &in_path)
        .env("MAAM_HEIC_DST", &out_path)
        .creation_flags(CREATE_NO_WINDOW);
      converted = run_cmd_with_timeout(&mut ps_cmd, cmd_timeout);
    }
  }
  #[cfg(all(not(target_os = "macos"), not(windows)))]
  {
    let mut cmd = std::process::Command::new("heif-convert");
    cmd.arg(&in_path).arg(&out_path);
    converted = run_cmd_with_timeout(&mut cmd, cmd_timeout);
    if !converted {
      let mut ff_cmd = std::process::Command::new("ffmpeg");
      ff_cmd
        .args(["-y", "-i"])
        .arg(&in_path)
        .args(["-frames:v", "1", "-q:v", "2"])
        .arg(&out_path);
      converted = run_cmd_with_timeout(&mut ff_cmd, cmd_timeout);
    }
  }

  let out_bytes = if converted {
    std::fs::read(&out_path).ok().filter(|b| !b.is_empty())
  } else {
    None
  };
  let _ = std::fs::remove_file(&in_path);
  let _ = std::fs::remove_file(&out_path);
  out_bytes
}

#[cfg(desktop)]
fn replace_ext_with_jpg(name: &str) -> String {
  match name.rfind('.') {
    Some(idx) if idx > 0 => format!("{}.jpg", &name[..idx]),
    _ => format!("{name}.jpg"),
  }
}

#[cfg(desktop)]
fn can_preview_image_mime(mime: &str) -> bool {
  let m = mime.to_ascii_lowercase();
  if m == "image/heic"
    || m == "image/heif"
    || m == "image/heic-sequence"
    || m == "image/heif-sequence"
  {
    return cfg!(target_os = "macos");
  }
  m.starts_with("image/")
}

#[tauri::command]
async fn read_clipboard_image(
  webview: tauri::Webview,
) -> Result<Option<PickedLocalAttachment>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以读取剪贴板图片".to_string());
  }
  #[cfg(desktop)]
  {
    use base64::Engine as _;
    let res = tokio::task::spawn_blocking(|| -> Result<Option<PickedLocalAttachment>, String> {
      let mut cb = match arboard::Clipboard::new() {
        Ok(c) => c,
        Err(_) => return Ok(None),
      };
      let img = match cb.get_image() {
        Ok(i) => i,
        Err(_) => return Ok(None),
      };
      if img.width == 0 || img.height == 0 || img.bytes.is_empty() {
        return Ok(None);
      }
      let rgba = image::RgbaImage::from_raw(
        img.width as u32,
        img.height as u32,
        img.bytes.into_owned(),
      )
      .ok_or_else(|| "剪贴板图片像素数据无效".to_string())?;
      let mut png_bytes = Vec::new();
      let mut cursor = std::io::Cursor::new(&mut png_bytes);
      image::DynamicImage::ImageRgba8(rgba)
        .write_to(&mut cursor, image::ImageFormat::Png)
        .map_err(|e| format!("编码剪贴板图片失败: {e}"))?;
      if png_bytes.is_empty() || png_bytes.len() > 50 * 1024 * 1024 {
        return Ok(None);
      }
      let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
      let name = format!("screenshot-{ts}.png");
      let size = png_bytes.len() as u64;
      let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
      let preview_data_url = if png_bytes.len() <= 12 * 1024 * 1024 {
        Some(format!("data:image/png;base64,{b64}"))
      } else {
        None
      };
      Ok(Some(PickedLocalAttachment {
        name,
        mime_type: "image/png".to_string(),
        size,
        is_binary: true,
        text_content: None,
        data_base64: Some(b64),
        preview_data_url,
        local_path: None,
      }))
    })
    .await
    .map_err(|e| format!("读取剪贴板图片失败: {e}"))??;
    Ok(res)
  }
  #[cfg(not(desktop))]
  {
    Ok(None)
  }
}

#[tauri::command]
async fn convert_heic_to_jpeg(
  webview: tauri::Webview,
  name: String,
  data_base64: String,
) -> Result<Option<PickedLocalAttachment>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以转换图片".to_string());
  }
  #[cfg(desktop)]
  {
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
      .decode(data_base64.trim())
      .map_err(|e| format!("解码 HEIC 数据失败: {e}"))?;
    if raw.is_empty() || raw.len() > 50 * 1024 * 1024 {
      return Ok(None);
    }
    let converted = tokio::task::spawn_blocking(move || convert_heic_bytes_to_jpeg(&raw))
      .await
      .map_err(|e| format!("转换 HEIC 失败: {e}"))?;
    let Some(jpg_bytes) = converted else {
      return Ok(None);
    };
    let size = jpg_bytes.len() as u64;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&jpg_bytes);
    let preview_data_url = if jpg_bytes.len() <= 12 * 1024 * 1024 {
      Some(format!("data:image/jpeg;base64,{b64}"))
    } else {
      None
    };
    Ok(Some(PickedLocalAttachment {
      name: replace_ext_with_jpg(&name),
      mime_type: "image/jpeg".to_string(),
      size,
      is_binary: true,
      text_content: None,
      data_base64: Some(b64),
      preview_data_url,
      local_path: None,
    }))
  }
  #[cfg(not(desktop))]
  {
    let _ = (name, data_base64);
    Ok(None)
  }
}

#[tauri::command]
async fn pick_local_attachment_files(
  app: AppHandle,
  webview: tauri::Webview,
  max_count: Option<usize>,
) -> Result<Vec<PickedLocalAttachment>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以选择附件".to_string());
  }
  #[cfg(desktop)]
  {
    use base64::Engine as _;
    use tauri_plugin_dialog::DialogExt;

    let cap = max_count.unwrap_or(6).clamp(1, 6);
    let (sender, receiver) = tokio::sync::oneshot::channel();
    app
      .dialog()
      .file()
      .set_parent(&webview.window())
      .pick_files(move |paths| {
        let _ = sender.send(paths);
      });
    let picked = receiver
      .await
      .map_err(|_| "无法打开文件选择器".to_string())?;
    let Some(file_paths) = picked else {
      return Ok(Vec::new());
    };
    const INLINE_UPLOAD_LIMIT: u64 = 50 * 1024 * 1024;
    let paths: Vec<std::path::PathBuf> = file_paths
      .into_iter()
      .take(cap)
      .filter_map(|fp| fp.into_path().ok())
      .collect();
    let out = tokio::task::spawn_blocking(move || {
      let mut out = Vec::new();
      for path in paths {
        let Ok(meta) = std::fs::metadata(&path) else {
          continue;
        };
        if !meta.is_file() {
          continue;
        }
        let size = meta.len();
        let name = path
          .file_name()
          .map(|s| s.to_string_lossy().to_string())
          .filter(|s| !s.is_empty())
          .unwrap_or_else(|| "file.bin".to_string());
        let abs_str = path.to_string_lossy().to_string();
        let mime = infer_picked_mime(&path).to_string();
        let is_img = mime.starts_with("image/");
        let is_media = is_img || mime.starts_with("video/") || mime.starts_with("audio/");

        if size > INLINE_UPLOAD_LIMIT {
          out.push(PickedLocalAttachment {
            name,
            mime_type: mime,
            size,
            is_binary: true,
            text_content: None,
            data_base64: None,
            preview_data_url: None,
            local_path: Some(abs_str),
          });
          continue;
        }

        let Ok(mut bytes) = std::fs::read(&path) else {
          continue;
        };
        let mut name = name;
        let mut mime = mime;
        let mut size = size;
        let mut local_path = Some(abs_str);
        if is_heic_mime_or_name(&mime, &name) {
          if let Some(jpg) = convert_heic_bytes_to_jpeg(&bytes) {
            name = replace_ext_with_jpg(&name);
            mime = "image/jpeg".to_string();
            size = jpg.len() as u64;
            bytes = jpg;
            local_path = None;
          }
        }
        if !is_media && bytes.len() <= 60 * 1024 && !bytes.contains(&0) {
          if let Ok(text) = std::str::from_utf8(&bytes) {
            out.push(PickedLocalAttachment {
              name,
              mime_type: mime,
              size,
              is_binary: false,
              text_content: Some(text.to_string()),
              data_base64: None,
              preview_data_url: None,
              local_path,
            });
            continue;
          }
        }
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let preview_data_url = if can_preview_image_mime(&mime) && bytes.len() <= 12 * 1024 * 1024 {
          Some(format!("data:{mime};base64,{b64}"))
        } else {
          None
        };
        out.push(PickedLocalAttachment {
          name,
          mime_type: mime,
          size,
          is_binary: true,
          text_content: None,
          data_base64: Some(b64),
          preview_data_url,
          local_path,
        });
      }
      out
    })
    .await
    .map_err(|e| format!("读取附件失败: {e}"))?;
    Ok(out)
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, max_count);
    Err("移动端请使用系统文件选择器".to_string())
  }
}

#[tauri::command]
async fn switch_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.switch_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn send_keep_alive_chitchat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
  uuid: String,
) -> Result<bool, String> {
  mgr.send_keep_alive_chitchat(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn set_modal_active(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  active: bool,
) -> Result<(), String> {
  mgr.set_modal_active(&app, active).await
}

/// 锁屏无操作检测：主窗口聚焦时返回系统最后输入 tick（覆盖账号子 WebView 内的输入），否则 None。
#[tauri::command]
fn get_window_last_input_tick(app: AppHandle) -> Option<u32> {
  #[cfg(windows)]
  {
    use tauri::Manager;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let focused = app.get_window("main").and_then(|w| w.is_focused().ok()).unwrap_or(false);
    if !focused {
      return None;
    }
    let mut info = LASTINPUTINFO { cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32, dwTime: 0 };
    if unsafe { GetLastInputInfo(&mut info) }.as_bool() {
      return Some(info.dwTime);
    }
    None
  }
  #[cfg(not(windows))]
  {
    let _ = app;
    None
  }
}

#[tauri::command]
async fn focus_manager_webview(webview: tauri::Webview) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以请求焦点".to_string());
  }
  #[cfg(desktop)]
  platform::focus_desktop_webview(&webview);
  Ok(())
}

#[tauri::command]
async fn open_muse_network_url(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
  url: Option<String>,
  auto_confirm: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开 Muse 互联链接".to_string());
  }
  mgr
    .open_muse_network_url(&app, &uuid, url, auto_confirm.unwrap_or(false))
    .await
}

#[tauri::command]
async fn get_muse_network_peers(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  uuid: String,
) -> Result<Vec<crate::protocol_muse::MusePeerContact>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查询 Muse 互联列表".to_string());
  }
  mgr.get_muse_network_peers(&app, &uuid).await
}

#[tauri::command]
async fn connect_muse_network_pair(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  host_uuid: String,
  peer_uuid: String,
) -> Result<serde_json::Value, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以建立 Muse 互联".to_string());
  }
  mgr
    .connect_muse_network_pair(&app, &host_uuid, &peer_uuid)
    .await
}

#[tauri::command]
async fn send_muse_network_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  host_uuid: String,
  peer_identifier: String,
  task: String,
  mode: Option<String>,
) -> Result<serde_json::Value, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起 Muse 互联沟通".to_string());
  }
  mgr
    .send_muse_network_message(
      &app,
      &host_uuid,
      &peer_identifier,
      &task,
      mode.as_deref().unwrap_or("auto"),
    )
    .await
}

#[tauri::command]
async fn start_muse_hub_batch_connect(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  hub_uuid: String,
  peer_uuids: Vec<String>,
  concurrency: Option<usize>,
  interval_ms: Option<u64>,
) -> Result<crate::muse_bus::MuseHubBatchStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以启动批量互连".to_string());
  }
  mgr
    .start_muse_hub_batch_connect(&app, hub_uuid, peer_uuids, concurrency, interval_ms)
    .await
}

#[tauri::command]
async fn stop_muse_hub_batch_connect(
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<crate::muse_bus::MuseHubBatchStatus, String> {
  Ok(mgr.stop_muse_hub_batch_connect())
}

#[tauri::command]
async fn get_muse_hub_batch_status(
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<crate::muse_bus::MuseHubBatchStatus, String> {
  Ok(mgr.get_muse_hub_batch_status())
}

#[tauri::command]
async fn get_muse_local_bus_info(
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<crate::muse_bus::MuseBusInfo, String> {
  Ok(mgr.get_muse_local_bus_info())
}

#[tauri::command]
async fn start_muse_topology_file_connect(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  concurrency: Option<usize>,
  interval_ms: Option<u64>,
) -> Result<crate::muse_bus::MuseHubBatchStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以启动拓扑批量互连".to_string());
  }
  mgr
    .start_muse_topology_file_connect(&app, concurrency, interval_ms)
    .await
}

#[tauri::command]
async fn sync_muse_topology_groups(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<serde_json::Value, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以按星网同步建群".to_string());
  }
  mgr.sync_muse_topology_groups(&app).await
}

#[tauri::command]
async fn generate_muse_star_topology(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  force_regenerate: Option<bool>,
  group_size: Option<usize>,
  l0_count: Option<usize>,
) -> Result<serde_json::Value, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以生成星型网络拓扑".to_string());
  }
  mgr
    .generate_muse_star_topology(force_regenerate, group_size, l0_count)
    .await
}

#[tauri::command]
async fn get_muse_star_topology(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<serde_json::Value, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看星型网络拓扑".to_string());
  }
  mgr.get_muse_star_topology().await
}

#[tauri::command]
async fn start_short_video_job(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: crate::short_video_studio::ShortVideoJobConfig,
) -> Result<crate::short_video_studio::ShortVideoJobStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以启动短视频流水线".to_string());
  }
  crate::short_video_studio::ShortVideoStudioManager::global()
    .start_job(app, Arc::clone(&mgr), config)
    .await
}

#[tauri::command]
async fn stop_short_video_job(
  webview: tauri::Webview,
  job_id: String,
) -> Result<crate::short_video_studio::ShortVideoJobStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止短视频流水线".to_string());
  }
  crate::short_video_studio::ShortVideoStudioManager::global().stop(&job_id)
}

#[tauri::command]
async fn get_short_video_job(
  job_id: String,
) -> Result<crate::short_video_studio::ShortVideoJobStatus, String> {
  crate::short_video_studio::ShortVideoStudioManager::global()
    .get(&job_id)
    .ok_or_else(|| format!("未找到短视频任务: {job_id}"))
}

#[tauri::command]
async fn list_short_video_jobs() -> Result<Vec<crate::short_video_studio::ShortVideoJobStatus>, String> {
  Ok(crate::short_video_studio::ShortVideoStudioManager::global().list())
}

#[tauri::command]
async fn check_ffmpeg_available() -> Result<serde_json::Value, String> {
  Ok(crate::short_video_studio::check_ffmpeg_available())
}

#[tauri::command]
async fn open_short_video_output_dir(
  app: AppHandle,
  webview: tauri::Webview,
  path: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开短视频输出目录".to_string());
  }
  crate::short_video_studio::open_output_path(&app, &path)
}

#[tauri::command]
async fn assign_muse_topology_proxies(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  yaml_path: Option<String>,
  pool_id: Option<String>,
  pool_name: Option<String>,
) -> Result<serde_json::Value, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以按星网分配代理节点".to_string());
  }
  mgr
    .assign_muse_topology_proxies(&app, yaml_path, pool_id, pool_name)
    .await
}

#[tauri::command]
async fn set_ui_zoom(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  zoom_percent: u16,
  persist: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改缩放比例".to_string());
  }
  mgr
    .set_ui_zoom(&app, zoom_percent, persist.unwrap_or(true))
    .await
}

#[tauri::command]
async fn set_desktop_drawer_open(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  open: bool,
) -> Result<(), String> {
  mgr.set_desktop_drawer_open(&app, open).await
}

#[tauri::command]
async fn set_desktop_resizing(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  active: bool,
) -> Result<(), String> {
  mgr.set_desktop_resizing(&app, active).await
}

#[tauri::command]
async fn set_desktop_left_pane_width(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  width: f64,
  top_offset: Option<f64>,
  right_inset: Option<f64>,
  bottom_inset: Option<f64>,
  viewport_width: Option<f64>,
  viewport_height: Option<f64>,
) -> Result<(), String> {
  mgr
    .set_desktop_left_pane_width(
      &app,
      width,
      top_offset,
      right_inset,
      bottom_inset,
      viewport_width,
      viewport_height,
    )
    .await
}

#[tauri::command]
async fn set_app_theme(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  mode: String,
  effective_dark: bool,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换应用主题".to_string());
  }
  mgr.set_app_theme(&app, &mode, effective_dark).await
}

#[tauri::command]
async fn set_app_language(
  app: AppHandle,
  webview: tauri::Webview,
  language: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("Only the account manager can change the app language".to_string());
  }
  let english = !welfare::is_chinese_locale_tag(&language);
  app.state::<Arc<SessionManager>>().set_ui_language(english);

  #[cfg(desktop)]
  {
    let (toggle, quit, tooltip) = if english {
      ("Show / Hide Window", "Quit Diehao", "Diehao · AI Account Manager")
    } else {
      ("显示 / 隐藏窗口", "退出叠号", "叠号 · AI 助手账号切换器")
    };
    let items = app.state::<TrayItems>();
    items.toggle.set_text(toggle).map_err(|err| err.to_string())?;
    items.quit.set_text(quit).map_err(|err| err.to_string())?;
    if let Some(tray) = app.tray_by_id("main-tray") {
      tray.set_tooltip(Some(tooltip)).map_err(|err| err.to_string())?;
    }
  }

  #[cfg(mobile)]
  platform::mobile::set_ui_language(&app, english).await?;

  Ok(())
}

#[tauri::command]
async fn open_official_site(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  mgr.open_official_site(&app, &provider_id).await
}

#[tauri::command]
async fn resolve_uuid_conflict(
  mgr: State<'_, Arc<SessionManager>>,
  keep_provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  mgr.resolve_uuid_conflict(&keep_provider_id, &uuid).await
}

#[tauri::command]
async fn dismiss_notice(mgr: State<'_, Arc<SessionManager>>) -> Result<ManagerSnapshot, String> {
  Ok(mgr.dismiss_notice().await)
}

#[tauri::command]
async fn trigger_quota_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
) -> Result<ManagerSnapshot, String> {
  mgr.trigger_silent_sync(&app, true).await;
  Ok(mgr.get_snapshot().await)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn test_account_proxy(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  proxy_url: String,
  account_uuid: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
  proxy_via_relay: Option<bool>,
  proxy_relay_url: Option<String>,
  proxy_skip_system_proxy: Option<bool>,
) -> Result<ProxyTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试代理连接".to_string());
  }
  mgr
    .test_account_proxy(
      &app,
      &provider_id,
      &proxy_url,
      account_uuid.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
      proxy_via_relay,
      proxy_relay_url.as_deref(),
      proxy_skip_system_proxy,
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn check_ip_purity(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  ip: Option<String>,
  provider_id: Option<String>,
  account_uuid: Option<String>,
  proxy_pool_id: Option<String>,
  proxy_pool_node_id: Option<String>,
) -> Result<crate::platform::IpPurityReport, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以检测 IP 纯净度".to_string());
  }
  mgr
    .check_ip_purity(
      &app,
      ip.as_deref(),
      provider_id.as_deref(),
      account_uuid.as_deref(),
      proxy_pool_id.as_deref(),
      proxy_pool_node_id.as_deref(),
    )
    .await
}

#[tauri::command]
async fn update_relay_proxy_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  pool_id: Option<String>,
  node_id: Option<String>,
  manual_url: Option<String>,
  bypass_tun: Option<bool>,
  enable_ipv6: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置全局前置线路代理".to_string());
  }
  mgr
    .update_relay_proxy_settings(
      &app,
      enabled,
      pool_id.as_deref(),
      node_id.as_deref(),
      manual_url.as_deref(),
      bypass_tun,
      enable_ipv6,
    )
    .await
}

#[tauri::command]
async fn fetch_subscription_nodes(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  source: String,
) -> Result<Vec<SubscriptionNode>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取订阅节点".to_string());
  }
  mgr.fetch_subscription_nodes(&source).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn save_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  name: String,
  raw_proxies: Vec<String>,
  timezone: Option<String>,
  account_keys: Vec<AccountKey>,
  subscription_url: Option<String>,
  node_filter: Option<String>,
  subscription_nodes: Option<Vec<SubscriptionNode>>,
  bypass_tun: Option<bool>,
  dynamic_rotating: Option<bool>,
  enable_ipv6: Option<bool>,
  account_node_assignments: Option<Vec<session_manager::ProxyPoolAccountAssignment>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置代理池".to_string());
  }
  mgr
    .save_proxy_pool(
      &app,
      id.as_deref(),
      &name,
      &raw_proxies,
      timezone.as_deref(),
      &account_keys,
      subscription_url.as_deref(),
      node_filter.as_deref(),
      subscription_nodes,
      bypass_tun.unwrap_or(true),
      dynamic_rotating.unwrap_or(false),
      enable_ipv6,
      account_node_assignments,
    )
    .await
}

#[tauri::command]
async fn rotate_account_proxy_session(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以刷新代理会话".to_string());
  }
  mgr
    .rotate_account_proxy_session(&app, &provider_id, &uuid)
    .await
}

#[tauri::command]
async fn delete_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  pool_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除代理池".to_string());
  }
  mgr.delete_proxy_pool(&app, &pool_id).await
}

#[tauri::command]
async fn test_proxy_pool(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  raw_proxies: Vec<String>,
  subscription_nodes: Option<Vec<SubscriptionNode>>,
  bypass_tun: Option<bool>,
  enable_ipv6: Option<bool>,
) -> Result<Vec<session_manager::ProxyPoolNodeTestResult>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测速代理池".to_string());
  }
  mgr
    .test_proxy_pool(
      &app,
      &provider_id,
      &raw_proxies,
      subscription_nodes,
      bypass_tun.unwrap_or(true),
      enable_ipv6,
    )
    .await
}

#[tauri::command]
async fn check_accounts_proxy_health(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
) -> Result<Vec<session_manager::AccountProxyHealthResult>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以检测代理延迟".to_string());
  }
  mgr.check_accounts_proxy_health(&app, &provider_id).await
}

#[tauri::command]
async fn reload_account(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以刷新账号".to_string());
  }
  mgr.reload_account(&app, &provider_id, &uuid).await
}

#[tauri::command]
async fn clear_account_data(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  force: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以清理账号缓存".to_string());
  }
  mgr
    .clear_account_data_with_options(&app, &provider_id, &uuid, force.unwrap_or(false))
    .await
}

#[tauri::command]
fn record_telemetry_feature(feature: String) {
  observability::record_feature(&feature);
}

#[tauri::command]
fn record_client_diagnostic_log(level: String, category: String, message: String) {
  observability::log_event(&level, &category, &message);
}

#[tauri::command]
async fn build_diagnostic_preview(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<observability::DiagnosticPreview, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可预览诊断日志".to_string());
  }
  Ok(mgr.build_diagnostic_preview().await)
}

#[tauri::command]
async fn export_diagnostic_bundle(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  summary: Option<String>,
) -> Result<observability::DiagnosticSubmitResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可导出诊断日志".to_string());
  }
  mgr.export_diagnostic_bundle(&app, summary).await
}

#[tauri::command]
async fn submit_diagnostic_report(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  summary: Option<String>,
) -> Result<observability::DiagnosticSubmitResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可上报诊断日志".to_string());
  }
  mgr.submit_diagnostic_report(&app, summary).await
}

#[tauri::command]
async fn set_user_avatar(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  avatar_url: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改头像".to_string());
  }
  mgr.set_user_avatar(&app, avatar_url).await
}

#[tauri::command]
async fn clear_account_video_cooldown(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以管理视频冷却".to_string());
  }
  let pid = providers::ProviderId::parse(&provider_id).ok_or_else(|| "无效的服务标识".to_string())?;
  mgr.clear_account_video_cooldown(&app, &pid, &uuid).await
}

#[tauri::command]
async fn update_app_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  minimize_to_tray: bool,
  prevent_sleep: Option<bool>,
  telemetry_enabled: Option<bool>,
  global_shortcut: String,
  auto_approve: Option<bool>,
  auto_approve_always: Option<bool>,
  isolate_same_proxy_keep_alive: Option<bool>,
  keep_alive_chitchat_enabled: Option<bool>,
  shared_ip_warning_enabled: Option<bool>,
  max_warm_desktop_views: Option<u8>,
  idle_reclaim_mins: Option<u16>,
  silent_sync_interval_mins: Option<u16>,
  enable_protocol_transport: Option<bool>,
  ui_zoom_percent: Option<u16>,
  reply_notification_enabled: Option<bool>,
  reply_sound_enabled: Option<bool>,
  reply_sound_preset: Option<String>,
  reply_sound_volume: Option<u8>,
  reply_sound_custom_name: Option<String>,
  reply_sound_custom_data_url: Option<String>,
  clear_reply_sound_custom: Option<bool>,
  notify_only_when_background: Option<bool>,
  download_directory: Option<String>,
  translation_engine: Option<String>,
  translation_target_lang: Option<String>,
  translation_secondary_lang: Option<String>,
  translation_muse_uuids: Option<Vec<String>>,
  muse_video_auto_switch_enabled: Option<bool>,
  muse_direct_include_history: Option<bool>,
  muse_video_switch_scope: Option<String>,
  muse_video_switch_group: Option<String>,
  muse_video_cooldown_hours: Option<u16>,
  muse_video_max_switches: Option<u8>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改应用设置".to_string());
  }
  mgr
    .update_app_settings(
      &app,
      minimize_to_tray,
      prevent_sleep,
      telemetry_enabled,
      &global_shortcut,
      auto_approve,
      auto_approve_always,
      isolate_same_proxy_keep_alive,
      keep_alive_chitchat_enabled,
      shared_ip_warning_enabled,
      max_warm_desktop_views,
      idle_reclaim_mins,
      silent_sync_interval_mins,
      enable_protocol_transport,
      ui_zoom_percent,
      reply_notification_enabled,
      reply_sound_enabled,
      reply_sound_preset,
      reply_sound_volume,
      reply_sound_custom_name,
      reply_sound_custom_data_url,
      clear_reply_sound_custom,
      notify_only_when_background,
      download_directory,
      translation_engine,
      translation_target_lang,
      translation_secondary_lang,
      translation_muse_uuids,
      muse_video_auto_switch_enabled,
      muse_direct_include_history,
      muse_video_switch_scope,
      muse_video_switch_group,
      muse_video_cooldown_hours,
      muse_video_max_switches,
    )
    .await
}

#[tauri::command]
async fn translate_text(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  text: String,
  target_lang_override: Option<String>,
) -> Result<storage::TranslateTextResult, String> {
  if webview.label() != "manager" {
    return Err("仅主管理页可调用翻译".to_string());
  }
  mgr
    .translate_text(&app, &text, target_lang_override.as_deref())
    .await
}

#[tauri::command]
async fn test_reply_notification(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enable_popup: bool,
  enable_sound: bool,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试通知".to_string());
  }
  mgr.test_reply_notification(&app, enable_popup, enable_sound).await
}

#[tauri::command]
async fn switch_direct_chat_topic(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  topic_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换对话话题".to_string());
  }
  mgr
    .switch_direct_chat_topic(&app, &provider_id, &uuid, &topic_id)
    .await
}

#[tauri::command]
async fn delete_direct_chat_topic(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
  uuid: String,
  topic_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除历史话题".to_string());
  }
  mgr
    .delete_direct_chat_topic(&app, &provider_id, &uuid, &topic_id)
    .await
}

#[tauri::command]
async fn save_prompt_template(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  shortcut: String,
  title: String,
  content: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存提示词模板".to_string());
  }
  mgr
    .save_prompt_template(&app, id.as_deref(), &shortcut, &title, &content)
    .await
}

#[tauri::command]
async fn delete_prompt_template(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除提示词模板".to_string());
  }
  mgr.delete_prompt_template(&app, &id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn upsert_note(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  title: String,
  content: String,
  tags: Vec<String>,
  pinned: bool,
  source_label: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存笔记".to_string());
  }
  mgr
    .upsert_note(
      &app,
      id.as_deref(),
      &title,
      &content,
      tags,
      pinned,
      source_label.as_deref(),
    )
    .await
}

#[tauri::command]
async fn delete_note(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  note_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除笔记".to_string());
  }
  mgr.delete_note(&app, &note_id).await
}

#[tauri::command]
async fn set_ai_note_access(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换 AI 笔记本权限".to_string());
  }
  mgr.set_ai_note_access(&app, enabled).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn resolve_ai_note_action(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  scope: String,
  target_id: String,
  msg_id: String,
  action_id: String,
  approve: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以处理 AI 笔记请求".to_string());
  }
  mgr
    .resolve_ai_note_action(&app, &scope, &target_id, &msg_id, &action_id, approve)
    .await
}

#[tauri::command]
async fn undo_ai_note_action(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  scope: String,
  target_id: String,
  msg_id: String,
  action_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以撤销 AI 笔记操作".to_string());
  }
  mgr
    .undo_ai_note_action(&app, &scope, &target_id, &msg_id, &action_id)
    .await
}

#[tauri::command]
async fn export_note_markdown(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  note_id: String,
) -> Result<session_manager::ExportChatMarkdownResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出笔记".to_string());
  }
  mgr.export_note_markdown(&app, &note_id).await
}

#[tauri::command]
async fn add_custom_provider(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  name: String,
  short_name: Option<String>,
  entry_url: String,
  allowed_hosts: Option<Vec<String>>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以添加自定义站点".to_string());
  }
  mgr
    .add_custom_provider(
      &app,
      &name,
      short_name.as_deref(),
      &entry_url,
      allowed_hosts.unwrap_or_default(),
    )
    .await
}

#[tauri::command]
async fn delete_custom_provider(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  provider_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除自定义站点".to_string());
  }
  mgr.delete_custom_provider(&app, &provider_id).await
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BrowserBridgeUpdateResponse {
  snapshot: ManagerSnapshot,
  status: BrowserBridgeStatus,
}

#[tauri::command]
async fn get_browser_bridge_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<BrowserBridgeStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看浏览器伴侣状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_browser_bridge_status().await)
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(BrowserBridgeStatus {
      supported: false,
      enabled: false,
      running: false,
      port: storage::DEFAULT_BROWSER_BRIDGE_PORT,
      connected_clients: 0,
      last_error: None,
      extension_dir: None,
    })
  }
}

#[tauri::command]
async fn get_local_mcp_status(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<LocalMcpStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看本地 MCP 状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_local_mcp_status())
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(LocalMcpStatus {
      supported: false,
      enabled: false,
      running: false,
      port: storage::default_local_mcp_port(),
      token: String::new(),
      endpoint: String::new(),
      last_error: None,
    })
  }
}

#[tauri::command]
async fn update_local_mcp_server(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  port: u16,
  regenerate_token: Option<bool>,
) -> Result<LocalMcpStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置本地 MCP Server".to_string());
  }
  #[cfg(desktop)]
  {
    let (_snap, status) = mgr
      .update_local_mcp_server(&app, enabled, port, regenerate_token.unwrap_or(false))
      .await?;
    Ok(status)
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, enabled, port, regenerate_token);
    Err("本地 MCP Server 仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn upsert_mcp_server(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: McpServerConfig,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以管理 MCP 扩展".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.upsert_mcp_server(&app, config).await
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, config);
    Err("MCP 扩展仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn delete_mcp_server(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以管理 MCP 扩展".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.delete_mcp_server(&app, &id).await
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, id);
    Err("MCP 扩展仅支持桌面端".to_string())
  }
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkspaceGuardStateView {
  config: workspace_guard::WorkspaceGuardConfig,
  recent_audits: Vec<workspace_guard::WorkspaceAuditEntry>,
}

#[tauri::command]
async fn get_workspace_guard_state(
  webview: tauri::WebviewWindow,
) -> Result<WorkspaceGuardStateView, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看工作区安全策略".to_string());
  }
  Ok(WorkspaceGuardStateView {
    config: workspace_guard::get_guard_config(),
    recent_audits: workspace_guard::read_recent_audits(50),
  })
}

#[tauri::command]
async fn set_workspace_guard_config(
  webview: tauri::WebviewWindow,
  config: workspace_guard::WorkspaceGuardConfig,
) -> Result<workspace_guard::WorkspaceGuardConfig, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改工作区安全策略".to_string());
  }
  workspace_guard::save_guard_config(config)
}

#[tauri::command]
async fn get_dispatch_tunnel_status(
  webview: tauri::WebviewWindow,
) -> Result<dispatch_tunnel::DispatchTunnelStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看远程隧道状态".to_string());
  }
  Ok(dispatch_tunnel::get_status().await)
}

#[tauri::command]
async fn start_dispatch_tunnel(
  webview: tauri::WebviewWindow,
  mgr: State<'_, Arc<SessionManager>>,
  mode: dispatch_tunnel::DispatchTunnelMode,
) -> Result<dispatch_tunnel::DispatchTunnelStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以启动远程隧道".to_string());
  }
  let mcp_st = mgr.get_local_mcp_status();
  if !mcp_st.running {
    return Err("请先启动本地 HTTP MCP 服务，再开启外网/Tailscale 隧道".to_string());
  }
  dispatch_tunnel::start_tunnel(mode, mcp_st.port).await
}

#[tauri::command]
async fn stop_dispatch_tunnel(
  webview: tauri::WebviewWindow,
) -> Result<dispatch_tunnel::DispatchTunnelStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止远程隧道".to_string());
  }
  Ok(dispatch_tunnel::stop_tunnel().await)
}

#[tauri::command]
async fn probe_hermes_gateway_cmd(
  webview: tauri::WebviewWindow,
  base_url: String,
  api_key: Option<String>,
) -> Result<protocol_hermes::HermesHealthView, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以探测 Hermes 网关".to_string());
  }
  Ok(protocol_hermes::probe_hermes_gateway(&base_url, api_key.as_deref().unwrap_or("")).await)
}

#[tauri::command]
async fn resolve_hermes_approval_cmd(
  webview: tauri::WebviewWindow,
  base_url: String,
  api_key: Option<String>,
  run_id: String,
  decision: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以审批 Hermes 操作".to_string());
  }
  protocol_hermes::resolve_hermes_approval(&base_url, api_key.as_deref().unwrap_or(""), &run_id, &decision).await
}

#[tauri::command]
async fn probe_orca_bots_cmd(
  webview: tauri::WebviewWindow,
  binary: Option<String>,
  environment: Option<String>,
) -> Result<protocol_orca::OrcaProbeResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以探测 Orca CLI".to_string());
  }
  Ok(protocol_orca::probe_orca_bots(binary.as_deref().unwrap_or(""), environment.as_deref()).await)
}

#[tauri::command]
async fn discover_local_mcp_configs_cmd(
  webview: tauri::WebviewWindow,
) -> Result<Vec<workspace_guard::DiscoveredMcpSourceItem>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以扫描本机 MCP 配置".to_string());
  }
  Ok(workspace_guard::discover_local_mcp_configs())
}

#[tauri::command]
async fn test_mcp_server(
  webview: tauri::Webview,
  config: McpServerConfig,
) -> Result<McpToolTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试 MCP 扩展".to_string());
  }
  #[cfg(desktop)]
  {
    match mcp_bridge::list_server_tools(&config).await {
      Ok(tools) => Ok(McpToolTestResult {
        ok: true,
        tools,
        error: None,
      }),
      Err(err) => Ok(McpToolTestResult {
        ok: false,
        tools: Vec::new(),
        error: Some(err),
      }),
    }
  }
  #[cfg(not(desktop))]
  {
    let _ = config;
    Err("MCP 扩展仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn update_browser_bridge_config(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  enabled: bool,
  port: u16,
  max_agent_steps: u8,
  require_approval_for_sensitive: bool,
  regenerate_token: Option<bool>,
) -> Result<BrowserBridgeUpdateResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置浏览器伴侣".to_string());
  }
  #[cfg(desktop)]
  {
    let (snapshot, status) = mgr
      .update_browser_bridge_config(
        &app,
        enabled,
        port,
        max_agent_steps,
        require_approval_for_sensitive,
        regenerate_token.unwrap_or(false),
      )
      .await?;
    Ok(BrowserBridgeUpdateResponse { snapshot, status })
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, enabled, port, max_agent_steps, require_approval_for_sensitive, regenerate_token);
    Err("浏览器伴侣仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn open_browser_extension_dir(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开浏览器扩展目录".to_string());
  }
  #[cfg(desktop)]
  {
    mgr.open_browser_extension_dir().await
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Err("浏览器伴侣仅支持桌面端".to_string())
  }
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ImChannelSaveResponse {
  snapshot: ManagerSnapshot,
  statuses: Vec<ImChannelRuntimeStatus>,
}

#[tauri::command]
async fn get_im_channel_statuses(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<Vec<ImChannelRuntimeStatus>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看消息通道状态".to_string());
  }
  #[cfg(desktop)]
  {
    Ok(mgr.get_im_channel_statuses().await)
  }
  #[cfg(not(desktop))]
  {
    let _ = mgr;
    Ok(Vec::new())
  }
}

#[tauri::command]
async fn save_im_channel(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  channel: ImChannelConfig,
) -> Result<ImChannelSaveResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存消息通道配置".to_string());
  }
  #[cfg(desktop)]
  {
    let (snapshot, statuses) = mgr.save_im_channel(&app, channel).await?;
    Ok(ImChannelSaveResponse { snapshot, statuses })
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, channel);
    Err("外部消息通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn delete_im_channel(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  channel_id: String,
) -> Result<ImChannelSaveResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除消息通道".to_string());
  }
  #[cfg(desktop)]
  {
    let (snapshot, statuses) = mgr.delete_im_channel(&app, channel_id).await?;
    Ok(ImChannelSaveResponse { snapshot, statuses })
  }
  #[cfg(not(desktop))]
  {
    let _ = (app, mgr, channel_id);
    Err("外部消息通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn start_wechat_ilink_qr_login(
  webview: tauri::Webview,
  base_url: Option<String>,
) -> Result<ImWechatQrStartResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发起微信扫码绑定".to_string());
  }
  #[cfg(desktop)]
  {
    crate::im_channel::start_wechat_qr_login(
      base_url
        .as_deref()
        .unwrap_or(storage::DEFAULT_WECHAT_ILINK_BASE_URL),
    )
    .await
  }
  #[cfg(not(desktop))]
  {
    let _ = base_url;
    Err("微信 iLink 通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
async fn poll_wechat_ilink_qr_login(
  webview: tauri::Webview,
  base_url: Option<String>,
  qrcode: String,
) -> Result<ImWechatQrPollResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以轮询微信扫码状态".to_string());
  }
  #[cfg(desktop)]
  {
    crate::im_channel::poll_wechat_qr_login(
      base_url
        .as_deref()
        .unwrap_or(storage::DEFAULT_WECHAT_ILINK_BASE_URL),
      &qrcode,
    )
    .await
  }
  #[cfg(not(desktop))]
  {
    let _ = (base_url, qrcode);
    Err("微信 iLink 通道仅支持桌面端".to_string())
  }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_cloud_sync_config(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  sync_passphrase: String,
  auto_sync_enabled: bool,
  auto_pull_on_startup: bool,
  auto_push_on_auth: bool,
  auto_pull_on_resume: bool,
  auto_push_interval_mins: u16,
  auto_include_proxy: bool,
  auto_include_full_config: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置云端自动同步".to_string());
  }
  mgr
    .update_cloud_sync_config(
      &app,
      config,
      &sync_passphrase,
      auto_sync_enabled,
      auto_pull_on_startup,
      auto_push_on_auth,
      auto_pull_on_resume,
      auto_push_interval_mins,
      auto_include_proxy,
      auto_include_full_config,
    )
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn export_cloud_sync_config_qr(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  sync_passphrase: String,
  auto_sync_enabled: bool,
  auto_pull_on_startup: bool,
  auto_push_on_auth: bool,
  auto_pull_on_resume: bool,
  auto_push_interval_mins: u16,
  auto_include_proxy: bool,
) -> Result<CloudSyncConfigQrResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以生成云同步配置码".to_string());
  }
  mgr
    .export_cloud_sync_config_qr(
      config,
      sync_passphrase,
      auto_sync_enabled,
      auto_pull_on_startup,
      auto_push_on_auth,
      auto_pull_on_resume,
      auto_push_interval_mins,
      auto_include_proxy,
    )
    .await
}

#[tauri::command]
async fn import_cloud_sync_config_uri(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config_uri: String,
  pull_now: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入云同步配置码".to_string());
  }
  mgr
    .import_cloud_sync_config_uri(&app, config_uri, pull_now.unwrap_or(true))
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_webdav_auto_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  sync_passphrase: String,
  auto_sync_enabled: bool,
  auto_pull_on_startup: bool,
  auto_push_interval_mins: u16,
  auto_include_proxy: bool,
  auto_include_full_config: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以配置 WebDAV 自动同步".to_string());
  }
  mgr
    .update_webdav_auto_sync(
      &app,
      &url,
      &username,
      &password,
      filename.as_deref(),
      &sync_passphrase,
      auto_sync_enabled,
      auto_pull_on_startup,
      auto_push_interval_mins,
      auto_include_proxy,
      auto_include_full_config,
    )
    .await
}

#[tauri::command]
async fn export_sync_bundle(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<ExportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导出同步备份".to_string());
  }
  mgr
    .export_sync_bundle(
      &app,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn import_sync_bundle(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  bundle_json: String,
  passphrase: String,
  include_proxy: Option<bool>,
  include_full_config: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以导入同步备份".to_string());
  }
  mgr
    .import_sync_bundle(
      &app,
      bundle_json,
      passphrase,
      include_proxy.unwrap_or(false),
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn start_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  passphrase: Option<String>,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<LanSyncShareInfo, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启局域网同步".to_string());
  }
  mgr
    .start_lan_sync_share(
      &app,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn start_relay_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  relay_url: Option<String>,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<LanSyncShareInfo, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启加密中转同步".to_string());
  }
  mgr
    .start_relay_sync_share(
      &app,
      relay_url,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn stop_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止同步共享".to_string());
  }
  mgr.stop_lan_sync_share(&app).await
}

#[tauri::command]
async fn pull_lan_sync_share(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  address: String,
  passphrase: String,
  include_proxy: Option<bool>,
  include_full_config: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取局域网同步".to_string());
  }
  mgr
    .pull_lan_sync_share(
      &app,
      address,
      passphrase,
      include_proxy.unwrap_or(false),
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn scan_sync_qr_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ScanQrResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以调用扫码同步".to_string());
  }
  mgr.scan_sync_qr_code(&app).await
}

#[tauri::command]
async fn test_cloud_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
) -> Result<CloudSyncTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试云端同步".to_string());
  }
  mgr.test_cloud_sync(&app, config).await
}

#[tauri::command]
async fn push_cloud_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<CloudSyncPushResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以上传云端同步".to_string());
  }
  mgr
    .push_cloud_sync(
      &app,
      config,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn pull_cloud_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  config: CloudSyncRequestConfig,
  passphrase: String,
  include_proxy: Option<bool>,
  include_full_config: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取云端同步".to_string());
  }
  mgr
    .pull_cloud_sync(
      &app,
      config,
      passphrase,
      include_proxy.unwrap_or(false),
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn get_peer_account_statuses(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<Vec<crate::session_manager::PeerDeviceAccountReport>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看多端账号状态".to_string());
  }
  Ok(mgr.get_peer_account_statuses())
}

#[tauri::command]
async fn request_peer_account_statuses(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<Vec<crate::session_manager::PeerDeviceAccountReport>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以刷新多端账号状态".to_string());
  }
  mgr.request_peer_account_statuses(&app).await
}

#[tauri::command]
async fn force_sync_selected_accounts(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  account_keys: Vec<String>,
  direction: String,
  target_device_id: Option<String>,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以执行强制同步".to_string());
  }
  mgr
    .force_sync_selected_accounts(&app, account_keys, direction, target_device_id)
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn self_hosted_sync_auth(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  invite_code: Option<String>,
  turnstile_token: Option<String>,
  sync_passphrase: String,
  is_register: bool,
  sync_realtime_enabled: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以登录自建同步服务".to_string());
  }
  mgr
    .self_hosted_sync_auth(
      &app,
      url,
      username,
      password,
      invite_code,
      turnstile_token,
      sync_passphrase,
      is_register,
      sync_realtime_enabled.unwrap_or(true),
    )
    .await
}

#[tauri::command]
async fn self_hosted_sync_list_devices(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<Vec<self_hosted_sync::SelfHostedDeviceInfo>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看已登录设备".to_string());
  }
  mgr.self_hosted_sync_list_devices(&app).await
}

#[tauri::command]
async fn self_hosted_sync_revoke_device(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  device_id: String,
) -> Result<Vec<self_hosted_sync::SelfHostedDeviceInfo>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以踢出同步设备".to_string());
  }
  mgr.self_hosted_sync_revoke_device(&app, &device_id).await
}

#[tauri::command]
async fn self_hosted_sync_logout(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以退出自建同步登录".to_string());
  }
  mgr.self_hosted_sync_logout(&app).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn account_auth(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  server_url: Option<String>,
  username: String,
  password: String,
  invite_code: Option<String>,
  turnstile_token: Option<String>,
  is_register: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以登录叠号账号".to_string());
  }
  mgr
    .account_auth(
      &app,
      server_url,
      username,
      password,
      invite_code,
      turnstile_token,
      is_register,
    )
    .await
}

#[tauri::command]
async fn account_change_password(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  old_password: String,
  new_password: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改密码".to_string());
  }
  mgr
    .account_change_password(&app, old_password, new_password)
    .await
}

#[tauri::command]
async fn account_send_password_reset_code(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  server_url: Option<String>,
  email: String,
  turnstile_token: Option<String>,
) -> Result<u64, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送重置密码验证码".to_string());
  }
  mgr
    .account_send_password_reset_code(&app, server_url, email, turnstile_token)
    .await
}

#[tauri::command]
async fn account_confirm_password_reset(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  server_url: Option<String>,
  email: String,
  code: String,
  new_password: String,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重置密码".to_string());
  }
  mgr
    .account_confirm_password_reset(&app, server_url, email, code, new_password)
    .await
}

#[tauri::command]
async fn reset_cloud_e2ee_passphrase(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  new_passphrase: String,
  push_local_now: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重置加密口令".to_string());
  }
  mgr
    .reset_cloud_e2ee_passphrase(&app, new_passphrase, push_local_now)
    .await
}

#[tauri::command]
async fn account_refresh_profile(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以刷新账号状态".to_string());
  }
  mgr.account_refresh_profile(&app).await
}

#[tauri::command]
async fn account_list_devices(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<self_hosted_sync::SelfHostedDevicesResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看已登录设备".to_string());
  }
  mgr.account_list_devices(&app).await
}

#[tauri::command]
async fn account_revoke_device(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  device_id: String,
) -> Result<Vec<self_hosted_sync::SelfHostedDeviceInfo>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以踢出登录设备".to_string());
  }
  mgr.account_revoke_device(&app, &device_id).await
}

#[tauri::command]
async fn account_logout(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以退出叠号账号".to_string());
  }
  mgr.account_logout(&app).await
}

#[tauri::command]
async fn self_hosted_sync_pull_events_now(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取实时消息".to_string());
  }
  mgr.self_hosted_sync_pull_events_now(&app).await
}

#[tauri::command]
async fn test_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
) -> Result<WebDavTestResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以测试 WebDAV 同步".to_string());
  }
  mgr
    .test_webdav_sync(&app, url, username, password, filename)
    .await
}

#[tauri::command]
async fn push_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  passphrase: String,
  include_proxy: Option<bool>,
  account_keys: Option<Vec<String>>,
  include_full_config: Option<bool>,
) -> Result<WebDavPushResult, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以上传 WebDAV 同步".to_string());
  }
  mgr
    .push_webdav_sync(
      &app,
      url,
      username,
      password,
      filename,
      passphrase,
      include_proxy.unwrap_or(false),
      account_keys,
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn pull_webdav_sync(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  username: String,
  password: String,
  filename: Option<String>,
  passphrase: String,
  include_proxy: Option<bool>,
  include_full_config: Option<bool>,
) -> Result<ImportSyncBundleResponse, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取 WebDAV 同步".to_string());
  }
  mgr
    .pull_webdav_sync(
      &app,
      url,
      username,
      password,
      filename,
      passphrase,
      include_proxy.unwrap_or(false),
      include_full_config.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn select_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以切换群聊".to_string());
  }
  mgr.select_group_chat(&app, group_id).await
}

#[tauri::command]
async fn create_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  name: String,
  members: Vec<AccountKey>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以创建群聊".to_string());
  }
  mgr.create_group_chat(&app, name, members).await
}

#[tauri::command]
async fn update_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  name: String,
  members: Vec<AccountKey>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以编辑群聊".to_string());
  }
  mgr.update_group_chat(&app, group_id, name, members).await
}

#[tauri::command]
async fn delete_group_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除群聊".to_string());
  }
  mgr.delete_group_chat(&app, group_id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn send_group_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  content: String,
  target_members: Option<Vec<AccountKey>>,
  auto_channels: Option<Vec<String>>,
  attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
  reply_to_id: Option<String>,
  template_id: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以发送群聊消息".to_string());
  }
  mgr
    .send_group_message(&app, group_id, content, target_members, auto_channels, attachments, reply_to_id, template_id)
    .await
}

#[tauri::command]
async fn retry_group_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
  resume_commander: Option<bool>,
  force_retry: Option<bool>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重试群聊消息".to_string());
  }
  mgr
    .retry_group_message(
      &app,
      group_id,
      msg_id,
      resume_commander.unwrap_or(false),
      force_retry.unwrap_or(false),
    )
    .await
}

#[tauri::command]
async fn resolve_group_approval(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
  decision: String,
  input_text: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以处理群聊授权".to_string());
  }
  mgr
    .resolve_group_approval(&app, group_id, msg_id, decision, input_text)
    .await
}

#[tauri::command]
async fn load_chat_history(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  owner: String,
  before: usize,
) -> Result<Vec<storage::GroupChatMessage>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以读取历史消息".to_string());
  }
  mgr.load_chat_history(owner, before).await
}

#[tauri::command]
async fn load_cached_media(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  cache_file: String,
) -> Result<CachedMediaPayload, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以读取媒体缓存".to_string());
  }
  mgr.load_cached_media(&app, cache_file).await
}

#[tauri::command]
async fn save_cached_media_to_downloads(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  cache_file: String,
  suggested_name: Option<String>,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存附件".to_string());
  }
  mgr
    .save_cached_media_to_downloads(&app, cache_file, suggested_name)
    .await
}

#[tauri::command]
async fn save_media_url_to_downloads(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  url: String,
  suggested_name: Option<String>,
  mime_type: Option<String>,
  provider_id: Option<String>,
  account_uuid: Option<String>,
) -> Result<String, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存附件".to_string());
  }
  mgr
    .save_media_url_to_downloads(&app, url, suggested_name, mime_type, provider_id, account_uuid)
    .await
}

#[cfg(desktop)]
const DEFAULT_DESKTOP_WINDOW_WIDTH: f64 = 1360.0;
#[cfg(desktop)]
const DEFAULT_DESKTOP_WINDOW_HEIGHT: f64 = 860.0;

#[cfg(desktop)]
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
struct DesktopWindowState {
  width: f64,
  height: f64,
  #[serde(default)]
  maximized: bool,
}

#[cfg(desktop)]
fn desktop_window_state_path(app_data_dir: &std::path::Path) -> std::path::PathBuf {
  app_data_dir.join("desktop-window-state.json")
}

#[cfg(desktop)]
fn load_desktop_window_state(path: &std::path::Path) -> Option<DesktopWindowState> {
  let raw = std::fs::read_to_string(path).ok()?;
  let st: DesktopWindowState = serde_json::from_str(&raw).ok()?;
  if !st.width.is_finite()
    || !st.height.is_finite()
    || !(760.0..=7680.0).contains(&st.width)
    || !(520.0..=4320.0).contains(&st.height)
  {
    return None;
  }
  Some(st)
}

#[cfg(desktop)]
fn save_desktop_window_state(win: &tauri::Window, path: &std::path::Path) {
  if win.is_minimized().unwrap_or(false) || !win.is_visible().unwrap_or(true) {
    return;
  }
  let maximized = win.is_maximized().unwrap_or(false);
  let state = if maximized {
    let prev = load_desktop_window_state(path);
    DesktopWindowState {
      width: prev.as_ref().map(|s| s.width).unwrap_or(DEFAULT_DESKTOP_WINDOW_WIDTH),
      height: prev.as_ref().map(|s| s.height).unwrap_or(DEFAULT_DESKTOP_WINDOW_HEIGHT),
      maximized: true,
    }
  } else {
    let Ok(size) = win.inner_size() else {
      return;
    };
    let scale = win.scale_factor().unwrap_or(1.0).max(0.5);
    let w = (size.width as f64) / scale;
    let h = (size.height as f64) / scale;
    if !w.is_finite() || !h.is_finite() || w < 760.0 || h < 520.0 {
      return;
    }
    DesktopWindowState {
      width: w.round(),
      height: h.round(),
      maximized: false,
    }
  };
  if let Some(parent) = path.parent() {
    let _ = std::fs::create_dir_all(parent);
  }
  if let Ok(raw) = serde_json::to_string(&state) {
    let _ = std::fs::write(path, raw);
  }
}

fn cleanup_stale_dropped_attachments(app_data_dir: std::path::PathBuf) {
  let dir = app_data_dir.join("dropped_attachments");
  let Ok(entries) = std::fs::read_dir(&dir) else {
    return;
  };
  let now = std::time::SystemTime::now();
  let max_age = std::time::Duration::from_secs(24 * 3600);
  for entry in entries.flatten() {
    let Ok(meta) = entry.metadata() else {
      continue;
    };
    if !meta.is_file() {
      continue;
    }
    let Ok(modified) = meta.modified() else {
      continue;
    };
    if now
      .duration_since(modified)
      .is_ok_and(|age| age > max_age)
    {
      let _ = std::fs::remove_file(entry.path());
    }
  }
}

#[tauri::command]
async fn stage_dropped_attachment_chunk(
  app: AppHandle,
  webview: tauri::Webview,
  upload_id: String,
  file_name: String,
  mime_type: String,
  chunk_base64: String,
  append: bool,
  is_last: bool,
) -> Result<Option<PickedLocalAttachment>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以暂存附件".to_string());
  }
  if upload_id.is_empty()
    || upload_id.len() > 64
    || !upload_id
      .chars()
      .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
  {
    return Err("无效的上传标识".to_string());
  }
  let safe_name = std::path::Path::new(file_name.trim())
    .file_name()
    .and_then(|n| n.to_str())
    .filter(|s| !s.is_empty() && *s != "." && *s != "..")
    .unwrap_or("video.bin")
    .to_string();
  let dir = app
    .path()
    .app_data_dir()
    .map_err(|e| format!("获取应用数据目录失败: {e}"))?
    .join("dropped_attachments");
  std::fs::create_dir_all(&dir).map_err(|e| format!("创建附件暂存目录失败: {e}"))?;
  let target_path = dir.join(format!("{upload_id}_{safe_name}"));
  use base64::Engine as _;
  let bytes = base64::engine::general_purpose::STANDARD
    .decode(chunk_base64.trim())
    .map_err(|e| format!("解码附件分片失败: {e}"))?;
  use std::io::Write;
  let mut file = if append {
    std::fs::OpenOptions::new()
      .create(true)
      .append(true)
      .open(&target_path)
      .map_err(|e| format!("打开暂存附件失败: {e}"))?
  } else {
    std::fs::File::create(&target_path).map_err(|e| format!("创建暂存附件失败: {e}"))?
  };
  let cur_len = file
    .metadata()
    .map_err(|e| format!("读取暂存附件大小失败: {e}"))?
    .len();
  const MAX_STAGED_BYTES: u64 = 500 * 1024 * 1024;
  if cur_len.saturating_add(bytes.len() as u64) > MAX_STAGED_BYTES {
    let _ = std::fs::remove_file(&target_path);
    return Err("拖入文件超过 500MB 上限".to_string());
  }
  file
    .write_all(&bytes)
    .map_err(|e| format!("写入暂存附件失败: {e}"))?;
  let total_size = cur_len.saturating_add(bytes.len() as u64);
  if !is_last {
    return Ok(None);
  }
  let resolved_mime = if mime_type.trim().is_empty() {
    "application/octet-stream".to_string()
  } else {
    mime_type.trim().to_string()
  };
  Ok(Some(PickedLocalAttachment {
    name: safe_name,
    mime_type: resolved_mime,
    size: total_size,
    is_binary: true,
    text_content: None,
    data_base64: None,
    preview_data_url: None,
    local_path: Some(target_path.to_string_lossy().to_string()),
  }))
}

#[tauri::command]
async fn apply_studio_workflow_from_chat(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  mut spec: serde_json::Value,
  auto_run: bool,
) -> Result<serde_json::Value, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以创建工作流".to_string());
  }
  if let Some(obj) = spec.as_object_mut() {
    obj.insert("auto_run".to_string(), serde_json::Value::Bool(auto_run));
  }
  extensions::execute_studio_mcp_tool(
    &app,
    mgr.inner(),
    "diehao_studio_create_workflow",
    &spec,
  )
  .await
}

#[tauri::command]
async fn sync_group_message_reply(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以同步群聊回复".to_string());
  }
  mgr.sync_group_message_reply(&app, group_id, msg_id).await
}

#[tauri::command]
async fn delete_group_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除群聊消息".to_string());
  }
  mgr.delete_group_message(&app, group_id, msg_id).await
}

#[tauri::command]
async fn edit_and_resend_group_message(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  msg_id: String,
  new_content: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以编辑重发群聊消息".to_string());
  }
  mgr.edit_and_resend_group_message(&app, group_id, msg_id, new_content).await
}

#[tauri::command]
async fn search_group_messages(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  query: String,
  limit: Option<usize>,
) -> Result<Vec<crate::storage::GroupChatMessage>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可执行该操作".to_string());
  }
  mgr.search_group_messages(group_id, query, limit).await
}

#[tauri::command]
async fn reconcile_group_unconfirmed_messages(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: Option<String>,
) -> Result<usize, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可执行该操作".to_string());
  }
  mgr.reconcile_group_unconfirmed_messages(&app, group_id).await
}

#[tauri::command]
async fn clear_group_messages(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以清空群聊记录".to_string());
  }
  mgr.clear_group_messages(group_id).await
}

#[tauri::command]
async fn start_group_new_topic(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  keep_shared_context: bool,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以开启新话题".to_string());
  }
  mgr.start_group_new_topic(group_id, keep_shared_context).await
}

#[tauri::command]
async fn update_group_knowledge(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  shared_context: String,
  shared_skills: Vec<GroupSharedSkill>,
  member_roles: Vec<GroupMemberRole>,
  muse_session_mode: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存群聊知识配置".to_string());
  }
  let snap = mgr
    .update_group_knowledge(
      group_id.clone(),
      shared_context,
      shared_skills,
      member_roles,
      muse_session_mode,
    )
    .await?;
  mgr.enqueue_group_upsert_by_id(&app, &group_id).await;
  Ok(snap)
}

#[tauri::command]
async fn append_group_shared_context(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  snippet: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以沉淀群聊上下文".to_string());
  }
  let snap = mgr
    .append_group_shared_context(group_id.clone(), snippet)
    .await?;
  mgr.enqueue_group_upsert_by_id(&app, &group_id).await;
  Ok(snap)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn upsert_external_agent(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: Option<String>,
  kind: ExternalAgentKind,
  name: String,
  base_url: String,
  api_key: String,
  model: String,
  command: String,
  args: Vec<String>,
  workdir: Option<String>,
  provider_preset: Option<String>,
  supports_vision: Option<bool>,
  enable_computer_use: Option<bool>,
  avatar_url: Option<String>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以管理 API / CLI 成员".to_string());
  }
  let res = mgr
    .upsert_external_agent(
      id,
      kind,
      name,
      base_url,
      api_key,
      model,
      command,
      args,
      workdir,
      provider_preset,
      supports_vision,
      enable_computer_use,
      avatar_url,
    )
    .await?;
  mgr.push_local_host_presence(&app).await;
  Ok(res)
}

#[tauri::command]
async fn fetch_openai_models(
  webview: tauri::Webview,
  base_url: String,
  api_key: String,
) -> Result<Vec<String>, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以拉取模型列表".to_string());
  }
  group_transport::fetch_openai_models(&base_url, &api_key).await
}

#[tauri::command]
async fn check_desktop_control_permissions(
  webview: tauri::Webview,
) -> Result<desktop_tools::DesktopPermissionStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以检查桌面控制权限".to_string());
  }
  Ok(desktop_tools::check_permissions())
}

#[tauri::command]
async fn get_desktop_queue_status(
  webview: tauri::Webview,
) -> Result<desktop_tools::DesktopQueueStatus, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看控制队列状态".to_string());
  }
  Ok(desktop_tools::get_desktop_queue_status())
}

#[tauri::command]
async fn open_desktop_permission_settings(
  webview: tauri::Webview,
  kind: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以打开权限设置".to_string());
  }
  desktop_tools::open_permission_settings(&kind)
}

#[tauri::command]
async fn update_computer_use_settings(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  settings: ComputerUseSettings,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改桌面控制设置".to_string());
  }
  mgr.update_computer_use_settings(&app, settings).await
}

#[tauri::command]
async fn stop_desktop_control(
  app: AppHandle,
  webview: tauri::Webview,
) -> Result<(), String> {
  use tauri::Emitter;

  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止桌面控制".to_string());
  }
  desktop_tools::trigger_emergency_stop();
  let _ = app.emit(
    "desktop-control-progress",
    desktop_tools::DesktopControlProgress {
      active: false,
      step: 0,
      max_steps: 0,
      action: "已手动停止".to_string(),
      target_name: String::new(),
    },
  );
  Ok(())
}

#[tauri::command]
async fn resolve_desktop_approval(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  approval_id: String,
  decision: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以处理桌面控制审批".to_string());
  }
  mgr
    .resolve_desktop_approval_by_id(&app, &approval_id, &decision)
    .await
}

#[tauri::command]
async fn delete_external_agent(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以删除 API / CLI 成员".to_string());
  }
  let res = mgr.delete_external_agent(id).await?;
  mgr.push_local_host_presence(&app).await;
  Ok(res)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn update_group_workflow(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  workflow_mode: GroupWorkflowMode,
  max_relay_hops: u8,
  commander: Option<AccountKey>,
  cross_member_context: Option<bool>,
  allow_relay_return: Option<bool>,
  max_revisits_per_member: Option<u8>,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以修改协作模式".to_string());
  }
  mgr
    .update_group_workflow(
      group_id,
      workflow_mode,
      max_relay_hops,
      commander,
      cross_member_context,
      allow_relay_return,
      max_revisits_per_member,
    )
    .await
}

#[tauri::command]
async fn stop_group_relay(
  app: AppHandle,
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以停止群聊接力".to_string());
  }
  mgr.stop_group_relay(&app, group_id).await
}

#[tauri::command]
async fn reset_group_thread_binding(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  group_id: String,
  member: AccountKey,
) -> Result<ManagerSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重置成员绑定会话".to_string());
  }
  mgr.reset_group_thread_binding(group_id, member).await
}

#[tauri::command]
async fn get_site_adapters(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以查看站点适配规则".to_string());
  }
  Ok(mgr.get_site_adapters().await)
}

#[tauri::command]
async fn save_site_adapter_overrides(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
  raw_json: String,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以保存站点适配规则".to_string());
  }
  mgr.save_site_adapter_overrides(raw_json).await
}

#[tauri::command]
async fn reset_site_adapter_overrides(
  mgr: State<'_, Arc<SessionManager>>,
  webview: tauri::Webview,
) -> Result<SiteAdaptersSnapshot, String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以重置站点适配规则".to_string());
  }
  mgr.reset_site_adapter_overrides().await
}

#[tauri::command]
async fn check_for_updates(app: AppHandle) -> Result<UpdateCheckResult, String> {
  updater::check_for_updates(&app).await
}

#[tauri::command]
async fn download_and_install_update(
  app: AppHandle,
  request: InstallUpdateRequest,
) -> Result<InstallUpdateOutcome, String> {
  updater::download_and_install_update(&app, request).await
}

#[tauri::command]
async fn apply_frontend_hot_update(app: AppHandle) -> Result<InstallUpdateOutcome, String> {
  hot_update::apply_frontend_hot_update(&app).await
}

#[tauri::command]
async fn rollback_frontend_hot_update(app: AppHandle) -> Result<(), String> {
  hot_update::rollback_frontend_hot_update(&app)
}

#[tauri::command]
async fn open_external_url(app: AppHandle, url: String) -> Result<(), String> {
  updater::open_external_url(&app, &url).await
}

#[tauri::command]
async fn get_community_qr(force: Option<bool>) -> Result<updater::CommunityQrInfo, String> {
  updater::fetch_community_qr(force.unwrap_or(false)).await
}

#[tauri::command]
async fn get_special_thanks(force: Option<bool>) -> Result<updater::SpecialThanksInfo, String> {
  updater::fetch_special_thanks(force.unwrap_or(false)).await
}

#[tauri::command]
async fn get_sponsors(
  manager: State<'_, Arc<SessionManager>>,
  force: Option<bool>,
) -> Result<welfare::SponsorsPayload, String> {
  Ok(manager.get_sponsors(force.unwrap_or(false)).await)
}

#[tauri::command]
async fn get_announcements(
  manager: State<'_, Arc<SessionManager>>,
  force: Option<bool>,
) -> Result<welfare::AnnouncementsPayload, String> {
  Ok(manager.get_announcements(force.unwrap_or(false)).await)
}

#[tauri::command]
async fn get_current_lottery(
  manager: State<'_, Arc<SessionManager>>,
  force: Option<bool>,
) -> Result<welfare::LotteryCurrentPayload, String> {
  Ok(manager.get_current_lottery(force.unwrap_or(false)).await)
}

#[tauri::command]
async fn get_my_wins(
  manager: State<'_, Arc<SessionManager>>,
) -> Result<welfare::MyWinsPayload, String> {
  Ok(manager.get_my_wins().await)
}

#[tauri::command]
async fn claim_lottery_win(
  manager: State<'_, Arc<SessionManager>>,
  win_id: String,
) -> Result<welfare::LotteryWinItem, String> {
  manager.claim_lottery_win(win_id).await
}

#[tauri::command]
async fn join_lottery(
  manager: State<'_, Arc<SessionManager>>,
  round_id: Option<String>,
) -> Result<welfare::LotteryJoinResult, String> {
  manager.join_lottery(round_id).await
}

#[tauri::command]
async fn get_server_turnstile_config(
  manager: State<'_, Arc<SessionManager>>,
  server_url: Option<String>,
) -> Result<welfare::TurnstilePublicConfig, String> {
  manager.get_server_turnstile_config(server_url).await
}

#[tauri::command]
async fn send_account_email_code(
  manager: State<'_, Arc<SessionManager>>,
  email: String,
  turnstile_token: Option<String>,
) -> Result<String, String> {
  manager.send_account_email_code(email, turnstile_token).await
}

#[tauri::command]
async fn bind_account_email(
  manager: State<'_, Arc<SessionManager>>,
  email: String,
  code: String,
) -> Result<String, String> {
  manager.bind_account_email(email, code).await
}

#[tauri::command]
async fn window_control(
  app: AppHandle,
  webview: tauri::Webview,
  action: String,
) -> Result<(), String> {
  if webview.label() != "manager" {
    return Err("仅账号管理页可以控制主窗口".to_string());
  }
  #[cfg(desktop)]
  {
    let Some(win) = app.get_window("main") else {
      return Ok(());
    };
    match action.as_str() {
      "start_dragging" => {
        win.start_dragging().map_err(|e| format!("窗口拖拽失败: {e}"))?;
      }
      "minimize" => {
        win.minimize().map_err(|e| format!("最小化失败: {e}"))?;
      }
      "toggle_maximize" => {
        let max = win.is_maximized().unwrap_or(false);
        if max {
          win.unmaximize().map_err(|e| format!("还原窗口失败: {e}"))?;
        } else {
          win.maximize().map_err(|e| format!("最大化失败: {e}"))?;
        }
      }
      "close" => {
        win.close().map_err(|e| format!("关闭窗口失败: {e}"))?;
      }
      _ => {}
    }
  }
  #[cfg(not(desktop))]
  let _ = (app, action);
  Ok(())
}

#[cfg(desktop)]
fn resolve_default_app_data_dir() -> Option<std::path::PathBuf> {
  #[cfg(target_os = "macos")]
  {
    return std::env::var_os("HOME").map(|home| {
      std::path::PathBuf::from(home)
        .join("Library")
        .join("Application Support")
        .join("com.ldjx.accountmanager")
    });
  }
  #[cfg(windows)]
  {
    return std::env::var_os("APPDATA")
      .map(|appdata| std::path::PathBuf::from(appdata).join("com.ldjx.accountmanager"));
  }
  #[cfg(all(not(target_os = "macos"), not(windows)))]
  {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
      return Some(std::path::PathBuf::from(xdg).join("com.ldjx.accountmanager"));
    }
    std::env::var_os("HOME").map(|home| {
      std::path::PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("com.ldjx.accountmanager")
    })
  }
}

#[cfg(desktop)]
fn extract_cue_callback_arg<I, S>(args: I) -> Option<String>
where
  I: IntoIterator<Item = S>,
  S: AsRef<str>,
{
  let mut iter = args.into_iter();
  while let Some(arg) = iter.next() {
    let s = arg.as_ref().trim();
    if s == "--cue-callback" {
      if let Some(next) = iter.next() {
        let val = next.as_ref().trim();
        if !val.is_empty() {
          return Some(val.to_string());
        }
      }
    } else if s.starts_with("cuedev://") || s.starts_with("cue://") {
      return Some(s.to_string());
    }
  }
  None
}

#[cfg(desktop)]
fn try_forward_cue_callback_from_cli() -> bool {
  use std::io::{Read, Write};

  let Some(raw_url) = extract_cue_callback_arg(std::env::args().skip(1)) else {
    return false;
  };
  let Some(app_data_dir) = resolve_default_app_data_dir() else {
    return true;
  };
  let Ok(port_raw) = std::fs::read_to_string(app_data_dir.join("cue-callback-port")) else {
    return true;
  };
  let Ok(port) = port_raw.trim().parse::<u16>() else {
    return true;
  };
  let query = url::form_urlencoded::Serializer::new(String::new())
    .append_pair("url", &raw_url)
    .finish();
  let mut stream_opt = std::net::TcpStream::connect(("127.0.0.1", port)).ok();
  if stream_opt.is_none() {
    std::thread::sleep(std::time::Duration::from_millis(150));
    stream_opt = std::net::TcpStream::connect(("127.0.0.1", port)).ok();
  }
  if let Some(mut stream) = stream_opt {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(3)));
    let req = format!(
      "GET /cue-callback?{query} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(req.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut resp = [0u8; 256];
    let _ = stream.read(&mut resp);
  }
  true
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
  let _ = crate::platform::default_rustls_crypto_provider().install_default();
  #[cfg(desktop)]
  if try_forward_cue_callback_from_cli() {
    return;
  }

  let _tokio_runtime = tokio::runtime::Builder::new_multi_thread()
    .enable_all()
    .thread_stack_size(8 * 1024 * 1024)
    .build()
    .ok()
    .inspect(|rt| {
      tauri::async_runtime::set(rt.handle().clone());
    });

  let builder = tauri::Builder::default();

  let builder = builder.register_uri_scheme_protocol("hotdist", |ctx, req| {
    if ctx.webview_label() != "manager" {
      return tauri::http::Response::builder()
        .status(403)
        .body(Vec::new())
        .expect("static 403 response");
    }
    let dir = match ctx.app_handle().path().app_data_dir() {
      Ok(d) => d,
      Err(_) => {
        return tauri::http::Response::builder()
          .status(404)
          .body(Vec::new())
          .expect("static 404 response");
      }
    };
    hot_update::serve_hotdist_request(&dir, req.uri().path())
  });

  #[cfg(desktop)]
  let builder = builder.register_uri_scheme_protocol("musespace", |_ctx, req| {
    let raw_path = req.uri().path();
    let token = raw_path.strip_prefix("/preview/").unwrap_or("").trim();
    if let Some(html) = protocol_muse::lookup_muse_space_preview_html(token) {
      tauri::http::Response::builder()
        .status(200)
        .header("Content-Type", "text/html; charset=utf-8")
        .header("Cache-Control", "no-store")
        .header(
          "Content-Security-Policy",
          "default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval' https: data: blob:; style-src 'unsafe-inline' https: data: blob:; img-src https: data: blob:; font-src https: data: blob:; media-src https: data: blob:; connect-src https: data: blob:; frame-src 'none'; form-action 'none'; base-uri 'none';",
        )
        .body(html.into_bytes())
        .unwrap_or_else(|_| {
          tauri::http::Response::builder()
            .status(500)
            .body(b"preview response error".to_vec())
            .expect("static response")
        })
    } else {
      tauri::http::Response::builder()
        .status(404)
        .header("Content-Type", "text/plain; charset=utf-8")
        .body(b"Muse Space preview not found".to_vec())
        .expect("static 404 response")
    }
  });

  #[cfg(desktop)]
  let builder = builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
    if let Some(cb_url) = extract_cue_callback_arg(args.iter().map(|s| s.as_str())) {
      if let Some(mgr) = app.try_state::<Arc<SessionManager>>() {
        let mgr_cb = Arc::clone(&mgr);
        let app_cb = app.clone();
        tauri::async_runtime::spawn(async move {
          mgr_cb.handle_cue_desktop_callback(&app_cb, &cb_url).await;
        });
      }
    }
    if let Some(win) = app.get_window("main") {
      let _ = win.unminimize();
      let _ = win.show();
      let _ = win.set_focus();
    }
  }));

  let builder = builder.plugin(tauri_plugin_notification::init());

  #[cfg(desktop)]
  let builder = builder
    .plugin(tauri_plugin_global_shortcut::Builder::new().build())
    .plugin(tauri_plugin_dialog::init());

  #[cfg(mobile)]
  let builder = builder.plugin(platform::mobile::init());

  let builder = extensions::register_plugins(builder);

  builder
    .setup(|app| {
      let app_data_dir = app.path().app_data_dir()?;
      let cleanup_dir = app_data_dir.clone();
      workspace_guard::init_workspace_guard(&app_data_dir);
      #[cfg(desktop)]
      let win_state_path = desktop_window_state_path(&app_data_dir);
      std::thread::spawn(move || cleanup_stale_dropped_attachments(cleanup_dir));
      let session_mgr = Arc::new(SessionManager::new(app_data_dir));
      app.manage(Arc::clone(&session_mgr));

      #[cfg(desktop)]
      {
        use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
        use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

        let (toggle_label, quit_label, tooltip_label) = if session_mgr.is_ui_english() {
          ("Show / Hide Window", "Quit Diehao", "Diehao · AI Account Manager")
        } else {
          ("显示 / 隐藏窗口", "退出叠号", "叠号 · AI 助手账号切换器")
        };
        let toggle_item = MenuItem::with_id(app, "tray_toggle", toggle_label, true, None::<&str>)?;
        let sep_item = PredefinedMenuItem::separator(app)?;
        let quit_item = MenuItem::with_id(app, "tray_quit", quit_label, true, None::<&str>)?;
        let tray_menu = Menu::with_items(app, &[&toggle_item, &sep_item, &quit_item])?;
        let tray_icon = match app.default_window_icon().cloned() {
          Some(icon) => icon,
          None => tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png"))?,
        };
        let win_state_path_tray = win_state_path.clone();
        let _tray = TrayIconBuilder::with_id("main-tray")
          .icon(tray_icon)
          .menu(&tray_menu)
          .tooltip(tooltip_label)
          .show_menu_on_left_click(false)
          .on_menu_event(move |app_handle, event| match event.id().as_ref() {
            "tray_toggle" => SessionManager::toggle_main_window(app_handle),
            "tray_quit" => {
              if let Some(win) = app_handle.get_window("main") {
                save_desktop_window_state(&win, &win_state_path_tray);
              }
              QUIT_REQUESTED.store(true, Ordering::SeqCst);
              app_handle.exit(0);
            }
            _ => {}
          })
          .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
              button: MouseButton::Left,
              button_state: MouseButtonState::Up,
              ..
            } = event
            {
              SessionManager::toggle_main_window(tray.app_handle());
            }
          })
          .build(app)?;
        app.manage(TrayItems {
          toggle: toggle_item,
          quit: quit_item,
        });
        #[cfg(target_os = "macos")]
        platform::disable_macos_app_nap();
        SessionManager::register_desktop_stop_shortcut(app.handle());

        let saved_win_state = load_desktop_window_state(&win_state_path);
        let init_win_w = saved_win_state
          .as_ref()
          .map(|s| s.width)
          .unwrap_or(DEFAULT_DESKTOP_WINDOW_WIDTH);
        let init_win_h = saved_win_state
          .as_ref()
          .map(|s| s.height)
          .unwrap_or(DEFAULT_DESKTOP_WINDOW_HEIGHT);
        let restore_maximized = saved_win_state.as_ref().is_some_and(|s| s.maximized);

        let main_window_builder = tauri::window::WindowBuilder::new(app, "main")
          .title(APP_TITLE)
          .inner_size(init_win_w, init_win_h)
          .min_inner_size(760.0, 520.0);
        #[cfg(target_os = "macos")]
        let main_window_builder = main_window_builder
          .title_bar_style(tauri::TitleBarStyle::Overlay)
          .hidden_title(true);
        #[cfg(windows)]
        let main_window_builder = main_window_builder.decorations(false);
        let main_window = main_window_builder.build()?;
        if let Some(monitor) = main_window
          .current_monitor()
          .ok()
          .flatten()
          .or_else(|| main_window.primary_monitor().ok().flatten())
        {
          let scale = monitor.scale_factor().max(0.5);
          let wa = monitor.work_area();
          let wa_w = (wa.size.width as f64) / scale;
          let wa_h = (wa.size.height as f64) / scale;
          if wa_w > 100.0 && wa_h > 100.0 {
            let cur_w = main_window
              .inner_size()
              .ok()
              .map(|s| (s.width as f64) / scale)
              .unwrap_or(init_win_w);
            let cur_h = main_window
              .inner_size()
              .ok()
              .map(|s| (s.height as f64) / scale)
              .unwrap_or(init_win_h);
            let max_w = (wa_w - 16.0).max(wa_w.min(760.0)).min(wa_w);
            let max_h = (wa_h - 16.0).max(wa_h.min(520.0)).min(wa_h);
            let target_w = cur_w.min(max_w).max(1.0);
            let target_h = cur_h.min(max_h).max(1.0);
            let shrunk = target_w + 1.0 < cur_w || target_h + 1.0 < cur_h;
            if shrunk {
              let _ = main_window.set_size(tauri::LogicalSize::new(target_w, target_h));
            }
            let target_phys_w = (target_w * scale).round() as i32;
            let target_phys_h = (target_h * scale).round() as i32;
            let pos_x = wa.position.x + ((wa.size.width as i32 - target_phys_w) / 2).max(0);
            let pos_y = wa.position.y + ((wa.size.height as i32 - target_phys_h) / 2).max(0);
            if shrunk || cfg!(windows) {
              let _ = main_window.set_position(tauri::PhysicalPosition::new(pos_x, pos_y));
            }
          }
        }
        let initial_zoom = session_mgr.ui_zoom_factor();
        #[cfg(target_os = "macos")]
        platform::position_macos_traffic_lights(
          &main_window,
          28.0 * initial_zoom,
          39.0 * initial_zoom,
        );

        #[cfg(windows)]
        let win_wv_base_dir = app
          .path()
          .app_local_data_dir()
          .or_else(|_| app.path().app_data_dir())?;
        #[cfg(windows)]
        let win_use_sw = platform::windows_manager_should_use_sw_render(&win_wv_base_dir);
        #[cfg(windows)]
        let win_sw_flag_path = platform::windows_manager_sw_flag_path(&win_wv_base_dir);

        let build_manager_wv = |#[allow(unused_variables)] sw_mode: bool| {
          let builder =
            tauri::webview::WebviewBuilder::new("manager", tauri::WebviewUrl::App("index.html".into()))
              .disable_drag_drop_handler()
              .on_navigation(|url| {
                url.as_str() == "about:blank"
                  || url.as_str() == "about:srcdoc"
                  || url.scheme() == "tauri"
                  || url.scheme() == "musespace"
                  || url.domain() == Some("tauri.localhost")
                  || url.domain() == Some("musespace.localhost")
                  || (cfg!(dev) && url.host_str() == Some("localhost"))
              });
          #[cfg(windows)]
          let builder = {
            let args = platform::windows_manager_webview_args(sw_mode);
            if sw_mode {
              let wv_dir = win_wv_base_dir.join("manager-webview2-safe");
              let _ = std::fs::create_dir_all(&wv_dir);
              builder
                .data_directory(wv_dir)
                .additional_browser_args(&args)
                .initialization_script("window.__maamForcePerfMode = true;")
            } else {
              builder.additional_browser_args(&args)
            }
          };
          builder
        };

        #[cfg(windows)]
        let init_child_size: tauri::Size = main_window
          .inner_size()
          .ok()
          .filter(|s| s.width > 0 && s.height > 0)
          .map(Into::into)
          .unwrap_or_else(|| tauri::LogicalSize::new(1240.0, 800.0).into());

        #[cfg(windows)]
        let (win_in_sw, _manager_wv) = match main_window.add_child(
          build_manager_wv(win_use_sw),
          tauri::PhysicalPosition::new(0, 0),
          init_child_size,
        ) {
          Ok(wv) => (win_use_sw, wv),
          Err(_) if !win_use_sw => {
            if let Some(parent) = win_sw_flag_path.parent() {
              let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&win_sw_flag_path, b"1");
            (
              true,
              main_window.add_child(
                build_manager_wv(true),
                tauri::PhysicalPosition::new(0, 0),
                init_child_size,
              )?,
            )
          }
          Err(err) => return Err(err.into()),
        };
        #[cfg(not(windows))]
        let _manager_wv = main_window.add_child(
          build_manager_wv(false),
          tauri::LogicalPosition::new(0.0, 0.0),
          main_window
            .inner_size()
            .ok()
            .filter(|s| s.width > 0 && s.height > 0)
            .map(|s| {
              let sc = main_window.scale_factor().unwrap_or(1.0).max(0.5);
              tauri::LogicalSize::new((s.width as f64) / sc, (s.height as f64) / sc)
            })
            .unwrap_or_else(|| tauri::LogicalSize::new(1240.0, 800.0)),
        )?;
        #[cfg(windows)]
        {
          let sw_recreate_started = Arc::new(AtomicBool::new(win_in_sw));
          let trigger_sw_recreate: Arc<dyn Fn() + Send + Sync> = {
            let app_rec = app.handle().clone();
            let mgr_rec = Arc::clone(&session_mgr);
            let wv_base_rec = win_wv_base_dir.clone();
            let sw_flag_rec = win_sw_flag_path.clone();
            let gate_rec = Arc::clone(&sw_recreate_started);
            Arc::new(move || {
              if gate_rec.swap(true, Ordering::SeqCst) {
                return;
              }
              let app_inner = app_rec.clone();
              let mgr_inner = Arc::clone(&mgr_rec);
              let wv_base_inner = wv_base_rec.clone();
              let sw_flag_inner = sw_flag_rec.clone();
              tauri::async_runtime::spawn(async move {
                if let Some(parent) = sw_flag_inner.parent() {
                  let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(&sw_flag_inner, b"1");
                if let Some(old_wv) = app_inner.get_webview("manager") {
                  platform::reset_windows_manager_zorder_guard();
                  let _ = old_wv.close();
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                let Some(win) = app_inner.get_window("main") else {
                  return;
                };
                let size: tauri::Size = win
                  .inner_size()
                  .ok()
                  .filter(|s| s.width > 0 && s.height > 0)
                  .map(Into::into)
                  .unwrap_or_else(|| tauri::LogicalSize::new(1240.0, 800.0).into());
                let safe_dir = wv_base_inner.join("manager-webview2-safe");
                let _ = std::fs::create_dir_all(&safe_dir);
                let safe_args = platform::windows_manager_webview_args(true);
                let safe_builder =
                  tauri::webview::WebviewBuilder::new("manager", tauri::WebviewUrl::App("index.html".into()))
                    .disable_drag_drop_handler()
                    .data_directory(safe_dir)
                    .additional_browser_args(&safe_args)
                    .initialization_script("window.__maamForcePerfMode = true;")
                    .on_navigation(|url| {
                      url.as_str() == "about:blank"
                        || url.as_str() == "about:srcdoc"
                        || url.scheme() == "tauri"
                        || url.scheme() == "musespace"
                        || url.domain() == Some("tauri.localhost")
                        || url.domain() == Some("musespace.localhost")
                        || (cfg!(dev) && url.host_str() == Some("localhost"))
                    });
                if let Ok(new_wv) = win.add_child(
                  safe_builder,
                  tauri::PhysicalPosition::new(0, 0),
                  size,
                ) {
                  platform::configure_windows_manager_webview_background(&new_wv);
                  platform::lock_windows_manager_webview_zoom(&new_wv, mgr_inner.ui_zoom_factor());
                  platform::attach_windows_manager_recovery(&new_wv, sw_flag_inner, None);
                  mgr_inner.recompute_desktop_bounds(&app_inner).await;
                }
              });
            })
          };

          platform::configure_windows_manager_webview_background(&_manager_wv);
          platform::lock_windows_manager_webview_zoom(&_manager_wv, initial_zoom);
          platform::attach_windows_manager_recovery(
            &_manager_wv,
            win_sw_flag_path.clone(),
            if win_in_sw {
              None
            } else {
              Some(Arc::clone(&trigger_sw_recreate))
            },
          );
          let app_wd = app.handle().clone();
          let mgr_wd = Arc::clone(&session_mgr);
          let trigger_wd = Arc::clone(&trigger_sw_recreate);
          tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(12)).await;
            if MANAGER_UI_MOUNTED.load(Ordering::SeqCst) {
              return;
            }
            mgr_wd.recompute_desktop_bounds(&app_wd).await;
            if let Some(wv) = app_wd.get_webview("manager") {
              platform::force_show_and_reload_windows_webview(&wv);
            }
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            if MANAGER_UI_MOUNTED.load(Ordering::SeqCst) {
              return;
            }
            if let Some(win) = app_wd.get_window("main") {
              if win.is_minimized().unwrap_or(false) || !win.is_visible().unwrap_or(true) {
                return;
              }
            }
            trigger_wd();
          });
        }
        #[cfg(not(windows))]
        let _ = _manager_wv.set_zoom(initial_zoom);

        platform::focus_desktop_webview(&_manager_wv);

        if restore_maximized {
          let _ = main_window.maximize();
        }

        let app_for_resize = app.handle().clone();
        let mgr_for_resize = Arc::clone(&session_mgr);
        let resize_seq = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let save_win_seq = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let win_state_path_evt = win_state_path.clone();
        main_window.on_window_event(move |event| match event {
          tauri::WindowEvent::Resized(_)
          | tauri::WindowEvent::ScaleFactorChanged { .. } => {
            #[cfg(target_os = "macos")]
            if let Some(win) = app_for_resize.get_window("main") {
              let z = mgr_for_resize.ui_zoom_factor();
              platform::position_macos_traffic_lights(&win, 28.0 * z, 39.0 * z);
            }
            let seq = resize_seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
            let seq_ref = Arc::clone(&resize_seq);
            let app_inner = app_for_resize.clone();
            let mgr_inner = Arc::clone(&mgr_for_resize);
            tauri::async_runtime::spawn(async move {
              tokio::time::sleep(std::time::Duration::from_millis(16)).await;
              if seq_ref.load(Ordering::SeqCst) == seq {
                mgr_inner.recompute_desktop_bounds(&app_inner).await;
              }
            });
            let save_seq = save_win_seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
            let save_seq_ref = Arc::clone(&save_win_seq);
            let app_save = app_for_resize.clone();
            let path_save = win_state_path_evt.clone();
            tauri::async_runtime::spawn(async move {
              tokio::time::sleep(std::time::Duration::from_millis(400)).await;
              if save_seq_ref.load(Ordering::SeqCst) == save_seq {
                if let Some(win) = app_save.get_window("main") {
                  save_desktop_window_state(&win, &path_save);
                }
              }
            });
          }
          tauri::WindowEvent::Focused(focused) => {
            mgr_for_resize.set_main_window_focused(*focused);
            #[cfg(target_os = "macos")]
            if let Some(win) = app_for_resize.get_window("main") {
              let z = mgr_for_resize.ui_zoom_factor();
              platform::position_macos_traffic_lights(&win, 28.0 * z, 39.0 * z);
            }
            if *focused {
              let app_inner = app_for_resize.clone();
              let mgr_inner = Arc::clone(&mgr_for_resize);
              tauri::async_runtime::spawn(async move {
                mgr_inner.recompute_desktop_bounds(&app_inner).await;
                if crate::singbox_sidecar::has_bypass_route_changed() {
                  let _ = mgr_inner.sync_singbox_runtime(&app_inner).await;
                }
                mgr_inner.trigger_silent_sync(&app_inner, false).await;
                mgr_inner.trigger_cloud_pull_on_resume(&app_inner, 60_000);
              });
            }
          }
          tauri::WindowEvent::CloseRequested { api, .. } => {
            if let Some(win) = app_for_resize.get_window("main") {
              save_desktop_window_state(&win, &win_state_path_evt);
            }
            mgr_for_resize.trigger_telemetry_flush();
            if !QUIT_REQUESTED.load(Ordering::SeqCst) && mgr_for_resize.minimize_to_tray_enabled() {
              api.prevent_close();
              mgr_for_resize.set_main_window_focused(false);
              if let Some(win) = app_for_resize.get_window("main") {
                let _ = win.hide();
              }
            }
          }
          _ => {}
        });
      }

      #[cfg(mobile)]
      {
        let _ = APP_TITLE;
        let mobile_wv = tauri::WebviewWindowBuilder::new(
          app,
          "manager",
          tauri::WebviewUrl::App("index.html".into()),
        )
        .build()?;
        #[cfg(target_os = "ios")]
        let _ = mobile_wv.set_zoom(session_mgr.ui_zoom_factor());
        let app_for_mobile = app.handle().clone();
        let mgr_for_mobile = Arc::clone(&session_mgr);
        mobile_wv.on_window_event(move |event| {
          if let tauri::WindowEvent::Focused(true) = event {
            mgr_for_mobile.trigger_cloud_pull_on_resume(&app_for_mobile, 60_000);
          }
        });
      }

      {
        use tauri::Emitter;
        use tauri_plugin_notification::NotificationExt;
        let app_notif = app.handle().clone();
        let mgr_notif = Arc::clone(&session_mgr);
        let _ = app.notification().on_action(move |performed| {
          if performed.action_id() == "dismiss" {
            return;
          }
          #[cfg(desktop)]
          if let Some(win) = app_notif.get_window("main") {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
          }
          if let Some(notif_id) = performed.notification().map(|n| n.id()) {
            if let Some(target) = mgr_notif.take_notification_target(notif_id) {
              let _ = app_notif.emit("notification-open-target", &target);
            }
          }
        });
      }

      let app_for_boot = app.handle().clone();
      let mgr_for_boot = Arc::clone(&session_mgr);
      #[cfg(desktop)]
      if matches!(
        std::env::var("MAAM_PROTOCOL_SMOKE_TEST").as_deref(),
        Ok("1") | Ok("cue")
      ) {
        let app_smoke = app.handle().clone();
        let mgr_smoke = Arc::clone(&session_mgr);
        tauri::async_runtime::spawn(async move {
          mgr_smoke.run_protocol_smoke_test(&app_smoke).await;
        });
      }
      if site_adapters::has_server_configured() {
        let adapters_dir = app.path().app_data_dir()?;
        tauri::async_runtime::spawn(async move {
          site_adapters::sync_remote_adapters(adapters_dir).await;
        });
      }
      if let Ok(bus_data_dir) = app.path().app_data_dir() {
        crate::muse_bus::MusePeerGraph::global().init_storage(&bus_data_dir);
        crate::muse_auto_relogin::MuseAutoReloginManager::global().init_storage(&bus_data_dir);
      }
      crate::muse_bus::MuseLocalBus::global().start(app.handle().clone(), Arc::clone(&session_mgr));
      session_mgr.start_observability_loop();
      #[cfg(desktop)]
      {
        let app_for_route = app.handle().clone();
        let mgr_for_route = Arc::clone(&session_mgr);
        tauri::async_runtime::spawn(async move {
          loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            if crate::singbox_sidecar::has_bypass_route_changed() {
              let _ = mgr_for_route.sync_singbox_runtime(&app_for_route).await;
            }
          }
        });
      }
      tauri::async_runtime::spawn(async move {
        mgr_for_boot.run_startup_tasks(&app_for_boot).await;
      });

      Ok(())
    })
    .invoke_handler(tauri::generate_handler![
      get_manager_state,
      mark_manager_ui_painted,
      select_provider,
      add_account,
      batch_import_accounts,
      trim_webview_caches,
      get_custom_profiles_dir,
      set_custom_profiles_dir,
      start_muse_pc_node,
      stop_muse_pc_node,
      get_muse_pc_node_status,
      list_muse_pc_nodes,
      set_extra_desktop_webviews,
      set_muse_auto_relogin_config,
      get_muse_auto_relogin_status,
      relogin_muse_account,
      test_muse_mail_connection,
      relogin_all_expired_muse_accounts,
      start_muse_relay,
      stop_muse_relay,
      get_muse_relay_status,
      list_muse_relays,
      rename_account,
      test_account_proxy,
      check_ip_purity,
      update_relay_proxy_settings,
      fetch_subscription_nodes,
      save_proxy_pool,
      rotate_account_proxy_session,
      delete_proxy_pool,
      test_proxy_pool,
      check_accounts_proxy_health,
      copy_account_cookie,
      import_account_cookies,
      start_cue_browser_login,
      import_cue_token_or_cookies,
      refresh_cue_account_status,
      get_cue_agent_overview,
      update_cue_account_settings,
      restart_cue_screen_live,
      keep_cue_screen_live,
      stop_cue_screen_live,
      open_cue_cloud_computer,
      sync_cue_agents,
      select_cue_agent,
      save_cue_custom_role,
      delete_cue_custom_role,
      logout_cue_account,
      start_xiaodou_qr_login,
      poll_xiaodou_qr_login,
      logout_xiaodou_account,
      start_dot_browser_login,
      cancel_dot_browser_login,
      complete_dot_oauth_callback,
      logout_dot_account,
      start_gemini_browser_login,
      cancel_gemini_browser_login,
      start_pickle_google_login,
      start_pickle_oauth_login,
      send_pickle_phone_code,
      verify_pickle_phone_code,
      launch_local_pickle_client,
      import_pickle_from_local_client,
      verify_pickle_second_factor,
      send_pickle_second_factor_sms,
      cancel_pickle_second_factor,
      import_pickle_session_tokens,
      refresh_pickle_account_status,
      logout_pickle_account,
      get_tdlib_runtime_status,
      install_tdlib_runtime,
      start_telegram_account,
      get_telegram_account_state,
      request_telegram_qr_login,
      send_telegram_phone_number,
      submit_telegram_auth_code,
      submit_telegram_auth_password,
      logout_telegram_account,
      stop_telegram_account,
      load_telegram_chats,
      get_telegram_chat_history,
      send_telegram_message,
      update_telegram_fingerprint,
      regenerate_telegram_fingerprint,
      fetch_telegram_settings_data,
      update_telegram_profile,
      terminate_telegram_device_session,
      terminate_other_telegram_sessions,
      optimize_telegram_storage,
      send_xiaodou_sms_code,
      login_xiaodou_sms_code,
      open_xiaodou_sso_login,
      check_xiaodou_login_status,
      cancel_cue_browser_waiting,
      reopen_hark_browser_login,
      cancel_hark_browser_waiting,
      send_cue_direct_message,
      clear_cue_direct_chat,
      set_account_lightweight_chat,
      prewarm_account,
      batch_set_lightweight_chat,
      send_direct_message,
      resolve_direct_approval,
      clear_direct_chat,
      switch_plugin_direct_mode_topic,
      cancel_direct_message,
      retry_direct_message,
      export_chat_markdown,
      set_protocol_capture_enabled,
      export_protocol_capture,
      remove_account,
      batch_remove_accounts,
      reorder_accounts,
      batch_set_account_group,
      rename_account_group,
      reorder_providers,
      reorder_group_chats,
      reload_account,
      clear_account_data,
      clear_account_video_cooldown,
      set_user_avatar,
      reveal_downloaded_file,
      pick_download_directory,
      switch_account,
      send_keep_alive_chitchat,
      set_modal_active,
      get_window_last_input_tick,
      focus_manager_webview,
      open_muse_network_url,
      get_muse_network_peers,
      connect_muse_network_pair,
      send_muse_network_message,
      start_muse_hub_batch_connect,
      stop_muse_hub_batch_connect,
      get_muse_hub_batch_status,
      get_muse_local_bus_info,
      start_muse_topology_file_connect,
      sync_muse_topology_groups,
      generate_muse_star_topology,
      get_muse_star_topology,
      start_short_video_job,
      stop_short_video_job,
      get_short_video_job,
      list_short_video_jobs,
      check_ffmpeg_available,
      open_short_video_output_dir,
      assign_muse_topology_proxies,
      set_ui_zoom,
      set_desktop_drawer_open,
      set_desktop_resizing,
      set_desktop_left_pane_width,
      set_app_theme,
      set_app_language,
      open_official_site,
      resolve_uuid_conflict,
      dismiss_notice,
      trigger_quota_sync,
      update_app_settings,
      translate_text,
      test_reply_notification,
      switch_direct_chat_topic,
      delete_direct_chat_topic,
      save_prompt_template,
      delete_prompt_template,
      upsert_note,
      delete_note,
      export_note_markdown,
      set_ai_note_access,
      resolve_ai_note_action,
      undo_ai_note_action,
      add_custom_provider,
      delete_custom_provider,
      update_webdav_auto_sync,
      update_cloud_sync_config,
      export_cloud_sync_config_qr,
      import_cloud_sync_config_uri,
      select_group_chat,
      create_group_chat,
      update_group_chat,
      delete_group_chat,
      send_group_message,
      retry_group_message,
      resolve_group_approval,
      load_cached_media,
      load_chat_history,
      save_cached_media_to_downloads,
      save_media_url_to_downloads,
      stage_dropped_attachment_chunk,
      apply_studio_workflow_from_chat,
      sync_group_message_reply,
      delete_group_message,
      edit_and_resend_group_message,
      search_group_messages,
      reconcile_group_unconfirmed_messages,
      clear_group_messages,
      start_group_new_topic,
      update_group_knowledge,
      append_group_shared_context,
      upsert_external_agent,
      delete_external_agent,
      fetch_openai_models,
      check_desktop_control_permissions,
      get_desktop_queue_status,
      open_desktop_permission_settings,
      update_computer_use_settings,
      stop_desktop_control,
      resolve_desktop_approval,
      get_local_mcp_status,
      update_local_mcp_server,
      upsert_mcp_server,
      delete_mcp_server,
      test_mcp_server,
      get_workspace_guard_state,
      set_workspace_guard_config,
      discover_local_mcp_configs_cmd,
      probe_hermes_gateway_cmd,
      resolve_hermes_approval_cmd,
      probe_orca_bots_cmd,
      get_dispatch_tunnel_status,
      start_dispatch_tunnel,
      stop_dispatch_tunnel,
      pick_local_attachment_files,
      read_clipboard_image,
      convert_heic_to_jpeg,
      update_group_workflow,
      stop_group_relay,
      preview_commander_dispatch_from_last_reply,
      batch_dispatch_group_tasks,
      reassign_group_task_message,
      patrol_and_nudge_group_tasks,
      scan_local_skills,
      batch_deploy_skill_to_members,
      list_proxy_pool_regions,
      assign_proxy_pool_by_regions,
      align_account_timezones_from_proxies,
      update_aihub_guard_settings,
      open_detached_tool_window,
      list_desktop_ai_targets,
      send_text_to_desktop_ai,
      reset_group_thread_binding,
      get_site_adapters,
      save_site_adapter_overrides,
      reset_site_adapter_overrides,
      check_for_updates,
      download_and_install_update,
      apply_frontend_hot_update,
      rollback_frontend_hot_update,
      get_community_qr,
      get_special_thanks,
      get_sponsors,
      get_announcements,
      get_current_lottery,
      get_my_wins,
      claim_lottery_win,
      join_lottery,
      send_account_email_code,
      bind_account_email,
      get_server_turnstile_config,
      window_control,
      open_external_url,
      export_sync_bundle,
      import_sync_bundle,
      start_lan_sync_share,
      start_relay_sync_share,
      stop_lan_sync_share,
      pull_lan_sync_share,
      scan_sync_qr_code,
      test_webdav_sync,
      push_webdav_sync,
      pull_webdav_sync,
      test_cloud_sync,
      push_cloud_sync,
      pull_cloud_sync,
      self_hosted_sync_auth,
      get_peer_account_statuses,
      request_peer_account_statuses,
      force_sync_selected_accounts,
      self_hosted_sync_list_devices,
      self_hosted_sync_revoke_device,
      self_hosted_sync_logout,
      self_hosted_sync_pull_events_now,
      account_auth,
      account_change_password,
      account_send_password_reset_code,
      account_confirm_password_reset,
      reset_cloud_e2ee_passphrase,
      account_refresh_profile,
      account_list_devices,
      account_revoke_device,
      account_logout,
      get_browser_bridge_status,
      update_browser_bridge_config,
      open_browser_extension_dir,
      get_im_channel_statuses,
      save_im_channel,
      delete_im_channel,
      start_wechat_ilink_qr_login,
      poll_wechat_ilink_qr_login,
      record_telemetry_feature,
      record_client_diagnostic_log,
      build_diagnostic_preview,
      export_diagnostic_bundle,
      submit_diagnostic_report,
    ])
    .build(tauri::generate_context!())
    .expect("error while building tauri application")
    .run(|app_handle, event| {
      if matches!(event, tauri::RunEvent::Exit) {
        #[cfg(desktop)]
        if let Some(mgr) = app_handle.try_state::<Arc<SessionManager>>() {
          mgr.shutdown_local_services();
        }
        extensions::on_app_exit();
        protocol_telegram::shutdown_all_telegram_sessions();
        singbox_sidecar::shutdown_all();
        dispatch_tunnel::stop_tunnel_sync();
      }
      #[cfg(target_os = "macos")]
      if let tauri::RunEvent::Reopen {
        has_visible_windows: false,
        ..
      } = event
      {
        if let Some(win) = app_handle.get_window("main") {
          let _ = win.unminimize();
          let _ = win.show();
          let _ = win.set_focus();
        }
      }
      #[cfg(mobile)]
      if let tauri::RunEvent::Resumed = event {
        if let Some(mgr) = app_handle.try_state::<Arc<SessionManager>>() {
          mgr.trigger_cloud_pull_on_resume(app_handle, 60_000);
        }
      }
      #[cfg(all(not(target_os = "macos"), not(mobile)))]
      let _ = app_handle;
    });
}
