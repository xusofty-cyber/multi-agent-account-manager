#[cfg(all(has_local_extensions, desktop))]
#[path = "extensions_local/mod.rs"]
mod local;

#[cfg_attr(not(all(has_local_extensions, desktop)), allow(dead_code))]
pub struct InboundRemoteToolCall {
  pub call_id: String,
  pub source_device_id: String,
  pub tool: String,
  pub args: serde_json::Value,
  pub approved_by_user: bool,
}

pub fn is_remote_control_sync_allowed(sync_url: &str) -> bool {
  #[cfg(all(has_local_extensions, desktop))]
  {
    local::remote_control::is_official_sync_server(sync_url)
  }
  #[cfg(not(all(has_local_extensions, desktop)))]
  {
    let _ = sync_url;
    false
  }
}

pub async fn verify_remote_control_sync_access(
  app: &tauri::AppHandle,
  sync_url: &str,
) -> Result<(), String> {
  #[cfg(all(has_local_extensions, desktop))]
  {
    local::remote_control::verify_access(app, sync_url).await
  }
  #[cfg(not(all(has_local_extensions, desktop)))]
  {
    let _ = (app, sync_url);
    Err("当前同步服务暂不支持远程指令控制电脑，仅支持同步账号、Cookie、代理池与聊天记录".to_string())
  }
}

#[cfg_attr(not(all(has_local_extensions, desktop)), allow(dead_code))]
pub fn spawn_inbound_remote_tool_call(
  app: tauri::AppHandle,
  webdav: crate::storage::WebDavConfig,
  rt: std::sync::Arc<crate::self_hosted_sync::SelfHostedRealtimeRuntime>,
  cu_settings: crate::storage::ComputerUseSettings,
  local_dev_id: String,
  call: InboundRemoteToolCall,
) {
  #[cfg(all(has_local_extensions, desktop))]
  {
    local::remote_control::spawn_inbound_tool_call(app, webdav, rt, cu_settings, local_dev_id, call);
  }
  #[cfg(not(all(has_local_extensions, desktop)))]
  {
    let _ = (app, webdav, rt, cu_settings, local_dev_id, call);
  }
}

pub async fn is_group_automation_available(app: &tauri::AppHandle) -> bool {
  #[cfg(all(has_local_extensions, desktop))]
  {
    local::group_tasks::is_group_automation_allowed(app).await
  }
  #[cfg(not(all(has_local_extensions, desktop)))]
  {
    let _ = app;
    false
  }
}

pub async fn start_pro_background_services(
  app: tauri::AppHandle,
  mgr: std::sync::Arc<crate::session_manager::SessionManager>,
) {
  #[cfg(all(has_local_extensions, desktop))]
  {
    local::start_background_services(app, mgr).await;
  }
  #[cfg(not(all(has_local_extensions, desktop)))]
  {
    let _ = (app, mgr);
  }
}

pub fn clean_task_card_title(raw: &str) -> String {
  #[cfg(all(has_local_extensions, desktop))]
  {
    local::group_tasks::clean_task_card_title(raw)
  }
  #[cfg(not(all(has_local_extensions, desktop)))]
  {
    let _ = raw;
    String::new()
  }
}

pub fn extract_deliverables_from_reply(
  content: &str,
  media: &[crate::storage::GroupMediaAttachment],
  owner: Option<&crate::storage::AccountKey>,
  owner_name: &str,
  now_ms: u64,
) -> Vec<crate::storage::TaskDeliverable> {
  #[cfg(all(has_local_extensions, desktop))]
  {
    local::group_tasks::extract_deliverables_from_reply(content, media, owner, owner_name, now_ms)
  }
  #[cfg(not(all(has_local_extensions, desktop)))]
  {
    let _ = (content, media, owner, owner_name, now_ms);
    Vec::new()
  }
}

pub fn is_studio_manual_approval(approval_id: &str, session_id: Option<&str>) -> bool {
  #[cfg(all(has_local_extensions, desktop))]
  {
    local::studio::is_manual_approval(approval_id, session_id)
  }
  #[cfg(not(all(has_local_extensions, desktop)))]
  {
    let _ = (approval_id, session_id);
    false
  }
}

pub fn register_plugins(builder: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
  #[cfg(all(has_local_extensions, desktop))]
  {
    local::register_plugins(builder)
  }
  #[cfg(not(all(has_local_extensions, desktop)))]
  {
    builder
  }
}

pub async fn sync_restored_local_gateway(
  app: tauri::AppHandle,
  mgr: std::sync::Arc<crate::session_manager::SessionManager>,
  enabled: bool,
) {
  #[cfg(all(has_local_extensions, desktop))]
  {
    if enabled {
      local::local_gateway::start_if_enabled(app, mgr).await;
    } else {
      local::local_gateway::stop_global();
    }
  }
  #[cfg(not(all(has_local_extensions, desktop)))]
  {
    let _ = (app, mgr, enabled);
  }
}

pub async fn execute_studio_mcp_tool(
  app: &tauri::AppHandle,
  mgr: &std::sync::Arc<crate::session_manager::SessionManager>,
  tool_name: &str,
  args: &serde_json::Value,
) -> Result<serde_json::Value, String> {
  #[cfg(all(has_local_extensions, desktop))]
  {
    local::studio::commands::execute_studio_tool(app, mgr, tool_name, args).await
  }
  #[cfg(not(all(has_local_extensions, desktop)))]
  {
    let _ = (app, mgr, tool_name, args);
    Err("当前版本未启用创意工作台扩展".to_string())
  }
}

pub fn on_app_exit() {
  #[cfg(all(has_local_extensions, desktop))]
  local::on_app_exit();
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct SyncPluginReconcileSummary {
  pub auto_installed: Vec<String>,
  pub pending_manual: Vec<String>,
}

#[cfg_attr(not(all(has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub fn has_plugin_runtime() -> bool {
  cfg!(all(has_local_extensions, feature = "pro-plugins"))
}

pub fn reload_and_sync_plugins(app_data_dir: &std::path::Path) {
  #[cfg(all(has_local_extensions, feature = "pro-plugins"))]
  {
    let _ = local::agent_plugins::reload_and_sync_plugins(app_data_dir);
  }
  #[cfg(not(all(has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = app_data_dir;
  }
}

pub fn clear_plugin_account_kv(
  app_data_dir: &std::path::Path,
  provider_id: &crate::providers::ProviderId,
  uuid: &str,
  clear_all: bool,
) -> Result<(), String> {
  #[cfg(all(has_local_extensions, feature = "pro-plugins"))]
  {
    if clear_all {
      local::agent_plugins::clear_plugin_account_kv(app_data_dir, provider_id, uuid)
    } else {
      local::agent_plugins::clear_plugin_session_kv(app_data_dir, provider_id, uuid)
    }
  }
  #[cfg(not(all(has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (app_data_dir, provider_id, uuid, clear_all);
    Ok(())
  }
}

pub fn is_plugin_media_download_host(
  provider_id: &crate::providers::ProviderId,
  host: &str,
) -> bool {
  #[cfg(all(has_local_extensions, feature = "pro-plugins"))]
  {
    local::agent_plugins::is_plugin_media_download_host(provider_id, host)
  }
  #[cfg(not(all(has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (provider_id, host);
    false
  }
}

pub fn export_synced_plugin_refs(
  app_data_dir: &std::path::Path,
) -> Vec<crate::storage::SyncedPluginRef> {
  #[cfg(all(has_local_extensions, feature = "pro-plugins"))]
  {
    local::agent_plugins::export_synced_plugin_refs(app_data_dir)
  }
  #[cfg(not(all(has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = app_data_dir;
    Vec::new()
  }
}

pub async fn reconcile_synced_plugins(
  app_data_dir: &std::path::Path,
  refs: &[crate::storage::SyncedPluginRef],
) -> SyncPluginReconcileSummary {
  #[cfg(all(has_local_extensions, feature = "pro-plugins"))]
  {
    let report = local::agent_plugins::reconcile_synced_plugins(app_data_dir, refs).await;
    SyncPluginReconcileSummary {
      auto_installed: report.auto_installed,
      pending_manual: report.pending_manual,
    }
  }
  #[cfg(not(all(has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (app_data_dir, refs);
    SyncPluginReconcileSummary::default()
  }
}

#[cfg(all(has_local_extensions, feature = "pro-plugins"))]
pub fn plugin_backend_capabilities(
  provider_id: &crate::providers::ProviderId,
) -> crate::agent_backend::BackendCapabilities {
  local::agent_plugins::plugin_backend_capabilities(provider_id)
}

#[cfg(all(has_local_extensions, feature = "pro-plugins"))]
pub fn plugin_backend_requirements(
  provider_id: &crate::providers::ProviderId,
) -> crate::agent_backend::BackendRequirements {
  local::agent_plugins::plugin_backend_requirements(provider_id)
}

#[cfg(all(has_local_extensions, feature = "pro-plugins"))]
pub async fn check_plugin_auth(
  app_data_dir: &std::path::Path,
  provider_id: &crate::providers::ProviderId,
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> crate::protocol_client::ProtocolOutcome<crate::agent_backend::BackendAuthStatus> {
  match local::agent_plugins::check_plugin_auth(
    app_data_dir,
    provider_id,
    account_uuid,
    proxy_url,
    cookie_header,
  )
  .await
  {
    crate::protocol_client::ProtocolOutcome::Ok(st) => {
      crate::protocol_client::ProtocolOutcome::Ok(crate::agent_backend::BackendAuthStatus {
        display_name: st.display_name,
        avatar_url: st.avatar_url,
      })
    }
    crate::protocol_client::ProtocolOutcome::NeedsAuth(m) => {
      crate::protocol_client::ProtocolOutcome::NeedsAuth(m)
    }
    crate::protocol_client::ProtocolOutcome::FallbackWebView(m) => {
      crate::protocol_client::ProtocolOutcome::FallbackWebView(m)
    }
    crate::protocol_client::ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url,
      approval,
    } => crate::protocol_client::ProtocolOutcome::NeedsApproval {
      partial_text,
      thread_url,
      approval,
    },
  }
}

#[cfg(all(has_local_extensions, feature = "pro-plugins"))]
pub async fn fetch_plugin_quota(
  app_data_dir: &std::path::Path,
  provider_id: &crate::providers::ProviderId,
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
) -> Option<crate::agent_backend::BackendQuotaStatus> {
  local::agent_plugins::fetch_plugin_quota(
    app_data_dir,
    provider_id,
    account_uuid,
    proxy_url,
    cookie_header,
  )
  .await
  .map(|q| crate::agent_backend::BackendQuotaStatus {
    summary: q.summary,
    remaining_percent: q.remaining_percent,
  })
}

#[cfg(all(has_local_extensions, feature = "pro-plugins"))]
pub async fn send_plugin_protocol_reply(
  app_data_dir: &std::path::Path,
  provider_id: &crate::providers::ProviderId,
  account_uuid: &str,
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  prompt: &str,
  attachments: &[crate::protocol_client::DirectUploadAttachment],
  thread_id: Option<&str>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> crate::protocol_client::ProtocolOutcome<crate::protocol_client::ProtocolReply> {
  local::agent_plugins::send_plugin_protocol_reply(
    app_data_dir,
    provider_id,
    account_uuid,
    proxy_url,
    cookie_header,
    prompt,
    attachments,
    thread_id,
    progress_tx,
  )
  .await
}

#[cfg_attr(not(all(desktop, has_local_extensions)), allow(dead_code))]
#[derive(Debug, Clone)]
pub struct FingerprintCdpTabHandle {
  pub slot_id: String,
  pub port: u16,
  pub tab_id: String,
  pub url: String,
}

#[cfg_attr(not(all(desktop, has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub async fn can_use_fingerprint_group_turn(
  app: &tauri::AppHandle,
  key: &crate::storage::AccountKey,
) -> bool {
  #[cfg(all(desktop, has_local_extensions, feature = "pro-plugins"))]
  {
    local::fp_group::can_use_fingerprint_group_turn(app, key).await
  }
  #[cfg(not(all(desktop, has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (app, key);
    false
  }
}

#[cfg_attr(not(all(desktop, has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub async fn prepare_fingerprint_group_tab(
  app: &tauri::AppHandle,
  mgr: &std::sync::Arc<crate::session_manager::SessionManager>,
  key: &crate::storage::AccountKey,
  preferred_url: Option<&str>,
  navigate_to_url: Option<&str>,
) -> Result<FingerprintCdpTabHandle, String> {
  #[cfg(all(desktop, has_local_extensions, feature = "pro-plugins"))]
  {
    local::fp_group::prepare_fingerprint_group_tab(app, mgr, key, preferred_url, navigate_to_url)
      .await
  }
  #[cfg(not(all(desktop, has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (app, mgr, key, preferred_url, navigate_to_url);
    Err("当前版本未启用桌面指纹浏览器扩展".to_string())
  }
}

#[cfg_attr(not(all(desktop, has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub async fn eval_fingerprint_cdp_json(
  port: u16,
  tab_id: &str,
  js: &str,
) -> Result<serde_json::Value, String> {
  #[cfg(all(desktop, has_local_extensions, feature = "pro-plugins"))]
  {
    local::cdp_client::eval_json_on_tab(port, tab_id, js).await
  }
  #[cfg(not(all(desktop, has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (port, tab_id, js);
    Err("当前版本未启用桌面指纹浏览器扩展".to_string())
  }
}

#[cfg_attr(not(all(desktop, has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub async fn navigate_fingerprint_cdp_tab(
  port: u16,
  tab_id: &str,
  target_url: &str,
) -> Result<(), String> {
  #[cfg(all(desktop, has_local_extensions, feature = "pro-plugins"))]
  {
    local::cdp_client::navigate_tab(port, tab_id, target_url).await
  }
  #[cfg(not(all(desktop, has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (port, tab_id, target_url);
    Err("当前版本未启用桌面指纹浏览器扩展".to_string())
  }
}

#[cfg_attr(not(all(desktop, has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub async fn get_fingerprint_cdp_tab_url(port: u16, tab_id: &str) -> Option<String> {
  #[cfg(all(desktop, has_local_extensions, feature = "pro-plugins"))]
  {
    local::cdp_client::get_tab_url(port, tab_id).await
  }
  #[cfg(not(all(desktop, has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (port, tab_id);
    None
  }
}

#[cfg_attr(not(all(desktop, has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub async fn sync_fingerprint_group_cookies_quiet(
  app: &tauri::AppHandle,
  mgr: &std::sync::Arc<crate::session_manager::SessionManager>,
  slot_id: &str,
  key: &crate::storage::AccountKey,
) {
  #[cfg(all(desktop, has_local_extensions, feature = "pro-plugins"))]
  {
    local::fp_group::sync_fingerprint_group_cookies_quiet(app, mgr, slot_id, key).await;
  }
  #[cfg(not(all(desktop, has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (app, mgr, slot_id, key);
  }
}

#[cfg_attr(not(all(desktop, has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub async fn refresh_running_fp_cookies_quiet(
  app: &tauri::AppHandle,
  mgr: &std::sync::Arc<crate::session_manager::SessionManager>,
  key: &crate::storage::AccountKey,
) -> Option<String> {
  #[cfg(all(desktop, has_local_extensions, feature = "pro-plugins"))]
  {
    local::fp_group::refresh_running_fp_cookies_quiet(app, mgr, key).await
  }
  #[cfg(not(all(desktop, has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (app, mgr, key);
    None
  }
}

#[cfg_attr(not(all(desktop, has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub async fn silent_headless_refresh_fp_cookies(
  app: &tauri::AppHandle,
  mgr: &std::sync::Arc<crate::session_manager::SessionManager>,
  key: &crate::storage::AccountKey,
) -> Option<String> {
  #[cfg(all(desktop, has_local_extensions, feature = "pro-plugins"))]
  {
    local::fp_group::silent_headless_refresh_fp_cookies(app, mgr, key).await
  }
  #[cfg(not(all(desktop, has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (app, mgr, key);
    None
  }
}

#[cfg_attr(not(all(desktop, has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub fn plugin_account_prefers_fp_agent_mode(
  app_data_dir: &std::path::Path,
  key: &crate::storage::AccountKey,
) -> bool {
  #[cfg(all(desktop, has_local_extensions, feature = "pro-plugins"))]
  {
    local::fp_group::plugin_account_prefers_fp_agent_mode(app_data_dir, key)
  }
  #[cfg(not(all(desktop, has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (app_data_dir, key);
    false
  }
}

#[cfg_attr(not(all(desktop, has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub async fn ensure_fingerprint_tab_mode(port: u16, tab_id: &str, mode: &str) {
  #[cfg(all(desktop, has_local_extensions, feature = "pro-plugins"))]
  {
    local::fp_group::switch_fingerprint_tab_to_agent_mode(port, tab_id, mode).await;
  }
  #[cfg(not(all(desktop, has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (port, tab_id, mode);
  }
}

#[cfg_attr(not(all(desktop, has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub fn is_fp_browser_recently_opened(
  key: &crate::storage::AccountKey,
  within_ms: u64,
) -> bool {
  #[cfg(all(desktop, has_local_extensions, feature = "pro-plugins"))]
  {
    local::fp_group::is_fp_browser_recently_opened(key, within_ms)
  }
  #[cfg(not(all(desktop, has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (key, within_ms);
    false
  }
}

#[cfg_attr(not(all(desktop, has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub fn take_fp_browser_recently_opened(
  key: &crate::storage::AccountKey,
  within_ms: u64,
) -> bool {
  #[cfg(all(desktop, has_local_extensions, feature = "pro-plugins"))]
  {
    local::fp_group::take_fp_browser_recently_opened(key, within_ms)
  }
  #[cfg(not(all(desktop, has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (key, within_ms);
    false
  }
}

#[cfg_attr(not(all(has_local_extensions, feature = "pro-plugins")), allow(dead_code))]
pub fn invalidate_plugin_session_tokens(
  app_data_dir: &std::path::Path,
  provider_id: &crate::providers::ProviderId,
  uuid: &str,
) {
  #[cfg(all(has_local_extensions, feature = "pro-plugins"))]
  {
    local::agent_plugins::invalidate_plugin_session_tokens(app_data_dir, provider_id, uuid);
  }
  #[cfg(not(all(has_local_extensions, feature = "pro-plugins")))]
  {
    let _ = (app_data_dir, provider_id, uuid);
  }
}
