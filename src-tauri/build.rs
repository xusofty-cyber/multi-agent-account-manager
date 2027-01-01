const APP_COMMANDS: &[&str] = &[
  "get_manager_state",
  "mark_manager_ui_painted",
  "select_provider",
  "add_account",
  "batch_import_accounts",
  "trim_webview_caches",
  "get_custom_profiles_dir",
  "set_custom_profiles_dir",
  "start_muse_pc_node",
  "stop_muse_pc_node",
  "get_muse_pc_node_status",
  "list_muse_pc_nodes",
  "set_extra_desktop_webviews",
  "set_muse_auto_relogin_config",
  "get_muse_auto_relogin_status",
  "relogin_muse_account",
  "test_muse_mail_connection",
  "relogin_all_expired_muse_accounts",
  "start_muse_relay",
  "stop_muse_relay",
  "get_muse_relay_status",
  "list_muse_relays",
  "rename_account",
  "test_account_proxy",
  "check_ip_purity",
  "update_relay_proxy_settings",
  "fetch_subscription_nodes",
  "check_accounts_proxy_health",
  "save_proxy_pool",
  "rotate_account_proxy_session",
  "delete_proxy_pool",
  "test_proxy_pool",
  "copy_account_cookie",
  "import_account_cookies",
  "start_cue_browser_login",
  "import_cue_token_or_cookies",
  "refresh_cue_account_status",
  "get_cue_agent_overview",
  "update_cue_account_settings",
  "restart_cue_screen_live",
  "keep_cue_screen_live",
  "stop_cue_screen_live",
  "open_cue_cloud_computer",
  "sync_cue_agents",
  "select_cue_agent",
  "save_cue_custom_role",
  "delete_cue_custom_role",
  "logout_cue_account",
  "start_xiaodou_qr_login",
  "poll_xiaodou_qr_login",
  "logout_xiaodou_account",
  "start_dot_browser_login",
  "cancel_dot_browser_login",
  "complete_dot_oauth_callback",
  "logout_dot_account",
  "start_gemini_browser_login",
  "cancel_gemini_browser_login",
  "start_pickle_google_login",
  "start_pickle_oauth_login",
  "send_pickle_phone_code",
  "verify_pickle_phone_code",
  "launch_local_pickle_client",
  "import_pickle_from_local_client",
  "verify_pickle_second_factor",
  "send_pickle_second_factor_sms",
  "cancel_pickle_second_factor",
  "import_pickle_session_tokens",
  "refresh_pickle_account_status",
  "logout_pickle_account",
  "get_tdlib_runtime_status",
  "install_tdlib_runtime",
  "start_telegram_account",
  "get_telegram_account_state",
  "request_telegram_qr_login",
  "send_telegram_phone_number",
  "submit_telegram_auth_code",
  "submit_telegram_auth_password",
  "logout_telegram_account",
  "stop_telegram_account",
  "load_telegram_chats",
  "get_telegram_chat_history",
  "send_telegram_message",
  "update_telegram_fingerprint",
  "regenerate_telegram_fingerprint",
  "fetch_telegram_settings_data",
  "update_telegram_profile",
  "terminate_telegram_device_session",
  "terminate_other_telegram_sessions",
  "optimize_telegram_storage",
  "send_xiaodou_sms_code",
  "login_xiaodou_sms_code",
  "open_xiaodou_sso_login",
  "check_xiaodou_login_status",
  "cancel_cue_browser_waiting",
  "reopen_hark_browser_login",
  "cancel_hark_browser_waiting",
  "send_cue_direct_message",
  "clear_cue_direct_chat",
  "set_account_lightweight_chat",
  "prewarm_account",
  "batch_set_lightweight_chat",
  "send_direct_message",
  "resolve_direct_approval",
  "clear_direct_chat",
  "cancel_direct_message",
  "retry_direct_message",
  "export_chat_markdown",
  "set_protocol_capture_enabled",
  "export_protocol_capture",
  "remove_account",
  "batch_remove_accounts",
  "reorder_accounts",
  "batch_set_account_group",
  "rename_account_group",
  "reorder_providers",
  "reorder_group_chats",
  "reload_account",
  "clear_account_data",
  "clear_account_video_cooldown",
  "set_user_avatar",
  "record_client_diagnostic_log",
  "build_diagnostic_preview",
  "export_diagnostic_bundle",
  "submit_diagnostic_report",
  "get_workspace_guard_state",
  "set_workspace_guard_config",
  "discover_local_mcp_configs_cmd",
  "probe_hermes_gateway_cmd",
  "resolve_hermes_approval_cmd",
  "probe_orca_bots_cmd",
  "get_dispatch_tunnel_status",
  "start_dispatch_tunnel",
  "stop_dispatch_tunnel",
  "read_clipboard_image",
  "convert_heic_to_jpeg",
  "get_desktop_queue_status",
  "reveal_downloaded_file",
  "pick_download_directory",
  "switch_account",
  "send_keep_alive_chitchat",
  "set_modal_active",
  "get_window_last_input_tick",
  "focus_manager_webview",
  "open_muse_network_url",
  "get_muse_network_peers",
  "connect_muse_network_pair",
  "send_muse_network_message",
  "start_muse_hub_batch_connect",
  "stop_muse_hub_batch_connect",
  "get_muse_hub_batch_status",
  "get_muse_local_bus_info",
  "start_muse_topology_file_connect",
  "sync_muse_topology_groups",
  "generate_muse_star_topology",
  "get_muse_star_topology",
  "start_short_video_job",
  "stop_short_video_job",
  "get_short_video_job",
  "list_short_video_jobs",
  "check_ffmpeg_available",
  "open_short_video_output_dir",
  "assign_muse_topology_proxies",
  "set_ui_zoom",
  "set_desktop_drawer_open",
  "set_desktop_resizing",
  "set_desktop_left_pane_width",
  "set_app_theme",
  "set_app_language",
  "open_official_site",
  "resolve_uuid_conflict",
  "dismiss_notice",
  "trigger_quota_sync",
  "update_app_settings",
  "translate_text",
  "test_reply_notification",
  "switch_direct_chat_topic",
  "delete_direct_chat_topic",
  "save_prompt_template",
  "delete_prompt_template",
  "upsert_note",
  "delete_note",
  "export_note_markdown",
  "set_ai_note_access",
  "resolve_ai_note_action",
  "undo_ai_note_action",
  "add_custom_provider",
  "delete_custom_provider",
  "update_webdav_auto_sync",
  "update_cloud_sync_config",
  "export_cloud_sync_config_qr",
  "import_cloud_sync_config_uri",
  "select_group_chat",
  "create_group_chat",
  "update_group_chat",
  "delete_group_chat",
  "send_group_message",
  "retry_group_message",
  "resolve_group_approval",
  "load_cached_media",
  "load_chat_history",
  "save_cached_media_to_downloads",
  "save_media_url_to_downloads",
  "stage_dropped_attachment_chunk",
  "apply_studio_workflow_from_chat",
  "sync_group_message_reply",
  "clear_group_messages",
  "start_group_new_topic",
  "update_group_knowledge",
  "append_group_shared_context",
  "upsert_external_agent",
  "delete_external_agent",
  "update_group_workflow",
  "reset_group_thread_binding",
  "get_site_adapters",
  "save_site_adapter_overrides",
  "reset_site_adapter_overrides",
  "check_for_updates",
  "download_and_install_update",
  "apply_frontend_hot_update",
  "rollback_frontend_hot_update",
  "get_community_qr",
  "get_special_thanks",
  "get_sponsors",
  "get_announcements",
  "get_current_lottery",
  "get_my_wins",
  "claim_lottery_win",
  "join_lottery",
  "send_account_email_code",
  "bind_account_email",
  "get_server_turnstile_config",
  "record_telemetry_feature",
  "window_control",
  "open_external_url",
  "export_sync_bundle",
  "import_sync_bundle",
  "start_lan_sync_share",
  "start_relay_sync_share",
  "stop_lan_sync_share",
  "pull_lan_sync_share",
  "scan_sync_qr_code",
  "test_webdav_sync",
  "push_webdav_sync",
  "pull_webdav_sync",
  "test_cloud_sync",
  "push_cloud_sync",
  "pull_cloud_sync",
  "self_hosted_sync_auth",
  "self_hosted_sync_list_devices",
  "self_hosted_sync_revoke_device",
  "self_hosted_sync_logout",
  "self_hosted_sync_pull_events_now",
  "account_auth",
  "account_change_password",
  "account_send_password_reset_code",
  "account_confirm_password_reset",
  "reset_cloud_e2ee_passphrase",
  "account_refresh_profile",
  "account_list_devices",
  "account_revoke_device",
  "account_logout",
  "get_browser_bridge_status",
  "update_browser_bridge_config",
  "open_browser_extension_dir",
  "get_im_channel_statuses",
  "save_im_channel",
  "delete_im_channel",
  "start_wechat_ilink_qr_login",
  "poll_wechat_ilink_qr_login",
  "fetch_openai_models",
  "check_desktop_control_permissions",
  "open_desktop_permission_settings",
  "update_computer_use_settings",
  "stop_desktop_control",
  "resolve_desktop_approval",
  "get_local_mcp_status",
  "update_local_mcp_server",
  "upsert_mcp_server",
  "delete_mcp_server",
  "test_mcp_server",
  "pick_local_attachment_files",
  "stop_group_relay",
  "preview_commander_dispatch_from_last_reply",
  "batch_dispatch_group_tasks",
  "reassign_group_task_message",
  "patrol_and_nudge_group_tasks",
  "scan_local_skills",
  "batch_deploy_skill_to_members",
  "list_proxy_pool_regions",
  "assign_proxy_pool_by_regions",
  "align_account_timezones_from_proxies",
  "update_aihub_guard_settings",
  "open_detached_tool_window",
  "list_desktop_ai_targets",
  "send_text_to_desktop_ai",
  "get_desktop_queue_status",
  "read_clipboard_image",
  "convert_heic_to_jpeg",
  "record_client_diagnostic_log",
  "build_diagnostic_preview",
  "export_diagnostic_bundle",
  "submit_diagnostic_report",
  "get_workspace_guard_state",
  "set_workspace_guard_config",
  "discover_local_mcp_configs_cmd",
  "probe_hermes_gateway_cmd",
  "resolve_hermes_approval_cmd",
  "probe_orca_bots_cmd",
  "get_dispatch_tunnel_status",
  "start_dispatch_tunnel",
  "stop_dispatch_tunnel",
];

fn inject_local_build_env() {
  const KEYS: &[&str] = &[
    "DIEHAO_SERVER_URL",
    "DIEHAO_PRO_PUBLIC_KEY_B64",
    "DIEHAO_EDITION",
    "MAAM_RELAY_URL",
  ];
  for key in KEYS {
    println!("cargo:rerun-if-env-changed={key}");
  }
  println!("cargo:rerun-if-changed=src/extensions_local/pro.env");
  println!("cargo:rerun-if-changed=../.env.local");

  let mut resolved = std::collections::HashMap::<String, String>::new();
  for env_path in ["src/extensions_local/pro.env", "../.env.local"] {
    let Ok(raw) = std::fs::read_to_string(env_path) else {
      continue;
    };
    for line in raw.lines() {
      let trimmed = line.trim();
      if trimmed.is_empty() || trimmed.starts_with('#') {
        continue;
      }
      let trimmed = trimmed.strip_prefix("export ").map(str::trim).unwrap_or(trimmed);
      let Some((k, v)) = trimmed.split_once('=') else {
        continue;
      };
      let k = k.trim();
      if !KEYS.contains(&k) {
        continue;
      }
      let mut val = v.trim();
      if (val.starts_with('"') && val.ends_with('"')) || (val.starts_with('\'') && val.ends_with('\'')) {
        if val.len() >= 2 {
          val = &val[1..val.len() - 1];
        }
      }
      let val = val.trim();
      if !val.is_empty() {
        resolved.insert(k.to_string(), val.to_string());
      }
    }
  }

  for key in KEYS {
    let from_process = std::env::var(key).ok().map(|s| !s.trim().is_empty()).unwrap_or(false);
    if !from_process {
      if let Some(val) = resolved.get(*key) {
        println!("cargo:rustc-env={key}={val}");
      }
    }
  }
}

fn main() {
  inject_local_build_env();
  if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if matches!(arch.as_str(), "aarch64" | "x86_64") {
      println!("cargo:rustc-link-arg=-Wl,-z,max-page-size=16384");
    }
  }
  if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("ios") {
    let out_dir = std::env::var("OUT_DIR").expect("missing OUT_DIR");
    let target = std::env::var("TARGET").expect("missing TARGET");
    println!("cargo:rerun-if-changed=mobile-sing-box");
    println!("cargo:rerun-if-changed=mobile-sing-box/build.sh");
    println!("cargo:rerun-if-changed=mobile-sing-box/go.mod");
    println!("cargo:rerun-if-changed=mobile-sing-box/go.sum");
    println!("cargo:rerun-if-changed=mobile-sing-box/main.go");
    println!("cargo:rerun-if-env-changed=DEVELOPER_DIR");
    let status = std::process::Command::new("bash")
      .args(["mobile-sing-box/build.sh", "ios", &out_dir, &target])
      .status()
      .expect("failed to execute the mobile sing-box build");
    assert!(status.success(), "failed to build mobile sing-box");
    println!("cargo:rustc-link-search=native={out_dir}");
    println!("cargo:rustc-link-lib=static=diehao_sing_box");
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
    println!("cargo:rustc-link-lib=framework=Security");
    println!("cargo:rustc-link-lib=framework=SystemConfiguration");
    println!("cargo:rustc-link-lib=resolv");
  }
  println!("cargo:rustc-check-cfg=cfg(has_local_extensions)");
  println!("cargo:rerun-if-changed=src/extensions_local");
  println!("cargo:rerun-if-changed=src/extensions_local/mod.rs");
  println!("cargo:rerun-if-changed=src/extensions_local/commands.txt");

  let mut attributes = tauri_build::Attributes::new()
    .app_manifest(tauri_build::AppManifest::new().commands(APP_COMMANDS));

  let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
  let is_desktop = target_os != "android" && target_os != "ios";
  if is_desktop && std::path::Path::new("src/extensions_local/mod.rs").exists() {
    println!("cargo:rustc-cfg=has_local_extensions");
    if let Ok(raw) = std::fs::read_to_string("src/extensions_local/commands.txt") {
      let refs: Vec<&'static str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| -> &'static str { Box::leak(line.to_string().into_boxed_str()) })
        .collect();
      if !refs.is_empty() {
        let leaked: &'static [&'static str] = Box::leak(refs.into_boxed_slice());
        attributes = attributes.plugin(
          "pro",
          tauri_build::InlinedPlugin::new().commands(leaked),
        );
      }
    }
  }

  if target_os == "windows" && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
    // Ensure Windows executables (including `cargo test --lib`) embed the ComCtl32 v6 dependency
    // required by TaskDialogIndirect.
    println!(
      "cargo:rustc-link-arg=/MANIFESTDEPENDENCY:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'"
    );
  }

  tauri_build::try_build(attributes).expect("failed to run tauri-build");
}
