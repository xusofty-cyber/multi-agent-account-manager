use super::*;

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct DeferredWindowsCookieImport {
  pub clear_hosts: Vec<String>,
  pub specs: Vec<platform::ImportedCookieSpec>,
  pub saved_at_ms: u64,
}

pub(super) const DEFERRED_WINDOWS_COOKIES_FILE: &str = ".deferred-sync-cookies.json";

impl SessionManager {
  pub async fn select_provider(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;

    #[cfg(desktop)]
    let warm_restore = {
      let mut locked = self.inner.lock().await;
      let spec = resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      locked.active_group_id = None;
      locked.selected_provider_id = provider_id.clone();
      self.hide_foreground_slot(app, next_seq, &mut locked).await;
      if spec.info.enabled && locked.conflicts.is_empty() {
        locked
          .last_active_per_provider
          .get(&provider_id)
          .cloned()
          .filter(|k| {
            locked
              .warm_pool
              .get(k)
              .map(|e| e.paint_ready)
              .unwrap_or(false)
              && locked
                .store
                .accounts
                .iter()
                .any(|a| a.provider_id == k.provider_id && a.uuid == k.uuid)
          })
      } else {
        None
      }
    };

    #[cfg(desktop)]
    if let Some(restore_key) = warm_restore {
      return self.switch_account_internal(app, restore_key, false).await;
    }

    #[cfg(not(desktop))]
    {
      let mut locked = self.inner.lock().await;
      let _ = resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      locked.active_group_id = None;
      locked.selected_provider_id = provider_id;
      self.hide_foreground_slot(app, next_seq, &mut locked).await;
      return Ok(Self::snapshot_from_locked(&locked));
    }

    #[cfg(desktop)]
    Ok(self.get_snapshot().await)
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn add_account(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_alias: &str,
    raw_proxy_url: Option<&str>,
    raw_timezone: Option<&str>,
    raw_cookies: Option<&str>,
    raw_proxy_pool_id: Option<&str>,
    raw_proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    raw_proxy_relay_url: Option<&str>,
    proxy_skip_system_proxy: Option<bool>,
    raw_group_name: Option<&str>,
  ) -> Result<ManagerSnapshot, String> {
    let (snap_opt, _, _, _) = self
      .add_account_core(
        app,
        raw_provider,
        raw_alias,
        raw_proxy_url,
        raw_timezone,
        raw_cookies,
        raw_proxy_pool_id,
        raw_proxy_pool_node_id,
        proxy_via_relay,
        raw_proxy_relay_url,
        proxy_skip_system_proxy,
        raw_group_name,
        true,
      )
      .await?;
    crate::observability::record_feature("account.create");
    Ok(snap_opt.unwrap_or(self.get_snapshot().await))
  }

  #[allow(clippy::too_many_arguments, dead_code)]
  pub(crate) async fn add_account_inner(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_alias: &str,
    raw_proxy_url: Option<&str>,
    raw_timezone: Option<&str>,
    raw_cookies: Option<&str>,
    raw_proxy_pool_id: Option<&str>,
    raw_proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    switch_and_sync: bool,
  ) -> Result<(Option<ManagerSnapshot>, AccountKey, String, bool), String> {
    self
      .add_account_core(
        app,
        raw_provider,
        raw_alias,
        raw_proxy_url,
        raw_timezone,
        raw_cookies,
        raw_proxy_pool_id,
        raw_proxy_pool_node_id,
        proxy_via_relay,
        None,
        None,
        None,
        switch_and_sync,
      )
      .await
  }

  #[allow(clippy::too_many_arguments)]
  pub(crate) async fn add_account_inner_with_relay(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_alias: &str,
    raw_proxy_url: Option<&str>,
    raw_timezone: Option<&str>,
    raw_cookies: Option<&str>,
    raw_proxy_pool_id: Option<&str>,
    raw_proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    raw_proxy_relay_url: Option<&str>,
    proxy_skip_system_proxy: Option<bool>,
    switch_and_sync: bool,
  ) -> Result<(Option<ManagerSnapshot>, AccountKey, String, bool), String> {
    self
      .add_account_core(
        app,
        raw_provider,
        raw_alias,
        raw_proxy_url,
        raw_timezone,
        raw_cookies,
        raw_proxy_pool_id,
        raw_proxy_pool_node_id,
        proxy_via_relay,
        raw_proxy_relay_url,
        proxy_skip_system_proxy,
        None,
        switch_and_sync,
      )
      .await
  }

  #[allow(clippy::too_many_arguments)]
  async fn add_account_core(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_alias: &str,
    raw_proxy_url: Option<&str>,
    raw_timezone: Option<&str>,
    raw_cookies: Option<&str>,
    raw_proxy_pool_id: Option<&str>,
    raw_proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    raw_proxy_relay_url: Option<&str>,
    proxy_skip_system_proxy: Option<bool>,
    raw_group_name: Option<&str>,
    switch_and_sync: bool,
  ) -> Result<(Option<ManagerSnapshot>, AccountKey, String, bool), String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let spec = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?;
    if !spec.info.enabled {
      return Err(format!("{} 当前待接入，暂不支持添加内嵌账号", spec.info.name));
    }
    let trimmed = raw_alias.trim();
    let (alias, auto_alias) = if trimmed.is_empty() {
      if provider_id.is_custom() {
        let fallback_name = spec.info.short_name.trim();
        (
          if fallback_name.is_empty() {
            "自定义账号".to_string()
          } else {
            fallback_name.to_string()
          },
          false,
        )
      } else {
        ("待登录账号".to_string(), true)
      }
    } else {
      (trimmed.to_string(), false)
    };
    let clean_pool_id = raw_proxy_pool_id
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(ToString::to_string);
    let clean_pool_node_id = if clean_pool_id.is_some() {
      raw_proxy_pool_node_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
    } else {
      None
    };
    let proxy_url = if clean_pool_id.is_some() {
      None
    } else {
      platform::parse_account_proxy(raw_proxy_url.unwrap_or_default())?
        .map(|url| platform::format_account_proxy(&url))
    };
    let effective_via_relay = clean_pool_id.is_none()
      && proxy_url.is_some()
      && proxy_via_relay.unwrap_or(false);
    let proxy_relay_url = if effective_via_relay {
      match raw_proxy_relay_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(crate::singbox_sidecar::normalize_manual_relay_input(raw)?),
        None => None,
      }
    } else {
      None
    };
    let effective_skip_system_proxy = clean_pool_id.is_none()
      && proxy_url.is_some()
      && !effective_via_relay
      && proxy_skip_system_proxy.unwrap_or(false);
    let timezone = platform::parse_account_timezone(raw_timezone.unwrap_or_default())?;
    let group_name = raw_group_name.and_then(crate::storage::normalize_account_group_name);
    let mut proxy_raw = proxy_url.clone().unwrap_or_default();

    let cookie_raw_opt = raw_cookies
      .map(|s| s.trim())
      .filter(|s| !s.is_empty());

    let (parsed_cookie_specs, cookie_hint, url_opt, cookie_hosts) = {
      let hosts = spec.cookie_hosts();
      if let Some(raw_ck) = cookie_raw_opt {
        let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;
        let default_host = url
          .host_str()
          .ok_or_else(|| "服务入口域名无效".to_string())?
          .to_string();
        let specs = platform::parse_imported_cookies(
          raw_ck,
          &default_host,
          &hosts,
          (now_ms() / 1000) as i64,
        )?;
        let hint = platform::extract_identity_hint_from_cookies(&specs);
        (Some(specs), hint, Some(url), hosts)
      } else {
        (None, None, None, hosts)
      }
    };

    let (created_key, profile_dir) = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("请先处理 UUID 归属冲突后再新增账号".to_string());
      }

      let uuid = loop {
        let candidate = Uuid::new_v4().hyphenated().to_string();
        let used_in_accounts = locked.store.accounts.iter().any(|a| a.uuid == candidate);
        let used_in_cleanup = locked.store.pending_cleanup.iter().any(|k| k.uuid == candidate);
        if !used_in_accounts && !used_in_cleanup {
          break candidate;
        }
      };

      let initial_auth = if provider_id.is_custom() {
        AuthState::Authenticated
      } else if parsed_cookie_specs.is_some() {
        AuthState::Unknown
      } else {
        AuthState::LoggedOut
      };

      if let Some(ref pid) = clean_pool_id {
        if !locked.store.proxy_pools.iter().any(|p| &p.id == pid) {
          return Err("所选代理池不存在".to_string());
        }
      }

      let initial_tg_fp = if provider_id.is_telegram() {
        Some(crate::storage::generate_telegram_fingerprint(timezone.as_deref()))
      } else {
        None
      };
      let new_record = AccountRecord {
        provider_id: provider_id.clone(),
        uuid: uuid.clone(),
        alias,
        account_email: None,
        remote_user_id: None,
      totp_secret: None,
        group_name,
        created_at_ms: now_ms(),
        auto_alias,
        proxy_url,
        proxy_via_relay: effective_via_relay,
        proxy_relay_url,
        proxy_skip_system_proxy: effective_skip_system_proxy,
        proxy_pool_id: clean_pool_id.clone(),
        proxy_pool_node_id: clean_pool_node_id.clone(),
        proxy_session_nonce: None,
        timezone,
        avatar_url: None,
        quota_text: None,
        quota_percent: None,
        quota_detail: None,
        auth_state: initial_auth,
        auth_updated_at_ms: if initial_auth == AuthState::Authenticated {
          now_ms()
        } else {
          0
        },
        cookie_expires_at_ms: None,
        cookie_session_only: false,
        lightweight_chat: provider_id.is_xiaodou()
          || provider_id.is_dot()
          || provider_id.is_pickle()
          || provider_id.is_telegram()
          || crate::agent_backend::is_plugin_protocol_capable(&provider_id),
        cue_agents: Vec::new(),
        active_cue_agent_uid: None,
        video_quota_cooldown_until_ms: None,
        video_quota_cooldown_kind: None,
        video_quota_cooldown_reason: None,
        video_quota_streak: 0,
        video_completed_timestamps_ms: Vec::new(),
        video_observed_daily_cap: None,
        telegram_fingerprint: initial_tg_fp,
      };
      if new_record.proxy_pool_id.is_some() {
        if let Ok(Some(eff)) = Self::resolve_account_effective_proxy(&locked.store, &new_record) {
          proxy_raw = eff.to_string();
        }
      }
      locked.store.accounts.push(new_record);
      if let Err(err) = locked.persist_metadata() {
        locked.store.accounts.pop();
        return Err(err);
      }
      self.mark_store_dirty();
      locked.selected_provider_id = provider_id.clone();
      let dir = crate::platform::resolve_profiles_dir(&locked.app_data_dir).join(&uuid);
      (AccountKey { provider_id, uuid }, dir)
    };

    let needs_singbox_sync = effective_via_relay || clean_pool_id.is_some();
    if needs_singbox_sync {
      let _ = self.sync_singbox_runtime(app).await;
      if clean_pool_id.is_some() {
        let locked = self.inner.lock().await;
        if let Some(acc) = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == created_key.provider_id && a.uuid == created_key.uuid)
        {
          if let Ok(Some(eff)) = Self::resolve_account_effective_proxy(&locked.store, acc) {
            proxy_raw = eff.to_string();
          }
        }
      }
    }

    if let (Some(specs), Some(url)) = (parsed_cookie_specs.as_ref(), url_opt.as_ref()) {
      let write_res = self
        .write_imported_cookies_to_store(
          app,
          &created_key,
          url,
          &proxy_raw,
          &profile_dir,
          specs,
          &cookie_hosts,
        )
        .await;
      let win_cold_summary = match write_res {
        Ok(summary) => summary,
        Err(err) => {
          let mut locked = self.inner.lock().await;
          locked.cookie_identity_hints.remove(&created_key);
          locked
            .store
            .accounts
            .retain(|a| !(a.provider_id == created_key.provider_id && a.uuid == created_key.uuid));
          locked.persist_or_notify(MessageWrites::Unchanged);
          return Err(err);
        }
      };

      if created_key.provider_id.is_muse() {
        crate::protocol_muse::invalidate_account_caches(&created_key.uuid);
      }

      if let Some(hint) = cookie_hint {
        let mut locked = self.inner.lock().await;
        locked.cookie_identity_hints.insert(created_key.clone(), hint);
      }

      #[cfg(desktop)]
      if let Some(summary) = win_cold_summary {
        self.apply_cookie_expiry_summary(app, &created_key, summary).await;
      }
      #[cfg(not(desktop))]
      let _ = win_cold_summary;

      if created_key.provider_id.is_cue() {
        let _ = self.refresh_cue_account_status(app, &created_key.uuid).await;
      } else if created_key.provider_id.is_xiaodou()
        || created_key.provider_id.is_dot()
        || created_key.provider_id.is_pickle()
        || crate::agent_backend::is_plugin_protocol_capable(&created_key.provider_id)
      {
        let _ = self
          .refresh_lightweight_account_status(app, created_key.clone(), false)
          .await;
      } else {
        #[cfg(desktop)]
        if win_cold_summary.is_none() {
          self
            .refresh_account_cookie_expiry(app, created_key.clone(), true)
            .await;
        }
      }

      let resolved_alias = {
        let locked = self.inner.lock().await;
        locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == created_key.provider_id && a.uuid == created_key.uuid)
          .map(|a| a.alias.clone())
          .unwrap_or_else(|| "待登录账号".to_string())
      };

      if switch_and_sync {
        self.schedule_auth_cloud_push(app);
        let _ = self.switch_account_internal(app, created_key.clone(), false).await?;
        let snap = {
          let mut locked = self.inner.lock().await;
          locked.notice = Some("已通过 Cookie 添加一个账号".to_string());
          Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
        return Ok((Some(snap), created_key, resolved_alias, needs_singbox_sync));
      }

      return Ok((None, created_key, resolved_alias, needs_singbox_sync));
    }

    let resolved_alias = {
      let locked = self.inner.lock().await;
      locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == created_key.provider_id && a.uuid == created_key.uuid)
        .map(|a| a.alias.clone())
        .unwrap_or_else(|| "待登录账号".to_string())
    };
    if switch_and_sync {
      let snap = self.switch_account_internal(app, created_key.clone(), false).await?;
      Ok((Some(snap), created_key, resolved_alias, needs_singbox_sync))
    } else {
      Ok((None, created_key, resolved_alias, needs_singbox_sync))
    }
  }

  #[cfg(desktop)]
  async fn eval_bypass_diag_unified(
    _app: &AppHandle,
    want_bypass: bool,
    enable_ipv6: bool,
  ) -> (Option<String>, Option<String>, platform::NetworkDiag) {
    crate::singbox_sidecar::evaluate_bypass_diag(want_bypass, enable_ipv6).await
  }

  #[cfg(mobile)]
  async fn eval_bypass_diag_unified(
    app: &AppHandle,
    want_bypass: bool,
    enable_ipv6: bool,
  ) -> (Option<String>, Option<String>, platform::NetworkDiag) {
    crate::singbox_sidecar::evaluate_bypass_diag(app, want_bypass, enable_ipv6).await
  }

  #[cfg(not(any(desktop, mobile)))]
  async fn eval_bypass_diag_unified(
    _app: &AppHandle,
    _want_bypass: bool,
    _enable_ipv6: bool,
  ) -> (Option<String>, Option<String>, platform::NetworkDiag) {
    (
      None,
      None,
      platform::NetworkDiag {
        detected_tun_iface: None,
        physical_iface: None,
        tun_bypass_status: "unsupported".to_string(),
        system_proxy_url: None,
        dns_mode: Some("local".to_string()),
        node_endpoint: None,
        warnings: Vec::new(),
      },
    )
  }

  #[allow(clippy::too_many_arguments)]
  async fn finalize_proxy_test_enrichment(
    app: &AppHandle,
    result: &mut ProxyTestResult,
    sync_enrichment: bool,
    test_run_id: String,
    proxy_str: String,
    skip_system_proxy: bool,
    has_relay: bool,
    relay_label: Option<String>,
    sys_relay_url: Option<String>,
    landing_label: Option<String>,
    target_host: String,
    network_diag: Option<platform::NetworkDiag>,
    temp_guard: Option<crate::singbox_sidecar::ChildGuard>,
  ) {
    if !result.ok {
      if let Some(g) = temp_guard {
        #[cfg(mobile)]
        {
          let _ = tokio::task::spawn_blocking(move || drop(g)).await;
        }
        #[cfg(not(mobile))]
        drop(g);
      }
      return;
    }
    if sync_enrichment {
      let (exit_info, relay_info) = if let Some(ref sys_url) = sys_relay_url {
        let (e, r) = tokio::join!(
          tokio::time::timeout(
            std::time::Duration::from_secs(6),
            platform::probe_proxy_exit_ip(&proxy_str),
          ),
          tokio::time::timeout(
            std::time::Duration::from_secs(5),
            platform::probe_proxy_exit_ip_direct(sys_url),
          )
        );
        (e.ok().flatten(), r.ok().flatten())
      } else {
        (
          tokio::time::timeout(
            std::time::Duration::from_secs(6),
            platform::probe_proxy_exit_ip(&proxy_str),
          )
          .await
          .ok()
          .flatten(),
          None,
        )
      };
      if let Some((ip, loc)) = exit_info {
        result.exit_ip = Some(ip.clone());
        result.exit_location = loc;
        let purity = tokio::time::timeout(
          std::time::Duration::from_secs(7),
          platform::probe_ip_purity_with_proxy(
            &ip,
            if proxy_str.trim().is_empty() {
              None
            } else {
              Some(proxy_str.as_str())
            },
            skip_system_proxy,
          ),
        )
        .await
        .ok()
        .flatten();
        result.exit_purity = purity;
      }
      if let Some((ip, loc)) = relay_info {
        result.relay_ip = Some(ip);
        result.relay_location = loc;
      }
      if let Some(g) = temp_guard {
        #[cfg(mobile)]
        {
          let _ = tokio::task::spawn_blocking(move || drop(g)).await;
        }
        #[cfg(not(mobile))]
        drop(g);
      }
      return;
    }
    Self::spawn_proxy_test_enrichment(
      app.clone(),
      test_run_id,
      proxy_str,
      skip_system_proxy,
      has_relay,
      relay_label,
      sys_relay_url,
      landing_label,
      target_host,
      result.latency_ms,
      network_diag,
      temp_guard,
    );
  }

  #[allow(clippy::too_many_arguments)]
  fn spawn_proxy_test_enrichment(
    app: AppHandle,
    test_run_id: String,
    proxy_str: String,
    skip_system_proxy: bool,
    has_relay: bool,
    relay_label: Option<String>,
    sys_relay_url: Option<String>,
    landing_label: Option<String>,
    target_host: String,
    latency_ms: u64,
    network_diag: Option<platform::NetworkDiag>,
    temp_guard: Option<crate::singbox_sidecar::ChildGuard>,
  ) {
    tauri::async_runtime::spawn(async move {
      let _ = app.emit_to(
        "manager",
        "proxy-test-stage",
        serde_json::json!({
          "stage": "exit_ip",
          "testRunId": test_run_id,
          "hasRelay": has_relay,
          "relayLabel": relay_label,
          "landingLabel": landing_label,
          "targetHost": target_host,
          "latencyMs": latency_ms,
          "networkDiag": network_diag,
        }),
      );
      let (exit_info, relay_info) = if let Some(ref sys_url) = sys_relay_url {
        let (e, r) = tokio::join!(
          tokio::time::timeout(
            std::time::Duration::from_secs(6),
            platform::probe_proxy_exit_ip(&proxy_str),
          ),
          tokio::time::timeout(
            std::time::Duration::from_secs(5),
            platform::probe_proxy_exit_ip_direct(sys_url),
          )
        );
        (e.ok().flatten(), r.ok().flatten())
      } else {
        (
          tokio::time::timeout(
            std::time::Duration::from_secs(6),
            platform::probe_proxy_exit_ip(&proxy_str),
          )
          .await
          .ok()
          .flatten(),
          None,
        )
      };
      let (exit_ip, exit_location) = match exit_info {
        Some((ip, loc)) => (Some(ip), loc),
        None => (None, None),
      };
      let (relay_ip, relay_location) = match relay_info {
        Some((ip, loc)) => (Some(ip), loc),
        None => (None, None),
      };
      let purity_loading = exit_ip.is_some();
      let _ = app.emit_to(
        "manager",
        "proxy-test-enrichment",
        serde_json::json!({
          "testRunId": test_run_id,
          "exitIp": exit_ip,
          "exitLocation": exit_location,
          "relayIp": relay_ip,
          "relayLocation": relay_location,
          "purityLoading": purity_loading,
        }),
      );
      if let Some(ip) = exit_ip.clone() {
        let purity = tokio::time::timeout(
          std::time::Duration::from_secs(7),
          platform::probe_ip_purity_with_proxy(
            &ip,
            if proxy_str.trim().is_empty() {
              None
            } else {
              Some(proxy_str.as_str())
            },
            skip_system_proxy,
          ),
        )
        .await
        .ok()
        .flatten();
        let _ = app.emit_to(
          "manager",
          "proxy-test-enrichment",
          serde_json::json!({
            "testRunId": test_run_id,
            "exitIp": exit_ip,
            "exitLocation": exit_location,
            "relayIp": relay_ip,
            "relayLocation": relay_location,
            "exitPurity": purity,
            "purityLoading": false,
          }),
        );
      }
      if let Some(g) = temp_guard {
        #[cfg(mobile)]
        {
          let _ = tokio::task::spawn_blocking(move || drop(g)).await;
        }
        #[cfg(not(mobile))]
        drop(g);
      }
    });
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn test_account_proxy(
    &self,
    app: &AppHandle,
    raw_provider: &str,
    raw_proxy_url: &str,
    account_uuid: Option<&str>,
    proxy_pool_id: Option<&str>,
    proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    raw_proxy_relay_url: Option<&str>,
    proxy_skip_system_proxy: Option<bool>,
  ) -> Result<ProxyTestResult, String> {
    self
      .test_account_proxy_inner(
        app,
        raw_provider,
        raw_proxy_url,
        account_uuid,
        proxy_pool_id,
        proxy_pool_node_id,
        proxy_via_relay,
        raw_proxy_relay_url,
        proxy_skip_system_proxy,
        false,
      )
      .await
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn check_ip_purity(
    &self,
    app: &AppHandle,
    raw_ip: Option<&str>,
    raw_provider: Option<&str>,
    account_uuid: Option<&str>,
    proxy_pool_id: Option<&str>,
    proxy_pool_node_id: Option<&str>,
  ) -> Result<platform::IpPurityReport, String> {
    if let Some(ip) = raw_ip.map(str::trim).filter(|s| !s.is_empty()) {
      return platform::probe_ip_purity(ip)
        .await
        .ok_or_else(|| format!("未能获取到 {ip} 的纯净度情报，请稍后重试"));
    }
    let (resolved_provider, resolved_proxy, via_relay, relay_url, skip_sys, pool_id, node_id) = {
      let locked = self.inner.lock().await;
      if let (Some(pid_raw), Some(uid_raw)) = (
        raw_provider.map(str::trim).filter(|s| !s.is_empty()),
        account_uuid.map(str::trim).filter(|s| !s.is_empty()),
      ) {
        let provider_id = ProviderId::parse(pid_raw).ok_or_else(|| "无效的服务标识".to_string())?;
        let acc = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == provider_id && a.uuid == uid_raw)
          .ok_or_else(|| "未找到对应的账号记录".to_string())?;
        (
          pid_raw.to_string(),
          acc.proxy_url.clone().unwrap_or_default(),
          Some(acc.proxy_via_relay),
          acc.proxy_relay_url.clone(),
          Some(acc.proxy_skip_system_proxy),
          acc.proxy_pool_id.clone(),
          acc.proxy_pool_node_id.clone(),
        )
      } else {
        let pid = raw_provider
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .unwrap_or("muse")
          .to_string();
        (
          pid,
          String::new(),
          None,
          None,
          None,
          proxy_pool_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
          proxy_pool_node_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        )
      }
    };
    let res = self
      .test_account_proxy_inner(
        app,
        &resolved_provider,
        &resolved_proxy,
        account_uuid,
        pool_id.as_deref(),
        node_id.as_deref(),
        via_relay,
        relay_url.as_deref(),
        skip_sys,
        true,
      )
      .await?;
    if !res.ok {
      return Err(res.message);
    }
    if let Some(report) = res.exit_purity {
      return Ok(report);
    }
    let ip = res
      .exit_ip
      .ok_or_else(|| "节点已连通，但暂未获取到出口 IP".to_string())?;
    let proxy_opt = if !resolved_proxy.trim().is_empty() {
      Some(resolved_proxy.as_str())
    } else {
      None
    };
    platform::probe_ip_purity_with_proxy(&ip, proxy_opt, skip_sys.unwrap_or(false))
      .await
      .ok_or_else(|| format!("未能获取到出口 IP {ip} 的纯净度情报，请稍后重试"))
  }

  #[allow(clippy::too_many_arguments)]
  async fn test_account_proxy_inner(
    &self,
    app: &AppHandle,
    raw_provider: &str,
    raw_proxy_url: &str,
    account_uuid: Option<&str>,
    proxy_pool_id: Option<&str>,
    proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    raw_proxy_relay_url: Option<&str>,
    proxy_skip_system_proxy: Option<bool>,
    sync_enrichment: bool,
  ) -> Result<ProxyTestResult, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let entry_url = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?
      .info
      .entry_url;
    let test_run_id = format!("at-{}", now_ms());

    let clean_pool_id = proxy_pool_id.map(str::trim).filter(|s| !s.is_empty());
    let clean_pref_node_id = proxy_pool_node_id.map(str::trim).filter(|s| !s.is_empty());
    let pool_probe = if let Some(pool_id) = clean_pool_id {
      let probe_uuid = account_uuid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("probe000");

      enum PoolProbeResolution {
        Candidate((String, String, bool, Url)),
        TempSubNode {
          pool_name: String,
          node: SubscriptionNode,
          bypass_tun: bool,
          enable_ipv6: bool,
        },
        NeedsRuntimeSync,
      }

      let resolve_candidate = |store: &AccountsStoreFile| -> Result<Option<(String, String, bool, Url)>, String> {
        let acc = store
          .accounts
          .iter()
          .find(|a| a.provider_id == provider_id && a.uuid == probe_uuid);
        let resolved = Self::resolve_account_pool_route_candidates(
          store,
          pool_id,
          probe_uuid,
          provider_id.as_str(),
          acc.map(|a| a.alias.as_str()),
          acc.and_then(|a| a.proxy_session_nonce.as_deref()),
          clean_pref_node_id,
          true,
        )?;
        Ok(resolved.map(|(pool_name, candidates, active_idx, pinned, _)| {
          let (_, node_name, candidate_url) = candidates[active_idx].clone();
          (pool_name, node_name, pinned, candidate_url)
        }))
      };

      let first_try = {
        let locked = self.inner.lock().await;
        if let Some(item) = resolve_candidate(&locked.store)? {
          PoolProbeResolution::Candidate(item)
        } else {
          let pool = locked
            .store
            .proxy_pools
            .iter()
            .find(|p| p.id == pool_id)
            .ok_or_else(|| "所选代理池不存在".to_string())?;
          if let Some(pref_id) = clean_pref_node_id {
            if let Some(reason) = crate::singbox_sidecar::get_skipped_pool_node_reason(pool_id, pref_id) {
              return Err(format!("所选节点未通过 sing-box 校验：{reason}"));
            }
            if let Some(sub_node) = pool.subscription_nodes.iter().find(|n| n.id == pref_id) {
              if !sub_node.enabled {
                return Err("所选节点当前未启用，请先在代理池中勾选并保存".to_string());
              }
              PoolProbeResolution::TempSubNode {
                pool_name: pool.name.clone(),
                node: sub_node.clone(),
                bypass_tun: pool.bypass_tun,
                enable_ipv6: locked.store.settings.relay_proxy.enable_ipv6,
              }
            } else {
              return Err("所选指定节点不在当前代理池中，请重新选择或保存代理池".to_string());
            }
          } else if pool.subscription_nodes.iter().any(|n| n.enabled) {
            PoolProbeResolution::NeedsRuntimeSync
          } else {
            return Err("所选代理池内没有可用节点（如已勾选订阅节点请先保存代理池）".to_string());
          }
        }
      };

      match first_try {
        PoolProbeResolution::Candidate(item) => Some(item),
        PoolProbeResolution::TempSubNode {
          pool_name,
          node,
          bypass_tun,
          enable_ipv6,
        } => {
          let route_tag = format!("池「{}」· {} (固定)", pool_name, node.name);
          let (bypass_iface, bypass_dns, mut diag) =
            Self::eval_bypass_diag_unified(app, bypass_tun, enable_ipv6).await;
          diag.node_endpoint = Some(format!(
            "{} · {}:{}",
            node.protocol.to_ascii_uppercase(),
            node.server,
            node.port
          ));
          let target_host = Url::parse(&entry_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
          let _ = app.emit_to(
            "manager",
            "proxy-test-stage",
            serde_json::json!({
              "stage": "landing",
              "testRunId": test_run_id,
              "hasRelay": false,
              "landingLabel": node.name,
              "targetHost": target_host,
              "networkDiag": diag,
            }),
          );
          let (mut result, local_proxy, guard) =
            crate::singbox_sidecar::probe_subscription_node_temp_with_guard(
              app,
              &node,
              &entry_url,
              bypass_iface.as_deref(),
              bypass_dns.as_deref(),
              enable_ipv6,
              &route_tag,
            )
            .await?;
          result.test_run_id = Some(test_run_id.clone());
          result.network_diag = Some(diag.clone());
          let landing_label = result.landing_label.clone();
          Self::finalize_proxy_test_enrichment(
            app,
            &mut result,
            sync_enrichment,
            test_run_id,
            local_proxy,
            true,
            false,
            None,
            None,
            landing_label,
            target_host,
            Some(diag),
            guard,
          )
          .await;
          return Ok(result);
        }
        PoolProbeResolution::NeedsRuntimeSync => {
          self.sync_singbox_runtime(app).await?;
          let locked = self.inner.lock().await;
          let Some(item) = resolve_candidate(&locked.store)? else {
            return Err("所选代理池内没有可用节点（如已勾选订阅节点请先保存代理池）".to_string());
          };
          Some(item)
        }
      }
    } else {
      None
    };

    if let Some((mut pool_name, mut node_name, mut pinned, mut candidate_url)) = pool_probe {
      let local_host = candidate_url
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_string());
      let is_local_candidate = local_host
        .as_deref()
        .is_some_and(|h| h == "127.0.0.1" || h == "::1" || h.eq_ignore_ascii_case("localhost"));
      if is_local_candidate {
        let local_port = candidate_url.port_or_known_default().unwrap_or(0);
        let is_managed_singbox = crate::singbox_sidecar::is_managed_local_port(local_port);
        let connect_host = local_host.as_deref().unwrap_or("127.0.0.1");
        let port_ready = local_port > 0
          && tokio::time::timeout(
            std::time::Duration::from_millis(350),
            tokio::net::TcpStream::connect((connect_host, local_port)),
          )
          .await
          .is_ok_and(|r| r.is_ok());
        if is_managed_singbox && (!port_ready || !crate::singbox_sidecar::is_runtime_alive()) {
          if let Some(pool_id) = clean_pool_id {
            let _ = self.sync_singbox_runtime(app).await;
            let probe_uuid = account_uuid
              .map(str::trim)
              .filter(|s| !s.is_empty())
              .unwrap_or("probe000");
            let locked = self.inner.lock().await;
            let acc = locked
              .store
              .accounts
              .iter()
              .find(|a| a.provider_id == provider_id && a.uuid == probe_uuid);
            if let Ok(Some((p_name, candidates, active_idx, is_pinned, _))) =
              Self::resolve_account_pool_route_candidates(
                &locked.store,
                pool_id,
                probe_uuid,
                provider_id.as_str(),
                acc.map(|a| a.alias.as_str()),
                acc.and_then(|a| a.proxy_session_nonce.as_deref()),
                clean_pref_node_id,
                true,
              )
            {
              let (_, n_name, c_url) = candidates[active_idx].clone();
              pool_name = p_name;
              node_name = n_name;
              pinned = is_pinned;
              candidate_url = c_url;
            }
          }
        }
      }
      let route_tag = format!(
        "池「{}」· {} ({})",
        pool_name,
        node_name,
        if pinned { "固定" } else { "自动" }
      );
      let (pool_bypass_tun, enable_ipv6, node_endpoint) = {
        let locked = self.inner.lock().await;
        let pool_opt = clean_pool_id.and_then(|pid| locked.store.proxy_pools.iter().find(|p| p.id == pid));
        let bt = pool_opt.is_some_and(|p| p.bypass_tun);
        let ep = pool_opt.and_then(|p| {
          let nid = clean_pref_node_id?;
          let n = p.subscription_nodes.iter().find(|sn| sn.id == nid)?;
          Some(format!("{} · {}:{}", n.protocol.to_ascii_uppercase(), n.server, n.port))
        });
        (bt, locked.store.settings.relay_proxy.enable_ipv6, ep)
      };
      let (_bi, _bd, mut diag) =
        Self::eval_bypass_diag_unified(app, pool_bypass_tun, enable_ipv6).await;
      diag.node_endpoint = node_endpoint;
      let target_host = Url::parse(&entry_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();
      let _ = app.emit_to(
        "manager",
        "proxy-test-stage",
        serde_json::json!({
          "stage": "landing",
          "testRunId": test_run_id,
          "hasRelay": false,
          "landingLabel": node_name,
          "targetHost": target_host,
          "networkDiag": diag,
        }),
      );
      let proxy_str = candidate_url.to_string();
      let mut result = platform::test_account_proxy(&entry_url, &proxy_str).await?;
      result.landing_label = Some(node_name.clone());
      result.route_label = Some(route_tag.clone());
      result.message = format!("{route_tag} · {}", result.message);
      result.test_run_id = Some(test_run_id.clone());
      result.network_diag = Some(diag.clone());
      Self::finalize_proxy_test_enrichment(
        app,
        &mut result,
        sync_enrichment,
        test_run_id,
        proxy_str,
        false,
        false,
        None,
        None,
        Some(node_name),
        target_host,
        Some(diag),
        None,
      )
      .await;
      return Ok(result);
    }

    let (resolved, probe_session_nonce) = {
      let locked = self.inner.lock().await;
      let acc_match = account_uuid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|uid| {
          locked
            .store
            .accounts
            .iter()
            .find(|a| a.provider_id == provider_id && a.uuid == uid)
        });
      let nonce = acc_match.and_then(|a| a.proxy_session_nonce.clone());
      let resolved = platform::resolve_proxy_url_template_with_session(
        raw_proxy_url,
        provider_id.as_str(),
        acc_match.map(|a| a.uuid.as_str()).unwrap_or("probe000"),
        acc_match.map(|a| a.alias.as_str()).or(Some("probe")),
        nonce.as_deref(),
        true,
      );
      (resolved, nonce)
    };
    let _ = probe_session_nonce;

    let parsed_single = platform::parse_account_proxy(&resolved)?;
    let is_socks5_single = parsed_single
      .as_ref()
      .is_some_and(|u| matches!(u.scheme(), "socks5" | "socks5h"));
    let sys_pre_proxy = parsed_single
      .as_ref()
      .and_then(crate::proxy_bridge::detect_system_proxy_for_upstream);

    if proxy_via_relay.unwrap_or(false) && !resolved.trim().is_empty() {
      let (bypass_tun, enable_ipv6, global_relay_spec) = {
        let locked = self.inner.lock().await;
        (
          locked.store.settings.relay_proxy.bypass_tun,
          locked.store.settings.relay_proxy.enable_ipv6,
          crate::singbox_sidecar::resolve_relay_outbound(
            &locked.store.settings.relay_proxy,
            &locked.store.proxy_pools,
          ),
        )
      };
      let relay_spec = match raw_proxy_relay_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom_relay) => {
          let (ob, label) =
            crate::singbox_sidecar::parse_manual_relay_outbound(custom_relay, "out_relay")?;
          Some(crate::singbox_sidecar::RelayOutboundSpec {
            outbound: ob,
            bypass_tun,
            label,
            dns_servers: Vec::new(),
          })
        }
        None => global_relay_spec,
      };
      if let Some(relay_spec) = relay_spec {
        let (bypass_iface, bypass_dns, mut diag) =
          Self::eval_bypass_diag_unified(app, relay_spec.bypass_tun, enable_ipv6).await;
        if let Some(ref u) = parsed_single {
          let host = u.host_str().unwrap_or("");
          let port = u.port_or_known_default().unwrap_or(0);
          let proto = u.scheme().to_ascii_uppercase();
          if !host.is_empty() && port > 0 {
            diag.node_endpoint = Some(format!("{proto} · {host}:{port}"));
          }
        }
        let target_host = Url::parse(&entry_url)
          .ok()
          .and_then(|u| u.host_str().map(str::to_string))
          .unwrap_or_default();
        let _ = app.emit_to(
          "manager",
          "proxy-test-stage",
          serde_json::json!({
            "stage": "relay",
            "testRunId": test_run_id,
            "hasRelay": true,
            "relayLabel": relay_spec.label,
            "landingLabel": parsed_single.as_ref().and_then(|u| u.host_str().map(|h| match u.port() { Some(p) => format!("{h}:{p}"), None => h.to_string() })).unwrap_or_else(|| "落地代理".to_string()),
            "targetHost": target_host,
            "networkDiag": diag,
          }),
        );
        let (mut result, local_proxy, guard) =
          crate::singbox_sidecar::probe_chained_proxy_temp_with_guard(
            app,
            &relay_spec,
            &resolved,
            &entry_url,
            enable_ipv6,
            bypass_iface.as_deref(),
            bypass_dns.as_deref(),
          )
          .await?;
        result.test_run_id = Some(test_run_id.clone());
        result.network_diag = Some(diag.clone());
        let landing_label = result.landing_label.clone();
        Self::finalize_proxy_test_enrichment(
          app,
          &mut result,
          sync_enrichment,
          test_run_id,
          local_proxy,
          true,
          true,
          Some(relay_spec.label.clone()),
          None,
          landing_label,
          target_host,
          Some(diag),
          guard,
        )
        .await;
        return Ok(result);
      }
      if !is_socks5_single || sys_pre_proxy.is_none() {
        return Err("请填写账号前置线路代理或在「代理池」中启用全局前置线路代理（SOCKS5 模式未配置前置时可关闭此项以默认走系统代理）".to_string());
      }
    }

    let skip_sys = !proxy_via_relay.unwrap_or(false) && proxy_skip_system_proxy.unwrap_or(false);
    let direct_local_opt = if skip_sys {
      match parsed_single.as_ref() {
        Some(upstream) => Some(crate::proxy_bridge::resolve_local_http_proxy_direct(upstream)?),
        None => None,
      }
    } else {
      None
    };
    let test_proxy_str = direct_local_opt
      .as_ref()
      .map(|u| u.as_str())
      .unwrap_or(resolved.as_str());

    let target_host = Url::parse(&entry_url)
      .ok()
      .and_then(|u| u.host_str().map(str::to_string))
      .unwrap_or_default();
    let landing_target = parsed_single
      .as_ref()
      .and_then(|u| {
        u.host_str().map(|h| match u.port() {
          Some(p) => format!("{h}:{p}"),
          None => h.to_string(),
        })
      })
      .unwrap_or_else(|| "落地".to_string());
    let landing_proto = parsed_single
      .as_ref()
      .map(|u| match u.scheme() {
        "socks5" | "socks5h" | "socks" => "SOCKS5",
        "https" => "HTTPS",
        _ => "HTTP",
      })
      .unwrap_or("代理");
    let has_sys_relay = !skip_sys && sys_pre_proxy.is_some();
    let sys_relay_label = sys_pre_proxy.as_ref().map(|sys| {
      let sys_host = sys.host_str().unwrap_or("system");
      let sys_port = sys.port_or_known_default().unwrap_or(0);
      format!("系统代理({sys_host}:{sys_port})")
    });
    let (_, _, mut diag) = Self::eval_bypass_diag_unified(app, false, false).await;
    if has_sys_relay {
      diag.system_proxy_url = sys_pre_proxy.as_ref().map(|u| {
        let host = u.host_str().unwrap_or("system");
        let port = u.port_or_known_default().unwrap_or(0);
        format!("{}://{host}:{port}", u.scheme())
      });
    }
    if parsed_single.is_some() {
      diag.node_endpoint = Some(format!("{landing_proto} · {landing_target}"));
    }
    if has_sys_relay {
      let _ = app.emit_to(
        "manager",
        "proxy-test-stage",
        serde_json::json!({
          "stage": "relay",
          "testRunId": test_run_id,
          "hasRelay": true,
          "relayLabel": sys_relay_label,
          "landingLabel": landing_target,
          "targetHost": target_host,
          "networkDiag": diag,
        }),
      );
    } else {
      let _ = app.emit_to(
        "manager",
        "proxy-test-stage",
        serde_json::json!({
          "stage": "landing",
          "testRunId": test_run_id,
          "hasRelay": false,
          "landingLabel": landing_target,
          "targetHost": target_host,
          "networkDiag": diag,
        }),
      );
    }
    let mut result = platform::test_account_proxy(&entry_url, test_proxy_str).await?;
    if has_sys_relay {
      result.relay_label = sys_relay_label.clone();
    }
    result.landing_label = Some(landing_target.clone());
    let socks_route_tag = if skip_sys && parsed_single.is_some() {
      if is_socks5_single {
        Some(format!("直连 → SOCKS5({landing_target})（无前置代理）"))
      } else {
        Some(format!("直连 → {landing_target}（无前置代理）"))
      }
    } else if let Some(ref sys) = sys_pre_proxy {
      let sys_host = sys.host_str().unwrap_or("system");
      let sys_port = sys.port_or_known_default().unwrap_or(0);
      if proxy_via_relay.unwrap_or(false) && is_socks5_single {
        Some(format!(
          "未配全局前置，已走系统代理({sys_host}:{sys_port}) → {landing_proto}({landing_target})"
        ))
      } else {
        Some(format!(
          "系统代理({sys_host}:{sys_port}) → {landing_proto}({landing_target})"
        ))
      }
    } else if is_socks5_single {
      Some(format!("直连 → SOCKS5({landing_target})（未检测到系统代理）"))
    } else {
      None
    };
    if let Some(tag) = socks_route_tag {
      result.route_label = Some(tag.clone());
      result.message = format!("{tag} · {}", result.message);
    }
    result.test_run_id = Some(test_run_id.clone());
    result.network_diag = Some(diag.clone());
    Self::finalize_proxy_test_enrichment(
      app,
      &mut result,
      sync_enrichment,
      test_run_id,
      test_proxy_str.to_string(),
      skip_sys,
      has_sys_relay,
      if has_sys_relay { sys_relay_label } else { None },
      if has_sys_relay {
        sys_pre_proxy.as_ref().map(|u| u.to_string())
      } else {
        None
      },
      Some(landing_target),
      target_host,
      Some(diag),
      None,
    )
    .await;
    Ok(result)
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn update_account_settings(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    raw_alias: &str,
    raw_proxy_url: Option<&str>,
    raw_timezone: Option<&str>,
    raw_proxy_pool_id: Option<&str>,
    raw_proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    raw_proxy_relay_url: Option<&str>,
    proxy_skip_system_proxy: Option<bool>,
    raw_group_name: Option<&str>,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let alias = raw_alias.trim();
    if alias.is_empty()
      && raw_timezone.is_none()
      && raw_proxy_pool_id.is_none()
      && raw_group_name.is_none()
      && (raw_proxy_url.is_none() || !platform::SUPPORTS_ACCOUNT_PROXY)
    {
      return Err("账号别名不能为空".to_string());
    }
    let proxy_update = raw_proxy_url.map(platform::parse_account_proxy).transpose()?;
    let timezone_update = raw_timezone.map(platform::parse_account_timezone).transpose()?;

    let mut locked = self.inner.lock().await;
    let spec = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?;
    let index = locked
      .store
      .accounts
      .iter()
      .position(|a| a.provider_id == provider_id && a.uuid == uuid)
      .ok_or_else(|| "未找到匹配的账号记录".to_string())?;
    let mut updated = locked.store.accounts[index].clone();
    if !alias.is_empty() {
      if updated.account_email.is_none() {
        updated.account_email = crate::storage::normalize_account_email(&updated.alias);
      }
      updated.alias = alias.to_string();
      updated.auto_alias = false;
    }

    if let Some(raw_pid) = raw_proxy_pool_id {
      let clean_pid = raw_pid.trim();
      if clean_pid.is_empty() {
        updated.proxy_pool_id = None;
        updated.proxy_pool_node_id = None;
        if let Some(proxy) = proxy_update {
          updated.proxy_url = proxy.map(|url| platform::format_account_proxy(&url));
        }
      } else {
        if !locked.store.proxy_pools.iter().any(|p| p.id == clean_pid) {
          return Err("所选代理池不存在".to_string());
        }
        updated.proxy_pool_id = Some(clean_pid.to_string());
        updated.proxy_url = None;
        if let Some(raw_nid) = raw_proxy_pool_node_id {
          let clean_nid = raw_nid.trim();
          updated.proxy_pool_node_id = if clean_nid.is_empty() {
            None
          } else {
            Some(clean_nid.to_string())
          };
        }
      }
    } else if let Some(proxy) = proxy_update {
      updated.proxy_url = proxy.map(|url| platform::format_account_proxy(&url));
      if updated.proxy_url.is_some() {
        updated.proxy_pool_id = None;
        updated.proxy_pool_node_id = None;
      }
    } else if let Some(raw_nid) = raw_proxy_pool_node_id {
      if updated.proxy_pool_id.is_some() {
        let clean_nid = raw_nid.trim();
        updated.proxy_pool_node_id = if clean_nid.is_empty() {
          None
        } else {
          Some(clean_nid.to_string())
        };
      }
    }

    if let Some(via) = proxy_via_relay {
      updated.proxy_via_relay = via && updated.proxy_pool_id.is_none() && updated.proxy_url.is_some();
    } else if updated.proxy_pool_id.is_some() || updated.proxy_url.is_none() {
      updated.proxy_via_relay = false;
    }

    if updated.proxy_via_relay {
      if let Some(raw_relay) = raw_proxy_relay_url {
        let trimmed = raw_relay.trim();
        updated.proxy_relay_url = if trimmed.is_empty() {
          None
        } else {
          Some(crate::singbox_sidecar::normalize_manual_relay_input(trimmed)?)
        };
      }
    } else {
      updated.proxy_relay_url = None;
    }

    if updated.proxy_pool_id.is_some() || updated.proxy_url.is_none() || updated.proxy_via_relay {
      updated.proxy_skip_system_proxy = false;
    } else if let Some(skip) = proxy_skip_system_proxy {
      updated.proxy_skip_system_proxy = skip;
    }

    if let Some(tz) = timezone_update {
      updated.timezone = tz;
    } else if updated.proxy_pool_id.is_some() || updated.proxy_url.is_some() {
      let inferred_tz = if let Some(ref pid) = updated.proxy_pool_id {
        locked
          .store
          .proxy_pools
          .iter()
          .find(|p| &p.id == pid)
          .and_then(|pool| {
            updated
              .proxy_pool_node_id
              .as_deref()
              .and_then(|nid| pool.subscription_nodes.iter().find(|n| n.id == nid))
              .map(|n| crate::session_manager::aihub_enhancements::extract_proxy_region_and_timezone(&n.name).1)
              .filter(|tz| *tz != "UTC")
              .map(ToString::to_string)
              .or_else(|| {
                pool
                  .timezone
                  .as_deref()
                  .map(str::trim)
                  .filter(|s| !s.is_empty())
                  .map(ToString::to_string)
              })
          })
      } else if let Some(ref purl) = updated.proxy_url {
        let tz = crate::session_manager::aihub_enhancements::extract_proxy_region_and_timezone(purl).1;
        (tz != "UTC").then(|| tz.to_string())
      } else {
        None
      };
      if let Some(tz) = inferred_tz {
        updated.timezone = Some(tz);
      }
    }
    if let Some(raw_group) = raw_group_name {
      updated.group_name = crate::storage::normalize_account_group_name(raw_group);
    }
    let proxy_changed = updated.proxy_url != locked.store.accounts[index].proxy_url
      || updated.proxy_via_relay != locked.store.accounts[index].proxy_via_relay
      || updated.proxy_relay_url != locked.store.accounts[index].proxy_relay_url
      || updated.proxy_skip_system_proxy != locked.store.accounts[index].proxy_skip_system_proxy
      || updated.proxy_pool_id != locked.store.accounts[index].proxy_pool_id
      || updated.proxy_pool_node_id != locked.store.accounts[index].proxy_pool_node_id;
    let timezone_changed = updated.timezone != locked.store.accounts[index].timezone;
    if (proxy_changed || timezone_changed) && !locked.conflicts.is_empty() {
      return Err("请先处理 UUID 归属冲突后再修改代理或时区".to_string());
    }
    if proxy_changed && updated.video_quota_cooldown_kind.as_deref() == Some("region") {
      updated.video_quota_cooldown_until_ms = None;
      updated.video_quota_cooldown_kind = None;
      updated.video_quota_cooldown_reason = None;
      updated.video_quota_streak = 0;
    }
    if updated == locked.store.accounts[index] {
      return Ok(Self::snapshot_from_locked(&locked));
    }
    let previous = std::mem::replace(&mut locked.store.accounts[index], updated);
    if let Err(err) = locked.persist_metadata() {
      locked.store.accounts[index] = previous;
      return Err(err);
    }
    if locked.store.accounts[index].proxy_pool_id.is_some() {
      crate::proxy_bridge::set_account_pool_skip_system_proxy(
        &locked.store.accounts[index].uuid,
        locked.store.accounts[index].proxy_skip_system_proxy,
      );
    }

    #[cfg(desktop)]
    if proxy_changed || timezone_changed {
      let key = AccountKey {
        provider_id: provider_id.clone(),
        uuid: uuid.clone(),
      };
      let native_stage = Self::uses_native_direct_stage(&locked.store.accounts[index]);
      let was_active = locked.active_slot.as_ref().is_some_and(|slot| slot.account_key == key);
      locked.prewarm_failed.remove(&key);
      if let Some(entry) = locked.warm_pool.remove(&key) {
        Self::close_warm_entry(app, entry);
      }
      if was_active && !native_stage {
        let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.hide_foreground_slot(app, next_seq, &mut locked).await;
        locked.notice = None;
        let account = locked.store.accounts[index].clone();
        let app_data_dir = locked.app_data_dir.clone();
        let view_instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
        drop(locked);
        let _ = self.sync_singbox_runtime(app).await;
        return self
          .open_desktop_session(app, account, app_data_dir, next_seq, view_instance_id, false)
          .await;
      } else {
        Self::apply_desktop_layout_locked(app, &locked);
      }
    }

    if let Some(slot) = &locked.active_slot {
      if slot.committed && slot.account_key.provider_id == provider_id && slot.account_key.uuid == uuid {
        let title = format!("{} · {}", spec.info.short_name, locked.store.accounts[index].alias);
        #[cfg(desktop)]
        if let Some(main_win) = app.get_window("main") {
          let _ = main_win.set_title(&title);
        }
        #[cfg(mobile)]
        {
          let _ = crate::platform::mobile::update_account_title(app, slot.switch_seq, &title).await;
        }
      }
    }

    let snap = Self::snapshot_from_locked(&locked);
    drop(locked);
    if proxy_changed {
      let _ = self.sync_singbox_runtime(app).await;
    }
    Ok(snap)
  }

  pub async fn fetch_subscription_nodes(
    &self,
    source: &str,
  ) -> Result<Vec<SubscriptionNode>, String> {
    crate::singbox_sidecar::fetch_subscription_nodes(source).await
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn save_proxy_pool(
    &self,
    app: &AppHandle,
    pool_id: Option<&str>,
    raw_name: &str,
    raw_proxies: &[String],
    raw_timezone: Option<&str>,
    account_keys: &[AccountKey],
    subscription_url: Option<&str>,
    node_filter: Option<&str>,
    subscription_nodes: Option<Vec<SubscriptionNode>>,
    bypass_tun: bool,
    dynamic_rotating: bool,
    enable_ipv6: Option<bool>,
    account_node_assignments: Option<Vec<ProxyPoolAccountAssignment>>,
  ) -> Result<ManagerSnapshot, String> {
    let name = raw_name.trim();
    if name.is_empty() {
      return Err("代理池名称不能为空".to_string());
    }
    let has_nonempty_manual = raw_proxies
      .iter()
      .any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'));
    let sub_nodes = subscription_nodes.unwrap_or_default();
    let has_active_sub = sub_nodes.iter().any(|n| n.enabled);
    if !has_nonempty_manual && !has_active_sub {
      return Err("请至少输入一条有效代理地址，或拉取并勾选至少 1 个订阅节点".to_string());
    }
    let proxies = if has_nonempty_manual {
      Self::expand_proxy_pool_entries(raw_proxies)?
    } else {
      Vec::new()
    };
    #[cfg(mobile)]
    if has_active_sub || proxies.iter().any(|p| crate::singbox_sidecar::parse_manual_singbox_node(p).is_some()) {
      let effective_ipv6 = if let Some(v) = enable_ipv6 {
        v
      } else {
        self.inner.lock().await.store.settings.relay_proxy.enable_ipv6
      };
      let mut all_nodes = sub_nodes.clone();
      for p in &proxies {
        if let Some(mn) = crate::singbox_sidecar::parse_manual_singbox_node(p) {
          all_nodes.push(mn);
        }
      }
      crate::singbox_sidecar::validate_subscription_nodes(&all_nodes, effective_ipv6).await?;
    }
    let timezone = raw_timezone
      .map(platform::parse_account_timezone)
      .transpose()?
      .flatten();
    let target_set: HashSet<(ProviderId, String)> = account_keys
      .iter()
      .map(|k| (k.provider_id.clone(), k.uuid.clone()))
      .collect();
    let explicit_assignments: Option<HashMap<(ProviderId, String), Option<String>>> =
      account_node_assignments.map(|list| {
        list
          .into_iter()
          .map(|item| {
            let clean_node = item
              .node_id
              .as_deref()
              .map(str::trim)
              .filter(|s| !s.is_empty())
              .map(ToString::to_string);
            ((item.member.provider_id, item.member.uuid), clean_node)
          })
          .collect()
      });

    let (resolved_id, prev_pool, prev_account_bindings, prev_enable_ipv6, snap) = {
      let mut locked = self.inner.lock().await;
      let resolved_id = pool_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
      let prev_pool = locked
        .store
        .proxy_pools
        .iter()
        .find(|p| p.id == resolved_id)
        .cloned();
      let prev_enable_ipv6 = locked.store.settings.relay_proxy.enable_ipv6;
      let ipv6_changed = enable_ipv6.is_some_and(|v| v != prev_enable_ipv6);
      if let Some(v) = enable_ipv6 {
        locked.store.settings.relay_proxy.enable_ipv6 = v;
      }

      let clean_sub_url = subscription_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
      let clean_filter = node_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
      let sub_updated_ms = if !sub_nodes.is_empty() {
        Some(now_ms())
      } else {
        None
      };

      let pool = ProxyPool {
        id: resolved_id.clone(),
        name: name.to_string(),
        proxies: proxies.clone(),
        timezone: timezone.clone(),
        subscription_url: clean_sub_url,
        node_filter: clean_filter,
        subscription_nodes: sub_nodes,
        subscription_updated_at_ms: sub_updated_ms,
        bypass_tun,
        dynamic_rotating,
        updated_at_ms: now_ms(),
      };
      let prev_dynamic_rotating = prev_pool.as_ref().map(|p| p.dynamic_rotating);
      if let Some(pos) = locked.store.proxy_pools.iter().position(|p| p.id == resolved_id) {
        locked.store.proxy_pools[pos] = pool;
      } else {
        locked.store.proxy_pools.push(pool);
      }

      let mut affected_keys = Vec::new();
      let mut prev_account_bindings = Vec::new();
      let pool_snapshot = locked
        .store
        .proxy_pools
        .iter()
        .find(|p| p.id == resolved_id)
        .cloned();
      let node_exists_in_pool = |node_id: &str| -> bool {
        let Some(ref pl) = pool_snapshot else {
          return false;
        };
        if let Some(raw_manual) = node_id.strip_prefix("manual:") {
          return pl.proxies.iter().any(|p| p == raw_manual);
        }
        pl.subscription_nodes
          .iter()
          .any(|n| n.enabled && n.id == node_id)
      };
      for acc in &mut locked.store.accounts {
        let key_tuple = (acc.provider_id.clone(), acc.uuid.clone());
        let should_bind = target_set.contains(&key_tuple);
        let was_bound = acc.proxy_pool_id.as_deref() == Some(resolved_id.as_str());
        let orig_binding = (
          acc.provider_id.clone(),
          acc.uuid.clone(),
          acc.proxy_pool_id.clone(),
          acc.proxy_pool_node_id.clone(),
          acc.proxy_url.clone(),
          acc.timezone.clone(),
        );
        let mut modified_fields = false;
        if should_bind {
          let mut changed = false;
          if !was_bound {
            acc.proxy_pool_id = Some(resolved_id.clone());
            acc.proxy_pool_node_id = None;
            acc.proxy_url = None;
            if acc.timezone.is_none() {
              acc.timezone = timezone.clone();
            }
            changed = true;
            modified_fields = true;
          }
          if let Some(ref map) = explicit_assignments {
            if let Some(desired_raw) = map.get(&key_tuple) {
              let desired = desired_raw
                .as_deref()
                .filter(|nid| node_exists_in_pool(nid))
                .map(ToString::to_string);
              if acc.proxy_pool_node_id != desired {
                acc.proxy_pool_node_id = desired;
                changed = true;
                modified_fields = true;
              }
            }
          }
          if let Some(ref pinned_id) = acc.proxy_pool_node_id {
            if !node_exists_in_pool(pinned_id) {
              acc.proxy_pool_node_id = None;
              changed = true;
              modified_fields = true;
            }
          }
          if !changed && prev_dynamic_rotating.is_some_and(|prev| prev != dynamic_rotating) {
            changed = true;
          }
          if changed || (ipv6_changed && acc.proxy_via_relay) {
            affected_keys.push(AccountKey {
              provider_id: acc.provider_id.clone(),
              uuid: acc.uuid.clone(),
            });
          }
        } else if was_bound {
          acc.proxy_pool_id = None;
          acc.proxy_pool_node_id = None;
          modified_fields = true;
          affected_keys.push(AccountKey {
            provider_id: acc.provider_id.clone(),
            uuid: acc.uuid.clone(),
          });
        } else if ipv6_changed && acc.proxy_via_relay {
          affected_keys.push(AccountKey {
            provider_id: acc.provider_id.clone(),
            uuid: acc.uuid.clone(),
          });
        }
        if modified_fields {
          prev_account_bindings.push(orig_binding);
        }
      }

      locked.persist_metadata()?;
      self.mark_store_dirty();

      let evict_urls: Vec<Option<Url>> = locked
        .store
        .accounts
        .iter()
        .filter(|a| {
          a.proxy_pool_id.as_deref() == Some(resolved_id.as_str())
            || affected_keys
              .iter()
              .any(|k| k.provider_id == a.provider_id && k.uuid == a.uuid)
        })
        .map(|a| Self::resolve_account_effective_proxy(&locked.store, a).ok().flatten())
        .collect();
      for u in &evict_urls {
        crate::protocol_client::evict_protocol_http_client(u.as_ref());
      }

      #[cfg(desktop)]
      for key in affected_keys {
        self.remove_warm_entry_reconcile(app, &mut locked, &key).await;
      }
      #[cfg(not(desktop))]
      let _ = app;

      let snap = Self::snapshot_from_locked(&locked);
      (
        resolved_id,
        prev_pool,
        prev_account_bindings,
        prev_enable_ipv6,
        snap,
      )
    };

    if let Err(err) = self.sync_singbox_runtime(app).await {
      let rollback_snap = {
        let mut locked = self.inner.lock().await;
        if let Some(old_pool) = prev_pool {
          if let Some(pos) = locked.store.proxy_pools.iter().position(|p| p.id == resolved_id) {
            locked.store.proxy_pools[pos] = old_pool;
          } else {
            locked.store.proxy_pools.push(old_pool);
          }
        } else {
          locked.store.proxy_pools.retain(|p| p.id != resolved_id);
        }
        locked.store.settings.relay_proxy.enable_ipv6 = prev_enable_ipv6;
        for (pid, uuid, old_pool_id, old_node_id, old_proxy_url, old_tz) in prev_account_bindings {
          if let Some(acc) = locked
            .store
            .accounts
            .iter_mut()
            .find(|a| a.provider_id == pid && a.uuid == uuid)
          {
            acc.proxy_pool_id = old_pool_id;
            acc.proxy_pool_node_id = old_node_id;
            acc.proxy_url = old_proxy_url;
            acc.timezone = old_tz;
          }
        }
        locked.persist_or_notify(MessageWrites::Unchanged);
        Self::snapshot_from_locked(&locked)
      };
      let _ = self.sync_singbox_runtime(app).await;
      self.emit_snapshot(app, &rollback_snap);
      return Err(err);
    }
    #[cfg(desktop)]
    {
      let locked = self.inner.lock().await;
      Self::sync_bound_pool_routes(&locked.store, &resolved_id);
    }
    #[cfg(mobile)]
    let _ = resolved_id;
    Ok(snap)
  }

  pub async fn rotate_account_proxy_session(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id =
      ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let next_nonce: String = Uuid::new_v4().simple().to_string().chars().take(10).collect();

    let mut locked = self.inner.lock().await;
    let index = locked
      .store
      .accounts
      .iter()
      .position(|a| a.provider_id == provider_id && a.uuid == uuid)
      .ok_or_else(|| "未找到匹配的账号记录".to_string())?;

    let old_effective = Self::resolve_account_effective_proxy(&locked.store, &locked.store.accounts[index])
      .ok()
      .flatten();
    locked.store.accounts[index].proxy_session_nonce = Some(next_nonce);
    let alias = locked.store.accounts[index].alias.clone();

    locked.persist_metadata()?;
    self.mark_store_dirty();

    crate::protocol_client::evict_protocol_http_client(old_effective.as_ref());
    if let Some(ref pid) = locked.store.accounts[index].proxy_pool_id.clone() {
      Self::sync_bound_pool_routes(&locked.store, pid);
    } else if let Ok(Some(new_eff)) =
      Self::resolve_account_effective_proxy(&locked.store, &locked.store.accounts[index])
    {
      crate::protocol_client::evict_protocol_http_client(Some(&new_eff));
    }

    let notice_text = format!("已为「{alias}」刷新代理会话 IP");
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };

    #[cfg(desktop)]
    {
      let native_stage = Self::uses_native_direct_stage(&locked.store.accounts[index]);
      let was_active = locked
        .active_slot
        .as_ref()
        .is_some_and(|slot| slot.account_key == key);
      locked.prewarm_failed.remove(&key);
      if let Some(entry) = locked.warm_pool.remove(&key) {
        Self::close_warm_entry(app, entry);
      }
      if was_active && !native_stage {
        let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.hide_foreground_slot(app, next_seq, &mut locked).await;
        locked.notice = Some(notice_text);
        let account = locked.store.accounts[index].clone();
        let app_data_dir = locked.app_data_dir.clone();
        let view_instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
        drop(locked);
        let _ = self.sync_singbox_runtime(app).await;
        return self
          .open_desktop_session(app, account, app_data_dir, next_seq, view_instance_id, false)
          .await;
      }
      Self::apply_desktop_layout_locked(app, &locked);
    }
    #[cfg(not(desktop))]
    let _ = (&key, app);

    locked.notice = Some(notice_text);
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn delete_proxy_pool(
    &self,
    app: &AppHandle,
    pool_id: &str,
  ) -> Result<ManagerSnapshot, String> {
    let snap = {
      let mut locked = self.inner.lock().await;
      locked.store.proxy_pools.retain(|p| p.id != pool_id);
      if locked.store.settings.relay_proxy.pool_id.as_deref() == Some(pool_id) {
        locked.store.settings.relay_proxy.pool_id = None;
        locked.store.settings.relay_proxy.node_id = None;
        if locked
          .store
          .settings
          .relay_proxy
          .manual_url
          .as_deref()
          .is_none_or(|s| s.trim().is_empty())
        {
          locked.store.settings.relay_proxy.enabled = false;
        }
      }
      let mut affected_keys = Vec::new();
      for acc in &mut locked.store.accounts {
        if acc.proxy_pool_id.as_deref() == Some(pool_id) {
          acc.proxy_pool_id = None;
          acc.proxy_pool_node_id = None;
          affected_keys.push(AccountKey {
            provider_id: acc.provider_id.clone(),
            uuid: acc.uuid.clone(),
          });
        }
      }
      locked.persist_metadata()?;
      self.mark_store_dirty();
      #[cfg(desktop)]
      for key in affected_keys {
        self.remove_warm_entry_reconcile(app, &mut locked, &key).await;
      }
      #[cfg(not(desktop))]
      let _ = app;
      Self::snapshot_from_locked(&locked)
    };

    let _ = self.sync_singbox_runtime(app).await;
    Ok(snap)
  }

  pub async fn update_relay_proxy_settings(
    &self,
    app: &AppHandle,
    enabled: bool,
    pool_id: Option<&str>,
    node_id: Option<&str>,
    manual_url: Option<&str>,
    bypass_tun: Option<bool>,
    enable_ipv6: Option<bool>,
  ) -> Result<ManagerSnapshot, String> {
    let clean_pool_id = pool_id
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(ToString::to_string);
    let clean_node_id = if clean_pool_id.is_some() {
      node_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
    } else {
      None
    };
    let clean_manual_url = if let Some(raw) = manual_url.map(str::trim).filter(|s| !s.is_empty()) {
      Some(crate::singbox_sidecar::normalize_manual_relay_input(raw)?)
    } else {
      None
    };

    if enabled && clean_pool_id.is_none() && clean_manual_url.is_none() {
      return Err("启用前置线路中转时，请选择代理池节点或填写有效代理地址".to_string());
    }

    let snap = {
      let mut locked = self.inner.lock().await;
      if let Some(ref pid) = clean_pool_id {
        if !locked.store.proxy_pools.iter().any(|p| &p.id == pid) {
          return Err("所选前置代理池不存在".to_string());
        }
      }
      let next_bypass = bypass_tun.unwrap_or(locked.store.settings.relay_proxy.bypass_tun);
      let next_ipv6 = enable_ipv6.unwrap_or(locked.store.settings.relay_proxy.enable_ipv6);
      let next_cfg = crate::storage::RelayProxyConfig {
        enabled,
        pool_id: clean_pool_id,
        node_id: clean_node_id,
        manual_url: clean_manual_url,
        bypass_tun: next_bypass,
        enable_ipv6: next_ipv6,
      };
      if enabled
        && crate::singbox_sidecar::resolve_relay_outbound(&next_cfg, &locked.store.proxy_pools)
          .is_none()
      {
        return Err("所选前置线路节点无效或当前代理池暂无可用节点".to_string());
      }
      let prev = locked.store.settings.relay_proxy.clone();
      locked.store.settings.relay_proxy = next_cfg;
      if let Err(err) = locked.persist_metadata() {
        locked.store.settings.relay_proxy = prev;
        return Err(err);
      }
      self.mark_store_dirty();
      #[cfg(desktop)]
      {
        let affected_keys: Vec<AccountKey> = locked
          .store
          .accounts
          .iter()
          .filter(|a| a.proxy_via_relay)
          .map(|a| AccountKey {
            provider_id: a.provider_id.clone(),
            uuid: a.uuid.clone(),
          })
          .collect();
        for key in affected_keys {
          self.remove_warm_entry_reconcile(app, &mut locked, &key).await;
        }
      }
      locked.notice = Some(if enabled {
        "已保存并启用全局前置线路中转代理".to_string()
      } else {
        "已关闭全局前置线路中转代理".to_string()
      });
      Self::snapshot_from_locked(&locked)
    };

    self.sync_singbox_runtime(app).await?;
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn test_proxy_pool(
    &self,
    app: &AppHandle,
    raw_provider: &str,
    raw_proxies: &[String],
    subscription_nodes: Option<Vec<SubscriptionNode>>,
    bypass_tun: bool,
    enable_ipv6: Option<bool>,
  ) -> Result<Vec<ProxyPoolNodeTestResult>, String> {
    crate::observability::record_feature("proxy_pool.test");
    let has_nonempty_manual = raw_proxies
      .iter()
      .any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'));
    let sub_nodes = subscription_nodes.unwrap_or_default();
    let has_active_sub = sub_nodes.iter().any(|n| n.enabled);
    if !has_nonempty_manual && !has_active_sub {
      return Err("请至少输入一条有效代理地址或勾选至少 1 个订阅节点".to_string());
    }
    let (effective_ipv6, relay_spec) = {
      let locked = self.inner.lock().await;
      let ipv6 = enable_ipv6.unwrap_or(locked.store.settings.relay_proxy.enable_ipv6);
      let relay = if locked.store.settings.relay_proxy.enabled {
        crate::singbox_sidecar::resolve_relay_outbound(
          &locked.store.settings.relay_proxy,
          &locked.store.proxy_pools,
        )
      } else {
        None
      };
      (ipv6, relay)
    };
    let proxies = if has_nonempty_manual {
      Self::expand_proxy_pool_entries(raw_proxies)?
    } else {
      Vec::new()
    };
    let mut direct_proxies: Vec<String> = Vec::new();
    let mut singbox_manual_nodes: Vec<SubscriptionNode> = Vec::new();
    for p in proxies {
      if let Some(mn) = crate::singbox_sidecar::parse_manual_singbox_node(&p) {
        singbox_manual_nodes.push(mn);
      } else {
        direct_proxies.push(p);
      }
    }
    let trimmed_provider = raw_provider.trim();
    let (pid_str, target_url): (String, Option<String>) =
      if trimmed_provider.is_empty() || trimmed_provider.eq_ignore_ascii_case("generic") {
        ("muse".to_string(), None)
      } else {
        let provider_id =
          ProviderId::parse(trimmed_provider).ok_or_else(|| "无效的服务标识".to_string())?;
        let entry_url = resolve_provider(&provider_id)
          .map(|spec| spec.info.entry_url)
          .filter(|u| !u.trim().is_empty());
        (provider_id.as_str().to_string(), entry_url)
      };
    let total_probe_count = direct_proxies.len()
      + sub_nodes.iter().filter(|n| n.enabled).count()
      + singbox_manual_nodes.len();
    let progress_ctx = crate::singbox_sidecar::PoolTestProgressCtx {
      run_id: format!("pt-{}", now_ms()),
      total: total_probe_count,
      completed: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    };
    let want_pool_bypass = (has_active_sub || !singbox_manual_nodes.is_empty()) && bypass_tun
      || relay_spec.as_ref().is_some_and(|r| r.bypass_tun);
    let (bypass_iface, bypass_dns, pool_diag) =
      Self::eval_bypass_diag_unified(app, want_pool_bypass, effective_ipv6).await;
    let _ = app.emit_to(
      "manager",
      "proxy-pool-test-progress",
      serde_json::json!({
        "runId": progress_ctx.run_id,
        "phase": "start",
        "total": progress_ctx.total,
        "completed": 0,
        "networkDiag": pool_diag,
      }),
    );

    let mut results: Vec<ProxyPoolNodeTestResult> = Vec::with_capacity(direct_proxies.len());
    let chained_outcome = if !direct_proxies.is_empty() {
      if let Some(ref rs) = relay_spec {
        let pairs: Vec<(String, String)> = direct_proxies
          .iter()
          .map(|proxy| {
            let resolved =
              platform::resolve_proxy_url_template(proxy, &pid_str, "probe000", Some("probe"));
            (proxy.clone(), resolved)
          })
          .collect();
        Some(
          crate::singbox_sidecar::test_chained_proxies_temp_with_diag(
            app,
            rs,
            &pairs,
            if rs.bypass_tun { bypass_iface.as_deref() } else { None },
            if rs.bypass_tun { bypass_dns.as_deref() } else { None },
            effective_ipv6,
            target_url.as_deref(),
            Some(&progress_ctx),
          )
          .await?,
        )
      } else {
        None
      }
    } else {
      Some(Vec::new())
    };
    if let Some(chained_items) = chained_outcome {
      for (proxy, outcome) in chained_items {
        match outcome {
          Ok((ms, msg)) => results.push(ProxyPoolNodeTestResult {
            node_id: None,
            proxy,
            ok: true,
            latency_ms: ms,
            message: msg,
          }),
          Err(err) => results.push(ProxyPoolNodeTestResult {
            node_id: None,
            proxy,
            ok: false,
            latency_ms: 0,
            message: err,
          }),
        }
      }
    } else {
      let sem = Arc::new(tokio::sync::Semaphore::new(16));
      let mut tasks = Vec::with_capacity(direct_proxies.len());
      for proxy in direct_proxies {
        let resolved = platform::resolve_proxy_url_template(&proxy, &pid_str, "probe000", Some("probe"));
        let permit_sem = Arc::clone(&sem);
        let target_owned = target_url.clone();
        let app_item = app.clone();
        let progress_item = progress_ctx.clone();
        tasks.push(tokio::spawn(async move {
          let _permit = permit_sem.acquire_owned().await;
          let item = match platform::test_proxy_node_for_target_with_options(
            &resolved,
            target_owned.as_deref(),
            false,
          )
          .await
          {
            Ok(res) => ProxyPoolNodeTestResult {
              node_id: None,
              proxy,
              ok: res.ok,
              latency_ms: res.latency_ms,
              message: res.message,
            },
            Err(err) => ProxyPoolNodeTestResult {
              node_id: None,
              proxy,
              ok: false,
              latency_ms: 0,
              message: err,
            },
          };
          let done = progress_item.completed.fetch_add(1, Ordering::SeqCst) + 1;
          let _ = app_item.emit_to(
            "manager",
            "proxy-pool-test-progress",
            serde_json::json!({
              "runId": progress_item.run_id,
              "phase": "item",
              "total": progress_item.total,
              "completed": done.min(progress_item.total),
              "nodeId": serde_json::Value::Null,
              "proxy": item.proxy,
              "ok": item.ok,
              "latencyMs": item.latency_ms,
              "message": item.message,
            }),
          );
          item
        }));
      }
      for task in tasks {
        if let Ok(item) = task.await {
          results.push(item);
        }
      }
    }

    if has_active_sub || !singbox_manual_nodes.is_empty() {
      let mut temp_nodes = sub_nodes;
      temp_nodes.extend(singbox_manual_nodes);
      let sub_res = crate::singbox_sidecar::test_subscription_nodes_temp_with_diag(
        app,
        &temp_nodes,
        if bypass_tun { bypass_iface.as_deref() } else { None },
        if bypass_tun { bypass_dns.as_deref() } else { None },
        effective_ipv6,
        target_url.as_deref(),
        Some(&progress_ctx),
      )
      .await?;
      for (node_id, label, outcome) in sub_res {
        let is_manual = node_id.starts_with("manual:");
        let out_node_id = if is_manual { None } else { Some(node_id) };
        match outcome {
          Ok((ms, msg)) => results.push(ProxyPoolNodeTestResult {
            node_id: out_node_id,
            proxy: label,
            ok: true,
            latency_ms: ms,
            message: msg,
          }),
          Err(err) => results.push(ProxyPoolNodeTestResult {
            node_id: out_node_id,
            proxy: label,
            ok: false,
            latency_ms: 0,
            message: err,
          }),
        }
      }
    }
    let _ = app.emit_to(
      "manager",
      "proxy-pool-test-progress",
      serde_json::json!({
        "runId": progress_ctx.run_id,
        "phase": "done",
        "total": progress_ctx.total,
        "completed": progress_ctx.total,
      }),
    );
    Ok(results)
  }

  pub async fn check_accounts_proxy_health(
    &self,
    app: &AppHandle,
    raw_provider: &str,
  ) -> Result<Vec<AccountProxyHealthResult>, String> {
    let provider_id =
      ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let spec = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?;
    let entry_url = spec.info.entry_url;

    let (accounts, pools, relay_enabled) = {
      let locked = self.inner.lock().await;
      let accs = locked
        .store
        .accounts
        .iter()
        .filter(|a| a.provider_id == provider_id)
        .cloned()
        .collect::<Vec<_>>();
      (
        accs,
        locked.store.proxy_pools.clone(),
        locked.store.settings.relay_proxy.enabled,
      )
    };

    let mut unique_proxies = HashSet::new();
    for acc in &accounts {
      if let Some(pid) = acc.proxy_pool_id.as_deref() {
        if let Some(pool) = pools.iter().find(|p| p.id == pid) {
          for p in &pool.proxies {
            if crate::singbox_sidecar::parse_manual_singbox_node(p).is_some() {
              continue;
            }
            unique_proxies.insert(platform::resolve_proxy_url_template_with_session(
              p,
              acc.provider_id.as_str(),
              &acc.uuid,
              Some(&acc.alias),
              acc.proxy_session_nonce.as_deref(),
              true,
            ));
          }
          for u in crate::singbox_sidecar::get_pool_local_proxies(&pool.id) {
            unique_proxies.insert(u.to_string());
          }
          continue;
        }
      }
      if acc.proxy_pool_id.is_none()
        && acc.proxy_via_relay
        && (relay_enabled || acc.proxy_relay_url.is_some())
      {
        if let Some(chained) = crate::singbox_sidecar::get_chained_account_proxy(&acc.uuid) {
          unique_proxies.insert(chained.to_string());
          continue;
        }
      }
      if let Some(p) = acc.proxy_url.as_deref() {
        let resolved = platform::resolve_proxy_url_template_with_session(
          p,
          acc.provider_id.as_str(),
          &acc.uuid,
          Some(&acc.alias),
          acc.proxy_session_nonce.as_deref(),
          true,
        );
        let probe_key = if acc.proxy_pool_id.is_none()
          && !acc.proxy_via_relay
          && acc.proxy_skip_system_proxy
        {
          platform::parse_account_proxy(&resolved)
            .ok()
            .flatten()
            .and_then(|u| crate::proxy_bridge::resolve_local_http_proxy_direct(&u).ok())
            .map(|u| u.to_string())
            .unwrap_or(resolved)
        } else {
          resolved
        };
        unique_proxies.insert(probe_key);
      }
    }

    let mut tasks = Vec::with_capacity(unique_proxies.len());
    #[cfg(mobile)]
    let health_limit = Arc::new(tokio::sync::Semaphore::new(8));
    for proxy in unique_proxies {
      let target = entry_url.clone();
      #[cfg(mobile)]
      let health_limit = Arc::clone(&health_limit);
      tasks.push(tokio::spawn(async move {
        #[cfg(mobile)]
        let _permit = health_limit.acquire_owned().await;
        let res = match platform::test_account_proxy(&target, &proxy).await {
          Ok(r) => (r.ok, Some(r.latency_ms), r.message),
          Err(e) => (false, None, e),
        };
        (proxy, res)
      }));
    }

    let mut result_map: HashMap<String, (bool, Option<u64>, String)> = HashMap::new();
    for task in tasks {
      if let Ok((proxy, res)) = task.await {
        result_map.insert(proxy, res);
      }
    }

    let mut out = Vec::with_capacity(accounts.len());
    for acc in accounts {
      if let Some(pid) = acc.proxy_pool_id.as_deref() {
        if let Some(pool) = pools.iter().find(|p| p.id == pid) {
          let sb_nodes = crate::singbox_sidecar::get_pool_local_nodes(&pool.id);
          if let Some(node_id) = acc
            .proxy_pool_node_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
          {
            let (matched_name, proxy_key) = if let Some(manual_raw) = node_id.strip_prefix("manual:") {
              if let Some(sb_manual) = sb_nodes.iter().find(|n| n.node_id == node_id) {
                (Some(sb_manual.name.clone()), Some(sb_manual.url.to_string()))
              } else if pool.proxies.iter().any(|p| p == manual_raw)
                && crate::singbox_sidecar::parse_manual_singbox_node(manual_raw).is_none()
              {
                let resolved = platform::resolve_proxy_url_template_with_session(
                  manual_raw,
                  acc.provider_id.as_str(),
                  &acc.uuid,
                  Some(&acc.alias),
                  acc.proxy_session_nonce.as_deref(),
                  true,
                );
                (Some(manual_raw.to_string()), Some(resolved))
              } else {
                (None, None)
              }
            } else {
              let node = sb_nodes.iter().find(|n| n.node_id == node_id);
              (
                node.map(|n| n.name.clone()),
                node.map(|n| n.url.to_string()),
              )
            };
            let (ok, latency_ms, message) = proxy_key
              .as_deref()
              .and_then(|k| result_map.get(k))
              .cloned()
              .unwrap_or((false, None, "绑定的代理池或指定节点不可用".to_string()));
            out.push(AccountProxyHealthResult {
              provider_id: acc.provider_id,
              uuid: acc.uuid,
              configured: true,
              ok,
              latency_ms,
              message,
              route_label: matched_name.map(|name| format!("{} · {} (固定)", pool.name, name)),
            });
            continue;
          }
          let mut best_ms: Option<u64> = None;
          let mut ok_count = 0usize;
          let mut total_nodes = 0usize;
          let mut first_err = None;
          for p in &pool.proxies {
            if crate::singbox_sidecar::parse_manual_singbox_node(p).is_some() {
              continue;
            }
            total_nodes += 1;
            let resolved_p = platform::resolve_proxy_url_template_with_session(
              p,
              acc.provider_id.as_str(),
              &acc.uuid,
              Some(&acc.alias),
              acc.proxy_session_nonce.as_deref(),
              true,
            );
            if let Some((ok, ms, msg)) = result_map.get(&resolved_p) {
              if *ok {
                ok_count += 1;
                if let Some(m) = ms {
                  best_ms = Some(best_ms.map_or(*m, |prev| prev.min(*m)));
                }
              } else if first_err.is_none() {
                first_err = Some(msg.clone());
              }
            }
          }
          let mut ordered_names: Vec<String> =
            Vec::with_capacity(pool.proxies.len() + sb_nodes.len());
          let mut ordered_ids: Vec<String> =
            Vec::with_capacity(pool.proxies.len() + sb_nodes.len());
          for p in &pool.proxies {
            if crate::singbox_sidecar::parse_manual_singbox_node(p).is_some() {
              continue;
            }
            ordered_ids.push(format!("manual:{p}"));
            ordered_names.push(p.clone());
          }
          for n in &sb_nodes {
            ordered_ids.push(n.node_id.clone());
            ordered_names.push(n.name.clone());
            if let Some((ok, ms, msg)) = result_map.get(n.url.as_str()) {
              if *ok {
                ok_count += 1;
                if let Some(m) = ms {
                  best_ms = Some(best_ms.map_or(*m, |prev| prev.min(*m)));
                }
              } else if first_err.is_none() {
                first_err = Some(msg.clone());
              }
            }
          }
          total_nodes += sb_nodes.len();
          let route_label = if ordered_names.is_empty() {
            None
          } else {
            let clean_pref = acc
              .proxy_pool_node_id
              .as_deref()
              .map(str::trim)
              .filter(|s| !s.is_empty());
            let (idx, pinned) = match clean_pref.and_then(|pref| {
              ordered_ids.iter().position(|id| id == pref)
            }) {
              Some(i) => (i, true),
              None => (
                crate::proxy_bridge::hash_pool_node_index(&acc.uuid, ordered_names.len()),
                false,
              ),
            };
            Some(format!(
              "{} · {} ({})",
              pool.name,
              ordered_names[idx],
              if pinned { "固定" } else { "自动" }
            ))
          };
          let ok = ok_count > 0;
          let route_prefix = route_label
            .as_ref()
            .map(|r| format!("[{r}] "))
            .unwrap_or_default();
          let message = if ok {
            format!(
              "{route_prefix}代理池「{}」可用 ({}/{} 节点 · {}ms)",
              pool.name,
              ok_count,
              total_nodes,
              best_ms.unwrap_or(0)
            )
          } else {
            format!(
              "{route_prefix}代理池「{}」全部节点不可用：{}",
              pool.name,
              first_err.unwrap_or_else(|| "连接失败".to_string())
            )
          };
          out.push(AccountProxyHealthResult {
            provider_id: acc.provider_id,
            uuid: acc.uuid,
            configured: true,
            ok,
            latency_ms: best_ms,
            message,
            route_label,
          });
          continue;
        }
      }
      if acc.proxy_pool_id.is_none()
        && acc.proxy_via_relay
        && (relay_enabled || acc.proxy_relay_url.is_some())
      {
        if let Some(chained) = crate::singbox_sidecar::get_chained_account_proxy(&acc.uuid) {
          let (ok, latency_ms, message) = result_map
            .get(chained.as_str())
            .cloned()
            .unwrap_or((false, None, "中转链式代理未检测到状态".to_string()));
          out.push(AccountProxyHealthResult {
            provider_id: acc.provider_id,
            uuid: acc.uuid,
            configured: true,
            ok,
            latency_ms,
            message,
            route_label: Some("中转 → 落地代理".to_string()),
          });
          continue;
        }
      }
      if let Some(raw_proxy) = acc.proxy_url.as_deref() {
        let resolved_single = platform::resolve_proxy_url_template_with_session(
          raw_proxy,
          acc.provider_id.as_str(),
          &acc.uuid,
          Some(&acc.alias),
          acc.proxy_session_nonce.as_deref(),
          true,
        );
        let is_direct_landing =
          acc.proxy_pool_id.is_none() && !acc.proxy_via_relay && acc.proxy_skip_system_proxy;
        let probe_key = if is_direct_landing {
          platform::parse_account_proxy(&resolved_single)
            .ok()
            .flatten()
            .and_then(|u| crate::proxy_bridge::resolve_local_http_proxy_direct(&u).ok())
            .map(|u| u.to_string())
            .unwrap_or(resolved_single)
        } else {
          resolved_single
        };
        let (ok, latency_ms, message) = result_map
          .get(&probe_key)
          .cloned()
          .unwrap_or((false, None, "未检测到代理状态".to_string()));
        out.push(AccountProxyHealthResult {
          provider_id: acc.provider_id,
          uuid: acc.uuid,
          configured: true,
          ok,
          latency_ms,
          message,
          route_label: if is_direct_landing {
            Some("直连 → 落地代理".to_string())
          } else {
            None
          },
        });
      } else {
        out.push(AccountProxyHealthResult {
          provider_id: acc.provider_id,
          uuid: acc.uuid,
          configured: false,
          ok: true,
          latency_ms: None,
          message: "未配置独立代理（使用系统网络）".to_string(),
          route_label: None,
        });
      }
    }
    let cleared_snap = {
      let mut locked = self.inner.lock().await;
      let mut cleared = false;
      for item in &out {
        if !item.ok {
          continue;
        }
        let key = AccountKey {
          provider_id: item.provider_id.clone(),
          uuid: item.uuid.clone(),
        };
        if locked
          .account_page_errors
          .get(&key)
          .is_some_and(|msg| msg.starts_with("proxy:"))
        {
          locked.account_page_errors.remove(&key);
          cleared = true;
        }
      }
      if cleared {
        Some(Self::snapshot_from_locked(&locked))
      } else {
        None
      }
    };
    if let Some(snap) = cleared_snap {
      self.emit_snapshot(app, &snap);
    }
    Ok(out)
  }

  pub async fn copy_account_cookie(
    &self,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<(), String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid,
    };
    let locked = self.inner.lock().await;
    if !locked.conflicts.is_empty() {
      return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
    }
    if locked.store.pending_cleanup.contains(&key)
      || !locked.store.accounts.iter().any(|account| {
        account.provider_id == key.provider_id && account.uuid == key.uuid
      })
    {
      return Err("账号归属核对失败，未找到可用的账号".to_string());
    }
    let spec = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?;
    if !spec.info.enabled {
      return Err("该服务尚未开放应用内嵌".to_string());
    }
    let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;

    #[cfg(target_os = "macos")]
    {
      drop(locked);
      let uuid = Uuid::parse_str(&key.uuid).map_err(|_| "账号资料标识无效".to_string())?;
      let specs =
        platform::read_macos_cookie_specs_for_hosts(app, uuid, spec.cookie_hosts()).await?;
      if specs.is_empty() {
        return Err("该账号暂无可复制的 Cookie，请先登录".to_string());
      }
      if let Ok((_, summary)) = platform::read_macos_cookies_for_url(app, uuid, url).await {
        self.apply_cookie_expiry_summary(app, &key, summary).await;
      }
      let json = platform::format_exported_cookies_json(&specs, (now_ms() / 1000) as i64);
      platform::write_cookie_clipboard(app, json).await
    }
    #[cfg(any(windows, target_os = "linux"))]
    {
      let allowed_hosts = spec.cookie_hosts();
      drop(locked);
      let specs_res = self
        .read_windows_cookie_specs_for_hosts(app, &key, allowed_hosts)
        .await;
      let summary_res = self.read_windows_cookies_for_url(app, &key, url).await;
      let specs = specs_res?;
      if specs.is_empty() {
        return Err("该账号暂无可复制的 Cookie，请先登录".to_string());
      }
      if let Ok((_, summary)) = summary_res {
        self.apply_cookie_expiry_summary(app, &key, summary).await;
      }
      let json = platform::format_exported_cookies_json(&specs, (now_ms() / 1000) as i64);
      platform::write_cookie_clipboard(app, json).await
    }
    #[cfg(mobile)]
    {
      drop(locked);
      let urls = Self::collect_provider_cookie_urls(&spec)
        .into_iter()
        .map(|u| u.to_string())
        .collect::<Vec<_>>();
      let mobile_specs = platform::mobile::export_profile_cookies(
        app,
        &key.uuid,
        spec.cookie_hosts(),
        urls,
      )
      .await?;
      if mobile_specs.is_empty() {
        return Err("该账号暂无可复制的 Cookie，请先登录".to_string());
      }
      let specs: Vec<platform::ImportedCookieSpec> = mobile_specs
        .into_iter()
        .map(|c| platform::ImportedCookieSpec {
          name: c.name,
          value: c.value,
          domain: c.domain,
          path: c.path,
          secure: c.secure,
          http_only: c.http_only,
          same_site: c.same_site,
          max_age_secs: c.max_age_secs,
        })
        .collect();
      let json = platform::format_exported_cookies_json(&specs, (now_ms() / 1000) as i64);
      platform::mobile::copy_profile_cookie(app, &key.uuid, url.as_str(), Some(json)).await
    }
    #[cfg(not(any(target_os = "macos", windows, target_os = "linux", mobile)))]
    {
      drop(locked);
      let _ = (app, url);
      Err("当前平台不支持复制 Cookie".to_string())
    }
  }

  pub(super) fn invalidate_windows_protocol_cookie_cache(&self, key: &AccountKey) {
    if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
      cache.remove(key);
    }
  }

  #[cfg(windows)]
  pub(super) async fn read_windows_webview_cookies(
    webview: tauri::Webview,
    url: Url,
  ) -> Result<(String, platform::CookieExpirySummary), String> {
    let host = url.host_str().unwrap_or("").trim().to_ascii_lowercase();
    let allowed_hosts = if host.is_empty() {
      Vec::new()
    } else {
      vec![host]
    };
    let specs = platform::read_windows_cookie_specs(&webview, allowed_hosts).await?;
    let current_ms = now_ms();
    let mut pairs = Vec::with_capacity(specs.len());
    let mut metas = Vec::with_capacity(specs.len());
    for spec in specs {
      let name = spec.name.trim();
      if name.is_empty() {
        continue;
      }
      let (session_only, expires_at_ms) = match spec.max_age_secs {
        None => (true, None),
        Some(secs) if secs > 0 => (false, Some(current_ms.saturating_add((secs as u64).saturating_mul(1000)))),
        Some(_) => continue,
      };
      metas.push(platform::CookieMeta {
        name: name.to_string(),
        http_only: spec.http_only,
        session_only,
        expires_at_ms,
      });
      pairs.push(format!("{name}={}", spec.value));
    }
    let header = pairs.join("; ");
    let summary = platform::summarize_cookie_expiry(&metas, current_ms);
    Ok((header, summary))
  }

  #[cfg(target_os = "linux")]
  pub(super) async fn read_windows_webview_cookies(
    webview: tauri::Webview,
    url: Url,
  ) -> Result<(String, platform::CookieExpirySummary), String> {
    let task = tauri::async_runtime::spawn_blocking(move || {
      let current_ms = now_ms();
      let cookies = webview
        .cookies_for_url(url)
        .map_err(|_| "读取账号 Cookie 失败".to_string())?;
      let mut pairs = Vec::with_capacity(cookies.len());
      let mut metas = Vec::with_capacity(cookies.len());
      for cookie in &cookies {
        let (session_only, expires_at_ms) = match cookie.expires_datetime() {
          None => (true, None),
          Some(dt) => match platform::unix_secs_i64_to_ms(dt.unix_timestamp()) {
            Some(exp) if exp > current_ms => (false, Some(exp)),
            _ => continue,
          },
        };
        let name = cookie.name().to_string();
        metas.push(platform::CookieMeta {
          name: name.clone(),
          http_only: cookie.http_only().unwrap_or(false),
          session_only,
          expires_at_ms,
        });
        pairs.push(format!("{}={}", cookie.name(), cookie.value()));
      }
      let header = pairs.join("; ");
      let summary = platform::summarize_cookie_expiry(&metas, current_ms);
      Ok((header, summary))
    });
    tokio::time::timeout(std::time::Duration::from_secs(12), task)
      .await
      .map_err(|_| "读取账号 Cookie 超时".to_string())?
      .map_err(|_| "读取账号 Cookie 中断".to_string())?
  }

  #[cfg(any(windows, target_os = "linux"))]
  pub(super) async fn resolve_or_create_windows_cookie_webview(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    label_prefix: &str,
  ) -> Result<Option<(PathBuf, Uuid, tauri::Webview, Option<tokio::sync::OwnedSemaphorePermit>)>, String> {
    self
      .resolve_or_create_windows_cookie_webview_inner(app, key, label_prefix, true)
      .await
  }

  #[cfg(any(windows, target_os = "linux"))]
  async fn resolve_or_create_windows_cookie_webview_inner(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    label_prefix: &str,
    allow_cold_spawn: bool,
  ) -> Result<Option<(PathBuf, Uuid, tauri::Webview, Option<tokio::sync::OwnedSemaphorePermit>)>, String> {
    let uuid = Uuid::parse_str(&key.uuid).map_err(|_| "账号资料标识无效".to_string())?;
    let (profile_dir, existing, proxy) = {
      let locked = self.inner.lock().await;
      let p_dir = crate::platform::resolve_profiles_dir(&locked.app_data_dir).join(&key.uuid);
      let existing_wv = locked
        .warm_pool
        .get(key)
        .and_then(|entry| app.get_webview(&entry.webview_label));
      let proxy_opt = if existing_wv.is_some() || !allow_cold_spawn {
        None
      } else {
        let account = locked
          .store
          .accounts
          .iter()
          .find(|account| account.provider_id == key.provider_id && account.uuid == key.uuid)
          .ok_or_else(|| "未找到可用的账号".to_string())?;
        Self::resolve_account_effective_proxy(&locked.store, account)
          .ok()
          .flatten()
      };
      (p_dir, existing_wv, proxy_opt)
    };

    if let Some(webview) = existing {
      return Ok(Some((profile_dir, uuid, webview, None)));
    }
    if !allow_cold_spawn || !profile_dir.is_dir() {
      return Ok(None);
    }

    let permit = Arc::clone(&self.windows_cookie_read_semaphore)
      .acquire_owned()
      .await
      .map_err(|_| "Cookie 读取队列不可用".to_string())?;
    {
      let locked = self.inner.lock().await;
      if let Some(webview) = locked
        .warm_pool
        .get(key)
        .and_then(|entry| app.get_webview(&entry.webview_label))
      {
        return Ok(Some((profile_dir, uuid, webview, None)));
      }
    }

    let window = app.get_window("main").ok_or_else(|| "主窗口不存在".to_string())?;
    let (position, size) = Self::initial_hidden_child_rect(&window);
    let instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
    #[cfg(windows)]
    let webview = platform::create_windows_account_webview(&window, &profile_dir, position, size, || {
      let builder = tauri::webview::WebviewBuilder::new(
        format!("{label_prefix}-{instance_id}"),
        tauri::WebviewUrl::External("about:blank".parse().expect("valid blank url")),
      )
      .data_directory(profile_dir.clone())
      .on_navigation(|url| url.as_str() == "about:blank")
      .focused(false);
      platform::with_windows_account_proxy(builder, proxy.as_ref(), &app.config().identifier)
    }).await?;
    #[cfg(target_os = "linux")]
    let webview = {
      let mut builder = tauri::webview::WebviewBuilder::new(
        format!("{label_prefix}-{instance_id}"),
        tauri::WebviewUrl::External("about:blank".parse().expect("valid blank url")),
      )
      .data_directory(profile_dir.clone())
      .on_navigation(|url| url.as_str() == "about:blank")
      .focused(false);
      if let Some(ref upstream) = proxy {
        if let Ok(local_http) = crate::proxy_bridge::resolve_local_http_proxy(upstream) {
          builder = builder.proxy_url(local_http);
        }
      }
      window
        .add_child(builder, position, size)
        .map_err(|err| format!("创建 Linux Cookie 读取视图失败: {err}"))?
    };
    let _ = webview.hide();
    Ok(Some((profile_dir, uuid, webview, Some(permit))))
  }

  #[cfg(any(windows, target_os = "linux"))]
  pub(super) async fn read_windows_cookies_for_url(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    url: Url,
  ) -> Result<(String, platform::CookieExpirySummary), String> {
    let Some((profile_dir, uuid, webview, permit)) = self
      .resolve_or_create_windows_cookie_webview(app, key, "cookie")
      .await?
    else {
      return Err("该账号暂无可复制的 Cookie，请先登录".to_string());
    };

    let result = async {
      platform::verify_desktop_profile_binding(&webview, uuid, &profile_dir).await?;
      Self::read_windows_webview_cookies(webview.clone(), url).await
    }
    .await;
    if permit.is_some() {
      #[cfg(windows)]
      {
        let wv_close = webview.clone();
        let _ = app.run_on_main_thread(move || {
          let _ = wv_close.close();
        });
        if result.is_err() {
          tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
      }
      #[cfg(not(windows))]
      {
        let _ = webview.close();
      }
    }
    drop(permit);
    result
  }

  #[cfg(any(windows, target_os = "linux"))]
  pub(super) async fn read_windows_cookie_specs_for_hosts(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    allowed_hosts: Vec<String>,
  ) -> Result<Vec<platform::ImportedCookieSpec>, String> {
    self
      .read_windows_cookie_specs_for_hosts_with_spawn(app, key, allowed_hosts, true)
      .await
  }

  #[cfg(any(windows, target_os = "linux"))]
  pub(super) async fn read_windows_cookie_specs_for_hosts_with_spawn(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    allowed_hosts: Vec<String>,
    allow_cold_spawn: bool,
  ) -> Result<Vec<platform::ImportedCookieSpec>, String> {
    let Some((profile_dir, uuid, webview, permit)) = self
      .resolve_or_create_windows_cookie_webview_inner(app, key, "sync-cookie", allow_cold_spawn)
      .await?
    else {
      return Ok(Vec::new());
    };

    let result = async {
      platform::verify_desktop_profile_binding(&webview, uuid, &profile_dir).await?;
      #[cfg(windows)]
      let res = platform::read_windows_cookie_specs(&webview, allowed_hosts).await;
      #[cfg(target_os = "linux")]
      let res = platform::read_linux_cookie_specs(&webview, allowed_hosts).await;
      res
    }
    .await;

    if permit.is_some() {
      #[cfg(windows)]
      {
        let wv_close = webview.clone();
        let _ = app.run_on_main_thread(move || {
          let _ = wv_close.close();
        });
        if result.is_err() {
          tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
      }
      #[cfg(not(windows))]
      {
        let _ = webview.close();
      }
    }
    drop(permit);
    result
  }

  #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
  pub(super) fn save_deferred_windows_cookies(
    profile_dir: &Path,
    specs: &[platform::ImportedCookieSpec],
    clear_hosts: &[String],
  ) -> Result<(), String> {
    if specs.is_empty() {
      return Ok(());
    }
    std::fs::create_dir_all(profile_dir)
      .map_err(|e| format!("创建账号缓存目录失败: {e}"))?;
    let payload = DeferredWindowsCookieImport {
      clear_hosts: clear_hosts.to_vec(),
      specs: specs.to_vec(),
      saved_at_ms: now_ms(),
    };
    let json = serde_json::to_vec(&payload)
      .map_err(|e| format!("序列化延迟 Cookie 缓存失败: {e}"))?;
    let dest = profile_dir.join(DEFERRED_WINDOWS_COOKIES_FILE);
    let tmp = profile_dir.join(format!("{DEFERRED_WINDOWS_COOKIES_FILE}.tmp"));
    std::fs::write(&tmp, &json)
      .map_err(|e| format!("写入延迟 Cookie 缓存失败: {e}"))?;
    if let Err(e) = std::fs::rename(&tmp, &dest) {
      let _ = std::fs::remove_file(&tmp);
      return Err(format!("落盘延迟 Cookie 缓存失败: {e}"));
    }
    Ok(())
  }

  #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
  pub(super) fn load_deferred_windows_cookies(
    profile_dir: &Path,
  ) -> Option<DeferredWindowsCookieImport> {
    let path = profile_dir.join(DEFERRED_WINDOWS_COOKIES_FILE);
    let raw = std::fs::read(&path).ok()?;
    let parsed = serde_json::from_slice::<DeferredWindowsCookieImport>(&raw).ok()?;
    (!parsed.specs.is_empty()).then_some(parsed)
  }

  pub(super) fn clear_deferred_windows_cookies(profile_dir: &Path) {
    let _ = std::fs::remove_file(profile_dir.join(DEFERRED_WINDOWS_COOKIES_FILE));
  }

  #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
  pub(super) fn build_cookie_header_for_hosts(
    specs: &[platform::ImportedCookieSpec],
    cookie_hosts: &[String],
  ) -> String {
    let hosts: Vec<String> = cookie_hosts
      .iter()
      .map(|h| h.trim().trim_start_matches('.').to_ascii_lowercase())
      .filter(|h| !h.is_empty())
      .collect();
    let filtered = specs
      .iter()
      .filter(|c| {
        if c.name.trim().is_empty() {
          return false;
        }
        if hosts.is_empty() {
          return true;
        }
        let d = c.domain.trim().trim_start_matches('.').to_ascii_lowercase();
        hosts.iter().any(|h| d == *h || d.ends_with(&format!(".{h}")))
      })
      .map(|c| format!("{}={}", c.name.trim(), c.value))
      .collect::<Vec<_>>()
      .join("; ");
    if !filtered.trim().is_empty() {
      return filtered;
    }
    specs
      .iter()
      .filter(|c| !c.name.trim().is_empty())
      .map(|c| format!("{}={}", c.name.trim(), c.value))
      .collect::<Vec<_>>()
      .join("; ")
  }

  #[cfg(any(windows, target_os = "linux"))]
  pub(super) async fn flush_deferred_windows_cookies_to_webview(
    &self,
    key: &AccountKey,
    profile_dir: &Path,
    webview: &tauri::Webview,
  ) {
    let Some(deferred) = Self::load_deferred_windows_cookies(profile_dir) else {
      return;
    };
    #[cfg(windows)]
    let write_res =
      platform::write_windows_cookie_specs(webview, &deferred.specs, &deferred.clear_hosts).await;
    #[cfg(target_os = "linux")]
    let write_res =
      platform::write_linux_cookie_specs(webview, &deferred.specs, &deferred.clear_hosts).await;
    match write_res {
      Ok(()) => {
        Self::clear_deferred_windows_cookies(profile_dir);
        let base_key = base_account_key(key);
        let key_str = format!("{}:{}", base_key.provider_id.as_str(), base_key.uuid);
        {
          let mut sc = self
            .sync_cookie_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
          sc.insert(key_str, deferred.specs.clone());
        }
        let cookie_hosts = resolve_provider(&key.provider_id)
          .map(|s| s.cookie_hosts())
          .unwrap_or_default();
        let seeded_header = Self::build_cookie_header_for_hosts(&deferred.specs, &cookie_hosts);
        if !seeded_header.is_empty() {
          if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
            cache.insert(base_key, (seeded_header, now_ms()));
          }
        }
      }
      Err(err) => {
        eprintln!(
          "[sync-deferred-cookie] flush failed {:?} {}: {}",
          key.provider_id, key.uuid, err
        );
      }
    }
  }

  pub(super) async fn write_imported_cookies_to_store(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    url: &Url,
    proxy_raw: &str,
    profile_dir: &Path,
    specs: &[platform::ImportedCookieSpec],
    clear_hosts: &[String],
  ) -> Result<Option<platform::CookieExpirySummary>, String> {
    #[cfg(target_os = "macos")]
    {
      let _ = (url, proxy_raw, profile_dir);
      let parsed_uuid = Uuid::parse_str(&key.uuid).map_err(|_| "账号资料标识无效".to_string())?;
      platform::write_macos_cookies_to_store(app, parsed_uuid, specs, clear_hosts).await?;
      let seeded_header = specs
        .iter()
        .filter(|c| !c.name.trim().is_empty())
        .map(|c| format!("{}={}", c.name.trim(), c.value))
        .collect::<Vec<_>>()
        .join("; ");
      if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
        let cache_key = base_account_key(key);
        if seeded_header.is_empty() {
          cache.remove(&cache_key);
        } else {
          cache.insert(cache_key, (seeded_header, now_ms()));
        }
      }
      return Ok(None);
    }

    #[cfg(all(desktop, not(target_os = "macos")))]
    {
      let _ = url;
      let parsed_uuid = Uuid::parse_str(&key.uuid).map_err(|_| "账号资料标识无效".to_string())?;
      #[cfg(not(windows))]
      let tauri_cookies = specs
        .iter()
        .map(platform::imported_cookie_to_tauri)
        .collect::<Result<Vec<_>, _>>()?;

      let existing_wv = {
        let locked = self.inner.lock().await;
        locked
          .warm_pool
          .get(key)
          .and_then(|entry| app.get_webview(&entry.webview_label))
      };

      let (wv, created_temp) = match existing_wv {
        Some(wv) => (wv, false),
        None => {
          let proxy = platform::parse_account_proxy(proxy_raw)?;
          let window = app.get_window("main").ok_or_else(|| "主窗口不存在".to_string())?;
          let instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
          let build = || tauri::webview::WebviewBuilder::new(
            format!("cookie-import-{instance_id}"),
            tauri::WebviewUrl::External("about:blank".parse().expect("valid blank url")),
          )
          .on_navigation(|nav_url| nav_url.as_str() == "about:blank")
          .focused(false)
          .data_directory(profile_dir.to_path_buf());
          let (position, size) = Self::initial_hidden_child_rect(&window);
          #[cfg(windows)]
          let temp_wv = platform::create_windows_account_webview(&window, profile_dir, position, size, || {
            platform::with_windows_account_proxy(build(), proxy.as_ref(), &app.config().identifier)
          }).await?;
          #[cfg(not(windows))]
          let temp_wv = {
            let mut b = build();
            #[cfg(target_os = "linux")]
            if let Some(ref upstream) = proxy {
              if let Ok(local_http) = crate::proxy_bridge::resolve_local_http_proxy(upstream) {
                b = b.proxy_url(local_http);
              }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = &proxy;
            window
              .add_child(b, position, size)
              .map_err(|_| "无法创建 Cookie 导入视图，请重试".to_string())?
          };
          let _ = temp_wv.hide();
          (temp_wv, true)
        }
      };

      let apply_res: Result<Option<platform::CookieExpirySummary>, String> = async {
        platform::verify_desktop_profile_binding(&wv, parsed_uuid, profile_dir).await?;
        #[cfg(windows)]
        platform::write_windows_cookie_specs(&wv, specs, clear_hosts).await?;
        #[cfg(not(windows))]
        {
          if !clear_hosts.is_empty() {
            if let Ok(existing_cookies) = wv.cookies() {
              for old in existing_cookies {
                if let Some(dom) = old.domain() {
                  let clean_dom = dom.trim_start_matches('.').to_ascii_lowercase();
                  let matched = clear_hosts.iter().any(|h| {
                    let ch = h.trim().trim_start_matches('.').to_ascii_lowercase();
                    !ch.is_empty() && (clean_dom == ch || clean_dom.ends_with(&format!(".{ch}")))
                  });
                  if matched {
                    let _ = wv.delete_cookie(old);
                  }
                }
              }
            }
          }
          for cookie in tauri_cookies {
            wv.set_cookie(cookie)
              .map_err(|err| format!("写入 Cookie 失败: {err}"))?;
          }
        }
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        #[cfg(any(windows, target_os = "linux"))]
        {
          if created_temp {
            if let Ok((_, summary)) = Self::read_windows_webview_cookies(wv.clone(), url.clone()).await
            {
              return Ok(Some(summary));
            }
          }
        }
        Ok(None)
      }
      .await;

      if created_temp {
        let _ = wv.close();
      }
      if apply_res.is_ok() {
        Self::clear_deferred_windows_cookies(profile_dir);
        let seeded_header = specs
          .iter()
          .filter(|c| !c.name.trim().is_empty())
          .map(|c| format!("{}={}", c.name.trim(), c.value))
          .collect::<Vec<_>>()
          .join("; ");
        if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
          let cache_key = base_account_key(key);
          if seeded_header.is_empty() {
            cache.remove(&cache_key);
          } else {
            cache.insert(cache_key, (seeded_header, now_ms()));
          }
        }
      }
      apply_res
    }

    #[cfg(mobile)]
    {
      let _ = (proxy_raw, profile_dir);
      let headers = specs
        .iter()
        .map(platform::imported_cookie_to_set_cookie_header)
        .collect::<Vec<_>>();
      let mobile_specs = specs
        .iter()
        .map(|s| platform::mobile::MobileImportedCookie {
          name: s.name.clone(),
          value: s.value.clone(),
          domain: s.domain.clone(),
          path: s.path.clone(),
          secure: s.secure,
          http_only: s.http_only,
          same_site: s.same_site.clone(),
          max_age_secs: s.max_age_secs,
        })
        .collect::<Vec<_>>();
      platform::mobile::import_profile_cookies(
        app,
        &key.uuid,
        url.as_str(),
        headers,
        mobile_specs,
        clear_hosts.to_vec(),
      )
      .await?;
      let seeded_header = specs
        .iter()
        .filter(|c| !c.name.trim().is_empty())
        .map(|c| format!("{}={}", c.name.trim(), c.value))
        .collect::<Vec<_>>()
        .join("; ");
      if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
        let cache_key = base_account_key(key);
        if seeded_header.is_empty() {
          cache.remove(&cache_key);
        } else {
          cache.insert(cache_key, (seeded_header, now_ms()));
        }
      }
      Ok(None)
    }

    #[cfg(not(any(desktop, mobile)))]
    {
      let _ = (self, app, key, url, proxy_raw, profile_dir, specs);
      Err("当前平台不支持导入 Cookie".to_string())
    }
  }

  pub async fn persist_account_cookies_quiet(
    self: &Arc<Self>,
    app: &AppHandle,
    key: &AccountKey,
    raw_cookies: &str,
  ) -> Result<String, String> {
    let (spec, url, default_host, proxy_raw, profile_dir) = {
      let locked = self.inner.lock().await;
      if locked.store.pending_cleanup.contains(key) {
        return Err("该账号正在清理缓存".to_string());
      }
      let account = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?;
      let spec = resolve_provider(&key.provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      if !spec.info.enabled {
        return Err("该服务尚未开放".to_string());
      }
      let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;
      let default_host = url
        .host_str()
        .ok_or_else(|| "服务入口域名无效".to_string())?
        .to_string();
      let effective_proxy_raw = Self::resolve_account_effective_proxy(&locked.store, account)
        .ok()
        .flatten()
        .and_then(|u| crate::proxy_bridge::resolve_local_http_proxy(&u).ok().or(Some(u)))
        .map(|u| u.to_string())
        .unwrap_or_default();
      (
        spec,
        url,
        default_host,
        effective_proxy_raw,
        locked.app_data_dir.join("profiles").join(&key.uuid),
      )
    };

    let cookie_hosts = spec.cookie_hosts();
    let specs = platform::parse_imported_cookies(
      raw_cookies,
      &default_host,
      &cookie_hosts,
      (now_ms() / 1000) as i64,
    )?;
    self
      .write_imported_cookies_to_store(
        app,
        key,
        &url,
        &proxy_raw,
        &profile_dir,
        &specs,
        &cookie_hosts,
      )
      .await?;
    self.invalidate_windows_protocol_cookie_cache(&base_account_key(key));
    if key.provider_id.is_plugin() {
      let dir = self.app_data_dir().await;
      crate::extensions::invalidate_plugin_session_tokens(&dir, &key.provider_id, &key.uuid);
    }
    self.read_protocol_cookie_header_for_key(app, key).await
  }

  pub(super) async fn upsert_rotated_cookie_quiet(
    self: &Arc<Self>,
    app: &AppHandle,
    key: &AccountKey,
    cookie_name: &str,
    cookie_value: &str,
    domain: &str,
    merged_header: &str,
  ) -> Result<(), String> {
    let (url, proxy_raw, profile_dir) = {
      let locked = self.inner.lock().await;
      if locked.store.pending_cleanup.contains(key) {
        return Err("该账号正在清理缓存".to_string());
      }
      let account = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?;
      let spec = resolve_provider(&key.provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;
      let effective_proxy_raw = Self::resolve_account_effective_proxy(&locked.store, account)
        .ok()
        .flatten()
        .and_then(|u| crate::proxy_bridge::resolve_local_http_proxy(&u).ok().or(Some(u)))
        .map(|u| u.to_string())
        .unwrap_or_default();
      (
        url,
        effective_proxy_raw,
        locked.app_data_dir.join("profiles").join(&key.uuid),
      )
    };
    let spec = platform::ImportedCookieSpec {
      name: cookie_name.to_string(),
      value: cookie_value.to_string(),
      domain: domain.to_string(),
      path: "/".to_string(),
      secure: true,
      http_only: true,
      same_site: Some("lax".to_string()),
      max_age_secs: Some(30 * 24 * 3600),
    };
    self
      .write_imported_cookies_to_store(app, key, &url, &proxy_raw, &profile_dir, &[spec], &[])
      .await?;
    if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
      let cache_key = base_account_key(key);
      if merged_header.trim().is_empty() {
        cache.remove(&cache_key);
      } else {
        cache.insert(cache_key, (merged_header.to_string(), now_ms()));
      }
    }
    Ok(())
  }

  pub async fn import_account_cookies(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    raw_cookies: &str,
  ) -> Result<ManagerSnapshot, String> {
    self
      .import_account_cookies_with_options(app, raw_provider, raw_uuid, raw_cookies, true)
      .await
  }

  pub async fn import_account_cookies_with_options(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    raw_cookies: &str,
    emit_notice: bool,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };

    let (spec, url, default_host, proxy_raw, profile_dir, app_data_dir) = {
      let locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
      }
      if locked.store.pending_cleanup.contains(&key) {
        return Err("该账号正在清理缓存，请稍后再试".to_string());
      }
      let account = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?;
      let spec = resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      if !spec.info.enabled {
        return Err("该服务尚未开放应用内嵌".to_string());
      }
      let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;
      let default_host = url
        .host_str()
        .ok_or_else(|| "服务入口域名无效".to_string())?
        .to_string();
      let effective_proxy_raw = Self::resolve_account_effective_proxy(&locked.store, account)
        .ok()
        .flatten()
        .and_then(|u| crate::proxy_bridge::resolve_local_http_proxy(&u).ok().or(Some(u)))
        .map(|u| u.to_string())
        .unwrap_or_default();
      (
        spec,
        url,
        default_host,
        effective_proxy_raw,
        crate::platform::resolve_profiles_dir(&locked.app_data_dir).join(&key.uuid),
        locked.app_data_dir.clone(),
      )
    };

    let cookie_hosts = spec.cookie_hosts();
    let specs = platform::parse_imported_cookies(
      raw_cookies,
      &default_host,
      &cookie_hosts,
      (now_ms() / 1000) as i64,
    )?;
    let _ = crate::cookie_vault::upsert_account_cookies(&app_data_dir, &key, specs.clone());
    let cookie_hint = platform::extract_identity_hint_from_cookies(&specs);

    let win_cold_summary = self
      .write_imported_cookies_to_store(
        app,
        &key,
        &url,
        &proxy_raw,
        &profile_dir,
        &specs,
        &cookie_hosts,
      )
      .await?;
    crate::observability::record_feature("account.import_cookie");
    let key_names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).take(20).collect();
    crate::observability::log_account_audit(
      provider_id.as_str(),
      &uuid,
      "import_cookie",
      "ok",
      &format!("count={} keys={}", specs.len(), key_names.join(",")),
    );
    Self::clear_translate_thread_cache_for_account(&provider_id, &uuid);
    if provider_id.is_muse() {
      crate::protocol_muse::invalidate_account_caches(&uuid);
    }
    if provider_id.is_gemini() {
      crate::protocol_gemini::clear_persisted_state(&profile_dir, &uuid);
    }
    if provider_id.is_plugin() {
      let dir = self.app_data_dir().await;
      crate::extensions::invalidate_plugin_session_tokens(&dir, &provider_id, &uuid);
    }
    if provider_id.is_hark() {
      self.clear_pending_hark_login(&uuid);
    }

    #[cfg(desktop)]
    {
      let (was_active, was_warm, dot_protocol_mode, xiaodou_protocol_mode) = {
        let mut locked = self.inner.lock().await;
        if provider_id.is_hark() && locked.hark_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
          locked.hark_browser_waiting_uuid = None;
        }
        if provider_id.is_gemini() && locked.gemini_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
          locked.gemini_browser_waiting_uuid = None;
        }
        locked.account_page_errors.remove(&key);
        locked.prewarm_failed.remove(&key);
        locked.cookie_checked_at.remove(&key);
        if let Some(hint) = cookie_hint {
          locked.cookie_identity_hints.insert(key.clone(), hint);
        }
        let mut dot_protocol_mode = false;
        let mut xiaodou_protocol_mode = false;
        if let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        {
          dot_protocol_mode = target.provider_id.is_dot()
            || target.provider_id.is_gemini()
            || crate::agent_backend::is_plugin_protocol_capable(&target.provider_id);
          xiaodou_protocol_mode = target.provider_id.is_xiaodou() && target.lightweight_chat;
          target.auth_state = if provider_id.is_custom() {
            AuthState::Authenticated
          } else {
            AuthState::Unknown
          };
          target.auth_updated_at_ms = now_ms();
          target.cookie_expires_at_ms = None;
          target.cookie_session_only = false;
        }
        locked.persist_or_notify(MessageWrites::Unchanged);
        self.mark_store_dirty();
        let active = locked
          .active_slot
          .as_ref()
          .is_some_and(|s| s.account_key == key);
        let warm = locked.warm_pool.contains_key(&key);
        (active, warm, dot_protocol_mode, xiaodou_protocol_mode)
      };

      if provider_id.is_cue() {
        let snap = self.refresh_cue_account_status(app, &uuid).await?;
        self.schedule_auth_cloud_push(app);
        return Ok(snap);
      }
      if xiaodou_protocol_mode || dot_protocol_mode {
        let snap = self
          .refresh_lightweight_account_status(app, key, emit_notice)
          .await?;
        self.schedule_auth_cloud_push(app);
        return Ok(snap);
      }

      if was_active || was_warm {
        let _ = self.reload_account(app, raw_provider, raw_uuid).await?;
        self.schedule_auth_cloud_push(app);
        let snap = {
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some("已通过 Cookie 更新账号登录态并刷新页面".to_string());
          }
          Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
        return Ok(snap);
      }

      if !provider_id.is_custom() {
        if let Some(summary) = win_cold_summary {
          self.apply_cookie_expiry_summary(app, &key, summary).await;
        } else {
          self
            .refresh_account_cookie_expiry(app, key.clone(), emit_notice)
            .await;
        }
      }

      self.schedule_auth_cloud_push(app);
      let snap = {
        let mut locked = self.inner.lock().await;
        if emit_notice {
          locked.notice = Some("已通过 Cookie 更新账号登录态，点击账号即可加载".to_string());
        }
        Self::snapshot_from_locked(&locked)
      };
      self.emit_snapshot(app, &snap);
      Ok(snap)
    }

    #[cfg(mobile)]
    {
      let _ = win_cold_summary;
      if provider_id.is_cue() {
        let snap = self.refresh_cue_account_status(app, &uuid).await?;
        self.schedule_auth_cloud_push(app);
        return Ok(snap);
      }
      if provider_id.is_xiaodou()
        || provider_id.is_dot()
        || crate::agent_backend::is_plugin_protocol_capable(&provider_id)
      {
        let snap = self
          .refresh_lightweight_account_status(app, key, emit_notice)
          .await?;
        self.schedule_auth_cloud_push(app);
        return Ok(snap);
      }
      let snap = {
        let mut locked = self.inner.lock().await;
        locked.account_page_errors.remove(&key);
        if let Some(hint) = cookie_hint {
          locked.cookie_identity_hints.insert(key.clone(), hint);
        }
        if let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        {
          target.auth_state = if provider_id.is_custom() {
            AuthState::Authenticated
          } else {
            AuthState::Unknown
          };
          target.auth_updated_at_ms = now_ms();
          target.cookie_expires_at_ms = None;
          target.cookie_session_only = false;
        }
        locked.persist_or_notify(MessageWrites::Unchanged);
        self.mark_store_dirty();
        if emit_notice {
          locked.notice = Some("已通过 Cookie 更新账号登录态，点击账号即可进入".to_string());
        }
        Self::snapshot_from_locked(&locked)
      };
      self.schedule_auth_cloud_push(app);
      self.emit_snapshot(app, &snap);
      Ok(snap)
    }

    #[cfg(not(any(desktop, mobile)))]
    {
      let _ = (win_cold_summary, cookie_hint);
      Err("当前平台不支持导入 Cookie".to_string())
    }
  }

  pub(crate) fn remove_accounts_from_store(
    store: &mut crate::storage::AccountsStoreFile,
    key_set: &HashSet<AccountKey>,
  ) -> Vec<AccountRecord> {
    let mut removed = Vec::new();
    let mut kept = Vec::with_capacity(store.accounts.len());
    for acc in store.accounts.drain(..) {
      let key = AccountKey {
        provider_id: acc.provider_id.clone(),
        uuid: acc.uuid.clone(),
      };
      if key_set.contains(&key) {
        removed.push(acc);
      } else {
        kept.push(acc);
      }
    }
    store.accounts = kept;
    if removed.is_empty() {
      return removed;
    }
    let removed_keys: HashSet<AccountKey> = removed
      .iter()
      .map(|a| AccountKey {
        provider_id: a.provider_id.clone(),
        uuid: a.uuid.clone(),
      })
      .collect();
    store.cue_direct_chats.retain(|chat| {
      let pid = chat.provider_id.clone().unwrap_or_else(ProviderId::cue);
      !removed_keys.contains(&AccountKey {
        provider_id: pid,
        uuid: chat.account_uuid.clone(),
      })
    });
    for group in &mut store.group_chats {
      group
        .members
        .retain(|m| !removed_keys.contains(&base_account_key(m)));
      group
        .member_roles
        .retain(|mr| !removed_keys.contains(&base_account_key(&mr.member)));
      group
        .thread_bindings
        .retain(|tb| !removed_keys.contains(&base_account_key(&tb.member)));
      if group
        .commander
        .as_ref()
        .is_some_and(|c| removed_keys.contains(&base_account_key(c)))
      {
        group.commander = group.members.first().cloned();
      }
    }
    if store
      .last_committed
      .as_ref()
      .is_some_and(|k| removed_keys.contains(k))
    {
      store.last_committed = None;
    }
    for key in removed_keys {
      if !store.pending_cleanup.contains(&key) {
        store.pending_cleanup.push(key);
      }
    }
    removed
  }

  pub async fn batch_remove_accounts(
    &self,
    app: &AppHandle,
    account_keys: &[AccountKey],
  ) -> Result<ManagerSnapshot, String> {
    if account_keys.is_empty() {
      return Err("请至少选择一个账号".to_string());
    }
    let mut normalized_keys = Vec::new();
    let mut key_set = HashSet::new();
    for k in account_keys {
      let Some(uuid) = normalize_uuid(&k.uuid) else {
        continue;
      };
      let norm = AccountKey {
        provider_id: k.provider_id.clone(),
        uuid,
      };
      if key_set.insert(norm.clone()) {
        normalized_keys.push(norm);
      }
    }
    if key_set.is_empty() {
      return Err("未找到有效账号".to_string());
    }

    for key in &normalized_keys {
      self.invalidate_sync_cookie_cache(key);
      if key.provider_id.is_cue() {
        self.stop_cue_realtime_listener(&key.uuid);
        self.clear_pending_cue_login(&key.uuid);
      }
      if key.provider_id.is_hark() {
        self.clear_pending_hark_login(&key.uuid);
      }
      if key.provider_id.is_dot() {
        self.cancel_pending_dot_oauth_for_uuid(&key.uuid);
        self.cancel_dot_watchers_for_account(&key.uuid);
      }
      if key.provider_id.is_telegram() {
        crate::protocol_telegram::destroy_telegram_session(&key.uuid);
      }
      self.invalidate_windows_protocol_cookie_cache(key);
      Self::clear_translate_thread_cache_for_account(&key.provider_id, &key.uuid);
    }

    let (removed_keys, any_via_relay, closed_desktop_view, dot_profile_dirs, all_profile_dirs) = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
      }
      let previous = locked.store.clone();
      let removed = Self::remove_accounts_from_store(&mut locked.store, &key_set);
      if removed.is_empty() {
        return Err("未找到匹配的账号记录".to_string());
      }
      if let Err(error) = locked.persist_metadata() {
        locked.store = previous;
        return Err(error);
      }
      drop(previous);
      self.mark_store_dirty();

      let removed_keys: Vec<AccountKey> = removed
        .iter()
        .map(|a| AccountKey {
          provider_id: a.provider_id.clone(),
          uuid: a.uuid.clone(),
        })
        .collect();
      let removed_set: HashSet<AccountKey> = removed_keys.iter().cloned().collect();
      let any_via_relay = removed.iter().any(|a| a.proxy_via_relay);

      #[cfg(desktop)]
      locked
        .group_context_synced
        .retain(|(_, k), _| !removed_set.contains(&base_account_key(k)));
      locked
        .group_member_context_ids
        .retain(|(_, k), _| !removed_set.contains(&base_account_key(k)));
      locked
        .last_active_per_provider
        .retain(|_, v| !removed_set.contains(v));
      locked
        .account_page_errors
        .retain(|k, _| !removed_set.contains(k));
      locked
        .cookie_identity_hints
        .retain(|k, _| !removed_set.contains(k));

      for key in &removed_keys {
        if locked.cue_browser_waiting_uuid.as_deref() == Some(key.uuid.as_str()) {
          locked.cue_browser_waiting_uuid = None;
        }
        if locked.hark_browser_waiting_uuid.as_deref() == Some(key.uuid.as_str()) {
          locked.hark_browser_waiting_uuid = None;
        }
        if locked.dot_browser_waiting_uuid.as_deref() == Some(key.uuid.as_str()) {
          locked.dot_browser_waiting_uuid = None;
          locked.dot_oauth_authorize_url = None;
        }
        if key.provider_id.is_gemini()
          && locked.gemini_browser_waiting_uuid.as_deref() == Some(key.uuid.as_str())
        {
          self.cancel_pending_gemini_browser_login_for_uuid(&key.uuid);
          locked.gemini_browser_waiting_uuid = None;
        }
      }

      let active_matches = locked
        .active_slot
        .as_ref()
        .is_some_and(|s| removed_set.contains(&s.account_key));
      if active_matches {
        let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.hide_foreground_slot(app, next_seq, &mut locked).await;
      }

      #[cfg(desktop)]
      let closed_desktop_view = {
        locked.prewarm_failed.retain(|k| !removed_set.contains(k));
        locked
          .cookie_checked_at
          .retain(|k, _| !removed_set.contains(k));
        let mut closed = false;
        for key in &removed_keys {
          if let Some(warm_entry) = locked.warm_pool.remove(key) {
            Self::close_warm_entry(app, warm_entry);
            closed = true;
          }
        }
        if closed {
          Self::apply_desktop_layout_locked(app, &locked);
        }
        closed
      };
      #[cfg(not(desktop))]
      let closed_desktop_view = false;

      let dot_profile_dirs: Vec<PathBuf> = removed_keys
        .iter()
        .filter(|k| k.provider_id.is_dot())
        .map(|k| locked.app_data_dir.join("profiles").join(&k.uuid))
        .collect();
      let all_profile_dirs: Vec<PathBuf> = removed_keys
        .iter()
        .map(|k| locked.app_data_dir.join("profiles").join(&k.uuid))
        .collect();
      (
        removed_keys,
        any_via_relay,
        closed_desktop_view,
        dot_profile_dirs,
        all_profile_dirs,
      )
    };

    for pdir in &all_profile_dirs {
      Self::clear_deferred_windows_cookies(pdir);
    }
    for pdir in &dot_profile_dirs {
      crate::protocol_dot::clear_oauth_credentials(pdir);
    }

    if closed_desktop_view {
      tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    }

    let mut deleted_keys = HashSet::new();
    for key in &removed_keys {
      if self.delete_profile_for_key_inner(app, key, true).await.is_ok() {
        deleted_keys.insert(key.clone());
      }
    }
    if !deleted_keys.is_empty() {
      let mut locked = self.inner.lock().await;
      locked.store.pending_cleanup.retain(|k| !deleted_keys.contains(k));
      locked.persist_or_notify(MessageWrites::Unchanged);
    }

    if any_via_relay {
      let _ = self.sync_singbox_runtime(app).await;
    }
    crate::observability::log_account_audit(
      "batch",
      removed_keys
        .first()
        .map(|k| k.uuid.as_str())
        .unwrap_or("batch"),
      "batch_remove",
      "ok",
      &format!("count={}", removed_keys.len()),
    );
    Ok(self.get_snapshot().await)
  }

  pub async fn remove_account(
    &self,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };
    self.invalidate_sync_cookie_cache(&key);
    if provider_id.is_cue() {
      self.stop_cue_realtime_listener(&uuid);
      self.clear_pending_cue_login(&uuid);
    }
    if provider_id.is_hark() {
      self.clear_pending_hark_login(&uuid);
    }
    if provider_id.is_dot() {
      self.cancel_pending_dot_oauth_for_uuid(&uuid);
      self.cancel_dot_watchers_for_account(&uuid);
    }
    if provider_id.is_telegram() {
      crate::protocol_telegram::destroy_telegram_session(&uuid);
    }
    self.invalidate_windows_protocol_cookie_cache(&key);
    Self::clear_translate_thread_cache_for_account(&provider_id, &uuid);

    let (closed_desktop_view, removed_via_relay, profile_dir_for_dot) = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
      }
      let idx = locked
        .store
        .accounts
        .iter()
        .position(|a| a.provider_id == provider_id && a.uuid == uuid)
        .ok_or_else(|| "账号归属核对失败，未找到该账号".to_string())?;

      let previous = locked.store.clone();
      let removed_via_relay = locked.store.accounts.remove(idx).proxy_via_relay;
      locked.store.cue_direct_chats.retain(|chat| {
        chat.account_uuid != uuid || chat.provider_id.as_ref().unwrap_or(&ProviderId::cue()) != &provider_id
      });
      for group in &mut locked.store.group_chats {
        group
          .members
          .retain(|m| base_account_key(m) != key);
        group
          .member_roles
          .retain(|mr| base_account_key(&mr.member) != key);
        group
          .thread_bindings
          .retain(|tb| base_account_key(&tb.member) != key);
        if group.commander.as_ref().is_some_and(|c| base_account_key(c) == key) {
          group.commander = group.members.first().cloned();
        }
      }
      if locked.store.last_committed.as_ref() == Some(&key) {
        locked.store.last_committed = None;
      }
      if !locked.store.pending_cleanup.contains(&key) {
        locked.store.pending_cleanup.push(key.clone());
      }
      if let Err(error) = locked.persist_metadata() {
        locked.store = previous;
        return Err(error);
      }
      drop(previous);
      self.mark_store_dirty();
      #[cfg(desktop)]
      locked
        .group_context_synced
        .retain(|(_, k), _| base_account_key(k) != key);
      locked
        .group_member_context_ids
        .retain(|(_, k), _| base_account_key(k) != key);
      if locked.last_active_per_provider.get(&provider_id) == Some(&key) {
        locked.last_active_per_provider.remove(&provider_id);
      }
      locked.account_page_errors.remove(&key);
      locked.cookie_identity_hints.remove(&key);
      crate::cookie_vault::remove_account_cookies(&locked.app_data_dir, &key);
      if locked.cue_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        locked.cue_browser_waiting_uuid = None;
      }
      if locked.hark_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        locked.hark_browser_waiting_uuid = None;
      }
      if locked.dot_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        locked.dot_browser_waiting_uuid = None;
        locked.dot_oauth_authorize_url = None;
      }
      if provider_id.is_gemini() && locked.gemini_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        self.cancel_pending_gemini_browser_login_for_uuid(&uuid);
        locked.gemini_browser_waiting_uuid = None;
      }
      let active_matches = locked
        .active_slot
        .as_ref()
        .map(|s| s.account_key == key)
        .unwrap_or(false);
      if active_matches {
        let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.hide_foreground_slot(app, next_seq, &mut locked).await;
      }

      #[cfg(desktop)]
      {
        locked.prewarm_failed.remove(&key);
        locked.cookie_checked_at.remove(&key);
        let closed = if let Some(warm_entry) = locked.warm_pool.remove(&key) {
          Self::close_warm_entry(app, warm_entry);
          Self::apply_desktop_layout_locked(app, &locked);
          true
        } else {
          false
        };
        let pdir = crate::platform::resolve_profiles_dir(&locked.app_data_dir).join(&uuid);
        (closed, removed_via_relay, pdir)
      }
      #[cfg(not(desktop))]
      {
        let pdir = crate::platform::resolve_profiles_dir(&locked.app_data_dir).join(&uuid);
        (false, removed_via_relay, pdir)
      }
    };

    Self::clear_deferred_windows_cookies(&profile_dir_for_dot);
    if provider_id.is_dot() {
      crate::protocol_dot::clear_oauth_credentials(&profile_dir_for_dot);
    }

    if closed_desktop_view {
      tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    }

    if self.delete_profile_for_key_inner(app, &key, true).await.is_ok() {
      let mut locked = self.inner.lock().await;
      locked.store.pending_cleanup.retain(|k| k != &key);
      locked.persist_or_notify(MessageWrites::Unchanged);
    }

    if removed_via_relay {
      let _ = self.sync_singbox_runtime(app).await;
    }
    Ok(self.get_snapshot().await)
  }

  pub async fn reorder_accounts(
    &self,
    raw_provider: &str,
    ordered_uuids: Vec<String>,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let mut locked = self.inner.lock().await;
    if !locked.conflicts.is_empty() {
      return Err("存在 UUID 归属冲突，请先处理冲突后再调整顺序".to_string());
    }

    let slot_indices: Vec<usize> = locked
      .store
      .accounts
      .iter()
      .enumerate()
      .filter_map(|(idx, acc)| (acc.provider_id == provider_id).then_some(idx))
      .collect();

    if ordered_uuids.len() != slot_indices.len() {
      return Err("账号数量变化，请刷新后重试".to_string());
    }

    let existing_by_uuid: HashMap<String, usize> = slot_indices
      .iter()
      .map(|&idx| (locked.store.accounts[idx].uuid.clone(), idx))
      .collect();

    let mut seen = HashSet::with_capacity(ordered_uuids.len());
    let mut reordered = Vec::with_capacity(ordered_uuids.len());
    for raw_uuid in ordered_uuids {
      let uuid = normalize_uuid(&raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
      if !seen.insert(uuid.clone()) {
        return Err("存在重复的账号排序项".to_string());
      }
      let &src_idx = existing_by_uuid
        .get(&uuid)
        .ok_or_else(|| "账号列表已变更，请刷新后重试".to_string())?;
      reordered.push(locked.store.accounts[src_idx].clone());
    }

    let unchanged = slot_indices
      .iter()
      .zip(reordered.iter())
      .all(|(&idx, record)| locked.store.accounts[idx].uuid == record.uuid);
    if unchanged {
      return Ok(Self::snapshot_from_locked(&locked));
    }

    let previous = locked.store.accounts.clone();
    for (slot_idx, record) in slot_indices.into_iter().zip(reordered.into_iter()) {
      locked.store.accounts[slot_idx] = record;
    }
    if let Err(err) = locked.persist_metadata() {
      locked.store.accounts = previous;
      return Err(err);
    }
    self.mark_store_dirty();

    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn reorder_providers(
    &self,
    ordered_provider_ids: Vec<String>,
  ) -> Result<ManagerSnapshot, String> {
    if ordered_provider_ids.is_empty() {
      return Err("服务排序列表不能为空".to_string());
    }
    let valid_ids: Vec<String> = all_provider_infos()
      .into_iter()
      .map(|p| p.id.as_str().to_string())
      .collect();
    let valid_set: HashSet<&str> = valid_ids.iter().map(String::as_str).collect();
    let mut seen = HashSet::with_capacity(ordered_provider_ids.len());
    let mut next_order = Vec::with_capacity(valid_ids.len());
    for raw_id in ordered_provider_ids {
      let id = raw_id.trim().to_ascii_lowercase();
      if id.is_empty() || !valid_set.contains(id.as_str()) {
        return Err("无效的服务标识".to_string());
      }
      if !seen.insert(id.clone()) {
        return Err("存在重复的服务排序项".to_string());
      }
      next_order.push(id);
    }

    let mut locked = self.inner.lock().await;
    for existing in &locked.store.settings.provider_order {
      if valid_set.contains(existing.as_str()) && seen.insert(existing.clone()) {
        next_order.push(existing.clone());
      }
    }
    for id in valid_ids {
      if seen.insert(id.clone()) {
        next_order.push(id);
      }
    }

    if locked.store.settings.provider_order == next_order {
      return Ok(Self::snapshot_from_locked(&locked));
    }
    let previous = std::mem::replace(&mut locked.store.settings.provider_order, next_order);
    if let Err(err) = locked.persist_metadata() {
      locked.store.settings.provider_order = previous;
      return Err(err);
    }
    self.mark_store_dirty();
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn reorder_group_chats(
    &self,
    ordered_group_ids: Vec<String>,
  ) -> Result<ManagerSnapshot, String> {
    let mut locked = self.inner.lock().await;
    let total = locked.store.group_chats.len();
    if ordered_group_ids.len() != total {
      return Err("群聊数量已变化，请刷新后重试".to_string());
    }
    let idx_by_id: HashMap<String, usize> = locked
      .store
      .group_chats
      .iter()
      .enumerate()
      .map(|(idx, g)| (g.id.clone(), idx))
      .collect();
    let mut seen = HashSet::with_capacity(total);
    let mut reordered = Vec::with_capacity(total);
    for raw_id in ordered_group_ids {
      let id = raw_id.trim().to_string();
      if id.is_empty() || !seen.insert(id.clone()) {
        return Err("存在无效或重复的群聊排序项".to_string());
      }
      let &src_idx = idx_by_id
        .get(&id)
        .ok_or_else(|| "群聊列表已变更，请刷新后重试".to_string())?;
      reordered.push(locked.store.group_chats[src_idx].clone());
    }

    let unchanged = locked
      .store
      .group_chats
      .iter()
      .zip(reordered.iter())
      .all(|(cur, next)| cur.id == next.id);
    if unchanged {
      return Ok(Self::snapshot_from_locked(&locked));
    }

    let previous = std::mem::replace(&mut locked.store.group_chats, reordered);
    if let Err(err) = locked.persist_metadata() {
      locked.store.group_chats = previous;
      return Err(err);
    }
    self.mark_store_dirty();
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn batch_set_account_group(
    &self,
    account_keys: &[AccountKey],
    raw_group_name: Option<&str>,
  ) -> Result<ManagerSnapshot, String> {
    if account_keys.is_empty() {
      return Err("请至少选择一个账号".to_string());
    }
    let next_group = raw_group_name.and_then(crate::storage::normalize_account_group_name);
    let key_set: HashSet<(ProviderId, String)> = account_keys
      .iter()
      .filter_map(|k| normalize_uuid(&k.uuid).map(|u| (k.provider_id.clone(), u)))
      .collect();
    if key_set.is_empty() {
      return Err("未找到有效账号".to_string());
    }
    let mut locked = self.inner.lock().await;
    if !locked.conflicts.is_empty() {
      return Err("请先处理 UUID 归属冲突后再调整分组".to_string());
    }
    let previous = locked.store.accounts.clone();
    let mut changed = false;
    let mut matched = 0usize;
    for acc in &mut locked.store.accounts {
      if key_set.contains(&(acc.provider_id.clone(), acc.uuid.clone())) {
        matched += 1;
        if acc.group_name != next_group {
          acc.group_name = next_group.clone();
          changed = true;
        }
      }
    }
    if matched == 0 {
      return Err("未找到匹配的账号记录".to_string());
    }
    if !changed {
      return Ok(Self::snapshot_from_locked(&locked));
    }
    if let Err(err) = locked.persist_metadata() {
      locked.store.accounts = previous;
      return Err(err);
    }
    self.mark_store_dirty();
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn rename_account_group(
    &self,
    old_name: &str,
    new_name: Option<&str>,
    raw_provider: Option<&str>,
  ) -> Result<ManagerSnapshot, String> {
    let target_old = crate::storage::normalize_account_group_name(old_name)
      .ok_or_else(|| "原分组名称不能为空".to_string())?;
    let next_group = new_name.and_then(crate::storage::normalize_account_group_name);
    let provider_filter = match raw_provider.map(str::trim).filter(|s| !s.is_empty()) {
      Some(raw) => Some(ProviderId::parse(raw).ok_or_else(|| "无效的服务标识".to_string())?),
      None => None,
    };
    let mut locked = self.inner.lock().await;
    if !locked.conflicts.is_empty() {
      return Err("请先处理 UUID 归属冲突后再管理分组".to_string());
    }
    let previous = locked.store.accounts.clone();
    let prev_switch_group = locked.store.settings.muse_video_switch_group.clone();
    let prev_switch_scope = locked.store.settings.muse_video_switch_scope.clone();
    let mut changed = false;
    let mut matched = 0usize;
    for acc in &mut locked.store.accounts {
      if let Some(ref pid) = provider_filter {
        if &acc.provider_id != pid {
          continue;
        }
      }
      if acc.group_name.as_deref() == Some(target_old.as_str()) {
        matched += 1;
        if acc.group_name != next_group {
          acc.group_name = next_group.clone();
          changed = true;
        }
      }
    }
    if matched == 0 {
      return Err("未找到匹配的分组".to_string());
    }
    let old_matches_setting = locked
      .store
      .settings
      .muse_video_switch_group
      .as_deref()
      .and_then(crate::storage::normalize_account_group_name)
      .as_deref()
      == Some(target_old.as_str());
    if old_matches_setting {
      locked.store.settings.muse_video_switch_group = next_group.clone();
      if next_group.is_none() && locked.store.settings.muse_video_switch_scope == "specific_group" {
        locked.store.settings.muse_video_switch_scope = "same_group".to_string();
      }
      changed = true;
    }
    if !changed {
      return Ok(Self::snapshot_from_locked(&locked));
    }
    if let Err(err) = locked.persist_metadata() {
      locked.store.accounts = previous;
      locked.store.settings.muse_video_switch_group = prev_switch_group;
      locked.store.settings.muse_video_switch_scope = prev_switch_scope;
      return Err(err);
    }
    self.mark_store_dirty();
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn mark_muse_video_quota_cooldown(&self, app: &AppHandle, uuid: &str) -> u64 {
    self.mark_muse_video_quota_cooldown_with_reason(app, uuid, None).await
  }

  pub async fn mark_muse_video_quota_cooldown_with_reason(
    &self,
    app: &AppHandle,
    uuid: &str,
    reason: Option<&str>,
  ) -> u64 {
    let target_uuid = normalize_uuid(uuid).unwrap_or_else(|| uuid.trim().to_ascii_lowercase());
    let now = now_ms();
    let (until_ms, snap_opt) = {
      let mut locked = self.inner.lock().await;
      let configured_hours = locked.store.settings.muse_video_cooldown_hours.clamp(1, 168) as u64;
      let configured_ms = configured_hours * 3_600_000;
      let limit_kind = reason.and_then(crate::protocol_muse::classify_muse_video_limit);
      let sanitized_reason = reason.and_then(sanitize_video_cooldown_reason);
      let mut until_out = now.saturating_add(configured_ms);
      let mut changed = false;
      for acc in &mut locked.store.accounts {
        if acc.provider_id.is_muse() && acc.uuid == target_uuid {
          let pruned = prune_video_timestamps(&acc.video_completed_timestamps_ms, now);
          if pruned != acc.video_completed_timestamps_ms {
            acc.video_completed_timestamps_ms = pruned;
          }
          let (cnt_24h, oldest_24h) = video_24h_stats(&acc.video_completed_timestamps_ms, now);
          let (until, kind_str) = match limit_kind {
            Some(crate::protocol_muse::MuseVideoLimitKind::Region) => {
              (now.saturating_add(12 * 3_600_000), "region")
            }
            Some(crate::protocol_muse::MuseVideoLimitKind::Weekly) => {
              acc.video_quota_streak = acc.video_quota_streak.saturating_add(1);
              let week_ms = 7 * 86_400_000u64;
              let parsed = parse_muse_weekly_reset_ms(
                acc.quota_detail.as_ref().and_then(|d| d.plan_subtext.as_deref()),
                now,
              );
              let target = parsed
                .unwrap_or_else(|| now.saturating_add(week_ms))
                .clamp(now.saturating_add(1_800_000), now.saturating_add(week_ms));
              (target, "weekly")
            }
            Some(crate::protocol_muse::MuseVideoLimitKind::Daily) => {
              acc.video_quota_streak = acc.video_quota_streak.saturating_add(1);
              if cnt_24h >= 1 {
                let obs = cnt_24h.min(u16::MAX as usize) as u16;
                if acc.video_observed_daily_cap != Some(obs) {
                  acc.video_observed_daily_cap = Some(obs);
                }
              }
              let rolling_wake = oldest_24h
                .map(|ts| ts.saturating_add(86_400_000 + 300_000))
                .unwrap_or(0);
              let max_cap = configured_ms.max(6 * 3_600_000);
              let esc_ms = [3_600_000u64, 7_200_000, 14_400_000, 21_600_000]
                [usize::from(acc.video_quota_streak.saturating_sub(1).min(3))];
              let target = if acc.video_quota_streak == 1 && rolling_wake > now {
                rolling_wake.clamp(now.saturating_add(1_800_000), now.saturating_add(max_cap))
              } else {
                now
                  .saturating_add(esc_ms)
                  .max(rolling_wake)
                  .min(now.saturating_add(max_cap))
              };
              (target, "daily")
            }
            None => {
              acc.video_quota_streak = acc.video_quota_streak.saturating_add(1);
              if cnt_24h >= 1 {
                let obs = cnt_24h.min(u16::MAX as usize) as u16;
                if acc.video_observed_daily_cap != Some(obs) {
                  acc.video_observed_daily_cap = Some(obs);
                }
              }
              (now.saturating_add(configured_ms), "daily")
            }
          };
          until_out = until;
          let existing_until = acc.video_quota_cooldown_until_ms.unwrap_or(0);
          if existing_until < until {
            acc.video_quota_cooldown_until_ms = Some(until);
          } else {
            until_out = existing_until;
          }
          if acc.video_quota_cooldown_kind.as_deref() != Some(kind_str) {
            acc.video_quota_cooldown_kind = Some(kind_str.to_string());
          }
          if sanitized_reason.is_some() && acc.video_quota_cooldown_reason != sanitized_reason {
            acc.video_quota_cooldown_reason = sanitized_reason;
          }
          changed = true;
          break;
        }
      }
      if changed {
        let _ = locked.persist_metadata();
        self.mark_store_dirty();
        (until_out, Some(Self::snapshot_from_locked(&locked)))
      } else {
        (until_out, None)
      }
    };
    if let Some(snap) = snap_opt {
      let _ = app.emit("manager-state", snap);
    }
    until_ms
  }

  pub async fn record_muse_video_success(&self, app: &AppHandle, uuid: &str) {
    let target_uuid = normalize_uuid(uuid).unwrap_or_else(|| uuid.trim().to_ascii_lowercase());
    let now = now_ms();
    let snap_opt = {
      let mut locked = self.inner.lock().await;
      let mut changed = false;
      for acc in &mut locked.store.accounts {
        if acc.provider_id.is_muse() && acc.uuid == target_uuid {
          let mut vts = prune_video_timestamps(&acc.video_completed_timestamps_ms, now);
          vts.push(now);
          if vts.len() > 256 {
            let drop_n = vts.len() - 256;
            vts.drain(0..drop_n);
          }
          let (cnt_24h, _) = video_24h_stats(&vts, now);
          acc.video_completed_timestamps_ms = vts;
          if acc.video_observed_daily_cap.is_some_and(|cap| cnt_24h > usize::from(cap)) {
            acc.video_observed_daily_cap = None;
          }
          acc.video_quota_cooldown_until_ms = None;
          acc.video_quota_cooldown_kind = None;
          acc.video_quota_cooldown_reason = None;
          acc.video_quota_streak = 0;
          changed = true;
          break;
        }
      }
      if changed {
        let _ = locked.persist_metadata();
        self.mark_store_dirty();
        Some(Self::snapshot_from_locked(&locked))
      } else {
        None
      }
    };
    if let Some(snap) = snap_opt {
      let _ = app.emit("manager-state", snap);
    }
  }

  pub async fn clear_account_video_cooldown(
    &self,
    app: &AppHandle,
    provider_id: &ProviderId,
    uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let target_uuid = normalize_uuid(uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let snap = {
      let mut locked = self.inner.lock().await;
      let Some(acc) = locked
        .store
        .accounts
        .iter_mut()
        .find(|a| &a.provider_id == provider_id && a.uuid == target_uuid)
      else {
        return Err("未找到对应账号".to_string());
      };
      if acc.video_quota_cooldown_until_ms.is_some()
        || acc.video_quota_cooldown_kind.is_some()
        || acc.video_quota_cooldown_reason.is_some()
        || acc.video_quota_streak != 0
      {
        acc.video_quota_cooldown_until_ms = None;
        acc.video_quota_cooldown_kind = None;
        acc.video_quota_cooldown_reason = None;
        acc.video_quota_streak = 0;
        locked.persist_metadata()?;
        self.mark_store_dirty();
      }
      Self::snapshot_from_locked(&locked)
    };
    let _ = app.emit("manager-state", snap.clone());
    Ok(snap)
  }

  pub async fn is_account_video_cooled(&self, provider_id: &ProviderId, uuid: &str) -> bool {
    let Some(target_uuid) = normalize_uuid(uuid) else {
      return false;
    };
    let now = now_ms();
    let locked = self.inner.lock().await;
    locked
      .store
      .accounts
      .iter()
      .find(|a| &a.provider_id == provider_id && a.uuid == target_uuid)
      .and_then(|a| a.video_quota_cooldown_until_ms)
      .is_some_and(|until| until > now)
  }

  pub async fn muse_video_switch_config(&self) -> (bool, u8) {
    let locked = self.inner.lock().await;
    (
      locked.store.settings.muse_video_auto_switch_enabled,
      locked.store.settings.muse_video_max_switches.clamp(1, 10),
    )
  }

  pub async fn muse_video_quota_unavailable_reason(&self, uuid: &str) -> Option<&'static str> {
    let target_uuid = normalize_uuid(uuid).unwrap_or_else(|| uuid.trim().to_ascii_lowercase());
    let now = now_ms();
    let locked = self.inner.lock().await;
    let acc = locked
      .store
      .accounts
      .iter()
      .find(|a| a.provider_id.is_muse() && a.uuid == target_uuid)?;
    evaluate_muse_video_quota(acc, now).unavailable_reason()
  }

  pub async fn pick_next_muse_video_fallback(
    &self,
    origin_uuid: &str,
    excluded_uuids: &HashSet<String>,
    require_setting_enabled: bool,
  ) -> Option<(AccountKey, String)> {
    let norm_origin = normalize_uuid(origin_uuid).unwrap_or_else(|| origin_uuid.trim().to_ascii_lowercase());
    let now = now_ms();
    let locked = self.inner.lock().await;
    let s = &locked.store.settings;
    if require_setting_enabled && !s.muse_video_auto_switch_enabled {
      return None;
    }
    let origin_group = locked
      .store
      .accounts
      .iter()
      .find(|a| a.provider_id.is_muse() && a.uuid == norm_origin)
      .and_then(|a| a.group_name.as_deref())
      .and_then(crate::storage::normalize_account_group_name);
    let specific_group = s
      .muse_video_switch_group
      .as_deref()
      .and_then(crate::storage::normalize_account_group_name);
    let scope = s.muse_video_switch_scope.trim();

    let mut candidates: Vec<(&AccountRecord, MuseVideoQuotaEval)> = locked
      .store
      .accounts
      .iter()
      .filter_map(|acc| {
        if !acc.provider_id.is_muse()
          || acc.auth_state != AuthState::Authenticated
          || excluded_uuids.contains(&acc.uuid)
        {
          return None;
        }
        let acc_group = acc
          .group_name
          .as_deref()
          .and_then(crate::storage::normalize_account_group_name);
        let group_ok = match scope {
          "all" => true,
          "specific_group" => {
            if let Some(ref target) = specific_group {
              acc_group.as_deref() == Some(target.as_str())
            } else {
              acc_group == origin_group
            }
          }
          _ => acc_group == origin_group,
        };
        if !group_ok {
          return None;
        }
        let eval = evaluate_muse_video_quota(acc, now);
        eval.available.then_some((acc, eval))
      })
      .collect();

    candidates.sort_by(|(a, ae), (b, be)| {
      ae.health_tier
        .cmp(&be.health_tier)
        .then_with(|| ae.video_load_bp.cmp(&be.video_load_bp))
        .then_with(|| ae.count_24h.cmp(&be.count_24h))
        .then_with(|| ae.plan_used_pct.cmp(&be.plan_used_pct))
        .then_with(|| a.created_at_ms.cmp(&b.created_at_ms))
    });
    candidates.first().map(|(acc, _)| {
      (
        AccountKey {
          provider_id: acc.provider_id.clone(),
          uuid: acc.uuid.clone(),
        },
        acc.alias.clone(),
      )
    })
  }

  /// 清理 WebView2 静态资源缓存（保留 Cookie、LocalStorage、IndexedDB 等登录态数据）。
  pub async fn trim_webview_caches(&self) -> Result<TrimWebviewCachesResult, String> {
    let profiles_dir = {
      let locked = self.inner.lock().await;
      crate::platform::resolve_profiles_dir(&locked.app_data_dir)
    };
    tokio::task::spawn_blocking(move || trim_webview_caches_blocking(&profiles_dir))
      .await
      .map_err(|e| format!("清理缓存任务异常: {e}"))?
  }

  pub async fn get_custom_profiles_dir(&self) -> CustomProfilesDirStatus {
    let app_data_dir = {
      let locked = self.inner.lock().await;
      locked.app_data_dir.clone()
    };
    let custom_dir = crate::platform::read_custom_profiles_dir_override(&app_data_dir);
    let effective_dir = crate::platform::resolve_profiles_dir(&app_data_dir);
    let default_dir = app_data_dir.join("profiles");
    CustomProfilesDirStatus {
      custom_dir,
      effective_dir: effective_dir.to_string_lossy().to_string(),
      default_dir: default_dir.to_string_lossy().to_string(),
    }
  }

  pub async fn set_custom_profiles_dir(
    &self,
    custom_dir: Option<&str>,
  ) -> Result<CustomProfilesDirStatus, String> {
    let app_data_dir = {
      let locked = self.inner.lock().await;
      locked.app_data_dir.clone()
    };
    let effective_dir = crate::platform::write_custom_profiles_dir_override(&app_data_dir, custom_dir)?;
    let custom = crate::platform::read_custom_profiles_dir_override(&app_data_dir);
    let default_dir = app_data_dir.join("profiles");
    Ok(CustomProfilesDirStatus {
      custom_dir: custom,
      effective_dir: effective_dir.to_string_lossy().to_string(),
      default_dir: default_dir.to_string_lossy().to_string(),
    })
  }

  pub async fn start_muse_pc_node(
    self: &Arc<Self>,
    app: &AppHandle,
    account_uuid: &str,
  ) -> Result<crate::muse_node::MuseNodeStatus, String> {
    let clean_uuid = account_uuid.trim();
    if clean_uuid.is_empty() {
      return Err("请先指定一个 Muse 账号".to_string());
    }
    let (key, account_name, proxy_url) = {
      let locked = self.inner.lock().await;
      let acc = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id.is_muse() && a.uuid == clean_uuid)
        .ok_or_else(|| format!("未找到指定的 Muse 账号: {clean_uuid}"))?;
      let proxy = Self::resolve_account_effective_proxy(&locked.store, acc)?;
      let name = if acc.alias.trim().is_empty() {
        acc.uuid.clone()
      } else {
        acc.alias.clone()
      };
      (
        AccountKey {
          provider_id: acc.provider_id.clone(),
          uuid: acc.uuid.clone(),
        },
        name,
        proxy,
      )
    };
    let cookie_header = self
      .read_protocol_cookie_header_for_key(app, &key)
      .await?;
    crate::muse_node::global_muse_node().start(key.uuid, account_name, proxy_url, cookie_header)
  }

  pub fn stop_muse_pc_node(&self, account_uuid: Option<&str>) -> crate::muse_node::MuseNodeStatus {
    crate::muse_node::global_muse_node().stop_account(account_uuid)
  }

  pub fn get_muse_pc_node_status(&self) -> crate::muse_node::MuseNodeStatus {
    crate::muse_node::global_muse_node().status()
  }

  pub fn list_muse_pc_nodes(&self) -> Vec<crate::muse_node::MuseNodeStatus> {
    crate::muse_node::global_muse_node().list_statuses()
  }

  pub fn set_muse_auto_relogin_config(
    &self,
    cfg: crate::muse_auto_relogin::MuseAutoReloginConfig,
  ) -> crate::muse_auto_relogin::MuseAutoReloginStatus {
    crate::muse_auto_relogin::MuseAutoReloginManager::global().set_config(cfg)
  }

  pub fn get_muse_auto_relogin_status(&self) -> crate::muse_auto_relogin::MuseAutoReloginStatus {
    crate::muse_auto_relogin::MuseAutoReloginManager::global().get_status()
  }

  pub async fn relogin_muse_account(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_uuid: &str,
    manual: bool,
  ) -> Result<crate::muse_auto_relogin::MuseReloginAttempt, String> {
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let (alias, local_email, proxy_url, proxy_hint, account_totp_secret) = {
      let locked = self.inner.lock().await;
      let acc = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id.is_muse() && a.uuid == uuid)
        .ok_or_else(|| "未找到对应的 Muse 账号".to_string())?;
      let local_email = acc
        .account_email
        .as_deref()
        .and_then(crate::storage::normalize_account_email)
        .or_else(|| crate::storage::normalize_account_email(&acc.alias));
      let proxy_url = Self::resolve_account_effective_proxy(&locked.store, acc)
        .ok()
        .flatten()
        .and_then(|u| crate::proxy_bridge::resolve_local_http_proxy(&u).ok().or(Some(u)));
      let proxy_hint = acc
        .proxy_pool_node_id
        .clone()
        .or_else(|| acc.proxy_url.clone())
        .unwrap_or_default();
      let account_totp_secret = acc
        .totp_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
      (acc.alias.clone(), local_email, proxy_url, proxy_hint, account_totp_secret)
    };

    let mgr = crate::muse_auto_relogin::MuseAutoReloginManager::global();
    let mut cfg = mgr.try_begin(&uuid, manual)?;
    let _in_flight_guard = mgr.in_flight_guard(uuid.clone());
    let email = if let Some(remote_email) =
      crate::muse_auto_relogin::resolve_email_from_admin_muse_by_alias(&cfg, &alias).await
    {
      let mut resolved_email = remote_email.clone();
      if local_email
        .as_deref()
        .is_none_or(|e| !e.eq_ignore_ascii_case(&remote_email))
      {
        let updated_snap = {
          let mut locked = self.inner.lock().await;
          let occupied_by_other = locked.store.accounts.iter().any(|a| {
            a.provider_id.is_muse()
              && a.uuid != uuid
              && a
                .account_email
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(&remote_email))
          });
          if occupied_by_other {
            if let Some(local) = local_email.clone() {
              eprintln!(
                "[muse-relogin] /admin/muse 邮箱 {remote_email} 已被其他本地 Muse 账号占用，保留原邮箱"
              );
              resolved_email = local;
            } else {
              return Err(format!(
                "账号「{}」匹配到的邮箱 {} 已被其他本地 Muse 账号占用，已中止自动重登",
                alias, remote_email
              ));
            }
            None
          } else if let Some(acc) = locked
            .store
            .accounts
            .iter_mut()
            .find(|a| a.provider_id.is_muse() && a.uuid == uuid && a.alias == alias)
          {
            acc.account_email = Some(remote_email.clone());
            if let Err(err) = locked.persist_metadata() {
              eprintln!("[muse-relogin] 持久化纠偏邮箱失败: {err}");
            }
            self.mark_store_dirty();
            Some(Self::snapshot_from_locked(&locked))
          } else {
            None
          }
        };
        if let Some(snap) = updated_snap {
          self.emit_snapshot(app, &snap);
        }
      }
      resolved_email
    } else {
      local_email.ok_or_else(|| format!("账号「{}」未绑定邮箱，无法自动取验证码重登", alias))?
    };

    if let Some(secret) = account_totp_secret {
      cfg
        .totp_secrets
        .insert(email.trim().to_ascii_lowercase(), secret.clone());
      cfg
        .totp_secrets
        .insert(uuid.trim().to_ascii_lowercase(), secret);
    }
    let _permit = mgr
      .semaphore()
      .acquire_owned()
      .await
      .map_err(|_| "自动重登队列已关闭".to_string())?;
    let started = std::time::Instant::now();

    let overall_timeout = std::time::Duration::from_secs(cfg.otp_timeout_secs.saturating_add(60));
    let res = match tokio::time::timeout(
      overall_timeout,
      crate::muse_auto_relogin::relogin_muse_via_protocol(
        &uuid,
        &email,
        proxy_url.as_ref().map(|u| u.as_str()),
        &proxy_hint,
        &cfg,
      ),
    )
    .await
    {
      Ok(r) => r,
      Err(_) => Err((
        "relogin_timeout".to_string(),
        format!("自动重登总耗时超过 {}s 已强制中断", overall_timeout.as_secs()),
      )),
    };

    let finished_at_secs = std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .map(|d| d.as_secs())
      .unwrap_or(0);

    let attempt = match res {
      Ok(cookies_json) => match self
        .import_account_cookies(app, "muse", &uuid, &cookies_json)
        .await
      {
        Ok(_) => crate::muse_auto_relogin::MuseReloginAttempt {
          account_uuid: uuid.clone(),
          alias,
          email,
          ok: true,
          status: "ok".to_string(),
          detail: "自动重登成功并已注入新 Cookie".to_string(),
          finished_at_secs,
          elapsed_ms: started.elapsed().as_millis() as u64,
        },
        Err(e) => crate::muse_auto_relogin::MuseReloginAttempt {
          account_uuid: uuid.clone(),
          alias,
          email,
          ok: false,
          status: "import_cookie_failed".to_string(),
          detail: e,
          finished_at_secs,
          elapsed_ms: started.elapsed().as_millis() as u64,
        },
      },
      Err((status, detail)) => crate::muse_auto_relogin::MuseReloginAttempt {
        account_uuid: uuid.clone(),
        alias,
        email,
        ok: false,
        status,
        detail,
        finished_at_secs,
        elapsed_ms: started.elapsed().as_millis() as u64,
      },
    };

    mgr.finish(attempt.clone());
    // 串行重登节流保护：正常间隔 3 秒，遇到 429/Too Many Requests 退避 15 秒后再释放信号量
    let is_rate_limited = !attempt.ok
      && (attempt.detail.contains("Too Many Requests")
        || attempt.detail.contains("429")
        || attempt.status.contains("429"));
    let cooldown = if is_rate_limited {
      std::time::Duration::from_secs(15)
    } else {
      std::time::Duration::from_secs(3)
    };
    tokio::time::sleep(cooldown).await;
    Ok(attempt)
  }

  pub async fn test_muse_mail_connection(
    &self,
    cfg: Option<crate::muse_auto_relogin::MuseAutoReloginConfig>,
  ) -> crate::muse_auto_relogin::MuseMailTestResult {
    let effective = cfg.unwrap_or_else(|| {
      crate::muse_auto_relogin::MuseAutoReloginManager::global().get_config()
    });
    crate::muse_auto_relogin::test_mail_connection(&effective).await
  }

  pub async fn relogin_all_expired_muse_accounts(
    self: &Arc<Self>,
    app: &AppHandle,
  ) -> Result<usize, String> {
    let cfg = crate::muse_auto_relogin::MuseAutoReloginManager::global().get_config();
    if !cfg.has_mail_credentials() {
      return Err("未配置邮局取码凭据（请先保存管理员账号/Token/SSH 配置）".to_string());
    }
    let expired_uuids: Vec<String> = {
      let locked = self.inner.lock().await;
      locked
        .store
        .accounts
        .iter()
        .filter(|a| {
          a.provider_id.is_muse()
            && matches!(a.auth_state, AuthState::LoggedOut | AuthState::Unknown)
            && (!a.alias.trim().is_empty()
              || a
                .account_email
                .as_deref()
                .and_then(crate::storage::normalize_account_email)
                .is_some())
        })
        .map(|a| a.uuid.clone())
        .collect()
    };
    let count = expired_uuids.len();
    let this = Arc::clone(self);
    let app_cloned = app.clone();
    tauri::async_runtime::spawn(async move {
      for uuid in expired_uuids {
        let _ = this.relogin_muse_account(&app_cloned, &uuid, true).await;
      }
    });
    Ok(count)
  }

  pub async fn start_muse_relay(
    self: &Arc<Self>,
    app: &AppHandle,
    topic: String,
    participants: Vec<crate::muse_relay::RelayParticipantInput>,
    max_rounds: u32,
    per_turn_timeout_secs: u64,
    attachment_paths: Vec<String>,
  ) -> Result<crate::muse_relay::RelayRunStatus, String> {
    crate::muse_relay::start_muse_relay(
      app.clone(),
      Arc::clone(self),
      topic,
      participants,
      max_rounds,
      per_turn_timeout_secs,
      attachment_paths,
    )
    .await
  }

  pub fn stop_muse_relay(&self, run_id: &str) -> Result<crate::muse_relay::RelayRunStatus, String> {
    crate::muse_relay::MuseRelayManager::global().stop(run_id)
  }

  pub fn get_muse_relay_status(
    &self,
    run_id: &str,
  ) -> Result<crate::muse_relay::RelayRunStatus, String> {
    crate::muse_relay::MuseRelayManager::global()
      .get(run_id)
      .ok_or_else(|| format!("未找到接力会话: {run_id}"))
  }

  pub fn list_muse_relays(&self) -> Vec<crate::muse_relay::RelayRunStatus> {
    crate::muse_relay::MuseRelayManager::global().list()
  }

  async fn resolve_muse_proxy_and_cookie(
    &self,
    app: &AppHandle,
    raw_uuid: &str,
  ) -> Result<(AccountKey, Option<url::Url>, String), String> {
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的 Muse 账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid,
    };
    let proxy_url = {
      let locked = self.inner.lock().await;
      let acc = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .ok_or_else(|| "未找到对应的 Muse 账号".to_string())?;
      Self::resolve_account_effective_proxy(&locked.store, acc)?
    };
    let cookie_header = self.read_protocol_cookie_header_for_key(app, &key).await?;
    Ok((key, proxy_url, cookie_header))
  }

  pub async fn get_muse_network_peers(
    &self,
    app: &AppHandle,
    raw_uuid: &str,
  ) -> Result<Vec<crate::protocol_muse::MusePeerContact>, String> {
    let (_key, proxy_url, cookie_header) =
      self.resolve_muse_proxy_and_cookie(app, raw_uuid).await?;
    crate::protocol_muse::fetch_muse_peers_list(proxy_url.as_ref(), &cookie_header).await
  }

  pub async fn connect_muse_network_pair(
    &self,
    app: &AppHandle,
    raw_host_uuid: &str,
    raw_peer_uuid: &str,
  ) -> Result<serde_json::Value, String> {
    let (host_key, host_proxy, host_cookie) =
      self.resolve_muse_proxy_and_cookie(app, raw_host_uuid).await?;
    let (peer_key, peer_proxy, peer_cookie) =
      self.resolve_muse_proxy_and_cookie(app, raw_peer_uuid).await?;
    if host_key.uuid == peer_key.uuid {
      return Err("发起号与接收号不能是同一个 Muse 账号".to_string());
    }
    if crate::muse_bus::MusePeerGraph::global().is_connected(&host_key.uuid, &peer_key.uuid) {
      return Ok(serde_json::json!({
        "status": "already_connected",
        "cached": true,
        "hostUuid": host_key.uuid,
        "peerUuid": peer_key.uuid,
      }));
    }

    let (host_uid, peer_uid, peer_alias) = {
      let locked = self.inner.lock().await;
      let h = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == host_key.provider_id && a.uuid == host_key.uuid);
      let p = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == peer_key.provider_id && a.uuid == peer_key.uuid);
      (
        h.and_then(|a| a.remote_user_id.clone()),
        p.and_then(|a| a.remote_user_id.clone()),
        p.map(|a| a.alias.clone()).unwrap_or_default(),
      )
    };

    let pair_res = crate::protocol_muse::pair_muse_accounts_over_noise(
      host_proxy.as_ref(),
      &host_cookie,
      peer_proxy.as_ref(),
      &peer_cookie,
      peer_uid.as_deref(),
      &peer_alias,
    )
    .await?;

    crate::muse_bus::MusePeerGraph::global().mark_connected(&host_key.uuid, &peer_key.uuid);

    if pair_res.already_connected {
      let matched = pair_res.matched_peer.as_ref();
      return Ok(serde_json::json!({
        "status": "already_connected",
        "peerStatus": matched.map(|m| m.status.as_str()).unwrap_or("verified"),
        "peerMuseId": matched.map(|m| m.muse_id.as_str()).unwrap_or(""),
        "hostRemoteUserId": host_uid,
        "peerRemoteUserId": peer_uid,
        "peers": pair_res.peers,
      }));
    }

    Ok(serde_json::json!({
      "status": "paired",
      "inviteUrl": pair_res.invite_url,
      "inviteId": pair_res.invite_id,
      "hostConfirmed": pair_res.host_confirmed,
      "peerConfirmed": pair_res.peer_confirmed,
      "acceptResult": pair_res.accept_result,
      "hostRemoteUserId": host_uid,
      "peerRemoteUserId": peer_uid,
      "peers": pair_res.peers,
    }))
  }

  async fn send_direct_and_wait_reply(
    self: &Arc<Self>,
    app: &AppHandle,
    provider_id: &str,
    account_uuid: &str,
    prompt: &str,
    timeout_secs: u64,
  ) -> Result<(String, String, String), String> {
    let retry_delays_secs = [0u64, 3, 8];
    let mut last_err = String::new();
    let mut assistant_msg_id: Option<String> = None;

    for delay in retry_delays_secs {
      if delay > 0 {
        tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
      }
      let snap_before = self.get_snapshot().await;
      let prev_ids: std::collections::HashSet<String> = snap_before
        .cue_direct_chats
        .iter()
        .find(|c| {
          c.provider_id.as_ref().map(|p| p.as_str()).unwrap_or("cue") == provider_id
            && c.account_uuid == account_uuid
        })
        .map(|c| c.messages.iter().map(|m| m.id.clone()).collect())
        .unwrap_or_default();

      match self
        .send_direct_message(app, provider_id, account_uuid, prompt, None)
        .await
      {
        Ok(snap_after) => {
          assistant_msg_id = snap_after
            .cue_direct_chats
            .iter()
            .find(|c| {
              c.provider_id.as_ref().map(|p| p.as_str()).unwrap_or("cue") == provider_id
                && c.account_uuid == account_uuid
            })
            .and_then(|c| {
              c.messages
                .iter()
                .rev()
                .find(|m| m.role != "user" && !prev_ids.contains(&m.id))
                .or_else(|| c.messages.iter().rev().find(|m| m.role != "user"))
                .map(|m| m.id.clone())
            });
          if assistant_msg_id.is_some() {
            break;
          }
          last_err = "未找到对应的回复消息记录".to_string();
        }
        Err(err) => {
          let lower = err.to_ascii_lowercase();
          let transient = lower.contains("429")
            || lower.contains("503")
            || lower.contains("too many requests")
            || lower.contains("noise")
            || lower.contains("timeout")
            || lower.contains("连接失败");
          last_err = err;
          if !transient {
            break;
          }
        }
      }
    }

    let Some(msg_id) = assistant_msg_id else {
      return Err(if last_err.is_empty() {
        "发送失败".to_string()
      } else {
        last_err
      });
    };

    let deadline =
      tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs.clamp(15, 300));
    loop {
      let cur_snap = self.get_snapshot().await;
      if let Some(m) = cur_snap
        .cue_direct_chats
        .iter()
        .find(|c| {
          c.provider_id.as_ref().map(|p| p.as_str()).unwrap_or("cue") == provider_id
            && c.account_uuid == account_uuid
        })
        .and_then(|c| c.messages.iter().find(|m| m.id == msg_id))
      {
        if !matches!(
          m.status,
          crate::storage::GroupReplyStatus::Queued
            | crate::storage::GroupReplyStatus::Sending
            | crate::storage::GroupReplyStatus::Streaming
        ) {
          let status_str = match m.status {
            crate::storage::GroupReplyStatus::Done => "done",
            crate::storage::GroupReplyStatus::Error => "error",
            crate::storage::GroupReplyStatus::NeedsAuth => "needs_auth",
            crate::storage::GroupReplyStatus::WaitingApproval => "waiting_approval",
            _ => "other",
          };
          if status_str == "done" {
            return Ok((m.content.clone(), status_str.to_string(), msg_id));
          }
          return Err(
            m.error
              .clone()
              .filter(|s| !s.trim().is_empty())
              .unwrap_or_else(|| format!("回复状态异常: {status_str}")),
          );
        }
      }
      if tokio::time::Instant::now() >= deadline {
        return Err("等待 Muse 回复超时".to_string());
      }
      tokio::time::sleep(std::time::Duration::from_millis(450)).await;
    }
  }

  pub async fn send_muse_network_message(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_host_uuid: &str,
    raw_peer_identifier: &str,
    task: &str,
    mode: &str,
  ) -> Result<serde_json::Value, String> {
    let clean_task = task.trim();
    if clean_task.is_empty() {
      return Err("沟通任务内容不能为空".to_string());
    }
    let host_uuid =
      normalize_uuid(raw_host_uuid).ok_or_else(|| "无效的发起 Muse 账号 UUID".to_string())?;
    let peer_ident = raw_peer_identifier.trim();
    if peer_ident.is_empty() {
      return Err("目标 Muse 标识不能为空".to_string());
    }

    let snap = self.get_snapshot().await;
    let host_acc = snap
      .accounts
      .iter()
      .find(|a| a.provider_id.is_muse() && a.uuid == host_uuid)
      .cloned()
      .ok_or_else(|| "未找到发起 Muse 账号".to_string())?;

    let peer_norm_uuid = normalize_uuid(peer_ident);
    let peer_acc_opt = snap
      .accounts
      .iter()
      .find(|a| {
        a.provider_id.is_muse()
          && (peer_norm_uuid.as_deref() == Some(a.uuid.as_str())
            || a.remote_user_id
              .as_deref()
              .map(str::trim)
              .is_some_and(|u| u == peer_ident)
            || a.alias.trim().eq_ignore_ascii_case(peer_ident)
            || a.account_email
              .as_deref()
              .map(str::trim)
              .is_some_and(|e| e.eq_ignore_ascii_case(peer_ident)))
      })
      .cloned();

    let clean_mode = mode.trim();
    let peer_is_local_auth = peer_acc_opt
      .as_ref()
      .is_some_and(|a| a.auth_state != AuthState::LoggedOut);

    if clean_mode == "protocol_relay" {
      let peer_acc = peer_acc_opt.ok_or_else(|| {
        format!("纯协议直通模式要求目标账号「{peer_ident}」在本地已添加")
      })?;
      if peer_acc.auth_state == AuthState::LoggedOut {
        return Err(format!("目标账号「{}」未登录，无法协议直通", peer_acc.alias));
      }
      let host_uid_tag = host_acc
        .remote_user_id
        .as_deref()
        .map(|u| format!(" / user_id: {u}"))
        .unwrap_or_default();
      let relay_prompt = format!(
        "【Muse 协同请求 · 来自「{}」{}】\n\n{}",
        host_acc.alias, host_uid_tag, clean_task
      );
      let (reply, status, msg_id) = self
        .send_direct_and_wait_reply(app, "muse", &peer_acc.uuid, &relay_prompt, 120)
        .await?;
      return Ok(serde_json::json!({
        "channelUsed": "protocol_relay",
        "fallbackUsed": false,
        "status": status,
        "messageId": msg_id,
        "hostAccountUuid": host_acc.uuid,
        "peerAccountUuid": peer_acc.uuid,
        "peerRemoteUserId": peer_acc.remote_user_id,
        "reply": reply,
      }));
    }

    if clean_mode != "official_only" {
      if let Some(ref peer_acc) = peer_acc_opt {
        if host_acc.auth_state != AuthState::LoggedOut && peer_acc.auth_state != AuthState::LoggedOut
        {
          let _ = self
            .connect_muse_network_pair(app, &host_acc.uuid, &peer_acc.uuid)
            .await;
        }
      }
    }

    let peer_hint = match peer_acc_opt {
      Some(ref a) => {
        let mut parts = vec![a.alias.clone()];
        if let Some(email) = a.account_email.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
          parts.push(format!("邮箱: {email}"));
        }
        if let Some(uid) = a.remote_user_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
          parts.push(format!("用户ID: {uid}"));
        }
        parts.join("，")
      }
      None => peer_ident.to_string(),
    };
    let official_prompt = format!(
      "请通过你的 Muse Network（官方互连）功能直接联系「{peer_hint}」的 Muse，完成以下沟通与协调任务，并向我汇报对方的回复内容与最终结论：\n\n{clean_task}"
    );

    match self
      .send_direct_and_wait_reply(app, "muse", &host_acc.uuid, &official_prompt, 120)
      .await
    {
      Ok((reply, status, msg_id)) => Ok(serde_json::json!({
        "channelUsed": "official_muse_network",
        "fallbackUsed": false,
        "status": status,
        "messageId": msg_id,
        "hostAccountUuid": host_acc.uuid,
        "peerAccountUuid": peer_acc_opt.as_ref().map(|a| a.uuid.clone()),
        "peerRemoteUserId": peer_acc_opt.as_ref().and_then(|a| a.remote_user_id.clone()),
        "reply": reply,
      })),
      Err(official_err) => {
        if clean_mode == "official_only" || !peer_is_local_auth {
          return Err(official_err);
        }
        let peer_acc = peer_acc_opt.unwrap();
        let host_uid_tag = host_acc
          .remote_user_id
          .as_deref()
          .map(|u| format!(" / user_id: {u}"))
          .unwrap_or_default();
        let fallback_prompt = format!(
          "【Muse 协同请求（自动协议兜底）· 来自「{}」{}】\n\n{}",
          host_acc.alias, host_uid_tag, clean_task
        );
        let (reply, status, msg_id) = self
          .send_direct_and_wait_reply(app, "muse", &peer_acc.uuid, &fallback_prompt, 120)
          .await
          .map_err(|fb_err| {
            format!("官方 Muse Network 失败({official_err})，协议兜底亦失败({fb_err})")
          })?;
        Ok(serde_json::json!({
          "channelUsed": "protocol_fallback",
          "fallbackUsed": true,
          "officialError": official_err,
          "status": status,
          "messageId": msg_id,
          "hostAccountUuid": host_acc.uuid,
          "peerAccountUuid": peer_acc.uuid,
          "peerRemoteUserId": peer_acc.remote_user_id,
          "reply": reply,
        }))
      }
    }
  }

  pub async fn ask_local_account_via_bus(
    self: &Arc<Self>,
    app: &AppHandle,
    from_uuid: &str,
    target_ident: &str,
    message: &str,
    timeout_secs: u64,
  ) -> Result<serde_json::Value, String> {
    let snap = self.get_snapshot().await;
    let target_trim = target_ident.trim();
    let target_norm_uuid = normalize_uuid(target_trim);
    let target_acc = snap
      .accounts
      .iter()
      .find(|a| {
        a.auth_state != AuthState::LoggedOut
          && (target_norm_uuid.as_deref() == Some(a.uuid.as_str())
            || a.remote_user_id
              .as_deref()
              .map(str::trim)
              .is_some_and(|u| u == target_trim)
            || a.alias.trim().eq_ignore_ascii_case(target_trim)
            || a.account_email
              .as_deref()
              .map(str::trim)
              .is_some_and(|e| e.eq_ignore_ascii_case(target_trim)))
      })
      .cloned()
      .ok_or_else(|| format!("未找到在线目标账号「{target_trim}」"))?;

    let from_label = if !from_uuid.trim().is_empty() {
      snap
        .accounts
        .iter()
        .find(|a| a.uuid == from_uuid.trim())
        .map(|a| a.alias.clone())
        .unwrap_or_else(|| "本机协同节点".to_string())
    } else {
      "本机协议总线".to_string()
    };

    let prompt = format!("【来自「{from_label}」的本机协同消息】\n\n{}", message.trim());
    let pid = target_acc.provider_id.as_str().to_string();
    let (reply, status, msg_id) = self
      .send_direct_and_wait_reply(app, &pid, &target_acc.uuid, &prompt, timeout_secs)
      .await?;

    Ok(serde_json::json!({
      "ok": true,
      "channel": "local_protocol_bus",
      "provider_id": pid,
      "target_uuid": target_acc.uuid,
      "target_alias": target_acc.alias,
      "target_remote_user_id": target_acc.remote_user_id,
      "status": status,
      "message_id": msg_id,
      "reply": reply,
    }))
  }

  pub async fn start_muse_hub_batch_connect(
    self: &Arc<Self>,
    app: &AppHandle,
    hub_uuid: String,
    peer_uuids: Vec<String>,
    concurrency: Option<usize>,
    interval_ms: Option<u64>,
  ) -> Result<crate::muse_bus::MuseHubBatchStatus, String> {
    crate::muse_bus::MuseHubBatchManager::global()
      .start_hub_batch(
        app.clone(),
        Arc::clone(self),
        hub_uuid,
        peer_uuids,
        concurrency.unwrap_or(2),
        interval_ms.unwrap_or(1500),
      )
      .await
  }

  pub fn stop_muse_hub_batch_connect(&self) -> crate::muse_bus::MuseHubBatchStatus {
    crate::muse_bus::MuseHubBatchManager::global().request_stop()
  }

  pub fn get_muse_hub_batch_status(&self) -> crate::muse_bus::MuseHubBatchStatus {
    crate::muse_bus::MuseHubBatchManager::global().status()
  }

  pub fn get_muse_local_bus_info(&self) -> crate::muse_bus::MuseBusInfo {
    crate::muse_bus::MuseLocalBus::global().info()
  }

  async fn load_or_generate_muse_topology(
    &self,
    force_regenerate: bool,
    group_size_opt: Option<usize>,
    l0_count_opt: Option<usize>,
  ) -> Result<(serde_json::Value, std::path::PathBuf, &'static str), String> {
    let (generic_path, legacy_path, muse_accounts) = {
      let locked = self.inner.lock().await;
      let dir = locked.app_data_dir.clone();
      let accs: Vec<AccountRecord> = locked
        .store
        .accounts
        .iter()
        .filter(|a| a.provider_id.is_muse() && a.auth_state != AuthState::LoggedOut)
        .cloned()
        .collect();
      (
        dir.join("muse-network-topology.json"),
        dir.join("muse-network-topology-123.json"),
        accs,
      )
    };

    if !force_regenerate {
      for (path, src) in [(&generic_path, "custom_generic"), (&legacy_path, "custom_123")] {
        if path.exists() {
          if let Ok(raw) = std::fs::read_to_string(path) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
              if val.get("edges").and_then(|v| v.as_array()).is_some()
                && val.get("groups").and_then(|v| v.as_array()).is_some()
              {
                return Ok((val, path.clone(), src));
              }
            }
          }
        }
      }
    }

    let n = muse_accounts.len();
    if n < 2 {
      return Err("至少需要 2 个已登录的 Muse 账号才能生成星型网络拓扑".to_string());
    }

    // Dynamic L0 count: <20 => 1, 20..=60 => 2, >60 => 3 (overridable)
    let default_l0 = if n < 20 {
      1
    } else if n <= 60 {
      2
    } else {
      3
    };
    let l0_count = l0_count_opt
      .unwrap_or(default_l0)
      .clamp(1, 3)
      .min(n.saturating_sub(1).max(1));
    let group_size = group_size_opt.unwrap_or(12).clamp(4, 20);

    // Prefer accounts with lower used quota_percent for L0 & L1 leadership roles
    let mut ranked = muse_accounts;
    ranked.sort_by_key(|a| a.quota_percent.unwrap_or(50));

    let l0_roles = ["主总控", "热备总控", "额度与资产调度官"];
    let l0_accs: Vec<AccountRecord> = ranked.drain(..l0_count).collect();
    let l0_json: Vec<serde_json::Value> = l0_accs
      .iter()
      .enumerate()
      .map(|(i, a)| {
        serde_json::json!({
          "code": format!("C{}", i + 1),
          "role": l0_roles.get(i).copied().unwrap_or("总控"),
          "alias": a.alias,
          "uuid": a.uuid,
          "resetLabel": a.quota_detail.as_ref().and_then(|d| d.plan_subtext.as_deref()).unwrap_or(""),
        })
      })
      .collect();

    let rem_len = ranked.len();
    let group_count = ((rem_len + group_size - 1) / group_size).max(1);

    // Pick managers (1 per group) and deputies (1 per group if enough accounts)
    let mgr_count = group_count.min(ranked.len());
    let managers: Vec<AccountRecord> = ranked.drain(..mgr_count).collect();
    let dep_count = mgr_count.min(ranked.len());
    let deputies: Vec<Option<AccountRecord>> = if dep_count > 0 {
      let mut ds: Vec<Option<AccountRecord>> = ranked.drain(..dep_count).map(Some).collect();
      while ds.len() < mgr_count {
        ds.push(None);
      }
      ds
    } else {
      vec![None; mgr_count]
    };

    // Sort remaining members by quota reset label so staggered teams cluster cleanly
    ranked.sort_by(|a, b| {
      let ra = a
        .quota_detail
        .as_ref()
        .and_then(|d| d.plan_subtext.as_deref())
        .unwrap_or("");
      let rb = b
        .quota_detail
        .as_ref()
        .and_then(|d| d.plan_subtext.as_deref())
        .unwrap_or("");
      ra.cmp(rb).then_with(|| a.alias.cmp(&b.alias))
    });

    let mut buckets: Vec<Vec<AccountRecord>> = vec![Vec::new(); mgr_count];
    if !ranked.is_empty() && mgr_count > 0 {
      let per_bucket = (ranked.len() + mgr_count - 1) / mgr_count;
      for (idx, acc) in ranked.into_iter().enumerate() {
        let g_idx = (idx / per_bucket.max(1)).min(mgr_count - 1);
        buckets[g_idx].push(acc);
      }
    }

    let mut groups_json = Vec::with_capacity(mgr_count);
    let mut edges_json = Vec::new();
    let mut seen_edges = std::collections::HashSet::new();
    let mut push_edge = |layer: &str, h: &AccountRecord, p: &AccountRecord| {
      if h.uuid == p.uuid {
        return;
      }
      let key = if h.uuid <= p.uuid {
        format!("{}::{}", h.uuid, p.uuid)
      } else {
        format!("{}::{}", p.uuid, h.uuid)
      };
      if seen_edges.insert(key) {
        edges_json.push(serde_json::json!({
          "layer": layer,
          "hostUuid": h.uuid,
          "hostAlias": h.alias,
          "peerUuid": p.uuid,
          "peerAlias": p.alias,
        }));
      }
    };

    // 1. L0 ring
    for i in 0..l0_accs.len() {
      for j in (i + 1)..l0_accs.len() {
        push_edge("L0-总控环", &l0_accs[i], &l0_accs[j]);
      }
    }

    // 2. L0 -> L1 dual uplink + intra-group star
    for i in 0..mgr_count {
      let gid = format!("{:02}", i + 1);
      let gname = format!("业务小组 {}", gid);
      let mgr = &managers[i];
      if let Some(c1) = l0_accs.first() {
        push_edge("L0-L1主上行", c1, mgr);
      }
      if let Some(c2) = l0_accs.get(1) {
        push_edge("L0-L1热备上行", c2, mgr);
      }
      let mesh_layer = format!("G{gid}-组内全互联");
      let mut group_all: Vec<&AccountRecord> = Vec::with_capacity(2 + buckets[i].len());
      group_all.push(mgr);
      let dep_json = if let Some(ref dep) = deputies[i] {
        group_all.push(dep);
        serde_json::json!({
          "alias": dep.alias,
          "uuid": dep.uuid,
          "resetLabel": dep.quota_detail.as_ref().and_then(|d| d.plan_subtext.as_deref()).unwrap_or(""),
        })
      } else {
        serde_json::Value::Null
      };
      let members_json: Vec<serde_json::Value> = buckets[i]
        .iter()
        .map(|m| {
          group_all.push(m);
          serde_json::json!({
            "alias": m.alias,
            "uuid": m.uuid,
            "role": "组员",
            "resetLabel": m.quota_detail.as_ref().and_then(|d| d.plan_subtext.as_deref()).unwrap_or(""),
          })
        })
        .collect();
      // Intra-group full mesh: every pair in the same team connects directly (1-hop)
      for a in 0..group_all.len() {
        for b in (a + 1)..group_all.len() {
          push_edge(&mesh_layer, group_all[a], group_all[b]);
        }
      }
      groups_json.push(serde_json::json!({
        "id": gid,
        "name": gname,
        "manager": {
          "alias": mgr.alias,
          "uuid": mgr.uuid,
          "resetLabel": mgr.quota_detail.as_ref().and_then(|d| d.plan_subtext.as_deref()).unwrap_or(""),
        },
        "deputy": dep_json,
        "members": members_json,
      }));
    }

    // 3. L1 manager ring + L2 deputy escape edges
    if mgr_count >= 2 {
      for i in 0..mgr_count {
        let next = (i + 1) % mgr_count;
        push_edge("L1-主管环", &managers[i], &managers[next]);
        if let Some(ref dep) = deputies[i] {
          push_edge("L2-副主管逃生边", dep, &managers[next]);
        }
      }
    }

    let topo = serde_json::json!({
      "version": 2,
      "generatedAutomatically": true,
      "totalAccounts": n,
      "totalEdges": edges_json.len(),
      "l0": l0_json,
      "groups": groups_json,
      "edges": edges_json,
    });

    if let Ok(pretty) = serde_json::to_string_pretty(&topo) {
      let _ = std::fs::write(&generic_path, pretty);
    }

    Ok((topo, generic_path, "auto_generated"))
  }

  pub async fn generate_muse_star_topology(
    &self,
    force_regenerate: Option<bool>,
    group_size: Option<usize>,
    l0_count: Option<usize>,
  ) -> Result<serde_json::Value, String> {
    let (val, path, source) = self
      .load_or_generate_muse_topology(
        force_regenerate.unwrap_or(false),
        group_size,
        l0_count,
      )
      .await?;
    let total_accounts = val
      .get("totalAccounts")
      .and_then(|v| v.as_u64())
      .unwrap_or(0);
    let l0_len = val
      .get("l0")
      .and_then(|v| v.as_array())
      .map(|a| a.len())
      .unwrap_or(0);
    let groups_len = val
      .get("groups")
      .and_then(|v| v.as_array())
      .map(|a| a.len())
      .unwrap_or(0);
    let edges_len = val
      .get("edges")
      .and_then(|v| v.as_array())
      .map(|a| a.len())
      .unwrap_or(0);
    Ok(serde_json::json!({
      "source": source,
      "path": path.to_string_lossy().to_string(),
      "totalAccounts": total_accounts,
      "l0Count": l0_len,
      "groupCount": groups_len,
      "totalEdges": edges_len,
    }))
  }

  pub async fn get_muse_star_topology(&self) -> Result<serde_json::Value, String> {
    let (mut val, path, source) = self
      .load_or_generate_muse_topology(false, None, None)
      .await?;
    if let Some(obj) = val.as_object_mut() {
      obj.insert(
        "path".to_string(),
        serde_json::Value::String(path.display().to_string()),
      );
      obj.insert(
        "source".to_string(),
        serde_json::Value::String(source.to_string()),
      );
    }
    Ok(val)
  }

  pub async fn start_muse_topology_file_connect(
    self: &Arc<Self>,
    app: &AppHandle,
    concurrency: Option<usize>,
    interval_ms: Option<u64>,
  ) -> Result<crate::muse_bus::MuseHubBatchStatus, String> {
    let (val, _path, _source) = self
      .load_or_generate_muse_topology(false, None, None)
      .await?;
    let edges_val = val
      .get("edges")
      .cloned()
      .ok_or_else(|| "拓扑配置文件缺少 edges 字段".to_string())?;
    let edges: Vec<crate::muse_bus::MuseTopologyEdge> = serde_json::from_value(edges_val)
      .map_err(|e| format!("解析拓扑边列表失败: {e}"))?;
    crate::muse_bus::MuseHubBatchManager::global()
      .start_topology_batch(
        app.clone(),
        Arc::clone(self),
        edges,
        concurrency.unwrap_or(2),
        interval_ms.unwrap_or(1500),
      )
      .await
  }

  pub async fn sync_muse_topology_groups(
    self: &Arc<Self>,
    app: &AppHandle,
  ) -> Result<serde_json::Value, String> {
    let (val, _path, _source) = self
      .load_or_generate_muse_topology(false, None, None)
      .await?;

    let l0_arr = val
      .get("l0")
      .and_then(|v| v.as_array())
      .ok_or_else(|| "拓扑配置缺少 l0 字段".to_string())?;
    let groups_arr = val
      .get("groups")
      .and_then(|v| v.as_array())
      .ok_or_else(|| "拓扑配置缺少 groups 字段".to_string())?;

    let mk_key = |uuid: &str| AccountKey {
      provider_id: ProviderId::muse(),
      uuid: uuid.trim().to_string(),
    };
    let mk_role = |uuid: &str, role: String| crate::storage::GroupMemberRole {
      member: mk_key(uuid),
      role,
      cue_agent_uid: None,
      work_note: String::new(),
      work_note_updated_at_ms: 0,
      muse_session_mode: None,
    };

    struct DesiredGroup {
      name: String,
      members: Vec<AccountKey>,
      commander: Option<AccountKey>,
      roles: Vec<crate::storage::GroupMemberRole>,
      shared_context: String,
    }

    let mut desired: Vec<DesiredGroup> = Vec::new();
    let mut account_tags: std::collections::HashMap<String, String> =
      std::collections::HashMap::new();

    let total_accounts = val
      .get("totalAccounts")
      .and_then(|v| v.as_u64())
      .unwrap_or(0);
    let group_count = groups_arr.len();
    let l0_aliases: Vec<String> = l0_arr
      .iter()
      .filter_map(|item| item.get("alias").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string))
      .collect();
    let l0_summary = if l0_aliases.is_empty() {
      "总控环".to_string()
    } else {
      l0_aliases.join("/")
    };

    // 1. L0 总控环
    let mut l0_members = Vec::new();
    let mut l0_roles = Vec::new();
    let mut c1_key: Option<AccountKey> = None;
    for item in l0_arr {
      let uuid = item.get("uuid").and_then(|v| v.as_str()).unwrap_or("").trim();
      if uuid.is_empty() {
        continue;
      }
      let code = item.get("code").and_then(|v| v.as_str()).unwrap_or("");
      let role = item.get("role").and_then(|v| v.as_str()).unwrap_or("总控");
      let key = mk_key(uuid);
      if code == "C1" || c1_key.is_none() {
        if code == "C1" {
          c1_key = Some(key.clone());
        } else if c1_key.is_none() {
          c1_key = Some(key.clone());
        }
      }
      l0_members.push(key);
      l0_roles.push(mk_role(uuid, format!("{code} · {role}")));
      account_tags.insert(uuid.to_string(), "L0-总控环".to_string());
    }
    desired.push(DesiredGroup {
      name: "星网·L0总控环".to_string(),
      members: l0_members.clone(),
      commander: c1_key.clone(),
      roles: l0_roles.clone(),
      shared_context: format!(
        "{total_accounts}人星型网络顶层总控环（{l0_summary}）。负责顶层任务拆解、跨组协调与异常接管。"
      ),
    });

    // 2. L1 主管指挥部 (3位总控 + 10位主管 = 13人)
    let mut l1_members = l0_members.clone();
    let mut l1_roles = l0_roles.clone();
    for g in groups_arr {
      let gid = g.get("id").and_then(|v| v.as_str()).unwrap_or("");
      let gname = g.get("name").and_then(|v| v.as_str()).unwrap_or("");
      if let Some(mgr_u) = g
        .get("manager")
        .and_then(|m| m.get("uuid"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        l1_members.push(mk_key(mgr_u));
        l1_roles.push(mk_role(mgr_u, format!("{gid}组主管 · {gname}")));
      }
    }
    desired.push(DesiredGroup {
      name: "星网·L1主管指挥部".to_string(),
      members: l1_members,
      commander: c1_key,
      roles: l1_roles,
      shared_context: format!(
        "{total_accounts}人星型网络中枢指挥群（L0总控环 + {group_count}个业务组主管）。用于顶层一键派发跨组任务、同步各组额度/进度与结果汇总。"
      ),
    });

    // 3. 10 个业务小组群（每组 12 人：主管 + 副主管 + 10 组员）
    for g in groups_arr {
      let gid = g.get("id").and_then(|v| v.as_str()).unwrap_or("").trim();
      let raw_name = g.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
      let short_name = raw_name
        .replace(" / ", "")
        .replace(" · ", "")
        .replace(' ', "");
      let group_title = format!("星网·{gid} {short_name}");
      let account_tag = format!("{gid}-{short_name}");

      let mut members = Vec::new();
      let mut roles = Vec::new();
      let mut commander = None;
      let mut mgr_alias = String::new();
      let mut dep_alias = String::new();

      if let Some(mgr) = g.get("manager") {
        let u = mgr.get("uuid").and_then(|v| v.as_str()).unwrap_or("").trim();
        mgr_alias = mgr.get("alias").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if !u.is_empty() {
          let k = mk_key(u);
          commander = Some(k.clone());
          members.push(k);
          roles.push(mk_role(u, format!("主管（Hub）· {raw_name}")));
          account_tags.insert(u.to_string(), account_tag.clone());
        }
      }
      if let Some(dep) = g.get("deputy") {
        let u = dep.get("uuid").and_then(|v| v.as_str()).unwrap_or("").trim();
        dep_alias = dep.get("alias").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if !u.is_empty() {
          members.push(mk_key(u));
          roles.push(mk_role(u, "副主管（热备/逃生位）".to_string()));
          account_tags.insert(u.to_string(), account_tag.clone());
        }
      }
      if let Some(m_arr) = g.get("members").and_then(|v| v.as_array()) {
        for m in m_arr {
          let u = m.get("uuid").and_then(|v| v.as_str()).unwrap_or("").trim();
          let role = m.get("role").and_then(|v| v.as_str()).unwrap_or("组员");
          if !u.is_empty() {
            members.push(mk_key(u));
            roles.push(mk_role(u, role.to_string()));
            account_tags.insert(u.to_string(), account_tag.clone());
          }
        }
      }

      desired.push(DesiredGroup {
        name: group_title,
        members,
        commander,
        roles,
        shared_context: format!(
          "{total_accounts}人星型网络【{gid} · {raw_name}】专属工作群。主管：{mgr_alias}（对接总控 {l0_summary}）；副主管：{dep_alias}（主管异常时顶替并具备跨组逃生边）。组内成员均已通过 Muse Network 两两全互联直连，可直接 1 跳对话；跨组协作经由主管/总控星型路由。"
        ),
      });
    }

    let mut created = 0usize;
    let mut updated = 0usize;
    let mut tagged_accounts = 0usize;
    let mut group_names = Vec::new();

    {
      let mut locked = self.inner.lock().await;
      let existing_muse_uuids: std::collections::HashSet<String> = locked
        .store
        .accounts
        .iter()
        .filter(|a| a.provider_id.is_muse())
        .map(|a| a.uuid.clone())
        .collect();

      // Tag all 123 Muse accounts with their team group_name
      for acc in &mut locked.store.accounts {
        if acc.provider_id.is_muse() {
          if let Some(tag) = account_tags.get(&acc.uuid) {
            if acc.group_name.as_deref() != Some(tag.as_str()) {
              acc.group_name = Some(tag.clone());
              tagged_accounts += 1;
            }
          }
        }
      }

      for dg in desired {
        let valid_members: Vec<AccountKey> = dg
          .members
          .into_iter()
          .filter(|k| existing_muse_uuids.contains(&k.uuid))
          .collect();
        if valid_members.is_empty() {
          continue;
        }
        let valid_roles: Vec<crate::storage::GroupMemberRole> = dg
          .roles
          .into_iter()
          .filter(|r| existing_muse_uuids.contains(&r.member.uuid))
          .collect();
        let valid_commander = dg
          .commander
          .filter(|k| existing_muse_uuids.contains(&k.uuid));

        group_names.push(dg.name.clone());

        if let Some(existing) = locked
          .store
          .group_chats
          .iter_mut()
          .find(|g| g.name == dg.name)
        {
          existing.members = valid_members;
          existing.commander = valid_commander;
          existing.member_roles = valid_roles;
          existing.shared_context = dg.shared_context;
          updated += 1;
        } else {
          locked.store.group_chats.push(crate::storage::GroupChatRecord {
            id: Uuid::new_v4().hyphenated().to_string(),
            name: dg.name,
            members: valid_members,
            created_at_ms: now_ms(),
            messages: Vec::new(),
            shared_context: dg.shared_context,
            shared_skills: Vec::new(),
            member_roles: valid_roles,
            workflow_mode: crate::storage::GroupWorkflowMode::Parallel,
            max_relay_hops: 2,
            commander: valid_commander,
            thread_bindings: Vec::new(),
            cross_member_context: true,
            allow_relay_return: true,
            max_revisits_per_member: 3,
            task_cards: Vec::new(),
            relay_templates: Vec::new(),
            automation: Default::default(),
            muse_session_mode: None,
          });
          created += 1;
        }
      }

      locked.persist_metadata()?;
      self.mark_store_dirty();
    }

    let snap = self.get_snapshot().await;
    self.emit_snapshot(app, &snap);

    Ok(serde_json::json!({
      "created": created,
      "updated": updated,
      "totalGroups": group_names.len(),
      "taggedAccounts": tagged_accounts,
      "groupNames": group_names,
    }))
  }

  pub async fn assign_muse_topology_proxies(
    self: &Arc<Self>,
    app: &AppHandle,
    yaml_path: Option<String>,
    pool_id: Option<String>,
    pool_name: Option<String>,
  ) -> Result<serde_json::Value, String> {
    let (topo, _path, _source) = self
      .load_or_generate_muse_topology(false, None, None)
      .await?;
    let l0_arr = topo
      .get("l0")
      .and_then(|v| v.as_array())
      .cloned()
      .unwrap_or_default();
    let groups_arr = topo
      .get("groups")
      .and_then(|v| v.as_array())
      .cloned()
      .unwrap_or_default();

    let clean_yaml = yaml_path
      .as_deref()
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .map(ToString::to_string);

    let parsed_nodes = if let Some(ref yp) = clean_yaml {
      let raw = std::fs::read_to_string(yp)
        .map_err(|e| format!("读取代理配置文件 {yp} 失败: {e}"))?;
      let nodes = crate::singbox_sidecar::parse_subscription_content(&raw)?;
      if nodes.is_empty() {
        return Err(format!("代理配置文件 {yp} 中未解析出可用节点"));
      }
      Some(nodes)
    } else {
      None
    };

    let (target_pool_id, target_pool_name, all_nodes) = {
      let mut locked = self.inner.lock().await;
      if let Some(nodes) = parsed_nodes {
        let pname = pool_name
          .as_deref()
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .unwrap_or("星网专属代理池")
          .to_string();
        let ts = now_ms();
        let pid = if let Some(existing) = locked
          .store
          .proxy_pools
          .iter_mut()
          .find(|p| p.name == pname)
        {
          existing.subscription_nodes = nodes.clone();
          existing.subscription_updated_at_ms = Some(ts);
          existing.bypass_tun = true;
          existing.dynamic_rotating = false;
          existing.updated_at_ms = ts;
          existing.id.clone()
        } else {
          let new_id = Uuid::new_v4().hyphenated().to_string();
          locked.store.proxy_pools.push(crate::storage::ProxyPool {
            id: new_id.clone(),
            name: pname.clone(),
            proxies: Vec::new(),
            timezone: None,
            subscription_url: None,
            node_filter: None,
            subscription_nodes: nodes.clone(),
            subscription_updated_at_ms: Some(ts),
            bypass_tun: true,
            dynamic_rotating: false,
            updated_at_ms: ts,
          });
          new_id
        };
        (pid, pname, nodes)
      } else {
        let pool = if let Some(ref pid) = pool_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
          locked
            .store
            .proxy_pools
            .iter()
            .find(|p| p.id == *pid)
            .cloned()
        } else {
          locked
            .store
            .proxy_pools
            .iter()
            .find(|p| !p.subscription_nodes.is_empty())
            .cloned()
        }
        .ok_or_else(|| "未找到可用代理池，请填写 Clash YAML 路径或先添加代理池".to_string())?;
        if pool.subscription_nodes.is_empty() {
          return Err(format!("代理池「{}」暂无可用节点", pool.name));
        }
        (pool.id, pool.name, pool.subscription_nodes)
      }
    };

    // Deduplicate nodes by server host so each group gets a distinct egress server
    let mut unique_nodes = Vec::new();
    let mut seen_servers = std::collections::HashSet::new();
    for node in &all_nodes {
      let srv = node.server.trim().to_ascii_lowercase();
      if !srv.is_empty() && seen_servers.insert(srv) {
        unique_nodes.push(node.clone());
      }
    }
    if unique_nodes.is_empty() {
      unique_nodes = all_nodes.clone();
    }

    // Pick L0 node (prefer non-relay / Osaka / first unique node) and separate remaining for teams
    let l0_idx = unique_nodes
      .iter()
      .position(|n| !n.name.contains("春川"))
      .unwrap_or(0);
    let l0_node = unique_nodes[l0_idx].clone();
    let team_nodes: Vec<crate::storage::SubscriptionNode> = unique_nodes
      .iter()
      .enumerate()
      .filter(|(i, _)| *i != l0_idx)
      .map(|(_, n)| n.clone())
      .collect();
    let effective_team_nodes = if team_nodes.is_empty() {
      vec![l0_node.clone()]
    } else {
      team_nodes
    };

    // Build uuid -> (node_id, node_name) assignment map + human-readable group summary
    let mut uuid_to_node: std::collections::HashMap<String, (String, String)> =
      std::collections::HashMap::new();
    let mut mapping_summary = Vec::new();

    let mut l0_count = 0usize;
    for item in &l0_arr {
      if let Some(u) = item
        .get("uuid")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        uuid_to_node.insert(u.to_string(), (l0_node.id.clone(), l0_node.name.clone()));
        l0_count += 1;
      }
    }
    mapping_summary.push(serde_json::json!({
      "group": "L0 总控环",
      "accountCount": l0_count,
      "nodeName": l0_node.name,
      "server": l0_node.server,
    }));

    for (idx, g) in groups_arr.iter().enumerate() {
      let node = &effective_team_nodes[idx % effective_team_nodes.len()];
      let gid = g.get("id").and_then(|v| v.as_str()).unwrap_or("");
      let gname = g.get("name").and_then(|v| v.as_str()).unwrap_or("");
      let mut cnt = 0usize;

      for field in ["manager", "deputy"] {
        if let Some(u) = g
          .get(field)
          .and_then(|m| m.get("uuid"))
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| !s.is_empty())
        {
          uuid_to_node.insert(u.to_string(), (node.id.clone(), node.name.clone()));
          cnt += 1;
        }
      }
      if let Some(members) = g.get("members").and_then(|v| v.as_array()) {
        for m in members {
          if let Some(u) = m
            .get("uuid")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
          {
            uuid_to_node.insert(u.to_string(), (node.id.clone(), node.name.clone()));
            cnt += 1;
          }
        }
      }
      mapping_summary.push(serde_json::json!({
        "group": format!("{gid} · {gname}"),
        "accountCount": cnt,
        "nodeName": node.name,
        "server": node.server,
      }));
    }

    let mut assigned_accounts = 0usize;
    {
      let mut locked = self.inner.lock().await;
      for acc in &mut locked.store.accounts {
        if acc.provider_id.is_muse() {
          if let Some((nid, nname)) = uuid_to_node.get(&acc.uuid) {
            acc.proxy_pool_id = Some(target_pool_id.clone());
            acc.proxy_pool_node_id = Some(nid.clone());
            acc.proxy_url = None;
            acc.proxy_via_relay = false;
            acc.proxy_relay_url = None;
            acc.proxy_skip_system_proxy = false;
            let inferred_tz = crate::session_manager::aihub_enhancements::extract_proxy_region_and_timezone(nname).1;
            if inferred_tz != "UTC" {
              acc.timezone = Some(inferred_tz.to_string());
            }
            assigned_accounts += 1;
          }
        }
      }
      locked.persist_metadata()?;
      self.mark_store_dirty();
    }

    let _ = self.sync_singbox_runtime(app).await;
    let snap = self.get_snapshot().await;
    self.emit_snapshot(app, &snap);

    Ok(serde_json::json!({
      "poolId": target_pool_id,
      "poolName": target_pool_name,
      "totalNodes": all_nodes.len(),
      "uniqueServerNodes": unique_nodes.len(),
      "assignedAccounts": assigned_accounts,
      "mappings": mapping_summary,
    }))
  }

  pub fn maybe_spawn_muse_auto_relogin(self: &Arc<Self>, app: AppHandle, uuid: String) {
    let cfg = crate::muse_auto_relogin::MuseAutoReloginManager::global().get_config();
    if !cfg.enabled || !cfg.has_mail_credentials() {
      return;
    }
    let this = Arc::clone(self);
    tauri::async_runtime::spawn(async move {
      let _ = this.relogin_muse_account(&app, &uuid, false).await;
    });
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn batch_import_accounts(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    items: Vec<BatchImportAccountItem>,
    raw_proxy_url: Option<&str>,
    raw_timezone: Option<&str>,
    raw_proxy_pool_id: Option<&str>,
    raw_proxy_pool_node_id: Option<&str>,
    proxy_via_relay: Option<bool>,
    raw_proxy_relay_url: Option<&str>,
    proxy_skip_system_proxy: Option<bool>,
  ) -> Result<BatchImportAccountsResult, String> {
    if items.is_empty() {
      return Err("请先提供至少 1 个待导入账号".to_string());
    }
    if items.len() > 100 {
      return Err("单次批量导入最多支持 100 个账号".to_string());
    }

    let total = items.len();
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut results = Vec::with_capacity(total);

    for (idx, item) in items.into_iter().enumerate() {
      let alias = if item.alias.trim().is_empty() {
        format!("批量导入 {}", idx + 1)
      } else {
        item.alias.trim().to_string()
      };
      let raw_ck = item.raw_cookies.trim().to_string();
      if raw_ck.is_empty() {
        failed += 1;
        results.push(BatchImportAccountRowResult {
          index: idx,
          alias,
          uuid: None,
          ok: false,
          error: Some("Cookie 内容为空".to_string()),
        });
        continue;
      }

      match self
        .add_account_inner_with_relay(
          app,
          raw_provider,
          &alias,
          raw_proxy_url,
          raw_timezone,
          Some(&raw_ck),
          raw_proxy_pool_id,
          raw_proxy_pool_node_id,
          proxy_via_relay,
          raw_proxy_relay_url,
          proxy_skip_system_proxy,
          false,
        )
        .await
      {
        Ok((_, key, created_alias, _)) => {
          succeeded += 1;
          results.push(BatchImportAccountRowResult {
            index: idx,
            alias: created_alias,
            uuid: Some(key.uuid),
            ok: true,
            error: None,
          });
        }
        Err(err) => {
          failed += 1;
          results.push(BatchImportAccountRowResult {
            index: idx,
            alias,
            uuid: None,
            ok: false,
            error: Some(err),
          });
        }
      }
    }

    if succeeded > 0 {
      crate::observability::record_feature("account.batch_import");
    }
    let snapshot = self.get_snapshot().await;
    Ok(BatchImportAccountsResult {
      total,
      succeeded,
      failed,
      results,
      snapshot,
    })
  }
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrimWebviewCachesResult {
  pub freed_bytes: u64,
  pub cleaned_profiles: usize,
  pub skipped_locked: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomProfilesDirStatus {
  pub custom_dir: Option<String>,
  pub effective_dir: String,
  pub default_dir: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchImportAccountItem {
  #[serde(default)]
  pub alias: String,
  pub raw_cookies: String,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchImportAccountRowResult {
  pub index: usize,
  pub alias: String,
  pub uuid: Option<String>,
  pub ok: bool,
  pub error: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchImportAccountsResult {
  pub total: usize,
  pub succeeded: usize,
  pub failed: usize,
  pub results: Vec<BatchImportAccountRowResult>,
  pub snapshot: ManagerSnapshot,
}

fn trim_dir_contents(path: &std::path::Path, freed: &mut u64, skipped: &mut usize) -> bool {
  let Ok(entries) = std::fs::read_dir(path) else {
    return false;
  };
  let mut removed_any = false;
  for entry in entries.flatten() {
    let p = entry.path();
    let Ok(meta) = entry.metadata() else {
      continue;
    };
    if meta.is_dir() {
      if trim_dir_contents(&p, freed, skipped) {
        removed_any = true;
      }
      let _ = std::fs::remove_dir(&p);
    } else if meta.is_file() {
      let len = meta.len();
      match std::fs::remove_file(&p) {
        Ok(()) => {
          *freed = freed.saturating_add(len);
          removed_any = true;
        }
        Err(_) => {
          *skipped += 1;
        }
      }
    }
  }
  removed_any
}

fn trim_webview_caches_blocking(profiles_dir: &std::path::Path) -> Result<TrimWebviewCachesResult, String> {
  if !profiles_dir.exists() {
    return Ok(TrimWebviewCachesResult {
      freed_bytes: 0,
      cleaned_profiles: 0,
      skipped_locked: 0,
    });
  }
  let Ok(entries) = std::fs::read_dir(profiles_dir) else {
    return Err("读取 profiles 缓存目录失败".to_string());
  };

  const CACHE_SUBDIRS: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "DawnCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "GraphiteDawnCache",
    "ShaderCache",
    "GrShaderCache",
    "blob_storage",
    "Crashpad",
    "BrowserMetrics",
    "Service Worker/CacheStorage",
    "Service Worker/ScriptCache",
  ];

  let mut freed_bytes = 0u64;
  let mut cleaned_profiles = 0usize;
  let mut skipped_locked = 0usize;

  for entry in entries.flatten() {
    let profile_path = entry.path();
    if !profile_path.is_dir() {
      continue;
    }
    let mut profile_cleaned = false;
    let roots = [
      profile_path.join("EBWebView").join("Default"),
      profile_path.join("EBWebView"),
      profile_path.clone(),
    ];
    for root in roots {
      if !root.is_dir() {
        continue;
      }
      for sub in CACHE_SUBDIRS {
        let target = root.join(sub);
        if target.is_dir() {
          if trim_dir_contents(&target, &mut freed_bytes, &mut skipped_locked) {
            profile_cleaned = true;
          }
          let _ = std::fs::remove_dir(&target);
        }
      }
      // 清理根目录下的 BrowserMetrics-*.pma 等临时指标文件
      if let Ok(files) = std::fs::read_dir(&root) {
        for f in files.flatten() {
          let fp = f.path();
          if fp.is_file()
            && fp
              .extension()
              .and_then(|e| e.to_str())
              .is_some_and(|e| e.eq_ignore_ascii_case("pma"))
          {
            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
            if std::fs::remove_file(&fp).is_ok() {
              freed_bytes = freed_bytes.saturating_add(len);
              profile_cleaned = true;
            }
          }
        }
      }
    }
    if profile_cleaned {
      cleaned_profiles += 1;
    }
  }

  Ok(TrimWebviewCachesResult {
    freed_bytes,
    cleaned_profiles,
    skipped_locked,
  })
}

#[cfg(test)]
mod trim_cache_tests {
  use super::trim_webview_caches_blocking;

  #[test]
  fn trims_static_cache_and_preserves_cookies_and_storage() {
    let base = std::env::temp_dir().join(format!(
      "maam-trim-cache-test-{}",
      std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
    ));
    let def_dir = base.join("acc-1").join("EBWebView").join("Default");
    let cache_dir = def_dir.join("Cache");
    let code_cache_dir = def_dir.join("Code Cache");
    let net_dir = def_dir.join("Network");
    let ls_dir = def_dir.join("Local Storage");
    std::fs::create_dir_all(&cache_dir).unwrap();
    std::fs::create_dir_all(&code_cache_dir).unwrap();
    std::fs::create_dir_all(&net_dir).unwrap();
    std::fs::create_dir_all(&ls_dir).unwrap();

    std::fs::write(cache_dir.join("data_0"), vec![b'a'; 1024]).unwrap();
    std::fs::write(code_cache_dir.join("wasm_0"), vec![b'b'; 2048]).unwrap();
    std::fs::write(net_dir.join("Cookies"), b"keep-cookie").unwrap();
    std::fs::write(ls_dir.join("000003.log"), b"keep-ls").unwrap();

    let res = trim_webview_caches_blocking(&base).unwrap();
    assert_eq!(res.freed_bytes, 3072);
    assert_eq!(res.cleaned_profiles, 1);
    assert_eq!(res.skipped_locked, 0);
    assert!(!cache_dir.exists());
    assert!(!code_cache_dir.exists());
    assert!(net_dir.join("Cookies").exists());
    assert!(ls_dir.join("000003.log").exists());

    let _ = std::fs::remove_dir_all(&base);
  }
}

pub(crate) struct MuseVideoQuotaEval {
  pub cooling: bool,
  pub cooldown_kind: Option<&'static str>,
  pub count_24h: usize,
  pub observed_cap: Option<u16>,
  pub remaining_est: Option<usize>,
  pub cap_exhausted: bool,
  pub plan_depleted: bool,
  pub plan_used_pct: u8,
  pub available: bool,
  pub health_tier: u8,
  pub video_load_bp: u32,
}

impl MuseVideoQuotaEval {
  pub(crate) fn unavailable_reason(&self) -> Option<&'static str> {
    if self.cooling {
      Some(match self.cooldown_kind {
        Some("region") => "地区受限",
        Some("weekly") => "7天视频周限额冷却中",
        _ => "24h 视频额度冷却中",
      })
    } else if self.cap_exhausted {
      Some("视频额度已达观测上限")
    } else if self.plan_depleted {
      Some("通用额度已耗尽")
    } else {
      None
    }
  }
}

pub(crate) fn evaluate_muse_video_quota(acc: &AccountRecord, now: u64) -> MuseVideoQuotaEval {
  let (count_24h, _) = video_24h_stats(&acc.video_completed_timestamps_ms, now);
  let q_eval = super::evaluate_account_quota(acc);
  let cooling = acc.video_quota_cooldown_until_ms.is_some_and(|u| u > now);
  let cooldown_kind = if cooling {
    match acc.video_quota_cooldown_kind.as_deref() {
      Some("region") => Some("region"),
      Some("weekly") => Some("weekly"),
      _ => Some("daily"),
    }
  } else {
    None
  };
  let observed_cap = acc.video_observed_daily_cap.filter(|&c| c > 0);
  let remaining_est = observed_cap.map(|c| usize::from(c).saturating_sub(count_24h));
  let cap_exhausted = remaining_est == Some(0);
  let plan_depleted = q_eval.depleted;
  let plan_used_pct = q_eval.effective_used_pct;
  let available = !cooling && !cap_exhausted && !plan_depleted;
  let video_load_bp = if let Some(cap) = observed_cap {
    ((count_24h.saturating_mul(10_000)) / usize::from(cap)).min(10_000) as u32
  } else if count_24h == 0 {
    0
  } else {
    ((count_24h.saturating_mul(10_000)) / 30).min(9_500) as u32
  };
  let health_tier = if cooling || plan_depleted {
    3
  } else if cap_exhausted {
    2
  } else if video_load_bp >= 7_000 || plan_used_pct >= 80 {
    1
  } else {
    0
  };
  MuseVideoQuotaEval {
    cooling,
    cooldown_kind,
    count_24h,
    observed_cap,
    remaining_est,
    cap_exhausted,
    plan_depleted,
    plan_used_pct,
    available,
    health_tier,
    video_load_bp,
  }
}

const VIDEO_WINDOW_24H_MS: u64 = 86_400_000;
const VIDEO_WINDOW_7D_MS: u64 = 7 * 86_400_000;

pub(crate) fn prune_video_timestamps(raw: &[u64], now: u64) -> Vec<u64> {
  let cutoff = now.saturating_sub(VIDEO_WINDOW_7D_MS);
  let max_ts = now.saturating_add(60_000);
  let mut out: Vec<u64> = raw
    .iter()
    .copied()
    .filter(|&ts| ts > cutoff && ts <= max_ts)
    .collect();
  out.sort_unstable();
  if out.len() > 256 {
    let drop_n = out.len() - 256;
    out.drain(0..drop_n);
  }
  out
}

pub(crate) fn video_24h_stats(vts: &[u64], now: u64) -> (usize, Option<u64>) {
  let cutoff = now.saturating_sub(VIDEO_WINDOW_24H_MS);
  let mut count = 0usize;
  let mut oldest: Option<u64> = None;
  for &ts in vts {
    if ts > cutoff {
      count += 1;
      oldest = Some(match oldest {
        Some(prev) => prev.min(ts),
        None => ts,
      });
    }
  }
  (count, oldest)
}

fn sanitize_video_cooldown_reason(raw: &str) -> Option<String> {
  let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
  if collapsed.is_empty() {
    return None;
  }
  let mut truncated = String::new();
  for (idx, ch) in collapsed.chars().enumerate() {
    if idx >= 160 {
      truncated.push('…');
      break;
    }
    truncated.push(ch);
  }
  Some(truncated)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
  let y = year - i64::from(month <= 2);
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = y - era * 400;
  let m = month + if month > 2 { -3 } else { 9 };
  let doy = (153 * m + 2) / 5 + day - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
  let z = days + 719_468;
  let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
  let doe = z - era * 146_097;
  let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
  let y = yoe + era * 400;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let d = doy - (153 * mp + 2) / 5 + 1;
  let m = mp + if mp < 10 { 3 } else { -9 };
  (y + i64::from(m <= 2), m as u32, d as u32)
}

fn parse_en_month(tok: &str) -> Option<u32> {
  let low = tok.trim_end_matches([',', '.']).to_ascii_lowercase();
  match low.as_str() {
    "jan" | "january" => Some(1),
    "feb" | "february" => Some(2),
    "mar" | "march" => Some(3),
    "apr" | "april" => Some(4),
    "may" => Some(5),
    "jun" | "june" => Some(6),
    "jul" | "july" => Some(7),
    "aug" | "august" => Some(8),
    "sep" | "sept" | "september" => Some(9),
    "oct" | "october" => Some(10),
    "nov" | "november" => Some(11),
    "dec" | "december" => Some(12),
    _ => None,
  }
}

fn extract_first_u64(s: &str) -> Option<u64> {
  let digits: String = s
    .chars()
    .skip_while(|c| !c.is_ascii_digit())
    .take_while(|c| c.is_ascii_digit())
    .collect();
  digits.parse::<u64>().ok()
}

pub(crate) fn parse_muse_weekly_reset_ms(plan_subtext: Option<&str>, now: u64) -> Option<u64> {
  let text = plan_subtext?.trim();
  if text.is_empty() {
    return None;
  }
  let low = text.to_ascii_lowercase();
  // Relative reset strings produced by format_muse_reset_epoch ("约 N 天后重置", etc.)
  if text.contains("天后") || low.contains("day") {
    if let Some(n) = extract_first_u64(text) {
      if (1..=30).contains(&n) {
        return Some(now.saturating_add(n * 86_400_000));
      }
    }
  }
  if text.contains("小时后") || low.contains("hour") {
    if let Some(n) = extract_first_u64(text) {
      if (1..=168).contains(&n) {
        return Some(now.saturating_add(n * 3_600_000));
      }
    }
  }
  if text.contains("分钟后") || low.contains("minute") {
    if let Some(n) = extract_first_u64(text) {
      if (1..=1440).contains(&n) {
        return Some(now.saturating_add(n * 60_000));
      }
    }
  }
  // Calendar date strings: "2026-12-29", "12月29日", "Dec 29", "Dec 29, 2026"
  let now_days = (now / 86_400_000) as i64;
  let (cur_year, _, _) = civil_from_days(now_days);
  let mut parsed_ymd: Option<(i64, u32, u32)> = None;

  // ISO-like YYYY-MM-DD / YYYY/MM/DD
  for token in text.split(|c: char| c.is_whitespace() || c == '·' || c == '（' || c == '(') {
    let t = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '/');
    let sep = if t.contains('-') {
      Some('-')
    } else if t.contains('/') {
      Some('/')
    } else {
      None
    };
    if let Some(ch) = sep {
      let parts: Vec<&str> = t.split(ch).collect();
      if parts.len() == 3 {
        if let (Ok(y), Ok(m), Ok(d)) = (
          parts[0].parse::<i64>(),
          parts[1].parse::<u32>(),
          parts[2].parse::<u32>(),
        ) {
          if (2020..=2100).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) {
            parsed_ymd = Some((y, m, d));
            break;
          }
        }
      }
    }
  }

  // Chinese "12月29日"
  if parsed_ymd.is_none() {
    if let Some(m_idx) = text.find('月') {
      let m_part: String = text[..m_idx]
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();
      let after = &text[m_idx + '月'.len_utf8()..];
      let d_part: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
      if let (Ok(m), Ok(d)) = (m_part.parse::<u32>(), d_part.parse::<u32>()) {
        if (1..=12).contains(&m) && (1..=31).contains(&d) {
          parsed_ymd = Some((cur_year, m, d));
        }
      }
    }
  }

  // English "Dec 29" / "Dec 29, 2026"
  if parsed_ymd.is_none() {
    let toks: Vec<&str> = text
      .split(|c: char| c.is_whitespace() || c == ',' || c == '·')
      .filter(|t| !t.is_empty())
      .collect();
    for i in 0..toks.len() {
      if let Some(m) = parse_en_month(toks[i]) {
        if let Some(d_tok) = toks.get(i + 1) {
          if let Ok(d) = d_tok.trim_end_matches([',', '.']).parse::<u32>() {
            if (1..=31).contains(&d) {
              let y = toks
                .get(i + 2)
                .and_then(|s| s.trim_end_matches([',', '.']).parse::<i64>().ok())
                .filter(|y| (2020..=2100).contains(y))
                .unwrap_or(cur_year);
              parsed_ymd = Some((y, m, d));
              break;
            }
          }
        }
      }
    }
  }

  let (mut y, m, d) = parsed_ymd?;
  let mut target_days = days_from_civil(y, i64::from(m), i64::from(d));
  if target_days < now_days - 1 && !text.contains(&y.to_string()) {
    y += 1;
    target_days = days_from_civil(y, i64::from(m), i64::from(d));
  }
  let target_ms = (target_days.max(0) as u64).saturating_mul(86_400_000);
  if target_ms > now {
    Some(target_ms)
  } else {
    None
  }
}
