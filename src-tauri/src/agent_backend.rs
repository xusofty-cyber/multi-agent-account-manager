use std::path::Path;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use tokio::sync::mpsc::UnboundedSender;
use url::Url;

use crate::protocol_client::{DirectUploadAttachment, ProtocolOutcome, ProtocolReply};
use crate::providers::ProviderId;

#[derive(Debug, Clone, Copy, Default)]
#[allow(dead_code)]
pub struct BackendCapabilities {
  pub protocol: bool,
  pub stream: bool,
  pub thinking: bool,
  pub upload: bool,
  pub threads: bool,
}

#[derive(Debug, Clone, Copy, Default)]
#[allow(dead_code)]
pub struct BackendRequirements {
  pub fingerprint_browser: bool,
  pub webview_login: bool,
}

#[derive(Debug, Clone, Default)]
pub struct BackendAuthStatus {
  pub display_name: Option<String>,
  pub avatar_url: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct BackendQuotaStatus {
  pub summary: Option<String>,
  pub remaining_percent: Option<u8>,
}

pub struct BackendAuthContext<'a> {
  pub app_data_dir: &'a Path,
  pub account_uuid: &'a str,
  pub proxy_url: Option<&'a Url>,
  pub cookie_header: &'a str,
}

pub struct BackendSendRequest<'a> {
  pub app_data_dir: &'a Path,
  pub account_uuid: &'a str,
  pub proxy_url: Option<&'a Url>,
  pub timezone: Option<&'a str>,
  pub cookie_header: &'a str,
  pub prompt: &'a str,
  pub attachments: &'a [DirectUploadAttachment],
  pub thread_id: Option<&'a str>,
  pub dot_profile_dir: Option<&'a Path>,
  pub progress_tx: Option<UnboundedSender<String>>,
}

pub trait AgentBackend: Send + Sync {
  fn capabilities(&self) -> BackendCapabilities;
  fn requirements(&self) -> BackendRequirements;
  fn check_auth<'a>(
    &'a self,
    ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, ProtocolOutcome<BackendAuthStatus>>;
  fn fetch_quota<'a>(
    &'a self,
    ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, Option<BackendQuotaStatus>>;
  fn send<'a>(&'a self, req: BackendSendRequest<'a>) -> BoxFuture<'a, ProtocolOutcome<ProtocolReply>>;
}

struct MuseBackend;
struct HarkBackend;
struct CueBackend;
struct XiaodouBackend;
struct DotBackend;
struct GeminiBackend;

#[cfg(all(has_local_extensions, feature = "pro-plugins"))]
struct PluginBackend {
  provider_id: ProviderId,
  capabilities: BackendCapabilities,
  requirements: BackendRequirements,
}

impl AgentBackend for MuseBackend {
  fn capabilities(&self) -> BackendCapabilities {
    BackendCapabilities {
      protocol: true,
      stream: true,
      thinking: true,
      upload: true,
      threads: true,
    }
  }

  fn requirements(&self) -> BackendRequirements {
    BackendRequirements {
      fingerprint_browser: false,
      webview_login: true,
    }
  }

  fn check_auth<'a>(
    &'a self,
    _ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, ProtocolOutcome<BackendAuthStatus>> {
    Box::pin(async {
      ProtocolOutcome::FallbackWebView("请使用内置 Muse 状态刷新流程".to_string())
    })
  }

  fn fetch_quota<'a>(
    &'a self,
    _ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, Option<BackendQuotaStatus>> {
    Box::pin(async { None })
  }

  fn send<'a>(&'a self, req: BackendSendRequest<'a>) -> BoxFuture<'a, ProtocolOutcome<ProtocolReply>> {
    Box::pin(async move {
      crate::protocol_muse::send_and_stream_reply(
        req.proxy_url,
        req.cookie_header,
        req.prompt,
        req.attachments,
        req.progress_tx,
      )
      .await
    })
  }
}

impl AgentBackend for HarkBackend {
  fn capabilities(&self) -> BackendCapabilities {
    BackendCapabilities {
      protocol: true,
      stream: true,
      thinking: true,
      upload: true,
      threads: true,
    }
  }

  fn requirements(&self) -> BackendRequirements {
    BackendRequirements {
      fingerprint_browser: false,
      webview_login: true,
    }
  }

  fn check_auth<'a>(
    &'a self,
    _ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, ProtocolOutcome<BackendAuthStatus>> {
    Box::pin(async {
      ProtocolOutcome::FallbackWebView("请使用内置 Hark 状态刷新流程".to_string())
    })
  }

  fn fetch_quota<'a>(
    &'a self,
    _ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, Option<BackendQuotaStatus>> {
    Box::pin(async { None })
  }

  fn send<'a>(&'a self, req: BackendSendRequest<'a>) -> BoxFuture<'a, ProtocolOutcome<ProtocolReply>> {
    Box::pin(async move {
      crate::protocol_hark::send_and_poll_reply(
        req.proxy_url,
        req.cookie_header,
        req.timezone,
        req.prompt,
        req.attachments,
        req.thread_id,
        req.progress_tx,
        None,
      )
      .await
    })
  }
}

impl AgentBackend for CueBackend {
  fn capabilities(&self) -> BackendCapabilities {
    BackendCapabilities {
      protocol: true,
      stream: true,
      thinking: true,
      upload: true,
      threads: true,
    }
  }

  fn requirements(&self) -> BackendRequirements {
    BackendRequirements {
      fingerprint_browser: false,
      webview_login: false,
    }
  }

  fn check_auth<'a>(
    &'a self,
    _ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, ProtocolOutcome<BackendAuthStatus>> {
    Box::pin(async {
      ProtocolOutcome::FallbackWebView("请使用内置 Cue 状态刷新流程".to_string())
    })
  }

  fn fetch_quota<'a>(
    &'a self,
    _ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, Option<BackendQuotaStatus>> {
    Box::pin(async { None })
  }

  fn send<'a>(&'a self, req: BackendSendRequest<'a>) -> BoxFuture<'a, ProtocolOutcome<ProtocolReply>> {
    Box::pin(async move {
      crate::protocol_cue::send_and_stream_reply_with_attachments(
        req.proxy_url,
        req.cookie_header,
        req.timezone,
        req.prompt,
        req.attachments,
        req.thread_id,
        req.progress_tx,
      )
      .await
    })
  }
}

impl AgentBackend for XiaodouBackend {
  fn capabilities(&self) -> BackendCapabilities {
    BackendCapabilities {
      protocol: true,
      stream: true,
      thinking: true,
      upload: true,
      threads: true,
    }
  }

  fn requirements(&self) -> BackendRequirements {
    BackendRequirements {
      fingerprint_browser: false,
      webview_login: true,
    }
  }

  fn check_auth<'a>(
    &'a self,
    _ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, ProtocolOutcome<BackendAuthStatus>> {
    Box::pin(async {
      ProtocolOutcome::FallbackWebView("请使用内置小豆状态刷新流程".to_string())
    })
  }

  fn fetch_quota<'a>(
    &'a self,
    _ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, Option<BackendQuotaStatus>> {
    Box::pin(async { None })
  }

  fn send<'a>(&'a self, req: BackendSendRequest<'a>) -> BoxFuture<'a, ProtocolOutcome<ProtocolReply>> {
    Box::pin(async move {
      crate::protocol_xiaodou::send_and_stream_reply_with_attachments_in_channel(
        req.proxy_url,
        req.cookie_header,
        req.prompt,
        req.attachments,
        false,
        req.thread_id,
        false,
        req.progress_tx,
        None,
      )
      .await
    })
  }
}

impl AgentBackend for DotBackend {
  fn capabilities(&self) -> BackendCapabilities {
    BackendCapabilities {
      protocol: true,
      stream: true,
      thinking: true,
      upload: true,
      threads: true,
    }
  }

  fn requirements(&self) -> BackendRequirements {
    BackendRequirements {
      fingerprint_browser: false,
      webview_login: false,
    }
  }

  fn check_auth<'a>(
    &'a self,
    _ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, ProtocolOutcome<BackendAuthStatus>> {
    Box::pin(async {
      ProtocolOutcome::FallbackWebView("请使用内置 Dot 状态刷新流程".to_string())
    })
  }

  fn fetch_quota<'a>(
    &'a self,
    _ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, Option<BackendQuotaStatus>> {
    Box::pin(async { None })
  }

  fn send<'a>(&'a self, req: BackendSendRequest<'a>) -> BoxFuture<'a, ProtocolOutcome<ProtocolReply>> {
    Box::pin(async move {
      let Some(profile_dir) = req.dot_profile_dir else {
        return ProtocolOutcome::FallbackWebView("Dot 缺少 profile 目录".to_string());
      };
      match crate::protocol_dot::send_and_stream_reply_with_attachments_and_meta(
        profile_dir,
        req.proxy_url,
        req.cookie_header,
        req.prompt,
        req.attachments,
        req.thread_id,
        req.progress_tx,
        None,
        false,
      )
      .await
      {
        ProtocolOutcome::Ok(res) => ProtocolOutcome::Ok(res.reply),
        ProtocolOutcome::NeedsAuth(m) => ProtocolOutcome::NeedsAuth(m),
        ProtocolOutcome::FallbackWebView(m) => ProtocolOutcome::FallbackWebView(m),
        ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval,
        } => ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval,
        },
      }
    })
  }
}

impl AgentBackend for GeminiBackend {
  fn capabilities(&self) -> BackendCapabilities {
    BackendCapabilities {
      protocol: true,
      stream: true,
      thinking: true,
      upload: true,
      threads: true,
    }
  }

  fn requirements(&self) -> BackendRequirements {
    BackendRequirements {
      fingerprint_browser: false,
      webview_login: false,
    }
  }

  fn check_auth<'a>(
    &'a self,
    _ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, ProtocolOutcome<BackendAuthStatus>> {
    Box::pin(async {
      ProtocolOutcome::FallbackWebView("请使用内置 Gemini 状态刷新流程".to_string())
    })
  }

  fn fetch_quota<'a>(
    &'a self,
    _ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, Option<BackendQuotaStatus>> {
    Box::pin(async { None })
  }

  fn send<'a>(&'a self, req: BackendSendRequest<'a>) -> BoxFuture<'a, ProtocolOutcome<ProtocolReply>> {
    Box::pin(async move {
      let profile_dir = req.app_data_dir.join("profiles").join(req.account_uuid);
      crate::protocol_gemini::send_and_stream_reply(
        &profile_dir,
        req.account_uuid,
        req.proxy_url,
        req.cookie_header,
        req.prompt,
        req.attachments,
        req.thread_id,
        req.progress_tx,
      )
      .await
    })
  }
}

#[cfg(all(has_local_extensions, feature = "pro-plugins"))]
impl AgentBackend for PluginBackend {
  fn capabilities(&self) -> BackendCapabilities {
    self.capabilities
  }

  fn requirements(&self) -> BackendRequirements {
    self.requirements
  }

  fn check_auth<'a>(
    &'a self,
    ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, ProtocolOutcome<BackendAuthStatus>> {
    Box::pin(async move {
      crate::extensions::check_plugin_auth(
        ctx.app_data_dir,
        &self.provider_id,
        ctx.account_uuid,
        ctx.proxy_url,
        ctx.cookie_header,
      )
      .await
    })
  }

  fn fetch_quota<'a>(
    &'a self,
    ctx: BackendAuthContext<'a>,
  ) -> BoxFuture<'a, Option<BackendQuotaStatus>> {
    Box::pin(async move {
      crate::extensions::fetch_plugin_quota(
        ctx.app_data_dir,
        &self.provider_id,
        ctx.account_uuid,
        ctx.proxy_url,
        ctx.cookie_header,
      )
      .await
    })
  }

  fn send<'a>(&'a self, req: BackendSendRequest<'a>) -> BoxFuture<'a, ProtocolOutcome<ProtocolReply>> {
    Box::pin(async move {
      crate::extensions::send_plugin_protocol_reply(
        req.app_data_dir,
        &self.provider_id,
        req.account_uuid,
        req.proxy_url,
        req.cookie_header,
        req.prompt,
        req.attachments,
        req.thread_id,
        req.progress_tx,
      )
      .await
    })
  }
}

pub fn resolve_backend(provider_id: &ProviderId) -> Option<Arc<dyn AgentBackend>> {
  if provider_id.is_muse() {
    return Some(Arc::new(MuseBackend));
  }
  if provider_id.is_hark() {
    return Some(Arc::new(HarkBackend));
  }
  if provider_id.is_cue() {
    return Some(Arc::new(CueBackend));
  }
  if provider_id.is_xiaodou() {
    return Some(Arc::new(XiaodouBackend));
  }
  if provider_id.is_dot() {
    return Some(Arc::new(DotBackend));
  }
  if provider_id.is_gemini() {
    return Some(Arc::new(GeminiBackend));
  }
  #[cfg(all(has_local_extensions, feature = "pro-plugins"))]
  if provider_id.is_plugin() && crate::extensions::has_plugin_runtime() {
    let caps = crate::extensions::plugin_backend_capabilities(provider_id);
    let reqs = crate::extensions::plugin_backend_requirements(provider_id);
    return Some(Arc::new(PluginBackend {
      provider_id: provider_id.clone(),
      capabilities: caps,
      requirements: reqs,
    }));
  }
  None
}

pub fn backend_capabilities(provider_id: &ProviderId) -> BackendCapabilities {
  resolve_backend(provider_id)
    .map(|b| b.capabilities())
    .unwrap_or_default()
}

pub fn backend_requirements(provider_id: &ProviderId) -> BackendRequirements {
  resolve_backend(provider_id)
    .map(|b| b.requirements())
    .unwrap_or_default()
}

pub fn is_protocol_capable(provider_id: &ProviderId) -> bool {
  backend_capabilities(provider_id).protocol
}

pub fn is_plugin_protocol_capable(provider_id: &ProviderId) -> bool {
  provider_id.is_plugin() && is_protocol_capable(provider_id)
}

pub fn can_switch_plugin_webview(provider_id: &ProviderId) -> bool {
  provider_id.is_plugin()
    && crate::providers::resolve_provider(provider_id).is_some_and(|spec| {
      spec.info.enabled
        && spec.info.plugin_mode.as_deref() == Some("protocol")
        && !spec.info.require_fingerprint_browser
        && spec.info.plugin_browser.is_some_and(|b| b.allows_webview())
    })
}

pub fn requires_fingerprint_browser(provider_id: &ProviderId) -> bool {
  backend_requirements(provider_id).fingerprint_browser
}

pub fn supports_binary_uploads(provider_id: &ProviderId) -> bool {
  backend_capabilities(provider_id).upload
}

pub fn uses_cookie_free_auth(provider_id: &ProviderId) -> bool {
  if !is_plugin_protocol_capable(provider_id) {
    return false;
  }
  crate::providers::resolve_provider(provider_id).is_some_and(|spec| {
    spec.info.plugin_mode.as_deref() == Some("local_bridge")
      || matches!(spec.info.plugin_auth_type.as_deref(), Some("api_key" | "none"))
  })
}
