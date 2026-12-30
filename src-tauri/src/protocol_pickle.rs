use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

pub const DEFAULT_PICKLE_API_BASE: &str = "https://character-api-prod.picklemem.com";
pub const PICKLE_ENDPOINTS_URL: &str = "https://pickle.com/api/backend-endpoints";
pub const PICKLE_STYTCH_PUBLIC_TOKEN: &str =
  "public-token-live-6a52f1b2-e5b8-4470-9858-eb145d610c3a";
const CREDENTIAL_FILE_NAME: &str = "pickle-session.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PickleSession {
  #[serde(default = "default_api_base")]
  pub api_base_url: String,
  #[serde(default)]
  pub login_session_token: String,
  #[serde(default)]
  pub login_session_jwt: String,
  #[serde(default)]
  pub user_id: String,
  #[serde(default)]
  pub email: String,
  #[serde(default)]
  pub display_name: String,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub default_room_id: Option<String>,
  #[serde(default)]
  pub device_model: String,
  #[serde(default)]
  pub timezone: String,
  #[serde(default)]
  pub region: String,
  #[serde(default)]
  pub language: String,
  #[serde(default)]
  pub device_id: String,
  #[serde(default)]
  pub updated_at_ms: u64,
}

fn default_api_base() -> String {
  DEFAULT_PICKLE_API_BASE.to_string()
}

fn infer_region_tz_from_proxy(proxy: Option<&Url>) -> (&'static str, &'static str, &'static str) {
  let Some(p) = proxy else {
    return ("US", "America/Los_Angeles", "en");
  };
  let s = p.as_str().to_ascii_lowercase();
  if s.contains("kr") || s.contains("seoul") || s.contains("chuncheon") {
    ("KR", "Asia/Seoul", "ko")
  } else if s.contains("jp") || s.contains("osaka") || s.contains("tokyo") {
    ("JP", "Asia/Tokyo", "ja")
  } else if s.contains("hk") || s.contains("hong") {
    ("HK", "Asia/Hong_Kong", "en")
  } else if s.contains("sg") || s.contains("singapore") {
    ("SG", "Asia/Singapore", "en")
  } else if s.contains("gb") || s.contains("uk") || s.contains("london") {
    ("GB", "Europe/London", "en")
  } else if s.contains("de") || s.contains("frankfurt") {
    ("DE", "Europe/Berlin", "en")
  } else {
    ("US", "America/Los_Angeles", "en")
  }
}

pub fn ensure_device_profile(profile_dir: &Path, proxy: Option<&Url>, session: &mut PickleSession) {
  const MODELS: &[&str] = &[
    "Dell XPS 15 9530",
    "Lenovo ThinkPad X1 Carbon Gen 11",
    "HP Spectre x360 14",
    "ASUS ROG Zephyrus G14",
    "Surface Laptop 5",
    "MSI Stealth 16 Studio",
    "Acer Swift Go 14",
    "LG Gram 16",
  ];
  if session.device_model.trim().is_empty() {
    let seed = profile_dir
      .file_name()
      .and_then(|n| n.to_str())
      .unwrap_or("default");
    let mut hash: usize = 5381;
    for b in seed.as_bytes() {
      hash = hash.wrapping_mul(33).wrapping_add(*b as usize);
    }
    session.device_model = MODELS[hash % MODELS.len()].to_string();
  }
  let (def_reg, def_tz, def_lang) = infer_region_tz_from_proxy(proxy);
  if session.region.trim().is_empty() {
    session.region = def_reg.to_string();
  }
  if session.timezone.trim().is_empty() {
    session.timezone = def_tz.to_string();
  }
  if session.language.trim().is_empty() {
    session.language = def_lang.to_string();
  }
  if session.device_id.trim().is_empty() {
    session.device_id = uuid::Uuid::new_v4().to_string();
  }
}

fn apply_pickle_headers(req: reqwest::RequestBuilder, session: &PickleSession) -> reqwest::RequestBuilder {
  let model = if session.device_model.trim().is_empty() {
    "Dell XPS 15 9530"
  } else {
    session.device_model.trim()
  };
  let tz = if session.timezone.trim().is_empty() {
    "America/Los_Angeles"
  } else {
    session.timezone.trim()
  };
  let region = if session.region.trim().is_empty() {
    "US"
  } else {
    session.region.trim()
  };
  let lang = if session.language.trim().is_empty() {
    "en"
  } else {
    session.language.trim()
  };
  req
    .header("X-Client-Platform", "windows")
    .header("X-Client-Version", "2026.1225.2347")
    .header("X-Client-Build", "202612221829")
    .header("X-Client-Device-Model", model)
    .header("X-Client-Timezone", tz)
    .header("X-Pickle-Device-Region", region)
    .header("X-Pickle-Chosen-Country", region)
    .header("X-Pickle-Language", lang)
}

fn now_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

fn build_http_client(proxy: Option<&Url>, timeout_secs: u64) -> Result<reqwest::Client, String> {
  let mut builder = crate::platform::new_reqwest_client_builder()
    .timeout(Duration::from_secs(timeout_secs))
    .user_agent("PickleWindows/2026.1225.2347.0");
  if let Some(p) = proxy {
    let rp = reqwest::Proxy::all(p.as_str()).map_err(|e| format!("代理配置无效: {e}"))?;
    builder = builder.proxy(rp);
  }
  builder
    .build()
    .map_err(|e| format!("初始化 Pickle 网络客户端失败: {e}"))
}

pub fn has_credentials(profile_dir: &Path) -> bool {
  load_session(profile_dir)
    .is_some_and(|s| !s.login_session_jwt.trim().is_empty() || !s.login_session_token.trim().is_empty())
}

pub fn load_session(profile_dir: &Path) -> Option<PickleSession> {
  let path = profile_dir.join(CREDENTIAL_FILE_NAME);
  let raw = std::fs::read_to_string(path).ok()?;
  serde_json::from_str(&raw).ok()
}

pub fn save_session(profile_dir: &Path, session: &PickleSession) -> Result<(), String> {
  std::fs::create_dir_all(profile_dir).map_err(|e| format!("创建 Pickle 目录失败: {e}"))?;
  let path = profile_dir.join(CREDENTIAL_FILE_NAME);
  let json = serde_json::to_string_pretty(session).map_err(|e| format!("序列化 Pickle 凭据失败: {e}"))?;
  std::fs::write(&path, json).map_err(|e| format!("保存 Pickle 凭据失败: {e}"))
}

pub fn clear_session(profile_dir: &Path) {
  let _ = std::fs::remove_file(profile_dir.join(CREDENTIAL_FILE_NAME));
}

fn bearer_for_session(session: &PickleSession) -> &str {
  if !session.login_session_jwt.trim().is_empty() {
    session.login_session_jwt.trim()
  } else {
    session.login_session_token.trim()
  }
}

pub async fn send_and_stream_reply_outcome(
  profile_dir: &Path,
  proxy: Option<&Url>,
  prompt: &str,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> crate::protocol_client::ProtocolOutcome<crate::protocol_client::ProtocolReply> {
  let res = send_and_stream_reply(profile_dir, proxy, prompt, |delta| {
    if let Some(tx) = &progress_tx {
      let _ = tx.send(delta.to_string());
    }
  })
  .await;
  match res {
    Ok(reply) => crate::protocol_client::ProtocolOutcome::Ok(
      crate::protocol_client::ProtocolReply {
        text: reply,
        media: Vec::new(),
        thread_url: None,
      },
    ),
    Err(err) => {
      if err.contains("401")
        || err.contains("403")
        || err.contains("尚未登录")
        || err.contains("过期")
        || err.contains("失效")
      {
        crate::protocol_client::ProtocolOutcome::NeedsAuth(err)
      } else {
        crate::protocol_client::ProtocolOutcome::FallbackWebView(err)
      }
    }
  }
}

pub async fn discover_api_base(proxy: Option<&Url>) -> String {
  let Ok(client) = build_http_client(proxy, 10) else {
    return DEFAULT_PICKLE_API_BASE.to_string();
  };
  let Ok(resp) = client.get(PICKLE_ENDPOINTS_URL).send().await else {
    return DEFAULT_PICKLE_API_BASE.to_string();
  };
  let Ok(val) = resp.json::<Value>().await else {
    return DEFAULT_PICKLE_API_BASE.to_string();
  };
  val
    .pointer("/environments/prod/api_base_url")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| s.starts_with("https://"))
    .unwrap_or(DEFAULT_PICKLE_API_BASE)
    .to_string()
}

pub fn build_oauth_start_url(provider: &str, code_challenge: &str) -> String {
  let prov = match provider.trim().to_ascii_lowercase().as_str() {
    "apple" => "apple",
    _ => "google",
  };
  let mut url = Url::parse(&format!("https://api.stytch.com/v1/public/oauth/{prov}/start"))
    .expect("valid stytch oauth url");
  url
    .query_pairs_mut()
    .append_pair("public_token", PICKLE_STYTCH_PUBLIC_TOKEN)
    .append_pair("login_redirect_url", "pickle-desktop://sign-in/callback")
    .append_pair("signup_redirect_url", "pickle-desktop://sign-in/callback")
    .append_pair("code_challenge", code_challenge);
  url.to_string()
}

pub fn build_google_oauth_start_url(code_challenge: &str) -> String {
  build_oauth_start_url("google", code_challenge)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PickleSecondFactorChallenge {
  pub challenge_id: String,
  #[serde(default)]
  pub method: String,
  #[serde(default)]
  pub phone: String,
  #[serde(default)]
  pub totp: bool,
  #[serde(default)]
  pub sms: bool,
  #[serde(default)]
  pub sms_sent: bool,
  #[serde(default)]
  pub recovery_code: bool,
  #[serde(default = "default_api_base")]
  pub api_base_url: String,
}

pub enum PickleLoginOutcome {
  Authenticated(PickleSession),
  SecondFactorRequired(PickleSecondFactorChallenge),
}

fn extract_second_factor_challenge(v: &Value, api_base_url: &str) -> Option<PickleSecondFactorChallenge> {
  let sf = v.get("second_factor").filter(|x| x.is_object()).unwrap_or(v);
  let cid = sf
    .get("challenge_id")
    .and_then(|x| x.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())?;
  let totp = sf.get("totp").and_then(|x| x.as_bool()).unwrap_or(false);
  let sms = sf.get("sms").and_then(|x| x.as_bool()).unwrap_or(false);
  let sms_sent = sf.get("sms_sent").and_then(|x| x.as_bool()).unwrap_or(false);
  let recovery_code = sf.get("recovery_code").and_then(|x| x.as_bool()).unwrap_or(false);
  let phone = sf
    .get("phone")
    .and_then(|x| x.as_str())
    .unwrap_or("")
    .trim()
    .to_string();
  let method = sf
    .get("method")
    .and_then(|x| x.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(str::to_string)
    .unwrap_or_else(|| {
      if totp {
        "totp".to_string()
      } else if sms {
        "sms".to_string()
      } else if recovery_code {
        "recovery_code".to_string()
      } else {
        "totp".to_string()
      }
    });
  Some(PickleSecondFactorChallenge {
    challenge_id: cid.to_string(),
    method,
    phone,
    totp,
    sms,
    sms_sent,
    recovery_code,
    api_base_url: api_base_url.to_string(),
  })
}

pub async fn exchange_google_oauth_callback(
  profile_dir: &Path,
  proxy: Option<&Url>,
  callback_or_code: &str,
  code_verifier: &str,
) -> Result<PickleSession, String> {
  match exchange_google_oauth_callback_outcome(profile_dir, proxy, callback_or_code, code_verifier).await? {
    PickleLoginOutcome::Authenticated(s) => Ok(s),
    PickleLoginOutcome::SecondFactorRequired(_) => {
      Err("该 Pickle 账号启用了两步验证（2FA），请在界面输入 2FA 验证码完成登录".to_string())
    }
  }
}

pub async fn exchange_google_oauth_callback_outcome(
  profile_dir: &Path,
  proxy: Option<&Url>,
  callback_or_code: &str,
  code_verifier: &str,
) -> Result<PickleLoginOutcome, String> {
  let trimmed = callback_or_code.trim();
  if trimmed.is_empty() {
    return Err("未收到 Pickle Google 登录回调参数".to_string());
  }

  let mut session = PickleSession {
    api_base_url: discover_api_base(proxy).await,
    login_session_token: String::new(),
    login_session_jwt: String::new(),
    user_id: String::new(),
    email: String::new(),
    display_name: String::new(),
    default_room_id: None,
    device_model: String::new(),
    timezone: String::new(),
    region: String::new(),
    language: String::new(),
    device_id: String::new(),
    updated_at_ms: now_ms(),
  };

  let mut code_or_token = String::new();
  if trimmed.starts_with("pickle-desktop://") || trimmed.starts_with("https://") {
    let url = Url::parse(trimmed).map_err(|e| format!("回调链接格式错误: {e}"))?;
    let mut err_msg = String::new();
    let mut err_desc = String::new();
    for (k, v) in url.query_pairs() {
      match k.as_ref() {
        "error" => err_msg = v.into_owned(),
        "error_description" => err_desc = v.into_owned(),
        "login_session_token" => session.login_session_token = v.into_owned(),
        "login_session_jwt" | "jwt" => session.login_session_jwt = v.into_owned(),
        "code" | "token" => {
          if code_or_token.is_empty() {
            code_or_token = v.into_owned();
          }
        }
        _ => {}
      }
    }
    if !err_msg.is_empty() {
      return Err(if err_desc.is_empty() {
        format!("Google 登录失败: {err_msg}")
      } else {
        format!("Google 登录失败: {err_msg} ({err_desc})")
      });
    }
  } else {
    code_or_token = trimmed.to_string();
  }

  if session.login_session_token.is_empty() && session.login_session_jwt.is_empty() {
    if code_or_token.is_empty() {
      return Err("回调链接中缺少授权 code 或 token".to_string());
    }
    let client = build_http_client(proxy, 25)?;
    let base = session.api_base_url.trim_end_matches('/');
    let mut last_err = String::new();

    // 1. Try Pickle native /api/login-sessions exchange
    let pickle_login_url = format!("{base}/api/login-sessions");
    match client
      .post(&pickle_login_url)
      .header("X-Client-Platform", "windows")
      .json(&json!({
        "provider": "google",
        "authorization_code": code_or_token,
        "code_verifier": code_verifier,
      }))
      .send()
      .await
    {
      Ok(resp) => {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if status.is_success() || status.as_u16() == 401 || status.as_u16() == 403 {
          if let Ok(v) = serde_json::from_str::<Value>(&body) {
            if let Some(tok) = v
              .get("login_session_token")
              .or_else(|| v.get("session_token"))
              .and_then(|x| x.as_str())
              .filter(|s| !s.is_empty())
            {
              session.login_session_token = tok.to_string();
            }
            if let Some(jwt) = v
              .get("login_session_jwt")
              .or_else(|| v.get("session_jwt"))
              .and_then(|x| x.as_str())
              .filter(|s| !s.is_empty())
            {
              session.login_session_jwt = jwt.to_string();
            }
            if let Some(uid) = v.get("user_id").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
              session.user_id = uid.to_string();
            }
            if session.login_session_token.is_empty() && session.login_session_jwt.is_empty() {
              if let Some(sf) = extract_second_factor_challenge(&v, base) {
                return Ok(PickleLoginOutcome::SecondFactorRequired(sf));
              }
            }
          }
        }
        if !status.is_success() {
          last_err = format!("Pickle /api/login-sessions HTTP {}: {}", status.as_u16(), body.chars().take(240).collect::<String>());
        }
      }
      Err(e) => {
        last_err = format!("请求 Pickle 登录交换接口失败: {e}");
      }
    }

    // 2. Fallback to Stytch public oauth/authenticate
    if session.login_session_token.is_empty() && session.login_session_jwt.is_empty() {
      match client
        .post("https://api.stytch.com/v1/public/oauth/authenticate")
        .json(&json!({
          "public_token": PICKLE_STYTCH_PUBLIC_TOKEN,
          "token": code_or_token,
          "code_verifier": code_verifier,
          "session_duration_minutes": 43200,
        }))
        .send()
        .await
      {
        Ok(resp) => {
          let status = resp.status();
          let body = resp.text().await.unwrap_or_default();
          if status.is_success() {
            if let Ok(v) = serde_json::from_str::<Value>(&body) {
              if let Some(tok) = v.get("session_token").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                session.login_session_token = tok.to_string();
              }
              if let Some(jwt) = v.get("session_jwt").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                session.login_session_jwt = jwt.to_string();
              }
              if let Some(uid) = v.get("user_id").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                session.user_id = uid.to_string();
              }
              if let Some(em) = v
                .pointer("/user/emails/0/email")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
              {
                session.email = em.to_string();
              }
            }
          } else if !last_err.is_empty() {
            last_err = format!(
              "{last_err}; Stytch authenticate HTTP {}: {}",
              status.as_u16(),
              body.chars().take(240).collect::<String>()
            );
          } else {
            last_err = format!(
              "Stytch authenticate HTTP {}: {}",
              status.as_u16(),
              body.chars().take(240).collect::<String>()
            );
          }
        }
        Err(e) => {
          if last_err.is_empty() {
            last_err = format!("请求 Stytch 登录交换接口失败: {e}");
          }
        }
      }
    }

    if session.login_session_token.is_empty() && session.login_session_jwt.is_empty() {
      return Err(if last_err.is_empty() {
        "Pickle Google 登录交换令牌失败".to_string()
      } else {
        last_err
      });
    }
  }

  let refreshed = refresh_session_with_backend(proxy, &mut session).await?;
  save_session(profile_dir, &refreshed)?;
  Ok(PickleLoginOutcome::Authenticated(refreshed))
}

pub async fn send_second_factor_sms(
  proxy: Option<&Url>,
  challenge: &PickleSecondFactorChallenge,
) -> Result<PickleSecondFactorChallenge, String> {
  let client = build_http_client(proxy, 20)?;
  let base = challenge.api_base_url.trim_end_matches('/');
  let url = format!("{base}/api/login-sessions/second-factor/phone-code");
  let resp = client
    .post(&url)
    .header("X-Client-Platform", "windows")
    .json(&json!({
      "challenge_id": challenge.challenge_id,
    }))
    .send()
    .await
    .map_err(|e| format!("发送 Pickle 2FA 短信验证码失败: {e}"))?;
  let status = resp.status();
  let body = resp.text().await.unwrap_or_default();
  if !status.is_success() {
    return Err(format!(
      "发送 Pickle 2FA 短信验证码返回 HTTP {}: {}",
      status.as_u16(),
      body.chars().take(240).collect::<String>()
    ));
  }
  let mut next = challenge.clone();
  next.sms_sent = true;
  next.method = "sms".to_string();
  if let Ok(v) = serde_json::from_str::<Value>(&body) {
    if let Some(updated) = extract_second_factor_challenge(&v, base) {
      return Ok(updated);
    }
  }
  Ok(next)
}

pub async fn verify_second_factor(
  profile_dir: &Path,
  proxy: Option<&Url>,
  challenge: &PickleSecondFactorChallenge,
  method: &str,
  code: &str,
) -> Result<PickleSession, String> {
  let trimmed_code = code.trim();
  if trimmed_code.is_empty() {
    return Err("请输入 2FA 验证码".to_string());
  }
  let chosen_method = if method.trim().is_empty() {
    if challenge.method.trim().is_empty() {
      "totp"
    } else {
      challenge.method.trim()
    }
  } else {
    method.trim()
  };
  let client = build_http_client(proxy, 25)?;
  let base = challenge.api_base_url.trim_end_matches('/');
  let url = format!("{base}/api/login-sessions");
  let resp = client
    .post(&url)
    .header("X-Client-Platform", "windows")
    .json(&json!({
      "second_factor": {
        "challenge_id": challenge.challenge_id,
        "method": chosen_method,
        "code": trimmed_code,
      }
    }))
    .send()
    .await
    .map_err(|e| format!("提交 Pickle 2FA 验证失败: {e}"))?;
  let status = resp.status();
  let body = resp.text().await.unwrap_or_default();
  if !status.is_success() {
    return Err(format!(
      "Pickle 2FA 验证失败 HTTP {}: {}",
      status.as_u16(),
      body.chars().take(240).collect::<String>()
    ));
  }
  let v: Value =
    serde_json::from_str(&body).map_err(|e| format!("解析 Pickle 2FA 响应失败: {e}"))?;
  let mut session = PickleSession {
    api_base_url: base.to_string(),
    login_session_token: v
      .get("login_session_token")
      .or_else(|| v.get("session_token"))
      .and_then(|x| x.as_str())
      .unwrap_or("")
      .trim()
      .to_string(),
    login_session_jwt: v
      .get("login_session_jwt")
      .or_else(|| v.get("session_jwt"))
      .and_then(|x| x.as_str())
      .unwrap_or("")
      .trim()
      .to_string(),
    user_id: v
      .get("user_id")
      .and_then(|x| x.as_str())
      .unwrap_or("")
      .trim()
      .to_string(),
    email: String::new(),
    display_name: String::new(),
    default_room_id: None,
    device_model: String::new(),
    timezone: String::new(),
    region: String::new(),
    language: String::new(),
    device_id: String::new(),
    updated_at_ms: now_ms(),
  };
  if session.login_session_token.is_empty() && session.login_session_jwt.is_empty() {
    return Err("2FA 验证已提交，但后端未返回会话令牌".to_string());
  }
  let refreshed = refresh_session_with_backend(proxy, &mut session).await?;
  save_session(profile_dir, &refreshed)?;
  Ok(refreshed)
}

pub async fn send_phone_login_code(
  proxy: Option<&Url>,
  phone: &str,
  region: &str,
) -> Result<String, String> {
  let phone_trim = phone.trim();
  if phone_trim.is_empty() {
    return Err("请输入手机号（含国家区号，如 +14155550100 或 +821012345678）".to_string());
  }
  let region_trim = if region.trim().is_empty() { "US" } else { region.trim() };
  let base = discover_api_base(proxy).await;
  let client = build_http_client(proxy, 20)?;
  let url = format!("{}/api/login-sessions/phone-code", base.trim_end_matches('/'));
  let resp = client
    .post(&url)
    .header("X-Client-Platform", "windows")
    .header("X-Client-Version", "2026.1225.2347")
    .header("X-Client-Build", "202612221829")
    .header("X-Pickle-Device-Region", region_trim)
    .header("X-Pickle-Chosen-Country", region_trim)
    .json(&json!({
      "phone": phone_trim,
      "region": region_trim,
    }))
    .send()
    .await
    .map_err(|e| format!("发送 Pickle 手机验证码失败: {e}"))?;
  let status = resp.status();
  let body = resp.text().await.unwrap_or_default();
  if !status.is_success() {
    if status.as_u16() == 403 {
      return Err("Pickle 服务端拦截了未签名短信请求（HTTP 403），请点击「启动官方 Pickle 登录」后再「从本机 Pickle 导入」".to_string());
    }
    return Err(format!(
      "发送 Pickle 手机验证码失败 HTTP {}: {}",
      status.as_u16(),
      body.chars().take(240).collect::<String>()
    ));
  }
  let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
  let pending_id = v
    .get("pending_id")
    .and_then(|x| x.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .unwrap_or("")
    .to_string();
  if pending_id.is_empty() {
    return Err("服务端未返回 pending_id，请改用官方 Pickle 客户端登录后导入".to_string());
  }
  Ok(pending_id)
}

pub async fn verify_phone_login_code(
  profile_dir: &Path,
  proxy: Option<&Url>,
  pending_id: &str,
  code: &str,
) -> Result<PickleLoginOutcome, String> {
  let pid = pending_id.trim();
  let c = code.trim();
  if pid.is_empty() || c.is_empty() {
    return Err("请先发送手机验证码并输入 6 位验证码".to_string());
  }
  let base = discover_api_base(proxy).await;
  let client = build_http_client(proxy, 25)?;
  let url = format!("{}/api/login-sessions", base.trim_end_matches('/'));
  let resp = client
    .post(&url)
    .header("X-Client-Platform", "windows")
    .header("X-Client-Version", "2026.1225.2347")
    .header("X-Client-Build", "202612221829")
    .json(&json!({
      "phone_code": {
        "pending_id": pid,
        "code": c,
      }
    }))
    .send()
    .await
    .map_err(|e| format!("提交 Pickle 手机验证码失败: {e}"))?;
  let status = resp.status();
  let body = resp.text().await.unwrap_or_default();
  let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
  let tok = v
    .get("login_session_token")
    .or_else(|| v.get("session_token"))
    .and_then(|x| x.as_str())
    .unwrap_or("")
    .trim()
    .to_string();
  let jwt = v
    .get("login_session_jwt")
    .or_else(|| v.get("session_jwt"))
    .and_then(|x| x.as_str())
    .unwrap_or("")
    .trim()
    .to_string();
  if tok.is_empty() && jwt.is_empty() {
    if let Some(sf) = extract_second_factor_challenge(&v, base.trim_end_matches('/')) {
      return Ok(PickleLoginOutcome::SecondFactorRequired(sf));
    }
    return Err(format!(
      "Pickle 手机验证码登录失败 HTTP {}: {}",
      status.as_u16(),
      body.chars().take(240).collect::<String>()
    ));
  }
  let mut session = PickleSession {
    api_base_url: base,
    login_session_token: tok,
    login_session_jwt: jwt,
    user_id: v
      .get("user_id")
      .and_then(|x| x.as_str())
      .unwrap_or("")
      .trim()
      .to_string(),
    email: String::new(),
    display_name: String::new(),
    default_room_id: None,
    device_model: String::new(),
    timezone: String::new(),
    region: String::new(),
    language: String::new(),
    device_id: String::new(),
    updated_at_ms: now_ms(),
  };
  let refreshed = refresh_session_with_backend(proxy, &mut session).await?;
  save_session(profile_dir, &refreshed)?;
  Ok(PickleLoginOutcome::Authenticated(refreshed))
}

#[cfg(windows)]
pub fn find_local_pickle_exe() -> Option<std::path::PathBuf> {
  let mut candidates: Vec<std::path::PathBuf> = vec![
    std::path::PathBuf::from(r"E:\project\pickle\win10_portable\PickleWindows.exe"),
  ];
  if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
    candidates.push(std::path::PathBuf::from(&local_app).join("Programs").join("Pickle").join("PickleWindows.exe"));
    candidates.push(std::path::PathBuf::from(&local_app).join("Pickle").join("PickleWindows.exe"));
  }
  if let Ok(pf) = std::env::var("ProgramFiles") {
    candidates.push(std::path::PathBuf::from(&pf).join("Pickle").join("PickleWindows.exe"));
  }
  candidates.into_iter().find(|p| p.is_file())
}

#[cfg(not(windows))]
pub fn find_local_pickle_exe() -> Option<std::path::PathBuf> {
  None
}

#[cfg(windows)]
fn dpapi_unprotect_with_entropy(encrypted: &[u8], entropy: &[u8]) -> Option<Vec<u8>> {
  #[repr(C)]
  struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
  }
  #[link(name = "crypt32")]
  extern "system" {
    fn CryptUnprotectData(
      p_data_in: *const std::ffi::c_void,
      ppsz_data_descr: *mut *mut u16,
      p_optional_entropy: *const std::ffi::c_void,
      pv_reserved: *mut std::ffi::c_void,
      p_prompt_struct: *mut std::ffi::c_void,
      dw_flags: u32,
      p_data_out: *mut std::ffi::c_void,
    ) -> i32;
  }
  #[link(name = "kernel32")]
  extern "system" {
    fn LocalFree(hmem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
  }

  let mut in_buf = encrypted.to_vec();
  let mut ent_buf = entropy.to_vec();
  let in_blob = DataBlob {
    cb_data: in_buf.len() as u32,
    pb_data: in_buf.as_mut_ptr(),
  };
  let ent_blob = DataBlob {
    cb_data: ent_buf.len() as u32,
    pb_data: ent_buf.as_mut_ptr(),
  };
  let mut out_blob = DataBlob {
    cb_data: 0,
    pb_data: std::ptr::null_mut(),
  };
  let ok = unsafe {
    CryptUnprotectData(
      (&in_blob as *const DataBlob).cast(),
      std::ptr::null_mut(),
      if ent_buf.is_empty() {
        std::ptr::null()
      } else {
        (&ent_blob as *const DataBlob).cast()
      },
      std::ptr::null_mut(),
      std::ptr::null_mut(),
      0,
      (&mut out_blob as *mut DataBlob).cast(),
    )
  };
  if ok != 0 && !out_blob.pb_data.is_null() {
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) };
    let out = slice.to_vec();
    unsafe {
      LocalFree(out_blob.pb_data.cast());
    }
    Some(out)
  } else {
    None
  }
}

#[cfg(windows)]
fn decode_hex_name(hex_str: &str) -> Option<String> {
  if hex_str.len() % 2 != 0 {
    return None;
  }
  let mut bytes = Vec::with_capacity(hex_str.len() / 2);
  let raw = hex_str.as_bytes();
  for i in (0..raw.len()).step_by(2) {
    let s = std::str::from_utf8(&raw[i..i + 2]).ok()?;
    let b = u8::from_str_radix(s, 16).ok()?;
    bytes.push(b);
  }
  String::from_utf8(bytes).ok()
}

pub fn pickle_isolated_local_appdata_dir(profile_dir: &Path) -> std::path::PathBuf {
  profile_dir.join("pickle-localappdata")
}

#[cfg(windows)]
fn scan_pickle_secrets_dir(secrets_dir: &Path) -> Option<(String, Option<String>)> {
  if !secrets_dir.is_dir() {
    return None;
  }
  let entries = std::fs::read_dir(secrets_dir).ok()?;
  let mut found_json: Option<String> = None;
  let mut found_device_id: Option<String> = None;
  for entry in entries.flatten() {
    let path = entry.path();
    if !path.is_file() {
      continue;
    }
    let fname = entry.file_name().to_string_lossy().to_string();
    let decoded = decode_hex_name(&fname).unwrap_or_default();
    if decoded.starts_with("client-protocol.login_session") {
      if let Ok(raw_bytes) = std::fs::read(&path) {
        if let Some(plain_bytes) = dpapi_unprotect_with_entropy(&raw_bytes, decoded.as_bytes()) {
          if let Ok(text) = String::from_utf8(plain_bytes) {
            if text.contains("login_session_token")
              || text.contains("login_session_jwt")
              || text.contains("session_token")
            {
              found_json = Some(text);
            }
          }
        }
      }
    } else if decoded == "client-protocol.device_id" {
      if let Ok(raw_bytes) = std::fs::read(&path) {
        if let Some(plain_bytes) = dpapi_unprotect_with_entropy(&raw_bytes, decoded.as_bytes()) {
          if let Ok(v) = serde_json::from_slice::<Value>(&plain_bytes) {
            if let Some(did) = v.get("device_id").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
              found_device_id = Some(did.to_string());
            }
          }
        }
      }
    }
  }
  found_json.map(|j| (j, found_device_id))
}

pub async fn import_from_local_pickle_desktop(
  profile_dir: &Path,
  proxy: Option<&Url>,
) -> Result<PickleSession, String> {
  #[cfg(not(windows))]
  {
    let _ = (profile_dir, proxy);
    return Err("从本机 Pickle 客户端导入目前仅支持 Windows 端".to_string());
  }
  #[cfg(windows)]
  {
    let isolated_secrets = pickle_isolated_local_appdata_dir(profile_dir)
      .join("pickle-desktop")
      .join("device-only-secrets");
    let system_secrets = std::env::var("LOCALAPPDATA")
      .ok()
      .map(|p| std::path::PathBuf::from(p).join("pickle-desktop").join("device-only-secrets"));

    let found = scan_pickle_secrets_dir(&isolated_secrets)
      .or_else(|| system_secrets.as_deref().and_then(scan_pickle_secrets_dir));

    let (raw_session_json, imported_device_id) = found.ok_or_else(|| {
      "未检测到已登录的 Pickle 会话，请先在启动的官方 Pickle 客户端完成 Apple / Google / 手机号登录后再点击导入".to_string()
    })?;
    match parse_and_import_credentials_with_verifier(profile_dir, proxy, &raw_session_json, None).await? {
      PickleLoginOutcome::Authenticated(mut s) => {
        if let Some(did) = imported_device_id {
          s.device_id = did;
        }
        ensure_device_profile(profile_dir, proxy, &mut s);
        let _ = save_session(profile_dir, &s);
        Ok(s)
      }
      PickleLoginOutcome::SecondFactorRequired(_) => {
        Err("导入的会话仍需两步验证".to_string())
      }
    }
  }
}

pub async fn parse_and_import_credentials(
  profile_dir: &Path,
  proxy: Option<&Url>,
  raw_input: &str,
) -> Result<PickleSession, String> {
  match parse_and_import_credentials_with_verifier(profile_dir, proxy, raw_input, None).await? {
    PickleLoginOutcome::Authenticated(s) => Ok(s),
    PickleLoginOutcome::SecondFactorRequired(_) => {
      Err("该 Pickle 账号启用了两步验证（2FA），请在界面输入 2FA 验证码完成登录".to_string())
    }
  }
}

pub async fn parse_and_import_credentials_with_verifier(
  profile_dir: &Path,
  proxy: Option<&Url>,
  raw_input: &str,
  code_verifier: Option<&str>,
) -> Result<PickleLoginOutcome, String> {
  let trimmed = raw_input.trim();
  if trimmed.is_empty() {
    return Err("请输入 Pickle 会话 Token、JSON 凭据或回调链接".to_string());
  }

  let mut session = PickleSession {
    api_base_url: discover_api_base(proxy).await,
    login_session_token: String::new(),
    login_session_jwt: String::new(),
    user_id: String::new(),
    email: String::new(),
    display_name: String::new(),
    default_room_id: None,
    device_model: String::new(),
    timezone: String::new(),
    region: String::new(),
    language: String::new(),
    device_id: String::new(),
    updated_at_ms: now_ms(),
  };

  if trimmed.starts_with('{') {
    let val: Value =
      serde_json::from_str(trimmed).map_err(|e| format!("JSON 凭据解析失败: {e}"))?;
    session.login_session_token = val
      .get("login_session_token")
      .or_else(|| val.get("loginSessionToken"))
      .or_else(|| val.get("session_token"))
      .or_else(|| val.get("sessionToken"))
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    session.login_session_jwt = val
      .get("login_session_jwt")
      .or_else(|| val.get("loginSessionJwt"))
      .or_else(|| val.get("session_jwt"))
      .or_else(|| val.get("sessionJwt"))
      .or_else(|| val.get("jwt"))
      .or_else(|| val.get("token"))
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    if let Some(base) = val.get("api_base_url").or_else(|| val.get("apiBaseUrl")).and_then(|v| v.as_str()) {
      if base.starts_with("https://") {
        session.api_base_url = base.trim_end_matches('/').to_string();
      }
    }
  } else if trimmed.starts_with("pickle-desktop://") || trimmed.starts_with("https://") {
    let url = Url::parse(trimmed).map_err(|e| format!("回调链接格式错误: {e}"))?;
    let mut oauth_code_or_token = String::new();
    for (k, v) in url.query_pairs() {
      match k.as_ref() {
        "session_token" | "login_session_token" => session.login_session_token = v.into_owned(),
        "session_jwt" | "login_session_jwt" | "jwt" => session.login_session_jwt = v.into_owned(),
        "code" => {
          if oauth_code_or_token.is_empty() {
            oauth_code_or_token = v.into_owned();
          }
        }
        "token" => {
          if oauth_code_or_token.is_empty() {
            oauth_code_or_token = v.clone().into_owned();
          }
          if session.login_session_token.is_empty() {
            session.login_session_token = v.into_owned();
          }
        }
        _ => {}
      }
    }
    if !oauth_code_or_token.is_empty() && session.login_session_jwt.is_empty() {
      if let Some(verifier) = code_verifier.filter(|s| !s.trim().is_empty()) {
        return exchange_google_oauth_callback_outcome(profile_dir, proxy, trimmed, verifier).await;
      }
    }
  } else if trimmed.matches('.').count() == 2 {
    session.login_session_jwt = trimmed.to_string();
  } else {
    session.login_session_token = trimmed.to_string();
  }

  if session.login_session_jwt.is_empty() && session.login_session_token.is_empty() {
    return Err("未在输入中找到有效的 Pickle session_token 或 session_jwt".to_string());
  }

  ensure_device_profile(profile_dir, proxy, &mut session);
  let refreshed = refresh_session_with_backend(proxy, &mut session).await?;
  save_session(profile_dir, &refreshed)?;
  Ok(PickleLoginOutcome::Authenticated(refreshed))
}

pub async fn refresh_session_with_backend(
  proxy: Option<&Url>,
  session: &mut PickleSession,
) -> Result<PickleSession, String> {
  let client = build_http_client(proxy, 20)?;
  let base = session.api_base_url.trim_end_matches('/');

  // 1. Try /api/login-sessions/refresh if session_token is present
  if !session.login_session_token.trim().is_empty() {
    let refresh_url = format!("{base}/api/login-sessions/refresh");
    if let Ok(resp) = apply_pickle_headers(
      client
        .post(&refresh_url)
        .header("Authorization", format!("Bearer {}", bearer_for_session(session)))
        .json(&json!({
          "login_session_token": session.login_session_token,
          "login_session_jwt": session.login_session_jwt,
        })),
      session,
    )
    .send()
    .await
    {
      if resp.status().is_success() {
        if let Ok(v) = resp.json::<Value>().await {
          if let Some(tok) = v.get("login_session_token").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            session.login_session_token = tok.to_string();
          }
          if let Some(jwt) = v.get("login_session_jwt").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            session.login_session_jwt = jwt.to_string();
          }
        }
      }
    }
  }

  // 2. Fetch /api/profile to verify session and obtain user identity
  let profile_url = format!("{base}/api/profile");
  let resp = apply_pickle_headers(
    client
      .get(&profile_url)
      .header("Authorization", format!("Bearer {}", bearer_for_session(session))),
    session,
  )
  .send()
  .await
  .map_err(|e| format!("连接 Pickle 服务端失败: {e}"))?;

  let status = resp.status();
  let text = resp.text().await.unwrap_or_default();
  if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
    return Err("Pickle 登录会话已过期或失效，请重新导入或登录".to_string());
  }
  if !status.is_success() {
    return Err(format!("Pickle 状态检查返回 HTTP {}: {}", status.as_u16(), text.chars().take(160).collect::<String>()));
  }

  if let Ok(val) = serde_json::from_str::<Value>(&text) {
    let node = val.get("profile").or_else(|| val.get("user")).unwrap_or(&val);
    if let Some(uid) = node.get("user_id").or_else(|| node.get("id")).and_then(|v| v.as_str()) {
      session.user_id = uid.to_string();
    }
    if let Some(email) = node.get("email").and_then(|v| v.as_str()) {
      session.email = email.to_string();
    }
    if let Some(name) = node
      .get("display_name")
      .or_else(|| node.get("name"))
      .or_else(|| node.get("handle"))
      .and_then(|v| v.as_str())
    {
      session.display_name = name.to_string();
    }
  }

  session.updated_at_ms = now_ms();
  Ok(session.clone())
}

async fn resolve_default_room(
  client: &reqwest::Client,
  session: &mut PickleSession,
) -> Result<String, String> {
  if let Some(rid) = session.default_room_id.as_deref().filter(|s| !s.trim().is_empty()) {
    return Ok(rid.to_string());
  }
  let base = session.api_base_url.trim_end_matches('/');

  // 1. Official /api/sync (returns chat_room_list / rooms)
  let sync_url = format!("{base}/api/sync");
  if let Ok(resp) = apply_pickle_headers(
    client
      .get(&sync_url)
      .header("Authorization", format!("Bearer {}", bearer_for_session(session))),
    session,
  )
  .send()
  .await
  {
    if resp.status().is_success() {
      if let Ok(val) = resp.json::<Value>().await {
        if let Some(rid) = val
          .get("chat_room_list")
          .or_else(|| val.get("rooms"))
          .and_then(|v| v.as_array())
          .and_then(|arr| arr.first())
          .and_then(|item| item.get("id").or_else(|| item.get("room_id")).and_then(|v| v.as_str()))
          .filter(|s| !s.trim().is_empty())
        {
          session.default_room_id = Some(rid.to_string());
          return Ok(rid.to_string());
        }
      }
    }
  }

  // 2. Fallback /api/rooms/
  let rooms_url = format!("{base}/api/rooms/");
  let resp = apply_pickle_headers(
    client
      .get(&rooms_url)
      .header("Authorization", format!("Bearer {}", bearer_for_session(session))),
    session,
  )
  .send()
  .await
  .map_err(|e| format!("获取 Pickle 房间列表失败: {e}"))?;
  let status = resp.status();
  let val: Value = resp.json().await.map_err(|e| format!("解析 Pickle 房间列表失败: {e}"))?;
  if !status.is_success() {
    return Err(format!("获取 Pickle 房间列表返回 HTTP {}: {val}", status.as_u16()));
  }
  let room_id = val
    .get("rooms")
    .and_then(|v| v.as_array())
    .or_else(|| val.as_array())
    .and_then(|arr| arr.first())
    .and_then(|item| item.get("id").or_else(|| item.get("room_id")).and_then(|v| v.as_str()))
    .map(ToString::to_string)
    .ok_or_else(|| "当前 Pickle 账号暂无可用对话房间".to_string())?;
  session.default_room_id = Some(room_id.clone());
  Ok(room_id)
}

pub async fn send_and_stream_reply<F>(
  profile_dir: &Path,
  proxy: Option<&Url>,
  prompt: &str,
  mut on_delta: F,
) -> Result<String, String>
where
  F: FnMut(&str) + Send,
{
  let mut session = load_session(profile_dir)
    .ok_or_else(|| "当前 Pickle 账号尚未登录，请先导入会话 Token".to_string())?;
  ensure_device_profile(profile_dir, proxy, &mut session);
  let client = build_http_client(proxy, 90)?;
  let room_id = resolve_default_room(&client, &mut session).await?;
  let _ = save_session(profile_dir, &session);

  let base = session.api_base_url.trim_end_matches('/');
  // Official write_client uses /api/rooms/{room_id}/messages with { text, attachments, context, reply_to, dictated_ranges }
  let post_url = format!("{base}/api/rooms/{room_id}/messages");
  let resp = apply_pickle_headers(
    client
      .post(&post_url)
      .header("Authorization", format!("Bearer {}", bearer_for_session(&session)))
      .json(&json!({
        "text": prompt,
        "attachments": [],
      })),
    &session,
  )
  .send()
  .await
  .map_err(|e| format!("发送 Pickle 消息失败: {e}"))?;

  let status = resp.status();
  let body_val: Value = resp
    .json()
    .await
    .map_err(|e| format!("解析 Pickle 消息响应失败: {e}"))?;
  if !status.is_success() {
    return Err(format!("Pickle 发送消息返回 HTTP {}: {body_val}", status.as_u16()));
  }

  // If synchronous reply text is included directly in response
  if let Some(direct_text) = body_val
    .pointer("/reply/text")
    .or_else(|| body_val.pointer("/message/text"))
    .or_else(|| body_val.get("text"))
    .and_then(|v| v.as_str())
    .filter(|s| !s.trim().is_empty() && s.trim() != prompt.trim())
  {
    on_delta(direct_text);
    return Ok(direct_text.to_string());
  }

  let sent_id = body_val
    .pointer("/message/id")
    .or_else(|| body_val.get("message_id"))
    .or_else(|| body_val.get("id"))
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .to_string();

  // Poll /api/rooms/{room_id}/messages (with fallback to /api/rooms/{room_id}) for assistant reply up to 60s
  let msg_list_url = format!("{base}/api/rooms/{room_id}/messages");
  let room_fallback_url = format!("{base}/api/rooms/{room_id}");
  let deadline = tokio::time::Instant::now() + Duration::from_secs(60);

  loop {
    tokio::time::sleep(Duration::from_millis(800)).await;
    for poll_url in [&msg_list_url, &room_fallback_url] {
      if let Ok(r) = apply_pickle_headers(
        client
          .get(poll_url)
          .header("Authorization", format!("Bearer {}", bearer_for_session(&session))),
        &session,
      )
      .send()
      .await
      {
        if r.status().is_success() {
          if let Ok(v) = r.json::<Value>().await {
            let msgs = v
              .get("messages")
              .and_then(|m| m.as_array())
              .or_else(|| v.as_array());
            if let Some(msgs) = msgs {
              if let Some(last_ai) = msgs.iter().rev().find(|m| {
                let role = m.get("role").and_then(|x| x.as_str()).unwrap_or("");
                let sender = m.get("sender_type").and_then(|x| x.as_str()).unwrap_or("");
                let mid = m.get("id").and_then(|x| x.as_str()).unwrap_or("");
                (role == "assistant"
                  || role == "character"
                  || role == "model"
                  || sender == "character"
                  || sender == "assistant")
                  && (sent_id.is_empty() || mid != sent_id)
              }) {
                if let Some(txt) = last_ai
                  .get("text")
                  .or_else(|| last_ai.get("content"))
                  .and_then(|x| x.as_str())
                  .filter(|s| !s.trim().is_empty())
                {
                  on_delta(txt);
                  return Ok(txt.to_string());
                }
              }
            }
          }
          break;
        }
      }
    }
    if tokio::time::Instant::now() >= deadline {
      return Err("等待 Pickle 回复超时（60s）".to_string());
    }
  }
}
