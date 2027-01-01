//! Pure-Rust native Muse auto-relogin engine (ported from `tools/muse_batch_login`).
//!
//! Flow:
//!   1. GET  https://muse.ai/ + GET https://muse.ai/api/consent/status
//!   2. POST https://muse.ai/api/auth/native/restart         -> csrf_token
//!   3. Snapshot existing mail UIDs, then POST /api/auth/native/send-otp
//!   4. Poll ulife mail API for 6-digit OTP
//!   5. POST https://muse.ai/api/auth/native/confirm-otp     -> auth_meta_session.frl_access_token
//!   6. POST https://auth.meta.com/hatch/session/bootstrap/  -> follow redirects & harvest cookies
//!   7. POST https://muse.ai/api/auth/check                  -> verify {"ok": true}
//!   8. Export JSON Cookie array for `SessionManager::import_account_cookies`

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::header::{HeaderMap, HeaderValue, COOKIE, LOCATION, SET_COOKIE, USER_AGENT};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;
use uuid::Uuid;

const MUSE_ORIGIN: &str = "https://muse.ai";
const AUTH_META_BOOTSTRAP: &str = "https://auth.meta.com/hatch/session/bootstrap/";
/// 7.19 官方原生认证 API 主机（`Muse.Auth.HatchAuth` 的 base URL）。
const HATCH_API_ORIGIN: &str = "https://hatch-api.meta.ai";
/// 7.19 官方原生请求头 `X-API-Version`。
const HATCH_API_VERSION: &str = "1.0.0";
/// 7.19 官方桌面端 UA 前缀（`Muse.Root`/`Muse.Auth` 中的 `HatchWindows/`）。
const HATCH_NATIVE_UA: &str = "HatchWindows/7.19.0.0";
const MAX_CONCURRENT_RELOGINS: usize = 1;

#[derive(Debug, Clone, Copy)]
struct BrowserProfile {
  ua: &'static str,
  sec_ch_ua: &'static str,
}

const BROWSER_PROFILES: &[BrowserProfile] = &[
  BrowserProfile {
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
    sec_ch_ua: "\"Not(A:Brand\";v=\"99\", \"Google Chrome\";v=\"133\", \"Chromium\";v=\"133\"",
  },
  BrowserProfile {
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
    sec_ch_ua: "\"Chromium\";v=\"134\", \"Not:A-Brand\";v=\"24\", \"Google Chrome\";v=\"134\"",
  },
  BrowserProfile {
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
    sec_ch_ua: "\"Google Chrome\";v=\"135\", \"Not-A.Brand\";v=\"8\", \"Chromium\";v=\"135\"",
  },
  BrowserProfile {
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
    sec_ch_ua: "\"Chromium\";v=\"136\", \"Google Chrome\";v=\"136\", \"Not.A/Brand\";v=\"99\"",
  },
];

fn select_browser_profile(account_uuid: &str) -> BrowserProfile {
  let hash = account_uuid
    .bytes()
    .fold(0usize, |acc, b| acc.wrapping_mul(31).wrapping_add(b as usize));
  BROWSER_PROFILES[hash % BROWSER_PROFILES.len()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MuseAutoReloginConfig {
  #[serde(default)]
  pub enabled: bool,
  #[serde(default = "default_mail_api_base_url")]
  pub mail_api_base_url: String,
  #[serde(default)]
  pub mail_api_email: String,
  #[serde(default)]
  pub mail_api_password: String,
  #[serde(default)]
  pub mail_api_token: String,
  #[serde(default)]
  pub ssh_host: String,
  #[serde(default = "default_otp_timeout_secs")]
  pub otp_timeout_secs: u64,
  #[serde(default = "default_cooldown_secs")]
  pub cooldown_secs: u64,
  /// Optional per-account 2FA TOTP secrets keyed by lowercase email or account UUID.
  /// Values may be raw Base32 secrets or full `otpauth://totp/...secret=...` URIs.
  #[serde(default)]
  pub totp_secrets: HashMap<String, String>,
}

fn default_mail_api_base_url() -> String {
  "https://blog.ulife.vip/api".to_string()
}

fn default_otp_timeout_secs() -> u64 {
  50
}

fn default_cooldown_secs() -> u64 {
  1800
}

impl Default for MuseAutoReloginConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      mail_api_base_url: default_mail_api_base_url(),
      mail_api_email: String::new(),
      mail_api_password: String::new(),
      mail_api_token: String::new(),
      ssh_host: String::new(),
      otp_timeout_secs: default_otp_timeout_secs(),
      cooldown_secs: default_cooldown_secs(),
      totp_secrets: HashMap::new(),
    }
  }
}

impl MuseAutoReloginConfig {
  pub fn sanitized(mut self) -> Self {
    self.mail_api_base_url = self.mail_api_base_url.trim().trim_end_matches('/').to_string();
    if self.mail_api_base_url.is_empty() {
      self.mail_api_base_url = default_mail_api_base_url();
    }
    self.mail_api_email = self.mail_api_email.trim().to_string();
    self.mail_api_token = self.mail_api_token.trim().to_string();
    self.ssh_host = self.ssh_host.trim().to_string();
    self.otp_timeout_secs = self.otp_timeout_secs.clamp(15, 120);
    self.cooldown_secs = self.cooldown_secs.clamp(60, 86_400);
    let mut clean_totp = HashMap::new();
    for (k, v) in self.totp_secrets {
      let ck = k.trim().to_ascii_lowercase();
      let cv = v.trim().to_string();
      if !ck.is_empty() && !cv.is_empty() {
        clean_totp.insert(ck, cv);
      }
    }
    self.totp_secrets = clean_totp;
    self
  }

  pub fn lookup_totp_secret(&self, account_uuid: &str, email: &str) -> Option<&str> {
    self
      .totp_secrets
      .get(&email.trim().to_ascii_lowercase())
      .or_else(|| self.totp_secrets.get(&account_uuid.trim().to_ascii_lowercase()))
      .map(String::as_str)
  }

  pub fn has_mail_credentials(&self) -> bool {
    !self.mail_api_token.is_empty()
      || (!self.mail_api_email.is_empty() && !self.mail_api_password.is_empty())
      || !self.ssh_host.is_empty()
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MuseReloginAttempt {
  pub account_uuid: String,
  pub alias: String,
  pub email: String,
  pub ok: bool,
  pub status: String,
  pub detail: String,
  pub finished_at_secs: u64,
  pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MuseAutoReloginStatus {
  pub enabled: bool,
  pub has_credentials: bool,
  pub in_flight_uuids: Vec<String>,
  pub recent: Vec<MuseReloginAttempt>,
}

struct ReloginRuntimeState {
  config: MuseAutoReloginConfig,
  in_flight: HashSet<String>,
  last_attempt_at: HashMap<String, Instant>,
  recent: Vec<MuseReloginAttempt>,
  cached_mail_token: String,
  cached_mail_channels: Option<(Instant, HashMap<String, String>)>,
  disk_path: Option<std::path::PathBuf>,
}

pub struct MuseAutoReloginManager {
  inner: Mutex<ReloginRuntimeState>,
  semaphore: Arc<tokio::sync::Semaphore>,
}

#[cfg(target_os = "windows")]
fn protect_secret_string(plain: &str, _dir: &std::path::Path) -> String {
  if plain.is_empty() || plain.starts_with("enc:") {
    return plain.to_string();
  }
  #[repr(C)]
  struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
  }
  #[link(name = "crypt32")]
  extern "system" {
    fn CryptProtectData(
      p_data_in: *const DataBlob,
      sz_data_descr: *const u16,
      p_optional_entropy: *const DataBlob,
      pv_reserved: *mut std::ffi::c_void,
      p_prompt_struct: *mut std::ffi::c_void,
      dw_flags: u32,
      p_data_out: *mut DataBlob,
    ) -> i32;
  }
  #[link(name = "kernel32")]
  extern "system" {
    fn LocalFree(hmem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
  }
  let mut in_bytes = plain.as_bytes().to_vec();
  let in_blob = DataBlob {
    cb_data: in_bytes.len() as u32,
    pb_data: in_bytes.as_mut_ptr(),
  };
  let mut out_blob = DataBlob {
    cb_data: 0,
    pb_data: std::ptr::null_mut(),
  };
  // CRYPTPROTECT_UI_FORBIDDEN = 0x1
  let ok = unsafe {
    CryptProtectData(
      &in_blob,
      std::ptr::null(),
      std::ptr::null(),
      std::ptr::null_mut(),
      std::ptr::null_mut(),
      0x1,
      &mut out_blob,
    )
  };
  if ok != 0 && !out_blob.pb_data.is_null() && out_blob.cb_data > 0 {
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) };
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, slice);
    unsafe {
      LocalFree(out_blob.pb_data as *mut std::ffi::c_void);
    }
    format!("enc:dpapi:{b64}")
  } else {
    plain.to_string()
  }
}

#[cfg(target_os = "windows")]
fn unprotect_secret_string(stored: &str, _dir: &std::path::Path) -> String {
  let Some(b64) = stored.strip_prefix("enc:dpapi:") else {
    return stored.to_string();
  };
  let Ok(mut in_bytes) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64) else {
    return String::new();
  };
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
  let in_blob = DataBlob {
    cb_data: in_bytes.len() as u32,
    pb_data: in_bytes.as_mut_ptr(),
  };
  let mut out_blob = DataBlob {
    cb_data: 0,
    pb_data: std::ptr::null_mut(),
  };
  let ok = unsafe {
    CryptUnprotectData(
      (&in_blob as *const DataBlob).cast(),
      std::ptr::null_mut(),
      std::ptr::null(),
      std::ptr::null_mut(),
      std::ptr::null_mut(),
      0x1,
      (&mut out_blob as *mut DataBlob).cast(),
    )
  };
  if ok != 0 && !out_blob.pb_data.is_null() {
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize) };
    let plain = String::from_utf8_lossy(slice).to_string();
    unsafe {
      LocalFree(out_blob.pb_data as *mut std::ffi::c_void);
    }
    plain
  } else {
    String::new()
  }
}

#[cfg(not(target_os = "windows"))]
fn relogin_aes_key(dir: &std::path::Path) -> [u8; 32] {
  use sha2::{Digest, Sha256};
  let key_file = dir.join(".muse-relogin.key");
  if let Ok(bytes) = std::fs::read(&key_file) {
    if bytes.len() == 32 {
      let mut k = [0u8; 32];
      k.copy_from_slice(&bytes);
      return k;
    }
  }
  let mut k = [0u8; 32];
  let seed = format!(
    "{}:{}:{}",
    uuid::Uuid::new_v4(),
    dir.display(),
    std::env::var("USER").unwrap_or_default()
  );
  k.copy_from_slice(&Sha256::digest(seed.as_bytes()));
  let _ = std::fs::write(&key_file, &k);
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600));
  }
  k
}

#[cfg(not(target_os = "windows"))]
fn protect_secret_string(plain: &str, dir: &std::path::Path) -> String {
  use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
  if plain.is_empty() || plain.starts_with("enc:") {
    return plain.to_string();
  }
  let key = relogin_aes_key(dir);
  let Ok(cipher) = Aes256Gcm::new_from_slice(&key) else {
    return plain.to_string();
  };
  let nonce_uuid = uuid::Uuid::new_v4();
  let nonce_bytes = &nonce_uuid.as_bytes()[..12];
  let Ok(ct) = cipher.encrypt(Nonce::from_slice(nonce_bytes), plain.as_bytes()) else {
    return plain.to_string();
  };
  let mut combined = Vec::with_capacity(12 + ct.len());
  combined.extend_from_slice(nonce_bytes);
  combined.extend_from_slice(&ct);
  let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, combined);
  format!("enc:aes1:{b64}")
}

#[cfg(not(target_os = "windows"))]
fn unprotect_secret_string(stored: &str, dir: &std::path::Path) -> String {
  use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
  let Some(b64) = stored.strip_prefix("enc:aes1:") else {
    return stored.to_string();
  };
  let Ok(raw) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64) else {
    return String::new();
  };
  if raw.len() <= 12 {
    return String::new();
  }
  let key = relogin_aes_key(dir);
  let Ok(cipher) = Aes256Gcm::new_from_slice(&key) else {
    return String::new();
  };
  cipher
    .decrypt(Nonce::from_slice(&raw[..12]), &raw[12..])
    .ok()
    .map(|b| String::from_utf8_lossy(&b).to_string())
    .unwrap_or_default()
}

fn encrypt_config_for_disk(cfg: &MuseAutoReloginConfig, dir: &std::path::Path) -> MuseAutoReloginConfig {
  let mut out = cfg.clone();
  out.mail_api_password = protect_secret_string(&out.mail_api_password, dir);
  out.mail_api_token = protect_secret_string(&out.mail_api_token, dir);
  for val in out.totp_secrets.values_mut() {
    *val = protect_secret_string(val, dir);
  }
  out
}

fn decrypt_config_from_disk(mut cfg: MuseAutoReloginConfig, dir: &std::path::Path) -> (MuseAutoReloginConfig, bool) {
  let mut had_plaintext = false;
  if !cfg.mail_api_password.is_empty() && !cfg.mail_api_password.starts_with("enc:") {
    had_plaintext = true;
  }
  cfg.mail_api_password = unprotect_secret_string(&cfg.mail_api_password, dir);

  if !cfg.mail_api_token.is_empty() && !cfg.mail_api_token.starts_with("enc:") {
    had_plaintext = true;
  }
  cfg.mail_api_token = unprotect_secret_string(&cfg.mail_api_token, dir);

  for val in cfg.totp_secrets.values_mut() {
    if !val.is_empty() && !val.starts_with("enc:") {
      had_plaintext = true;
    }
    *val = unprotect_secret_string(val, dir);
  }
  (cfg.sanitized(), had_plaintext)
}

fn atomic_write_relogin_config(path: &std::path::Path, cfg: &MuseAutoReloginConfig) {
  let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
  let encrypted = encrypt_config_for_disk(cfg, dir);
  let Ok(json_str) = serde_json::to_string_pretty(&encrypted) else {
    return;
  };
  let tmp = path.with_extension("json.tmp");
  if std::fs::write(&tmp, json_str).is_ok() {
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    if std::fs::rename(&tmp, path).is_err() {
      let _ = std::fs::copy(&tmp, path);
      let _ = std::fs::remove_file(&tmp);
    }
  }
}

impl MuseAutoReloginManager {
  pub fn global() -> &'static Arc<Self> {
    static INSTANCE: OnceLock<Arc<MuseAutoReloginManager>> = OnceLock::new();
    INSTANCE.get_or_init(|| {
      Arc::new(Self {
        inner: Mutex::new(ReloginRuntimeState {
          config: MuseAutoReloginConfig::default(),
          in_flight: HashSet::new(),
          last_attempt_at: HashMap::new(),
          recent: Vec::new(),
          cached_mail_token: String::new(),
          cached_mail_channels: None,
          disk_path: None,
        }),
        semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_RELOGINS)),
      })
    })
  }

  pub fn init_storage(&self, app_data_dir: &std::path::Path) {
    let path = app_data_dir.join("muse-auto-relogin.json");
    let loaded = std::fs::read_to_string(&path)
      .ok()
      .and_then(|s| serde_json::from_str::<MuseAutoReloginConfig>(&s).ok())
      .map(|raw| decrypt_config_from_disk(raw, app_data_dir));
    let mut migrate_cfg = None;
    {
      let mut locked = self.inner.lock().unwrap_or_else(|e| e.into_inner());
      locked.disk_path = Some(path.clone());
      if let Some((cfg, had_plaintext)) = loaded {
        locked.cached_mail_token = cfg.mail_api_token.clone();
        if had_plaintext {
          migrate_cfg = Some(cfg.clone());
        }
        locked.config = cfg;
      }
    }
    // Transparently migrate legacy plaintext file to encrypted at-rest storage outside lock
    if let Some(cfg) = migrate_cfg {
      atomic_write_relogin_config(&path, &cfg);
    }
  }

  pub fn semaphore(&self) -> Arc<tokio::sync::Semaphore> {
    Arc::clone(&self.semaphore)
  }

  pub fn set_config(&self, cfg: MuseAutoReloginConfig) -> MuseAutoReloginStatus {
    let (status, disk_snapshot) = {
      let mut locked = self.inner.lock().unwrap_or_else(|e| e.into_inner());
      locked.config = cfg.sanitized();
      locked.cached_mail_token = locked.config.mail_api_token.clone();
      locked.cached_mail_channels = None;
      let snap = locked
        .disk_path
        .clone()
        .map(|p| (p, locked.config.clone()));
      (Self::status_from_locked(&locked), snap)
    };
    if let Some((path, cfg_to_save)) = disk_snapshot {
      atomic_write_relogin_config(&path, &cfg_to_save);
    }
    status
  }

  fn get_cached_token(&self) -> String {
    self
      .inner
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .cached_mail_token
      .clone()
  }

  fn set_cached_token(&self, token: String) {
    self
      .inner
      .lock()
      .unwrap_or_else(|e| e.into_inner())
      .cached_mail_token = token;
  }

  fn get_cached_mail_channel(&self, email_low: &str) -> Option<String> {
    let locked = self.inner.lock().unwrap_or_else(|e| e.into_inner());
    let (ts, map) = locked.cached_mail_channels.as_ref()?;
    if ts.elapsed() > Duration::from_secs(600) {
      return None;
    }
    map.get(email_low).cloned()
  }

  fn set_cached_mail_channels(&self, map: HashMap<String, String>) {
    self.inner.lock().unwrap().cached_mail_channels = Some((Instant::now(), map));
  }

  pub fn get_config(&self) -> MuseAutoReloginConfig {
    self.inner.lock().unwrap().config.clone()
  }

  pub fn get_status(&self) -> MuseAutoReloginStatus {
    let locked = self.inner.lock().unwrap();
    Self::status_from_locked(&locked)
  }

  fn status_from_locked(locked: &ReloginRuntimeState) -> MuseAutoReloginStatus {
    MuseAutoReloginStatus {
      enabled: locked.config.enabled,
      has_credentials: locked.config.has_mail_credentials(),
      in_flight_uuids: locked.in_flight.iter().cloned().collect(),
      recent: locked.recent.clone(),
    }
  }

  /// Try to acquire an execution slot for `account_uuid`.
  /// When `manual == false`, also enforces `enabled` and per-account cooldown.
  pub fn try_begin(&self, account_uuid: &str, manual: bool) -> Result<MuseAutoReloginConfig, String> {
    let mut locked = self.inner.lock().unwrap();
    if !manual && !locked.config.enabled {
      return Err("自动重登未开启".to_string());
    }
    if !locked.config.has_mail_credentials() {
      return Err("未配置邮局取码凭据（请在设置 → 智能与保活中配置）".to_string());
    }
    if locked.in_flight.contains(account_uuid) {
      return Err("该账号正在自动重登中".to_string());
    }
    if !manual {
      let cooldown = Duration::from_secs(locked.config.cooldown_secs);
      if let Some(prev) = locked.last_attempt_at.get(account_uuid) {
        if prev.elapsed() < cooldown {
          return Err("该账号处于重登冷却期".to_string());
        }
      }
    }
    locked.in_flight.insert(account_uuid.to_string());
    locked
      .last_attempt_at
      .insert(account_uuid.to_string(), Instant::now());
    Ok(locked.config.clone())
  }

  pub fn finish(&self, attempt: MuseReloginAttempt) {
    let mut locked = self.inner.lock().unwrap();
    locked.in_flight.remove(&attempt.account_uuid);
    locked.recent.insert(0, attempt);
    if locked.recent.len() > 20 {
      locked.recent.truncate(20);
    }
  }

  pub fn release_in_flight(&self, account_uuid: &str) {
    let mut locked = self.inner.lock().unwrap();
    locked.in_flight.remove(account_uuid);
  }

  pub fn in_flight_guard(self: &Arc<Self>, account_uuid: String) -> ReloginInFlightGuard {
    ReloginInFlightGuard {
      mgr: Arc::clone(self),
      account_uuid,
    }
  }
}

pub struct ReloginInFlightGuard {
  mgr: Arc<MuseAutoReloginManager>,
  account_uuid: String,
}

impl Drop for ReloginInFlightGuard {
  fn drop(&mut self) {
    self.mgr.release_in_flight(&self.account_uuid);
  }
}

fn now_unix_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
  let y = year - if month <= 2 { 1 } else { 0 };
  let era = if y >= 0 { y } else { y - 399 } / 400;
  let yoe = (y - era * 400) as u32;
  let m = month;
  let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  era * 146097 + doe as i64 - 719468
}

fn parse_tz_offset_secs(raw_tz: &str) -> Option<i64> {
  let tz = raw_tz.trim();
  if tz.is_empty() || tz.eq_ignore_ascii_case("gmt") || tz.eq_ignore_ascii_case("utc") || tz.eq_ignore_ascii_case("z") {
    return Some(0);
  }
  let (sign, rest) = if let Some(r) = tz.strip_prefix('+') {
    (1i64, r.trim())
  } else if let Some(r) = tz.strip_prefix('-') {
    (-1i64, r.trim())
  } else {
    return None;
  };
  let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
  match digits.len() {
    2 => {
      let h: i64 = digits.parse().ok()?;
      Some(sign * h * 3600)
    }
    4 => {
      let h: i64 = digits[0..2].parse().ok()?;
      let m: i64 = digits[2..4].parse().ok()?;
      Some(sign * (h * 3600 + m * 60))
    }
    _ => None,
  }
}

/// Parse RFC 1123 / RFC 850 / RFC 2822 date string (e.g. `Wed, 21 Oct 2027 07:28:00 GMT` or `... +0800`) into Unix seconds.
pub fn parse_http_date_to_unix(raw: &str) -> Option<i64> {
  let cleaned = raw
    .split_once(',')
    .map(|(_, rest)| rest.trim())
    .unwrap_or_else(|| raw.trim());
  let ws_tokens: Vec<&str> = cleaned.split_whitespace().collect();
  let tz_offset_secs = ws_tokens
    .iter()
    .rev()
    .find_map(|tok| parse_tz_offset_secs(tok))
    .unwrap_or(0);
  let tokens: Vec<&str> = cleaned
    .split(|c: char| c.is_whitespace() || c == '-')
    .filter(|s| !s.is_empty())
    .collect();
  if tokens.len() < 4 {
    return None;
  }
  let day: u32 = tokens[0].parse().ok()?;
  let month: u32 = match tokens[1].to_ascii_lowercase().as_str() {
    "jan" => 1,
    "feb" => 2,
    "mar" => 3,
    "apr" => 4,
    "may" => 5,
    "jun" => 6,
    "jul" => 7,
    "aug" => 8,
    "sep" => 9,
    "oct" => 10,
    "nov" => 11,
    "dec" => 12,
    _ => return None,
  };
  let mut year: i64 = tokens[2].parse().ok()?;
  if year < 100 {
    year += 2000;
  }
  let time_parts: Vec<&str> = tokens[3].split(':').collect();
  if time_parts.len() != 3 {
    return None;
  }
  let hour: i64 = time_parts[0].parse().ok()?;
  let min: i64 = time_parts[1].parse().ok()?;
  let sec: i64 = time_parts[2].parse().ok()?;
  if !(1..=31).contains(&day) || !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=60).contains(&sec) {
    return None;
  }
  let days = days_from_civil(year, month, day);
  Some(days * 86_400 + hour * 3600 + min * 60 + sec - tz_offset_secs)
}

/// Parse mail API timestamps (Unix sec/ms, ISO-8601 with Z or ±HH:MM, or RFC 2822) into Unix seconds.
pub fn parse_mail_timestamp_value(v: &Value) -> Option<i64> {
  if let Some(n) = v.as_i64().or_else(|| v.as_u64().map(|u| u as i64)) {
    if n <= 0 {
      return None;
    }
    return Some(if n > 10_000_000_000 { n / 1000 } else { n });
  }
  let raw = v.as_str()?.trim();
  if raw.is_empty() {
    return None;
  }
  if raw.bytes().all(|b| b.is_ascii_digit()) {
    if let Ok(n) = raw.parse::<i64>() {
      return (n > 0).then_some(if n > 10_000_000_000 { n / 1000 } else { n });
    }
  }
  // ISO-8601: YYYY-MM-DD[T ]HH:MM:SS[.sss][Z|±HH:MM]
  if raw.len() >= 19
    && raw.as_bytes()[4] == b'-'
    && raw.as_bytes()[7] == b'-'
    && matches!(raw.as_bytes()[10], b'T' | b't' | b' ')
  {
    let year: i64 = raw[0..4].parse().ok()?;
    let month: u32 = raw[5..7].parse().ok()?;
    let day: u32 = raw[8..10].parse().ok()?;
    let hour: i64 = raw[11..13].parse().ok()?;
    let min: i64 = raw[14..16].parse().ok()?;
    let sec: i64 = raw[17..19].parse().ok()?;
    if (1..=12).contains(&month) && (1..=31).contains(&day) && (0..=23).contains(&hour) && (0..=59).contains(&min) && (0..=60).contains(&sec) {
      let mut base = days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec;
      // Check timezone suffix after seconds/fractional seconds (supports +08:00, +0800, -05:00, Z)
      let rest = &raw[19..];
      if let Some(tz_pos) = rest.find(['+', '-']) {
        if let Some(tz_secs) = parse_tz_offset_secs(&rest[tz_pos..]) {
          base -= tz_secs;
        }
      }
      return Some(base);
    }
  }
  parse_http_date_to_unix(raw)
}

fn extract_item_timestamp_unix(obj: &Value) -> Option<i64> {
  for key in [
    "receivedAt",
    "received_at",
    "sentAt",
    "sent_at",
    "createdAt",
    "created_at",
    "updatedAt",
    "updated_at",
    "mailTime",
    "receiveTime",
    "date",
    "timestamp",
    "time",
    "internalDate",
  ] {
    if let Some(ts) = obj.get(key).and_then(parse_mail_timestamp_value) {
      return Some(ts);
    }
  }
  None
}

fn is_transient_timeout_body(status: reqwest::StatusCode, text: &str) -> bool {
  if matches!(status.as_u16(), 408 | 429 | 500 | 502 | 503 | 504) {
    return true;
  }
  let low = text.to_ascii_lowercase();
  low.contains("timed out") || low.contains("gateway time-out")
}

#[derive(Debug, Clone)]
struct CookieEntry {
  name: String,
  value: String,
  domain: String,
  path: String,
  secure: bool,
  http_only: bool,
  expires: Option<i64>,
}

#[derive(Debug, Default)]
struct SimpleCookieJar {
  entries: HashMap<(String, String, String), CookieEntry>,
}

impl SimpleCookieJar {
  fn absorb_headers(&mut self, url: &Url, headers: &HeaderMap) {
    let default_host = url.host_str().unwrap_or("muse.ai").to_ascii_lowercase();
    for val in headers.get_all(SET_COOKIE) {
      let Ok(raw) = val.to_str() else {
        continue;
      };
      self.parse_set_cookie(&default_host, raw);
    }
  }

  fn parse_set_cookie(&mut self, default_host: &str, raw: &str) {
    let mut parts = raw.split(';');
    let Some(first) = parts.next() else {
      return;
    };
    let Some((k, v)) = first.split_once('=') else {
      return;
    };
    let name = k.trim().to_string();
    let value = v.trim().to_string();
    if name.is_empty() {
      return;
    }
    let mut domain = default_host.to_string();
    let mut path = "/".to_string();
    let mut secure = false;
    let mut http_only = false;
    let mut expires: Option<i64> = None;
    let mut delete = false;

    for attr in parts {
      let attr = attr.trim();
      if attr.is_empty() {
        continue;
      }
      if let Some((ak, av)) = attr.split_once('=') {
        let akl = ak.trim().to_ascii_lowercase();
        let av = av.trim();
        match akl.as_str() {
          "domain" => {
            let d = av.trim_start_matches('.').to_ascii_lowercase();
            if !d.is_empty() {
              domain = format!(".{d}");
            }
          }
          "path" => {
            if !av.is_empty() {
              path = av.to_string();
            }
          }
          "max-age" => {
            if let Ok(secs) = av.parse::<i64>() {
              if secs <= 0 {
                delete = true;
              } else {
                expires = Some(now_unix_secs() as i64 + secs);
              }
            }
          }
          "expires" => {
            if expires.is_none() {
              if let Some(ts) = parse_http_date_to_unix(av) {
                if ts <= now_unix_secs() as i64 {
                  delete = true;
                } else {
                  expires = Some(ts);
                }
              }
            }
          }
          _ => {}
        }
      } else {
        match attr.to_ascii_lowercase().as_str() {
          "secure" => secure = true,
          "httponly" => http_only = true,
          _ => {}
        }
      }
    }

    let key = (domain.clone(), path.clone(), name.clone());
    if delete || value.eq_ignore_ascii_case("deleted") {
      self.entries.remove(&key);
      return;
    }
    self.entries.insert(
      key,
      CookieEntry {
        name,
        value,
        domain,
        path,
        secure,
        http_only,
        expires,
      },
    );
  }

  fn domain_matches(cookie_domain: &str, req_host: &str) -> bool {
    let host = req_host.to_ascii_lowercase();
    if let Some(bare) = cookie_domain.strip_prefix('.') {
      host == bare || host.ends_with(cookie_domain)
    } else {
      host == cookie_domain.to_ascii_lowercase()
    }
  }

  fn cookie_header_for(&self, url: &Url) -> Option<String> {
    let host = url.host_str()?;
    let req_path = url.path();
    let is_https = url.scheme() == "https";
    let now = now_unix_secs() as i64;
    let mut pairs: Vec<String> = Vec::new();
    for entry in self.entries.values() {
      if let Some(exp) = entry.expires {
        if exp <= now {
          continue;
        }
      }
      if entry.secure && !is_https {
        continue;
      }
      if !Self::domain_matches(&entry.domain, host) {
        continue;
      }
      if !req_path.starts_with(&entry.path) && entry.path != "/" {
        continue;
      }
      pairs.push(format!("{}={}", entry.name, entry.value));
    }
    if pairs.is_empty() {
      None
    } else {
      Some(pairs.join("; "))
    }
  }

  fn to_import_json(&self) -> String {
    let arr: Vec<Value> = self
      .entries
      .values()
      .map(|c| {
        let mut obj = json!({
          "name": c.name,
          "value": c.value,
          "domain": c.domain,
          "path": c.path,
          "secure": c.secure,
          "httpOnly": c.http_only,
        });
        if let Some(exp) = c.expires {
          obj["expires"] = json!(exp);
        }
        obj
      })
      .collect();
    serde_json::to_string(&arr).unwrap_or_else(|_| "[]".to_string())
  }
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
  let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
  let bit_len = (data.len() as u64) * 8;
  let mut msg = data.to_vec();
  msg.push(0x80);
  while (msg.len() % 64) != 56 {
    msg.push(0);
  }
  msg.extend_from_slice(&bit_len.to_be_bytes());
  for chunk in msg.chunks_exact(64) {
    let mut w = [0u32; 80];
    for i in 0..16 {
      w[i] = u32::from_be_bytes([
        chunk[i * 4],
        chunk[i * 4 + 1],
        chunk[i * 4 + 2],
        chunk[i * 4 + 3],
      ]);
    }
    for i in 16..80 {
      w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
    for i in 0..80 {
      let (f, k) = match i {
        0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
        20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
        40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
        _ => (b ^ c ^ d, 0xCA62C1D6u32),
      };
      let temp = a
        .rotate_left(5)
        .wrapping_add(f)
        .wrapping_add(e)
        .wrapping_add(k)
        .wrapping_add(w[i]);
      e = d;
      d = c;
      c = b.rotate_left(30);
      b = a;
      a = temp;
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
  }
  let mut out = [0u8; 20];
  for (i, word) in h.iter().enumerate() {
    out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
  }
  out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
  let mut k_block = [0u8; 64];
  if key.len() > 64 {
    let digest = sha1_digest(key);
    k_block[..20].copy_from_slice(&digest);
  } else {
    k_block[..key.len()].copy_from_slice(key);
  }
  let mut ipad = [0x36u8; 64];
  let mut opad = [0x5Cu8; 64];
  for i in 0..64 {
    ipad[i] ^= k_block[i];
    opad[i] ^= k_block[i];
  }
  let mut inner = Vec::with_capacity(64 + msg.len());
  inner.extend_from_slice(&ipad);
  inner.extend_from_slice(msg);
  let inner_hash = sha1_digest(&inner);
  let mut outer = Vec::with_capacity(84);
  outer.extend_from_slice(&opad);
  outer.extend_from_slice(&inner_hash);
  sha1_digest(&outer)
}

fn decode_base32_secret(raw: &str) -> Result<Vec<u8>, String> {
  let mut secret_str = raw.trim().to_string();
  if secret_str.to_ascii_lowercase().starts_with("otpauth://") {
    if let Ok(parsed) = Url::parse(&secret_str) {
      if let Some((_, val)) = parsed.query_pairs().find(|(k, _)| k.eq_ignore_ascii_case("secret")) {
        secret_str = val.into_owned();
      }
    }
  }
  let cleaned: String = secret_str
    .chars()
    .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
    .map(|c| c.to_ascii_uppercase())
    .collect();
  if cleaned.is_empty() {
    return Err("2FA TOTP 密钥为空".to_string());
  }
  let mut out = Vec::with_capacity((cleaned.len() * 5) / 8);
  let mut buffer: u32 = 0;
  let mut bits: u32 = 0;
  for ch in cleaned.bytes() {
    let val = match ch {
      b'A'..=b'Z' => (ch - b'A') as u32,
      b'2'..=b'7' => (ch - b'2' + 26) as u32,
      _ => return Err(format!("2FA TOTP 密钥包含非法 Base32 字符: {}", ch as char)),
    };
    buffer = (buffer << 5) | val;
    bits += 5;
    if bits >= 8 {
      bits -= 8;
      out.push(((buffer >> bits) & 0xFF) as u8);
    }
  }
  if out.is_empty() {
    return Err("2FA TOTP 密钥解码结果为空".to_string());
  }
  Ok(out)
}

/// Generate a 6-digit RFC 6238 TOTP code (SHA-1, 30s period).
pub fn generate_totp_code(raw_secret: &str, unix_secs: u64) -> Result<String, String> {
  let key = decode_base32_secret(raw_secret)?;
  let counter = unix_secs / 30;
  let hash = hmac_sha1(&key, &counter.to_be_bytes());
  let offset = (hash[19] & 0x0F) as usize;
  let binary = ((hash[offset] as u32 & 0x7F) << 24)
    | ((hash[offset + 1] as u32) << 16)
    | ((hash[offset + 2] as u32) << 8)
    | (hash[offset + 3] as u32);
  Ok(format!("{:06}", binary % 1_000_000))
}

/// Extract a 6-digit OTP code from mail text/subject (mirrors `ulife_mail.py`).
pub fn extract_otp(text: &str) -> Option<String> {
  if text.is_empty() {
    return None;
  }
  let low = text.to_ascii_lowercase();
  let keywords = ["verification", "security code", "code", "otp", "验证码", "安全码"];
  for kw in keywords {
    let mut start = 0;
    while let Some(pos) = low[start..].find(kw) {
      let abs_start = start + pos + kw.len();
      let window: String = text[abs_start..].chars().take(48).collect();
      if let Some(code) = find_six_digit_token(&window) {
        return Some(code);
      }
      start = abs_start;
    }
  }
  find_six_digit_token(text)
}

fn find_six_digit_token(s: &str) -> Option<String> {
  let bytes = s.as_bytes();
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i].is_ascii_digit() {
      let start = i;
      while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
      }
      if i - start == 6 {
        let code = &s[start..i];
        if !code.starts_with("202") && code != "000000" {
          return Some(code.to_string());
        }
      }
    } else {
      i += 1;
    }
  }
  None
}

fn strip_html_tags(input: &str) -> String {
  let mut out = String::with_capacity(input.len());
  let mut in_tag = false;
  for ch in input.chars() {
    match ch {
      '<' => {
        in_tag = true;
        out.push(' ');
      }
      '>' => in_tag = false,
      _ if !in_tag => out.push(ch),
      _ => {}
    }
  }
  out
}

fn region_from_hint(hint: &str) -> &'static str {
  let up = hint.to_ascii_uppercase();
  if hint.contains("日本") || up.contains("JP") {
    "JP"
  } else if hint.contains("新加坡") || up.contains("SG") {
    "SG"
  } else if hint.contains("台湾") || up.contains("TW") {
    "TW"
  } else {
    "US"
  }
}

#[derive(Debug, Clone)]
enum MailboxChannel {
  /// `/admin/mail` (QQ, 163, Foxmail, yeah.net, etc.)
  AdminMailAccount { mailbox_id: String },
  /// `/admin/mailboxes` (ulife.vip hosted mailboxes)
  UlifeMailbox { email: String },
}

impl MailboxChannel {
  fn list_path(&self) -> String {
    match self {
      Self::AdminMailAccount { mailbox_id } => {
        format!("/mail/accounts/{mailbox_id}/messages?page=1&pageSize=15")
      }
      Self::UlifeMailbox { email } => {
        format!("/mailboxes/{email}/messages?page=1&pageSize=15")
      }
    }
  }

  fn detail_path(&self, uid: &str) -> String {
    match self {
      Self::AdminMailAccount { mailbox_id } => {
        format!("/mail/accounts/{mailbox_id}/messages/{uid}")
      }
      Self::UlifeMailbox { email } => {
        format!("/mailboxes/{email}/messages/{uid}")
      }
    }
  }
}

struct UlifeMailClient {
  http: reqwest::Client,
  cfg: MuseAutoReloginConfig,
}

impl UlifeMailClient {
  fn new(cfg: MuseAutoReloginConfig) -> Result<Self, String> {
    let http = reqwest::Client::builder()
      .no_proxy()
      .timeout(Duration::from_secs(15))
      .build()
      .map_err(|e| format!("初始化邮局 HTTP 客户端失败: {e}"))?;
    Ok(Self { http, cfg })
  }

  async fn fetch_token_via_ssh(&self) -> Result<String, String> {
    let host = self.cfg.ssh_host.clone();
    if host.is_empty() {
      return Err("未配置 SSH 主机".to_string());
    }
    tokio::task::spawn_blocking(move || {
      let remote_py = concat!(
        "import json, urllib.request\n",
        "env = {}\n",
        "for line in open('/home/ubuntu/projects/x-blog/.env', encoding='utf-8'):\n",
        "    s = line.strip()\n",
        "    if s and not s.startswith('#') and '=' in s:\n",
        "        k, v = s.split('=', 1)\n",
        "        env[k.strip()] = v.strip().strip('\"').strip(\"'\")\n",
        "body = json.dumps({'email': env['SEED_ADMIN_EMAIL'], 'password': env['SEED_ADMIN_PASSWORD']}).encode()\n",
        "req = urllib.request.Request('http://127.0.0.1:13100/api/auth/login', data=body, headers={'Content-Type':'application/json'})\n",
        "resp = json.loads(urllib.request.urlopen(req, timeout=10).read().decode())\n",
        "print(resp.get('accessToken') or resp.get('token') or '')\n"
      );
      let mut cmd = std::process::Command::new("ssh");
      cmd.args([
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=8",
        &host,
        "python3",
        "-",
      ]);
      #[cfg(target_os = "windows")]
      {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(0x08000000);
      }
      cmd.stdin(std::process::Stdio::piped());
      cmd.stdout(std::process::Stdio::piped());
      cmd.stderr(std::process::Stdio::piped());
      let mut child = cmd.spawn().map_err(|e| format!("启动 ssh 失败: {e}"))?;
      if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write as _;
        let _ = stdin.write_all(remote_py.as_bytes());
      }
      let out = child
        .wait_with_output()
        .map_err(|e| format!("等待 ssh 输出失败: {e}"))?;
      if !out.status.success() {
        return Err(format!(
          "SSH 获取邮局 token 失败: {}",
          String::from_utf8_lossy(&out.stderr).trim()
        ));
      }
      let stdout = String::from_utf8_lossy(&out.stdout);
      let tok = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string();
      if tok.is_empty() {
        return Err("SSH 获取邮局 token 返回为空".to_string());
      }
      Ok(tok)
    })
    .await
    .map_err(|e| format!("SSH 任务异常: {e}"))?
  }

  async fn ensure_token(&self, force_refresh: bool) -> Result<String, String> {
    let mgr = MuseAutoReloginManager::global();
    if !force_refresh {
      let existing = mgr.get_cached_token();
      if !existing.is_empty() {
        return Ok(existing);
      }
      if !self.cfg.mail_api_token.is_empty() {
        mgr.set_cached_token(self.cfg.mail_api_token.clone());
        return Ok(self.cfg.mail_api_token.clone());
      }
    }
    let next = if !self.cfg.mail_api_email.is_empty() && !self.cfg.mail_api_password.is_empty() {
      let resp = self
        .http
        .post(format!("{}/auth/login", self.cfg.mail_api_base_url))
        .json(&json!({
          "email": self.cfg.mail_api_email,
          "password": self.cfg.mail_api_password,
        }))
        .send()
        .await
        .map_err(|e| format!("邮局 API 登录请求失败: {e}"))?;
      if !resp.status().is_success() {
        return Err(format!("邮局 API 登录返回 HTTP {}", resp.status()));
      }
      let val: Value = resp
        .json()
        .await
        .map_err(|e| format!("解析邮局登录响应失败: {e}"))?;
      val
        .get("accessToken")
        .or_else(|| val.get("token"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string()
    } else if !self.cfg.ssh_host.is_empty() {
      self.fetch_token_via_ssh().await?
    } else if !self.cfg.mail_api_token.is_empty() {
      self.cfg.mail_api_token.clone()
    } else {
      return Err("未配置邮局 API 凭据或 SSH 主机".to_string());
    };
    if next.is_empty() {
      return Err("邮局 API 未返回 accessToken".to_string());
    }
    mgr.set_cached_token(next.clone());
    Ok(next)
  }

  async fn get_json(&self, path: &str) -> Result<Value, String> {
    let tok = self.ensure_token(false).await?;
    let url = format!("{}{path}", self.cfg.mail_api_base_url);
    let mut resp = self
      .http
      .get(&url)
      .header("Authorization", format!("Bearer {tok}"))
      .send()
      .await
      .map_err(|e| format!("请求邮局接口失败: {e}"))?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
      let tok2 = self.ensure_token(true).await?;
      resp = self
        .http
        .get(&url)
        .header("Authorization", format!("Bearer {tok2}"))
        .send()
        .await
        .map_err(|e| format!("重试邮局接口失败: {e}"))?;
    }
    if !resp.status().is_success() {
      return Err(format!("邮局接口返回 HTTP {}", resp.status()));
    }
    resp
      .json::<Value>()
      .await
      .map_err(|e| format!("解析邮局接口 JSON 失败: {e}"))
  }

  async fn resolve_channel(&self, email: &str) -> MailboxChannel {
    let target_low = email.trim().to_ascii_lowercase();
    let mgr = MuseAutoReloginManager::global();
    if let Some(id) = mgr.get_cached_mail_channel(&target_low) {
      return MailboxChannel::AdminMailAccount { mailbox_id: id };
    }
    if let Ok(data) = self.get_json("/mail/groups").await {
      let groups = data
        .as_array()
        .or_else(|| data.get("groups").and_then(|v| v.as_array()))
        .or_else(|| data.get("items").and_then(|v| v.as_array()))
        .or_else(|| data.get("data").and_then(|v| v.as_array()));
      if let Some(groups_arr) = groups {
        let mut map = HashMap::new();
        for g in groups_arr {
          if let Some(mbs) = g.get("mailboxes").and_then(|v| v.as_array()) {
            for mb in mbs {
              let mb_email = mb
                .get("email")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
              if !mb_email.is_empty() {
                if let Some(id) = mb.get("id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                  map.insert(mb_email, id.to_string());
                }
              }
            }
          }
        }
        let matched = map.get(&target_low).cloned();
        mgr.set_cached_mail_channels(map);
        if let Some(id) = matched {
          return MailboxChannel::AdminMailAccount { mailbox_id: id };
        }
      }
    }
    MailboxChannel::UlifeMailbox {
      email: email.trim().to_string(),
    }
  }

  async fn fetch_remote_totp_code(&self, email: &str) -> Option<String> {
    let target_low = email.trim().to_ascii_lowercase();
    let data = self.get_json("/muse-accounts").await.ok()?;
    let arr = data
      .as_array()
      .or_else(|| data.get("accounts").and_then(|v| v.as_array()))
      .or_else(|| data.get("items").and_then(|v| v.as_array()))
      .or_else(|| data.get("data").and_then(|v| v.as_array()))?;
    for acc in arr {
      let acc_email = acc
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
      if acc_email == target_low {
        if let Some(code) = acc
          .get("totpCode")
          .or_else(|| acc.get("totp_code"))
          .and_then(|v| v.as_str())
          .map(str::trim)
          .filter(|s| s.len() == 6 && s.chars().all(|c| c.is_ascii_digit()))
        {
          return Some(code.to_string());
        }
      }
    }
    None
  }

  /// Fallback via Oracle x-blog `GET /muse-accounts/:id/email-code` (handles QQ/Foxmail/163/yeah & 4 self-hosted domains).
  async fn fetch_remote_muse_email_code(&self, email: &str, min_received_unix: i64) -> Option<(String, String)> {
    let target_low = email.trim().to_ascii_lowercase();
    let data = self.get_json("/muse-accounts").await.ok()?;
    let arr = data
      .as_array()
      .or_else(|| data.get("accounts").and_then(|v| v.as_array()))
      .or_else(|| data.get("items").and_then(|v| v.as_array()))
      .or_else(|| data.get("data").and_then(|v| v.as_array()))?;
    let muse_id = arr.iter().find_map(|acc| {
      let acc_email = acc
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
      if acc_email == target_low {
        acc
          .get("id")
          .and_then(|v| {
            v.as_str()
              .map(str::to_string)
              .or_else(|| v.as_i64().map(|n| n.to_string()))
          })
          .filter(|s| !s.is_empty())
      } else {
        None
      }
    })?;
    let resp = self
      .get_json(&format!("/muse-accounts/{muse_id}/email-code"))
      .await
      .ok()?;
    if min_received_unix > 0 {
      if let Some(ts) = extract_item_timestamp_unix(&resp)
        .or_else(|| resp.get("data").and_then(extract_item_timestamp_unix))
      {
        if ts < min_received_unix {
          return None;
        }
      }
    }
    let code = resp
      .get("code")
      .or_else(|| resp.get("otp"))
      .or_else(|| resp.get("data").and_then(|d| d.get("code")))
      .and_then(|v| v.as_str())
      .map(str::trim)
      .filter(|s| s.len() == 6 && s.chars().all(|c| c.is_ascii_digit()))?
      .to_string();
    let received_at = resp
      .get("receivedAt")
      .or_else(|| resp.get("received_at"))
      .or_else(|| resp.get("date"))
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    Some((code, format!("muse_email_code:{muse_id}:{received_at}")))
  }

  async fn snapshot_uids(&self, email: &str, channel: &MailboxChannel) -> HashSet<String> {
    let mut out = HashSet::new();
    let path = channel.list_path();
    for attempt in 0..2 {
      if let Ok(data) = self.get_json(&path).await {
        let items = data
          .get("messages")
          .or_else(|| data.get("items"))
          .or_else(|| data.get("data"))
          .and_then(|v| v.as_array())
          .or_else(|| data.as_array());
        if let Some(arr) = items {
          for it in arr {
            if let Some(uid) = it
              .get("uid")
              .or_else(|| it.get("id"))
              .and_then(|v| {
                v.as_str()
                  .map(str::to_string)
                  .or_else(|| v.as_i64().map(|n| n.to_string()))
              })
            {
              if !uid.is_empty() {
                out.insert(uid);
              }
            }
          }
          break;
        }
      }
      if attempt == 0 {
        tokio::time::sleep(Duration::from_millis(500)).await;
      }
    }
    // Also snapshot current remote email-code marker so pre-existing codes without timestamps are skipped
    if let Some((_, marker)) = self.fetch_remote_muse_email_code(email, 0).await {
      out.insert(marker);
    }
    out
  }

  /// Wait for a new 6-digit OTP email not in `checked` and received at/after `min_received_unix`,
  /// returning `(otp_code, matched_uid)`.
  async fn wait_for_otp(
    &self,
    email: &str,
    channel: &MailboxChannel,
    checked: &mut HashSet<String>,
    min_received_unix: i64,
    deadline: Instant,
  ) -> Option<(String, String)> {
    let list_path = channel.list_path();
    let mut poll_round = 0u32;

    while Instant::now() < deadline {
      poll_round += 1;
      if let Ok(data) = self.get_json(&list_path).await {
        let items = data
          .get("messages")
          .or_else(|| data.get("items"))
          .or_else(|| data.get("data"))
          .and_then(|v| v.as_array())
          .or_else(|| data.as_array());
        if let Some(arr) = items {
          let mut candidates: Vec<(&Value, String, Option<i64>)> = Vec::new();
          for it in arr {
            let Some(uid) = it
              .get("uid")
              .or_else(|| it.get("id"))
              .and_then(|v| {
                v.as_str()
                  .map(str::to_string)
                  .or_else(|| v.as_i64().map(|n| n.to_string()))
              })
            else {
              continue;
            };
            if uid.is_empty() || checked.contains(&uid) {
              continue;
            }
            let item_ts = extract_item_timestamp_unix(it);
            if min_received_unix > 0 {
              if let Some(ts) = item_ts {
                if ts < min_received_unix {
                  checked.insert(uid);
                  continue;
                }
              }
            }
            candidates.push((it, uid, item_ts));
          }
          // Prefer newest email first so stale items never shadow fresh OTPs
          candidates.sort_by(|a, b| b.2.unwrap_or(0).cmp(&a.2.unwrap_or(0)));
          for (it, uid, _item_ts) in candidates {
            let subj = it.get("subject").and_then(|v| v.as_str()).unwrap_or("");
            let frm = it.get("from").and_then(|v| v.as_str()).unwrap_or("");
            let combined_meta = format!("{subj} {frm}").to_ascii_lowercase();
            let looks_like_muse = subj.is_empty()
              || ["muse", "meta", "hatch", "facebook", "noreply", "auth"]
                .iter()
                .any(|k| combined_meta.contains(k));
            if !looks_like_muse {
              checked.insert(uid);
              continue;
            }
            if let Some(code) = extract_otp(subj) {
              checked.insert(uid.clone());
              return Some((code, uid));
            }
            let detail_path = channel.detail_path(&uid);
            if let Ok(detail) = self.get_json(&detail_path).await {
              if min_received_unix > 0 {
                if let Some(detail_ts) = extract_item_timestamp_unix(&detail) {
                  if detail_ts < min_received_unix {
                    checked.insert(uid);
                    continue;
                  }
                }
              }
              let mut joined = String::new();
              for k in ["subject", "text", "textBody", "html", "htmlBody", "body"] {
                if let Some(s) = detail.get(k).and_then(|v| v.as_str()) {
                  joined.push_str(s);
                  joined.push('\n');
                }
              }
              let plain = strip_html_tags(&joined);
              if let Some(code) = extract_otp(&plain) {
                checked.insert(uid.clone());
                return Some((code, uid));
              }
            }
            checked.insert(uid);
          }
        }
      }
      if poll_round % 4 == 0 {
        if let Some((code, marker)) = self.fetch_remote_muse_email_code(email, min_received_unix).await {
          if !checked.contains(&marker) {
            checked.insert(marker.clone());
            return Some((code, marker));
          }
        }
      }
      tokio::time::sleep(Duration::from_millis(1500)).await;
    }
    None
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MuseMailTestResult {
  pub ok: bool,
  pub message: String,
  pub admin_mailboxes: usize,
  pub remote_totp_accounts: usize,
  pub elapsed_ms: u64,
}

pub async fn test_mail_connection(cfg: &MuseAutoReloginConfig) -> MuseMailTestResult {
  let started = Instant::now();
  let clean = cfg.clone().sanitized();
  if !clean.has_mail_credentials() {
    return MuseMailTestResult {
      ok: false,
      message: "未配置邮局凭据（请填写管理员邮箱+密码、Bearer Token 或 SSH 主机）".to_string(),
      admin_mailboxes: 0,
      remote_totp_accounts: 0,
      elapsed_ms: started.elapsed().as_millis() as u64,
    };
  }
  let mail = match UlifeMailClient::new(clean) {
    Ok(m) => m,
    Err(e) => {
      return MuseMailTestResult {
        ok: false,
        message: e,
        admin_mailboxes: 0,
        remote_totp_accounts: 0,
        elapsed_ms: started.elapsed().as_millis() as u64,
      };
    }
  };
  if let Err(e) = mail.ensure_token(true).await {
    return MuseMailTestResult {
      ok: false,
      message: e,
      admin_mailboxes: 0,
      remote_totp_accounts: 0,
      elapsed_ms: started.elapsed().as_millis() as u64,
    };
  }

  let mut admin_mailboxes = 0usize;
  if let Ok(data) = mail.get_json("/mail/groups").await {
    let groups = data
      .as_array()
      .or_else(|| data.get("groups").and_then(|v| v.as_array()))
      .or_else(|| data.get("items").and_then(|v| v.as_array()))
      .or_else(|| data.get("data").and_then(|v| v.as_array()));
    if let Some(arr) = groups {
      for g in arr {
        if let Some(mbs) = g.get("mailboxes").and_then(|v| v.as_array()) {
          admin_mailboxes += mbs.len();
        }
      }
    }
  }

  let mut remote_totp_accounts = 0usize;
  if let Ok(data) = mail.get_json("/muse-accounts").await {
    let arr = data
      .as_array()
      .or_else(|| data.get("accounts").and_then(|v| v.as_array()))
      .or_else(|| data.get("items").and_then(|v| v.as_array()))
      .or_else(|| data.get("data").and_then(|v| v.as_array()));
    if let Some(list) = arr {
      remote_totp_accounts = list
        .iter()
        .filter(|acc| {
          acc
            .get("totpCode")
            .or_else(|| acc.get("totp_code"))
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.trim().len() == 6)
        })
        .count();
    }
  }

  MuseMailTestResult {
    ok: true,
    message: format!(
      "邮局连接成功（识别到 {admin_mailboxes} 个第三方托管邮箱，{remote_totp_accounts} 个云端 2FA 账号）"
    ),
    admin_mailboxes,
    remote_totp_accounts,
    elapsed_ms: started.elapsed().as_millis() as u64,
  }
}

pub(crate) fn resolve_email_from_admin_muse_payload(
  data: &serde_json::Value,
  alias: &str,
) -> Option<String> {
  let target = alias.trim().to_ascii_lowercase();
  if target.is_empty() {
    return None;
  }
  let arr = data
    .as_array()
    .or_else(|| data.get("accounts").and_then(|v| v.as_array()))
    .or_else(|| data.get("items").and_then(|v| v.as_array()))
    .or_else(|| data.get("data").and_then(|v| v.as_array()))?;

  let match_fields = |fields: &[&str]| -> Option<String> {
    let mut matched_email: Option<String> = None;
    for acc in arr {
      let Some(email) = acc
        .get("email")
        .and_then(|v| v.as_str())
        .and_then(crate::storage::normalize_account_email)
        .map(|s| s.to_ascii_lowercase())
      else {
        continue;
      };
      let name_match = fields.iter().any(|field| {
        acc
          .get(*field)
          .and_then(|v| v.as_str())
          .map(|s| s.trim().to_ascii_lowercase())
          .is_some_and(|s| !s.is_empty() && s == target)
      });
      if name_match {
        if let Some(prev) = matched_email.as_deref() {
          if prev != email {
            // 同名存在多个不同邮箱时放弃自动覆盖，避免误串号
            return None;
          }
        } else {
          matched_email = Some(email);
        }
      }
    }
    matched_email
  };

  match_fields(&[
    "name",
    "alias",
    "accountName",
    "account_name",
    "displayName",
    "display_name",
    "title",
    "label",
  ])
  .or_else(|| match_fields(&["remark"]))
}

/// 从邮局后台 `/admin/muse` (`/muse-accounts`) 按账号别名反查真实绑定邮箱。
pub async fn resolve_email_from_admin_muse_by_alias(
  cfg: &MuseAutoReloginConfig,
  alias: &str,
) -> Option<String> {
  let clean = cfg.clone().sanitized();
  if !clean.has_mail_credentials() || alias.trim().is_empty() {
    return None;
  }
  let mail = UlifeMailClient::new(clean).ok()?;
  let data = mail.get_json("/muse-accounts").await.ok()?;
  resolve_email_from_admin_muse_payload(&data, alias)
}

fn redact_proxy_url(raw: &str) -> String {
  if let Ok(mut u) = reqwest::Url::parse(raw) {
    if !u.username().is_empty() {
      let _ = u.set_username("***");
    }
    if u.password().is_some() {
      let _ = u.set_password(Some("***"));
    }
    return u.to_string();
  }
  if let Some((_, host)) = raw.rsplit_once('@') {
    return format!("***@{host}");
  }
  raw.to_string()
}

fn build_relogin_http_client(proxy_url: Option<&str>) -> Result<reqwest::Client, String> {
  let mut builder = reqwest::Client::builder()
    .redirect(reqwest::redirect::Policy::none())
    .timeout(Duration::from_secs(25));
  if let Some(raw_proxy) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
    let proxy = reqwest::Proxy::all(raw_proxy)
      .map_err(|e| format!("解析代理地址失败 ({}): {e}", redact_proxy_url(raw_proxy)))?;
    builder = builder.proxy(proxy);
  }
  builder
    .build()
    .map_err(|e| format!("初始化重登 HTTP 客户端失败: {e}"))
}

fn base_muse_headers(profile: BrowserProfile) -> HeaderMap {
  let mut h = HeaderMap::new();
  h.insert(USER_AGENT, HeaderValue::from_static(profile.ua));
  h.insert("Accept", HeaderValue::from_static("application/json, text/plain, */*"));
  h.insert("Accept-Language", HeaderValue::from_static("en-US,en;q=0.9"));
  h.insert("Origin", HeaderValue::from_static(MUSE_ORIGIN));
  h.insert("Referer", HeaderValue::from_static("https://muse.ai/"));
  h.insert("sec-ch-ua", HeaderValue::from_static(profile.sec_ch_ua));
  h.insert("sec-ch-ua-mobile", HeaderValue::from_static("?0"));
  h.insert("sec-ch-ua-platform", HeaderValue::from_static("\"Windows\""));
  h.insert("Sec-Fetch-Site", HeaderValue::from_static("same-origin"));
  h.insert("Sec-Fetch-Mode", HeaderValue::from_static("cors"));
  h.insert("Sec-Fetch-Dest", HeaderValue::from_static("empty"));
  h
}

fn nav_headers(profile: BrowserProfile, sec_fetch_site: &'static str) -> HeaderMap {
  let mut h = HeaderMap::new();
  h.insert(USER_AGENT, HeaderValue::from_static(profile.ua));
  h.insert(
    "Accept",
    HeaderValue::from_static("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
  );
  h.insert("Accept-Language", HeaderValue::from_static("en-US,en;q=0.9"));
  h.insert("sec-ch-ua", HeaderValue::from_static(profile.sec_ch_ua));
  h.insert("sec-ch-ua-mobile", HeaderValue::from_static("?0"));
  h.insert("sec-ch-ua-platform", HeaderValue::from_static("\"Windows\""));
  h.insert("Sec-Fetch-Site", HeaderValue::from_static(sec_fetch_site));
  h.insert("Sec-Fetch-Mode", HeaderValue::from_static("navigate"));
  h.insert("Sec-Fetch-Dest", HeaderValue::from_static("document"));
  h
}

async fn send_with_jar(
  client: &reqwest::Client,
  jar: &mut SimpleCookieJar,
  method: reqwest::Method,
  url_str: &str,
  headers: HeaderMap,
  body: Option<Vec<u8>>,
) -> Result<(reqwest::StatusCode, HeaderMap, String, Url), String> {
  let url = Url::parse(url_str).map_err(|e| format!("无效 URL {url_str}: {e}"))?;
  let mut last_err = String::new();
  for attempt in 0..4u32 {
    if attempt > 0 {
      tokio::time::sleep(Duration::from_millis(1200 * (attempt as u64))).await;
    }
    let mut attempt_headers = headers.clone();
    if let Some(cookie_val) = jar.cookie_header_for(&url) {
      if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
        attempt_headers.insert(COOKIE, hv);
      }
    }
    let mut req = client.request(method.clone(), url.clone()).headers(attempt_headers);
    if let Some(ref b) = body {
      req = req.body(b.clone());
    }
    match req.send().await {
      Ok(resp) => {
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        jar.absorb_headers(&url, &resp_headers);
        let text = resp.text().await.unwrap_or_default();
        if attempt < 3 && is_transient_timeout_body(status, &text) {
          last_err = format!("HTTP {} {}", status.as_u16(), snippet(&text, 120));
          continue;
        }
        return Ok((status, resp_headers, text, url));
      }
      Err(e) => {
        last_err = format!("请求 {url_str} 失败: {e}");
        if attempt < 3 {
          continue;
        }
      }
    }
  }
  Err(last_err)
}

/// 7.19 原生认证请求头：`Authorization: Bearer <access_token>` + `X-API-Version: 1.0.0`。
fn hatch_api_headers(bearer: Option<&str>) -> HeaderMap {
  let mut h = HeaderMap::new();
  h.insert(USER_AGENT, HeaderValue::from_static(HATCH_NATIVE_UA));
  h.insert("Accept", HeaderValue::from_static("application/json"));
  h.insert("Content-Type", HeaderValue::from_static("application/json"));
  h.insert("X-API-Version", HeaderValue::from_static(HATCH_API_VERSION));
  if let Some(tok) = bearer.map(str::trim).filter(|s| !s.is_empty()) {
    if let Ok(hv) = HeaderValue::from_str(&format!("Bearer {tok}")) {
      h.insert("Authorization", hv);
    }
  }
  h
}

fn snippet(text: &str, max: usize) -> String {
  text.chars().take(max).collect()
}

/// 在任意嵌套的 JSON 中查找 `frl_access_token`（7.19 的 confirm_otp / two_factor 返回结构可能嵌套）。
fn find_frl_access_token(v: &Value) -> Option<String> {
  match v {
    Value::Object(map) => {
      if let Some(tok) = map
        .get("frl_access_token")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      {
        return Some(tok.to_string());
      }
      map.values().find_map(find_frl_access_token)
    }
    Value::Array(arr) => arr.iter().find_map(find_frl_access_token),
    _ => None,
  }
}

/// 从 confirm_otp / two_factor 响应中提取 2FA 动态码（优先本地 TOTP 密钥，其次邮局后台 `/admin/muse`）。
async fn resolve_native_totp_code(
  mail: &UlifeMailClient,
  cfg: &MuseAutoReloginConfig,
  account_uuid: &str,
  email: &str,
) -> Result<String, (String, String)> {
  if let Some(totp_secret) = cfg.lookup_totp_secret(account_uuid, email) {
    return generate_totp_code(totp_secret, now_unix_secs())
      .map_err(|e| ("two_factor_secret_invalid".to_string(), e));
  }
  if let Some(remote_code) = mail.fetch_remote_totp_code(email).await {
    return Ok(remote_code);
  }
  Err((
    "two_factor".to_string(),
    "账号开启了 2FA：未在本地配置 TOTP 密钥，且邮局后台 /admin/muse 未找到该邮箱的 2FA 动态码".to_string(),
  ))
}

fn extract_two_factor_state(conf_json: &Value) -> String {
  conf_json
    .get("two_factor_state")
    .or_else(|| conf_json.get("two_factor").and_then(|v| v.get("two_factor_state")))
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .to_string()
}

fn extract_two_factor_method(conf_json: &Value) -> (Option<String>, bool) {
  let methods = conf_json
    .get("two_factor_methods")
    .or_else(|| conf_json.get("methods"))
    .or_else(|| conf_json.get("two_factor").and_then(|v| v.get("methods")))
    .and_then(|v| v.as_array());
  let Some(arr) = methods else {
    return (None, false);
  };
  // 优先选择免发信的 TOTP/authenticator，其次回退需要发码的 email/sms 方式。
  let chosen = arr
    .iter()
    .find(|m| {
      let mtype = m
        .get("type")
        .or_else(|| m.get("method_type"))
        .or_else(|| m.get("kind"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
      mtype.contains("totp") || mtype.contains("auth")
    })
    .or_else(|| arr.first());
  let Some(m) = chosen else {
    return (None, false);
  };
  let id = m
    .get("method_id")
    .or_else(|| m.get("id"))
    .and_then(|v| v.as_str())
    .map(str::to_string);
  let requires_send = m
    .get("requires_code_send")
    .or_else(|| m.get("requiresCodeSend"))
    .and_then(|v| v.as_bool())
    .unwrap_or(false);
  (id, requires_send)
}

fn extract_two_factor_method_id(conf_json: &Value) -> Option<String> {
  extract_two_factor_method(conf_json).0
}

/// 对照官方 `Muse.Auth.dll` 的 `registration_state` 枚举分类未完成登录态，避免穿透到空 Cookie bootstrap。
fn classify_unusable_registration_state(conf_json: &Value) -> Option<(String, String)> {
  let reg_state = conf_json
    .get("registration_state")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .unwrap_or("");
  match reg_state {
    "checkpoint_required" => {
      let url = conf_json
        .get("checkpoint_url")
        .and_then(|v| v.as_str())
        .unwrap_or("");
      Some((
        "checkpoint".to_string(),
        if url.is_empty() {
          "账号触发安全检查 (checkpoint_required)".to_string()
        } else {
          format!("账号触发安全检查 (checkpoint_required: {url})")
        },
      ))
    }
    "account_selection_required" => Some((
      "account_selection_required".to_string(),
      "该邮箱关联了多个账号，需要手动选择 (account_selection_required)".to_string(),
    )),
    "reactivation_required" => Some((
      "reactivation_required".to_string(),
      "账号处于待注销/停用期，需确认重新激活 (reactivation_required)".to_string(),
    )),
    "completion_required"
    | "ntp_upsell"
    | "proceed_to_completion"
    | "name_completion"
    | "requires_birthday" => Some((
      "needs_completion".to_string(),
      format!("账号处于未完成注册状态 ({reg_state})"),
    )),
    _ => None,
  }
}

/// 7.19 原生认证链路（`hatch-api.meta.ai`，对应 `Muse.Auth.HatchAuthAPI`）：
///   POST /hatch/auth/start       -> {access_token, id_for_aymh}
///   POST /hatch/auth/send_otp    (Bearer) {contact_point, region} -> {auth_state, ...}
///   POST /hatch/auth/confirm_otp (Bearer) {auth_state, otp_code}  -> {frl_access_token, ...}
///   POST /hatch/auth/two_factor  (Bearer) {two_factor_state, method_id, code}
/// 在真正发出验证码邮件之前失败时返回 `("fallback_legacy", detail)`，由调用方回退旧链路。
async fn relogin_via_hatch_native(
  client: &reqwest::Client,
  mail: &UlifeMailClient,
  jar: &mut SimpleCookieJar,
  account_uuid: &str,
  email: &str,
  region: &str,
  cfg: &MuseAutoReloginConfig,
) -> Result<Value, (String, String)> {
  // 1. start：创建原生认证会话，拿到 abra access_token
  let (st_start, _, txt_start, _) = send_with_jar(
    client,
    jar,
    reqwest::Method::POST,
    &format!("{HATCH_API_ORIGIN}/hatch/auth/start"),
    hatch_api_headers(None),
    Some(b"{}".to_vec()),
  )
  .await
  .map_err(|e| ("fallback_legacy".to_string(), format!("hatch/auth/start 请求失败: {e}")))?;
  if !st_start.is_success() {
    return Err((
      "fallback_legacy".to_string(),
      format!("hatch/auth/start HTTP {}: {}", st_start.as_u16(), snippet(&txt_start, 200)),
    ));
  }
  let start_json: Value = serde_json::from_str(&txt_start)
    .map_err(|e| ("fallback_legacy".to_string(), format!("hatch/auth/start 响应非 JSON: {e}")))?;
  let Some(access_token) = start_json
    .get("access_token")
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string)
  else {
    return Err((
      "fallback_legacy".to_string(),
      format!("hatch/auth/start 未返回 access_token: {}", snippet(&txt_start, 200)),
    ));
  };
  let auth_headers = hatch_api_headers(Some(&access_token));

  // 2. 先快照邮箱 UID 与请求时间戳，再 send_otp
  let mail_channel = mail.resolve_channel(email).await;
  let mut checked_uids = mail.snapshot_uids(email, &mail_channel).await;
  let otp_requested_at = (now_unix_secs() as i64).saturating_sub(2);
  let send_body = serde_json::to_vec(&json!({
    "contact_point": email,
    "region": region,
  }))
  .unwrap_or_default();
  let (st_otp, _, txt_otp, _) = send_with_jar(
    client,
    jar,
    reqwest::Method::POST,
    &format!("{HATCH_API_ORIGIN}/hatch/auth/send_otp"),
    auth_headers.clone(),
    Some(send_body),
  )
  .await
  .map_err(|e| ("send_otp_error".to_string(), e))?;
  if matches!(st_otp.as_u16(), 400 | 404 | 405) {
    // 请求体 schema 不匹配或接口形态已变更 → 回退旧链路
    return Err((
      "fallback_legacy".to_string(),
      format!("hatch/auth/send_otp HTTP {}: {}", st_otp.as_u16(), snippet(&txt_otp, 200)),
    ));
  }
  if st_otp.as_u16() == 401 || st_otp.as_u16() == 403 {
    return Err(("checkpoint".to_string(), snippet(&txt_otp, 240)));
  }
  if !st_otp.is_success() {
    return Err((
      format!("send_otp_http_{}", st_otp.as_u16()),
      snippet(&txt_otp, 240),
    ));
  }
  let otp_json: Value = serde_json::from_str(&txt_otp).unwrap_or(Value::Null);
  let auth_state = otp_json
    .get("auth_state")
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .to_string();

  // 3 & 4. 轮询邮箱拿 OTP → confirm_otp
  let otp_deadline = Instant::now() + Duration::from_secs(cfg.otp_timeout_secs);
  let mut conf_json = Value::Null;
  let mut confirmed = false;
  for confirm_try in 0..2 {
    let Some((otp_code, _matched_uid)) = mail
      .wait_for_otp(email, &mail_channel, &mut checked_uids, otp_requested_at, otp_deadline)
      .await
    else {
      return Err((
        "otp_timeout".to_string(),
        format!("{}s 内未收到验证码邮件", cfg.otp_timeout_secs),
      ));
    };
    let mut confirm_payload = json!({
      "otp_code": otp_code,
      "supports_muse_link_transparency": true,
    });
    if !auth_state.is_empty() {
      confirm_payload["auth_state"] = json!(auth_state);
    }
    let confirm_body = serde_json::to_vec(&confirm_payload).unwrap_or_default();
    let (st_conf, _, txt_conf, _) = send_with_jar(
      client,
      jar,
      reqwest::Method::POST,
      &format!("{HATCH_API_ORIGIN}/hatch/auth/confirm_otp"),
      auth_headers.clone(),
      Some(confirm_body),
    )
    .await
    .map_err(|e| ("confirm_otp_error".to_string(), e))?;
    if st_conf.as_u16() == 400 {
      if confirm_try == 0 && Instant::now() + Duration::from_secs(4) < otp_deadline {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        continue;
      }
      return Err(("invalid_code".to_string(), snippet(&txt_conf, 240)));
    }
    if st_conf.as_u16() == 401 || st_conf.as_u16() == 403 {
      return Err(("checkpoint".to_string(), snippet(&txt_conf, 240)));
    }
    if !st_conf.is_success() {
      return Err((
        format!("confirm_otp_http_{}", st_conf.as_u16()),
        snippet(&txt_conf, 240),
      ));
    }
    conf_json = serde_json::from_str(&txt_conf).unwrap_or(Value::Null);
    confirmed = true;
    break;
  }
  if !confirmed {
    return Err(("invalid_code".to_string(), "验证码校验未通过".to_string()));
  }

  // 5. 2FA（TOTP / 需先发码的邮箱动态码）
  let reg_state = conf_json
    .get("registration_state")
    .and_then(|v| v.as_str())
    .unwrap_or("");
  if reg_state == "two_factor_required" {
    let two_factor_state = extract_two_factor_state(&conf_json);
    let (method_id, requires_send) = extract_two_factor_method(&conf_json);
    let totp_code = if requires_send && cfg.lookup_totp_secret(account_uuid, email).is_none() {
      let mut send_2fa_payload = json!({});
      if !two_factor_state.is_empty() {
        send_2fa_payload["two_factor_state"] = json!(two_factor_state);
      }
      if let Some(ref mid) = method_id {
        send_2fa_payload["method_id"] = json!(mid);
      }
      let (st_send2, _, txt_send2, _) = send_with_jar(
        client,
        jar,
        reqwest::Method::POST,
        &format!("{HATCH_API_ORIGIN}/hatch/auth/two_factor/send_code"),
        auth_headers.clone(),
        Some(serde_json::to_vec(&send_2fa_payload).unwrap_or_default()),
      )
      .await
      .map_err(|e| ("two_factor_send_error".to_string(), e))?;
      if !st_send2.is_success() {
        return Err((
          format!("two_factor_send_http_{}", st_send2.as_u16()),
          snippet(&txt_send2, 240),
        ));
      }
      let tf_deadline = Instant::now() + Duration::from_secs(cfg.otp_timeout_secs);
      mail
        .wait_for_otp(email, &mail_channel, &mut checked_uids, otp_requested_at, tf_deadline)
        .await
        .map(|(code, _)| code)
        .ok_or_else(|| {
          (
            "two_factor_timeout".to_string(),
            format!("{}s 内未收到 2FA 验证码邮件", cfg.otp_timeout_secs),
          )
        })?
    } else {
      resolve_native_totp_code(mail, cfg, account_uuid, email).await?
    };
    let mut tf_payload = json!({ "code": totp_code });
    if !two_factor_state.is_empty() {
      tf_payload["two_factor_state"] = json!(two_factor_state);
    }
    if let Some(mid) = method_id {
      tf_payload["method_id"] = json!(mid);
    }
    let tf_body = serde_json::to_vec(&tf_payload).unwrap_or_default();
    let (st_tf, _, txt_tf, _) = send_with_jar(
      client,
      jar,
      reqwest::Method::POST,
      &format!("{HATCH_API_ORIGIN}/hatch/auth/two_factor"),
      auth_headers,
      Some(tf_body),
    )
    .await
    .map_err(|e| ("two_factor_error".to_string(), e))?;
    if !st_tf.is_success() {
      return Err((
        format!("two_factor_http_{}", st_tf.as_u16()),
        snippet(&txt_tf, 240),
      ));
    }
    conf_json = serde_json::from_str(&txt_tf).unwrap_or(Value::Null);
  }
  Ok(conf_json)
}

/// 旧版（≤7.18 Web 端）认证链路：`muse.ai/api/auth/native/{restart,send-otp,confirm-otp,two-factor}`。
/// 保留为 7.19 原生认证不可用时的回退分支。
#[allow(clippy::too_many_arguments)]
async fn relogin_via_legacy_native(
  client: &reqwest::Client,
  mail: &UlifeMailClient,
  jar: &mut SimpleCookieJar,
  profile: BrowserProfile,
  account_uuid: &str,
  email: &str,
  region: &str,
  cfg: &MuseAutoReloginConfig,
) -> Result<Value, (String, String)> {
  let waterfall_id = Uuid::new_v4().to_string();

  // 1. Warm up base cookies (retry if proxy/page returns timeout)
  for warmup_try in 0..3 {
    if warmup_try > 0 {
      tokio::time::sleep(Duration::from_millis(1500)).await;
    }
    if let Ok((st, _, txt, _)) = send_with_jar(
      client,
      jar,
      reqwest::Method::GET,
      &format!("{MUSE_ORIGIN}/"),
      nav_headers(profile, "none"),
      None,
    )
    .await
    {
      if st.is_success() && !is_transient_timeout_body(st, &txt) {
        break;
      }
    }
  }
  let _ = send_with_jar(
    client,
    jar,
    reqwest::Method::GET,
    &format!("{MUSE_ORIGIN}/api/consent/status"),
    base_muse_headers(profile),
    None,
  )
  .await;

  // 2. Restart to acquire csrf_token
  let mut restart_headers = base_muse_headers(profile);
  restart_headers.insert("Content-Type", HeaderValue::from_static("application/json"));
  if let Ok(hv) = HeaderValue::from_str(&waterfall_id) {
    restart_headers.insert("X-Hatch-Waterfall-Id", hv);
  }
  let (st_restart, _, txt_restart, _) = send_with_jar(
    client,
    jar,
    reqwest::Method::POST,
    &format!("{MUSE_ORIGIN}/api/auth/native/restart"),
    restart_headers,
    Some(b"{}".to_vec()),
  )
  .await
  .map_err(|e| ("restart_error".to_string(), e))?;

  if matches!(st_restart.as_u16(), 400 | 404 | 405) {
    return Err((
      "fallback_hatch".to_string(),
      format!("native/restart HTTP {}: {}", st_restart.as_u16(), snippet(&txt_restart, 200)),
    ));
  }
  if !st_restart.is_success() {
    return Err((
      format!("restart_http_{}", st_restart.as_u16()),
      snippet(&txt_restart, 240),
    ));
  }
  let restart_json: Value = serde_json::from_str(&txt_restart).unwrap_or(Value::Null);
  let csrf_token = restart_json
    .get("csrf_token")
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .to_string();
  if csrf_token.is_empty() {
    return Err(("missing_csrf".to_string(), snippet(&txt_restart, 240)));
  }

  let mut native_headers = base_muse_headers(profile);
  native_headers.insert("Content-Type", HeaderValue::from_static("application/json"));
  if let Ok(hv) = HeaderValue::from_str(&csrf_token) {
    native_headers.insert("X-Hatch-CSRF-Token", hv);
  }
  if let Ok(hv) = HeaderValue::from_str(&waterfall_id) {
    native_headers.insert("X-Hatch-Waterfall-Id", hv);
  }
  native_headers.insert(
    "X-Hatch-Caa-Reg-Entry-Point",
    HeaderValue::from_static("login_home"),
  );

  // 3. Resolve mailbox channel, snapshot UIDs & request timestamp, then send OTP
  let mail_channel = mail.resolve_channel(email).await;
  let mut checked_uids = mail.snapshot_uids(email, &mail_channel).await;
  let otp_requested_at = (now_unix_secs() as i64).saturating_sub(2);
  let send_body = serde_json::to_vec(&json!({
    "contact_point": email,
    "region": region,
  }))
  .unwrap_or_default();
  let (st_otp, _, txt_otp, _) = send_with_jar(
    client,
    jar,
    reqwest::Method::POST,
    &format!("{MUSE_ORIGIN}/api/auth/native/send-otp"),
    native_headers.clone(),
    Some(send_body),
  )
  .await
  .map_err(|e| ("send_otp_error".to_string(), e))?;

  if matches!(st_otp.as_u16(), 400 | 404 | 405) {
    return Err((
      "fallback_hatch".to_string(),
      format!("native/send-otp HTTP {}: {}", st_otp.as_u16(), snippet(&txt_otp, 200)),
    ));
  }
  if st_otp.as_u16() == 403 {
    return Err(("checkpoint".to_string(), snippet(&txt_otp, 240)));
  }
  if !st_otp.is_success() {
    return Err((
      format!("send_otp_http_{}", st_otp.as_u16()),
      snippet(&txt_otp, 240),
    ));
  }

  // 4 & 5. Poll mail API for 6-digit OTP & confirm (if invalid_code on stale mail, retry once for a newer mail)
  let otp_deadline = Instant::now() + Duration::from_secs(cfg.otp_timeout_secs);
  let mut conf_json = Value::Null;
  let mut confirmed = false;
  for confirm_try in 0..2 {
    let Some((otp_code, _matched_uid)) = mail
      .wait_for_otp(email, &mail_channel, &mut checked_uids, otp_requested_at, otp_deadline)
      .await
    else {
      return Err((
        "otp_timeout".to_string(),
        format!("{}s 内未收到验证码邮件", cfg.otp_timeout_secs),
      ));
    };

    let confirm_body = serde_json::to_vec(&json!({
      "otp_code": otp_code,
      "security_key_related_origins": false,
      "remember_device": true,
      "return_to": "/",
      "supports_muse_link_transparency": true,
    }))
    .unwrap_or_default();
    let (st_conf, _, txt_conf, _) = send_with_jar(
      client,
      jar,
      reqwest::Method::POST,
      &format!("{MUSE_ORIGIN}/api/auth/native/confirm-otp"),
      native_headers.clone(),
      Some(confirm_body),
    )
    .await
    .map_err(|e| ("confirm_otp_error".to_string(), e))?;

    if st_conf.as_u16() == 400 {
      if confirm_try == 0 && Instant::now() + Duration::from_secs(4) < otp_deadline {
        tokio::time::sleep(Duration::from_millis(1200)).await;
        continue;
      }
      return Err(("invalid_code".to_string(), snippet(&txt_conf, 240)));
    }
    if st_conf.as_u16() == 403 {
      return Err(("checkpoint".to_string(), snippet(&txt_conf, 240)));
    }
    if !st_conf.is_success() {
      return Err((
        format!("confirm_otp_http_{}", st_conf.as_u16()),
        snippet(&txt_conf, 240),
      ));
    }
    conf_json = serde_json::from_str(&txt_conf).unwrap_or(Value::Null);
    confirmed = true;
    break;
  }
  if !confirmed {
    return Err(("invalid_code".to_string(), "验证码校验未通过".to_string()));
  }

  let reg_state = conf_json
    .get("registration_state")
    .and_then(|v| v.as_str())
    .unwrap_or("");
  if reg_state == "two_factor_required" {
    let totp_code = resolve_native_totp_code(mail, cfg, account_uuid, email).await?;
    let two_factor_state = extract_two_factor_state(&conf_json);
    let method_id = extract_two_factor_method_id(&conf_json);

    let mut tf_payload = json!({
      "code": totp_code,
      "remember_device": true,
      "return_to": "/",
    });
    if !two_factor_state.is_empty() {
      tf_payload["two_factor_state"] = json!(two_factor_state);
    }
    if let Some(mid) = method_id {
      tf_payload["method_id"] = json!(mid);
    }

    let tf_body = serde_json::to_vec(&tf_payload).unwrap_or_default();
    let (st_tf, _, txt_tf, _) = send_with_jar(
      client,
      jar,
      reqwest::Method::POST,
      &format!("{MUSE_ORIGIN}/api/auth/native/two-factor"),
      native_headers,
      Some(tf_body),
    )
    .await
    .map_err(|e| ("two_factor_error".to_string(), e))?;

    if !st_tf.is_success() {
      return Err((
        format!("two_factor_http_{}", st_tf.as_u16()),
        snippet(&txt_tf, 240),
      ));
    }
    conf_json = serde_json::from_str(&txt_tf).unwrap_or(Value::Null);
  }
  Ok(conf_json)
}

/// Execute the full pure-HTTP Muse login flow (including optional 2FA TOTP) and return JSON Cookie array string.
pub async fn relogin_muse_via_protocol(
  account_uuid: &str,
  email: &str,
  proxy_url: Option<&str>,
  proxy_node_hint: &str,
  cfg: &MuseAutoReloginConfig,
) -> Result<String, (String, String)> {
  let client = build_relogin_http_client(proxy_url)
    .map_err(|e| ("http_client_error".to_string(), e))?;
  let mail = UlifeMailClient::new(cfg.clone())
    .map_err(|e| ("mail_client_error".to_string(), e))?;
  let mut jar = SimpleCookieJar::default();
  let profile = select_browser_profile(account_uuid);
  let region = region_from_hint(proxy_node_hint);

  // 1-5. 优先 Web 端原生认证（muse.ai/api/auth/native/*，直接产出有效网页 hatch_sess，避免 hatch-api 7.19 令牌在 /api/auth/check 触发 hatchAdmissionInvalidated）；
  // 若 muse.ai/api/auth/native/* 返回 400/404/405 再回退 7.19 hatch-api.meta.ai。
  let conf_json = match relogin_via_legacy_native(
    &client,
    &mail,
    &mut jar,
    profile,
    account_uuid,
    email,
    region,
    cfg,
  )
  .await
  {
    Ok(v) => v,
    Err((code, detail)) if code == "fallback_hatch" => {
      eprintln!("[muse-relogin] Web 原生认证不可用，回退 7.19 hatch-api 链路: {detail}");
      // 确保 jar 具备 muse.ai 基础 Cookie（datr/consent）后再走 bootstrap
      let _ = send_with_jar(
        &client,
        &mut jar,
        reqwest::Method::GET,
        &format!("{MUSE_ORIGIN}/"),
        nav_headers(profile, "none"),
        None,
      )
      .await;
      let _ = send_with_jar(
        &client,
        &mut jar,
        reqwest::Method::GET,
        &format!("{MUSE_ORIGIN}/api/consent/status"),
        base_muse_headers(profile),
        None,
      )
      .await;
      relogin_via_hatch_native(
        &client,
        &mail,
        &mut jar,
        account_uuid,
        email,
        region,
        cfg,
      )
      .await?
    }
    Err(e) => return Err(e),
  };

  if let Some(unusable) = classify_unusable_registration_state(&conf_json) {
    return Err(unusable);
  }

  // 6. Cross-site bootstrap on auth.meta.com, following redirects manually to capture every Set-Cookie
  if let Some(frl_token) = find_frl_access_token(&conf_json) {
    let form_body = format!(
      "frl_access_token={}",
      url::form_urlencoded::byte_serialize(frl_token.as_bytes()).collect::<String>()
    );
    let mut boot_headers = nav_headers(profile, "cross-site");
    boot_headers.insert(
      "Content-Type",
      HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    boot_headers.insert("Origin", HeaderValue::from_static(MUSE_ORIGIN));
    boot_headers.insert("Referer", HeaderValue::from_static("https://muse.ai/"));

    let (mut cur_st, mut cur_hdrs, mut cur_txt, mut cur_url) = send_with_jar(
      &client,
      &mut jar,
      reqwest::Method::POST,
      AUTH_META_BOOTSTRAP,
      boot_headers,
      Some(form_body.into_bytes()),
    )
    .await
    .map_err(|e| ("bootstrap_error".to_string(), e))?;

    for _ in 0..8 {
      if !cur_st.is_redirection() {
        break;
      }
      let Some(loc) = cur_hdrs.get(LOCATION).and_then(|v| v.to_str().ok()) else {
        break;
      };
      let next_url = cur_url
        .join(loc)
        .map_err(|e| ("bootstrap_redirect_error".to_string(), format!("{e}")))?;
      let (ns, nh, nt, nu) = send_with_jar(
        &client,
        &mut jar,
        reqwest::Method::GET,
        next_url.as_str(),
        nav_headers(profile, "cross-site"),
        None,
      )
      .await
      .map_err(|e| ("bootstrap_hop_error".to_string(), e))?;
      cur_st = ns;
      cur_hdrs = nh;
      cur_txt = nt;
      cur_url = nu;
    }

    if cur_st.as_u16() >= 400 {
      return Err((
        format!("bootstrap_http_{}", cur_st.as_u16()),
        snippet(&cur_txt, 240),
      ));
    }
  }

  // 7. Verify POST /api/auth/check
  let mut chk_headers = base_muse_headers(profile);
  chk_headers.insert("Content-Type", HeaderValue::from_static("application/json"));
  let (st_chk, _, txt_chk, _) = send_with_jar(
    &client,
    &mut jar,
    reqwest::Method::POST,
    &format!("{MUSE_ORIGIN}/api/auth/check"),
    chk_headers,
    Some(b"{}".to_vec()),
  )
  .await
  .map_err(|e| ("auth_check_error".to_string(), e))?;

  let chk_ok = serde_json::from_str::<Value>(&txt_chk)
    .ok()
    .and_then(|v| v.get("ok").and_then(|b| b.as_bool()))
    .unwrap_or(false);
  if !st_chk.is_success() || !chk_ok {
    return Err((
      "auth_check_failed".to_string(),
      format!(
        "HTTP {} {}",
        st_chk.as_u16(),
        snippet(&txt_chk, 200)
      ),
    ));
  }

  Ok(jar.to_import_json())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn mail_timestamp_handles_rfc2822_and_iso_offsets() {
    let gmt = parse_mail_timestamp_value(&json!("Tue, 29 Dec 2026 05:20:00 GMT")).unwrap();
    let cst_rfc = parse_mail_timestamp_value(&json!("Tue, 29 Dec 2026 13:20:00 +0800")).unwrap();
    let cst_iso_compact = parse_mail_timestamp_value(&json!("2026-12-29T13:20:00+0800")).unwrap();
    let cst_iso_space = parse_mail_timestamp_value(&json!("2026-12-29 13:20:00 +08:00")).unwrap();
    let est_rfc = parse_mail_timestamp_value(&json!("Tue, 29 Dec 2026 00:20:00 -0500")).unwrap();
    assert_eq!(gmt, cst_rfc);
    assert_eq!(gmt, cst_iso_compact);
    assert_eq!(gmt, cst_iso_space);
    assert_eq!(gmt, est_rfc);
  }

  #[test]
  fn extract_otp_prefers_context_and_skips_years() {
    assert_eq!(
      extract_otp("© 2026 Meta Platforms. Your verification code is 482913."),
      Some("482913".to_string())
    );
    assert_eq!(
      extract_otp("您的安全码：739104，请在 10 分钟内输入。"),
      Some("739104".to_string())
    );
    assert_eq!(extract_otp("Nothing here 202612 or 000000"), None);
  }

  #[test]
  fn cookie_jar_parses_and_exports_json() {
    let mut jar = SimpleCookieJar::default();
    let url = Url::parse("https://muse.ai/api/auth/check").unwrap();
    let mut hdrs = HeaderMap::new();
    hdrs.append(
      SET_COOKIE,
      HeaderValue::from_static("datr=abc123; Domain=.muse.ai; Path=/; Secure; HttpOnly; Max-Age=3600"),
    );
    hdrs.append(
      SET_COOKIE,
      HeaderValue::from_static("sessionid=xyz789; Path=/; Secure"),
    );
    jar.absorb_headers(&url, &hdrs);
    let hdr = jar.cookie_header_for(&url).unwrap();
    assert!(hdr.contains("datr=abc123"));
    assert!(hdr.contains("sessionid=xyz789"));
    let exported: Value = serde_json::from_str(&jar.to_import_json()).unwrap();
    assert_eq!(exported.as_array().unwrap().len(), 2);
  }

  #[test]
  fn totp_matches_rfc6238_sha1_vector_and_otpauth_uri() {
    // RFC 6238 Appendix B test vector: secret = "12345678901234567890" (Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ), t = 59 -> 287082
    let code = generate_totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59).unwrap();
    assert_eq!(code, "287082");
    let from_uri = generate_totp_code(
      "otpauth://totp/Muse:test@ulife.vip?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Muse",
      59,
    )
    .unwrap();
    assert_eq!(from_uri, "287082");
  }

  #[test]
  fn http_date_expires_parsing_and_profile_selection() {
    let ts = parse_http_date_to_unix("Wed, 21 Oct 2027 07:28:00 GMT").unwrap();
    assert_eq!(ts, 1_824_103_680);

    let mut jar = SimpleCookieJar::default();
    let url = Url::parse("https://muse.ai/").unwrap();
    let mut hdrs = HeaderMap::new();
    hdrs.append(
      SET_COOKIE,
      HeaderValue::from_static("hatch_sess=live123; Domain=.muse.ai; Path=/; Expires=Wed, 21 Oct 2027 07:28:00 GMT; Secure; HttpOnly"),
    );
    hdrs.append(
      SET_COOKIE,
      HeaderValue::from_static("stale=old; Domain=.muse.ai; Path=/; Expires=Wed, 21 Oct 2020 07:28:00 GMT"),
    );
    jar.absorb_headers(&url, &hdrs);
    let cookie_hdr = jar.cookie_header_for(&url).unwrap();
    assert!(cookie_hdr.contains("hatch_sess=live123"));
    assert!(!cookie_hdr.contains("stale=old"));
    let exported: Value = serde_json::from_str(&jar.to_import_json()).unwrap();
    assert_eq!(exported.as_array().unwrap()[0]["expires"], 1_824_103_680);

    let p1 = select_browser_profile("acct-a");
    let p2 = select_browser_profile("acct-a");
    assert_eq!(p1.ua, p2.ua);
    assert!(base_muse_headers(p1).contains_key("sec-fetch-site"));
  }

  #[test]
  fn mail_timestamp_and_transient_timeout_detection() {
    let z = parse_mail_timestamp_value(&json!("2026-12-28T07:08:13.000Z")).unwrap();
    let plus8 = parse_mail_timestamp_value(&json!("2026-12-28T15:08:13+08:00")).unwrap();
    assert_eq!(z, plus8);
    assert_eq!(parse_mail_timestamp_value(&json!(z * 1000)), Some(z));
    assert!(is_transient_timeout_body(
      reqwest::StatusCode::OK,
      "<html><body>timed out</body></html>"
    ));
    assert!(is_transient_timeout_body(reqwest::StatusCode::GATEWAY_TIMEOUT, ""));
    assert!(!is_transient_timeout_body(reqwest::StatusCode::OK, "{\"ok\":true}"));
  }

  #[test]
  fn hatch_v719_registration_states_and_two_factor_methods_parse_cleanly() {
    let cp = json!({ "registration_state": "checkpoint_required", "checkpoint_url": "https://meta.ai/cp" });
    assert_eq!(classify_unusable_registration_state(&cp).unwrap().0, "checkpoint");

    let sel = json!({ "registration_state": "account_selection_required" });
    assert_eq!(classify_unusable_registration_state(&sel).unwrap().0, "account_selection_required");

    let react = json!({ "registration_state": "reactivation_required" });
    assert_eq!(classify_unusable_registration_state(&react).unwrap().0, "reactivation_required");

    let bday = json!({ "registration_state": "requires_birthday" });
    assert_eq!(classify_unusable_registration_state(&bday).unwrap().0, "needs_completion");

    let ok = json!({ "registration_state": "complete", "frl_access_token": "tok" });
    assert!(classify_unusable_registration_state(&ok).is_none());

    let tf_mail = json!({
      "two_factor_methods": [
        { "method_id": "email_1", "method_type": "email", "requires_code_send": true }
      ]
    });
    assert_eq!(extract_two_factor_method(&tf_mail), (Some("email_1".to_string()), true));

    let tf_mixed = json!({
      "two_factor_methods": [
        { "method_id": "email_1", "method_type": "email", "requires_code_send": true },
        { "method_id": "totp_1", "method_type": "totp", "requires_code_send": false }
      ]
    });
    assert_eq!(extract_two_factor_method(&tf_mixed), (Some("totp_1".to_string()), false));
  }
}

#[cfg(test)]
mod secret_storage_tests {
  use super::*;

  #[test]
  fn relogin_secrets_are_encrypted_at_rest_and_roundtrip() {
    let dir = std::env::temp_dir().join(format!("muse-relogin-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = MuseAutoReloginConfig::default();
    cfg.mail_api_password = "p@ss-secret-123".to_string();
    cfg.mail_api_token = "tok-secret-456".to_string();
    cfg.totp_secrets
      .insert("a@b.com".to_string(), "JBSWY3DPEHPK3PXP".to_string());

    let path = dir.join("muse-auto-relogin.json");
    atomic_write_relogin_config(&path, &cfg);
    let on_disk = std::fs::read_to_string(&path).unwrap();
    assert!(!on_disk.contains("p@ss-secret-123"), "password must not be plaintext");
    assert!(!on_disk.contains("tok-secret-456"), "token must not be plaintext");
    assert!(!on_disk.contains("JBSWY3DPEHPK3PXP"), "totp seed must not be plaintext");
    assert!(on_disk.contains("enc:"));

    let raw: MuseAutoReloginConfig = serde_json::from_str(&on_disk).unwrap();
    let (decoded, had_plain) = decrypt_config_from_disk(raw, &dir);
    assert!(!had_plain);
    assert_eq!(decoded.mail_api_password, "p@ss-secret-123");
    assert_eq!(decoded.mail_api_token, "tok-secret-456");
    assert_eq!(
      decoded.totp_secrets.get("a@b.com").map(String::as_str),
      Some("JBSWY3DPEHPK3PXP")
    );
    let _ = std::fs::remove_dir_all(&dir);
  }

  #[test]
  fn legacy_plaintext_config_is_detected_for_migration() {
    let dir = std::env::temp_dir();
    let mut cfg = MuseAutoReloginConfig::default();
    cfg.mail_api_password = "legacy-plain".to_string();
    let (decoded, had_plain) = decrypt_config_from_disk(cfg, &dir);
    assert!(had_plain);
    assert_eq!(decoded.mail_api_password, "legacy-plain");
  }

  #[test]
  fn resolve_email_from_admin_muse_payload_matches_alias_and_guards_ambiguity() {
    let payload = serde_json::json!({
      "accounts": [
        { "id": 1, "name": "云霓", "email": "YunNi@ulife.vip" },
        { "id": 2, "alias": "云夜", "email": "yunye@qq.com" },
        { "id": 3, "name": "重名测试", "email": "dup1@qq.com" },
        { "id": 4, "name": "重名测试", "email": "dup2@qq.com" }
      ]
    });
    assert_eq!(
      resolve_email_from_admin_muse_payload(&payload, " 云霓 ").as_deref(),
      Some("yunni@ulife.vip")
    );
    assert_eq!(
      resolve_email_from_admin_muse_payload(&payload, "云夜").as_deref(),
      Some("yunye@qq.com")
    );
    assert_eq!(resolve_email_from_admin_muse_payload(&payload, "重名测试"), None);
    assert_eq!(resolve_email_from_admin_muse_payload(&payload, "不存在"), None);
  }
}
