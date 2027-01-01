use crate::storage::{telegram_profile_dirs, AccountRecord, TelegramFingerprint};
use libloading::{Library, Symbol};
use qrcode::render::svg;
use qrcode::QrCode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{Cursor, Write};
use std::os::raw::{c_char, c_double, c_int};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use tauri::{AppHandle, Emitter};
use url::Url;

const TDLIB_NUGET_VERSION: &str = "1.8.72";
const TDLIB_WIN_X64_NUPKG_SHA256: &str =
  "4b5f600654e90ec284de853874e75745d1f7c89f9e16972166cb2a45a726fd00";
const TDLIB_MAX_NUPKG_BYTES: usize = 120 * 1024 * 1024;
const TDLIB_MAX_ENTRY_BYTES: u64 = 80 * 1024 * 1024;
// Public Telegram Desktop open-source default API credentials (overridable per-account in fingerprint).
const DEFAULT_TG_API_ID: i32 = 2040;
const DEFAULT_TG_API_HASH: &str = "b18441a1ff607e10a989891a5462e627";

type FnTdCreateClientId = unsafe extern "C" fn() -> c_int;
type FnTdSend = unsafe extern "C" fn(client_id: c_int, request: *const c_char);
type FnTdReceive = unsafe extern "C" fn(timeout: c_double) -> *const c_char;
type FnTdExecute = unsafe extern "C" fn(request: *const c_char) -> *const c_char;

struct TdLibBindings {
  _lib: Library,
  td_create_client_id: FnTdCreateClientId,
  td_send: FnTdSend,
  td_receive: FnTdReceive,
  td_execute: FnTdExecute,
}

unsafe impl Send for TdLibBindings {}
unsafe impl Sync for TdLibBindings {}

static TDLIB_ENGINE: OnceLock<Arc<TdLibBindings>> = OnceLock::new();
static TDLIB_LOAD_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();
static TDLIB_RECEIVE_STARTED: OnceLock<()> = OnceLock::new();
static TG_RUNTIME_STATE: OnceLock<Arc<TelegramRuntimeRegistry>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TdlibRuntimeStatus {
  pub available: bool,
  pub loaded: bool,
  pub path: Option<String>,
  pub version: Option<String>,
  pub platform_rid: String,
  pub package_name: String,
  pub download_url: String,
  pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelegramUserProfile {
  pub id: i64,
  pub first_name: String,
  pub last_name: String,
  pub username: Option<String>,
  pub phone_number: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelegramChatItem {
  pub id: i64,
  pub title: String,
  pub chat_type: String,
  pub unread_count: i32,
  pub order: i64,
  pub last_message_preview: Option<String>,
  pub last_message_date: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelegramMessageItem {
  pub id: i64,
  pub chat_id: i64,
  pub sender_name: String,
  pub is_outgoing: bool,
  pub date: i64,
  pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum TelegramAuthState {
  Stopped,
  WaitTdlibParameters,
  WaitPhoneNumber,
  #[serde(rename_all = "camelCase")]
  WaitCode {
    code_type: Option<String>,
    timeout: Option<i32>,
  },
  #[serde(rename_all = "camelCase")]
  WaitOtherDeviceConfirmation {
    link: String,
    qr_svg: String,
  },
  #[serde(rename_all = "camelCase")]
  WaitPassword {
    password_hint: String,
    has_recovery_email_address: bool,
  },
  Ready,
  LoggingOut,
  Closed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelegramActiveSession {
  pub id: String,
  pub is_current: bool,
  pub device_model: String,
  pub platform: String,
  pub system_version: String,
  pub application_name: String,
  pub application_version: String,
  pub country: String,
  pub ip: String,
  pub last_active_date: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelegramAccountSnapshot {
  pub uuid: String,
  pub running: bool,
  pub client_id: Option<i32>,
  pub auth_state: TelegramAuthState,
  pub proxy_status: String,
  pub me: Option<TelegramUserProfile>,
  pub bio: Option<String>,
  pub active_sessions: Vec<TelegramActiveSession>,
  pub storage_summary: Option<String>,
  pub chats: Vec<TelegramChatItem>,
  pub active_chat_messages: BTreeMap<i64, Vec<TelegramMessageItem>>,
  pub last_error: Option<String>,
  pub fingerprint: Option<TelegramFingerprint>,
  pub runtime_available: bool,
}

struct AccountSessionState {
  client_id: i32,
  uuid: String,
  auth_state: TelegramAuthState,
  proxy_status: String,
  me: Option<TelegramUserProfile>,
  bio: Option<String>,
  active_sessions: Vec<TelegramActiveSession>,
  storage_summary: Option<String>,
  chats: BTreeMap<i64, TelegramChatItem>,
  messages: BTreeMap<i64, Vec<TelegramMessageItem>>,
  users: HashMap<i64, String>,
  last_error: Option<String>,
  fingerprint: Option<TelegramFingerprint>,
}

impl AccountSessionState {
  fn to_snapshot(&self, runtime_available: bool) -> TelegramAccountSnapshot {
    let mut chats: Vec<TelegramChatItem> = self.chats.values().cloned().collect();
    chats.sort_by(|a, b| b.order.cmp(&a.order).then_with(|| b.last_message_date.cmp(&a.last_message_date)));
    TelegramAccountSnapshot {
      uuid: self.uuid.clone(),
      running: !matches!(self.auth_state, TelegramAuthState::Closed | TelegramAuthState::Stopped),
      client_id: Some(self.client_id),
      auth_state: self.auth_state.clone(),
      proxy_status: self.proxy_status.clone(),
      me: self.me.clone(),
      bio: self.bio.clone(),
      active_sessions: self.active_sessions.clone(),
      storage_summary: self.storage_summary.clone(),
      chats,
      active_chat_messages: self.messages.clone(),
      last_error: self.last_error.clone(),
      fingerprint: self.fingerprint.clone(),
      runtime_available,
    }
  }
}

pub struct TelegramRuntimeRegistry {
  sessions_by_uuid: StdMutex<HashMap<String, AccountSessionState>>,
  uuid_by_client_id: StdMutex<HashMap<i32, String>>,
  app_handle: StdMutex<Option<AppHandle>>,
}

impl TelegramRuntimeRegistry {
  fn new() -> Self {
    Self {
      sessions_by_uuid: StdMutex::new(HashMap::new()),
      uuid_by_client_id: StdMutex::new(HashMap::new()),
      app_handle: StdMutex::new(None),
    }
  }

  fn set_app_handle(&self, app: AppHandle) {
    if let Ok(mut guard) = self.app_handle.lock() {
      *guard = Some(app);
    }
  }

  fn emit_update(&self, uuid: &str) {
    if let Ok(guard) = self.app_handle.lock() {
      if let Some(ref app) = *guard {
        let _ = app.emit("telegram-state-updated", json!({ "uuid": uuid }));
      }
    }
  }
}

fn registry() -> &'static Arc<TelegramRuntimeRegistry> {
  TG_RUNTIME_STATE.get_or_init(|| Arc::new(TelegramRuntimeRegistry::new()))
}

pub fn tdjson_filename() -> &'static str {
  #[cfg(target_os = "windows")]
  {
    "tdjson.dll"
  }
  #[cfg(target_os = "macos")]
  {
    "libtdjson.dylib"
  }
  #[cfg(all(unix, not(target_os = "macos")))]
  {
    "libtdjson.so"
  }
}

pub fn current_tdlib_nuget_target() -> (&'static str, &'static str) {
  #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
  {
    ("win-x64", "tdlib.native.win-x64")
  }
  #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
  {
    ("win-arm64", "tdlib.native.win-arm64")
  }
  #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
  {
    ("osx-arm64", "tdlib.native.osx-arm64")
  }
  #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
  {
    ("osx-x64", "tdlib.native.osx-x64")
  }
  #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
  {
    ("linux-x64", "tdlib.native.linux-x64")
  }
  #[cfg(not(any(
    all(target_os = "windows", target_arch = "x86_64"),
    all(target_os = "windows", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "x86_64"),
  )))]
  {
    ("win-x64", "tdlib.native.win-x64")
  }
}

pub fn tdlib_nuget_download_url() -> String {
  let (_, pkg) = current_tdlib_nuget_target();
  format!(
    "https://api.nuget.org/v3-flatcontainer/{pkg}/{TDLIB_NUGET_VERSION}/{pkg}.{TDLIB_NUGET_VERSION}.nupkg"
  )
}

pub fn tdlib_managed_dir(app_data_dir: &Path) -> PathBuf {
  app_data_dir.join("runtime").join("tdlib")
}

pub fn resolve_tdlib_path(app_data_dir: &Path) -> Option<PathBuf> {
  let fname = tdjson_filename();
  if let Ok(env_path) = std::env::var("TDJSON_PATH") {
    let p = PathBuf::from(env_path.trim());
    if p.is_absolute() && p.is_file() {
      return Some(p);
    }
  }
  if let Ok(exe) = std::env::current_exe() {
    if let Some(exe_dir) = exe.parent() {
      let c1 = exe_dir.join(fname);
      if c1.is_file() {
        return Some(c1);
      }
      let c2 = exe_dir.join("runtime").join("tdlib").join(fname);
      if c2.is_file() {
        return Some(c2);
      }
      let c3 = exe_dir.join("resources").join("tdlib").join(fname);
      if c3.is_file() {
        return Some(c3);
      }
    }
  }
  let managed = tdlib_managed_dir(app_data_dir).join(fname);
  if managed.is_file() {
    return Some(managed);
  }
  None
}

fn load_tdlib_bindings(path: &Path) -> Result<Arc<TdLibBindings>, String> {
  if let Some(engine) = TDLIB_ENGINE.get() {
    return Ok(engine.clone());
  }
  let lock = TDLIB_LOAD_LOCK.get_or_init(|| StdMutex::new(()));
  let _guard = lock.lock().map_err(|_| "TDLib 加载锁异常".to_string())?;
  if let Some(engine) = TDLIB_ENGINE.get() {
    return Ok(engine.clone());
  }

  #[cfg(target_os = "windows")]
  struct DllDirGuard;

  #[cfg(target_os = "windows")]
  impl Drop for DllDirGuard {
    fn drop(&mut self) {
      unsafe {
        let _ = windows::Win32::System::LibraryLoader::SetDllDirectoryW(None);
      }
    }
  }

  #[cfg(target_os = "windows")]
  let _dll_dir_guard = {
    // Ensure sibling DLLs (libcrypto-3-x64.dll, libssl-3-x64.dll, libz.dll) are discoverable
    // without mutating process-wide PATH.
    if let Some(dir) = path.parent() {
      let wide: Vec<u16> = dir
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
      unsafe {
        let _ = windows::Win32::System::LibraryLoader::SetDllDirectoryW(
          windows::core::PCWSTR(wide.as_ptr()),
        );
      }
    }
    DllDirGuard
  };

  let lib = unsafe { Library::new(path) }
    .map_err(|e| format!("加载 TDLib 动态库失败 ({}): {e}", path.display()))?;

  let td_create_client_id: FnTdCreateClientId = unsafe {
    let s: Symbol<FnTdCreateClientId> = lib
      .get(b"td_create_client_id\0")
      .map_err(|e| format!("缺少符号 td_create_client_id: {e}"))?;
    *s
  };
  let td_send: FnTdSend = unsafe {
    let s: Symbol<FnTdSend> = lib
      .get(b"td_send\0")
      .map_err(|e| format!("缺少符号 td_send: {e}"))?;
    *s
  };
  let td_receive: FnTdReceive = unsafe {
    let s: Symbol<FnTdReceive> = lib
      .get(b"td_receive\0")
      .map_err(|e| format!("缺少符号 td_receive: {e}"))?;
    *s
  };
  let td_execute: FnTdExecute = unsafe {
    let s: Symbol<FnTdExecute> = lib
      .get(b"td_execute\0")
      .map_err(|e| format!("缺少符号 td_execute: {e}"))?;
    *s
  };

  // Reduce TDLib stdout noise to errors only.
  if let Ok(req) = CString::new(
    json!({
      "@type": "setLogVerbosityLevel",
      "new_verbosity_level": 1
    })
    .to_string(),
  ) {
    unsafe {
      (td_execute)(req.as_ptr());
    }
  }

  let bindings = Arc::new(TdLibBindings {
    _lib: lib,
    td_create_client_id,
    td_send,
    td_receive,
    td_execute,
  });
  let _ = TDLIB_ENGINE.set(bindings.clone());
  start_receive_loop_if_needed(bindings.clone());
  Ok(bindings)
}

fn start_receive_loop_if_needed(bindings: Arc<TdLibBindings>) {
  TDLIB_RECEIVE_STARTED.get_or_init(|| {
    std::thread::Builder::new()
      .name("tdlib-receive-loop".to_string())
      .spawn(move || loop {
        let ptr = unsafe { (bindings.td_receive)(0.5) };
        if ptr.is_null() {
          continue;
        }
        let cstr = unsafe { CStr::from_ptr(ptr) };
        let Ok(raw_json) = cstr.to_str() else {
          continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
          continue;
        };
        handle_tdlib_event(val);
      })
      .ok();
  });
}

fn td_execute_json(bindings: &TdLibBindings, req: &Value) -> Option<Value> {
  let cstr = CString::new(req.to_string()).ok()?;
  let ptr = unsafe { (bindings.td_execute)(cstr.as_ptr()) };
  if ptr.is_null() {
    return None;
  }
  let resp_str = unsafe { CStr::from_ptr(ptr) }.to_str().ok()?;
  serde_json::from_str::<Value>(resp_str).ok()
}

fn td_send_json(bindings: &TdLibBindings, client_id: i32, req: &Value) -> Result<(), String> {
  let cstr = CString::new(req.to_string()).map_err(|e| format!("构造 TDLib 请求失败: {e}"))?;
  unsafe {
    (bindings.td_send)(client_id, cstr.as_ptr());
  }
  Ok(())
}

pub fn get_tdlib_runtime_status(app_data_dir: &Path) -> TdlibRuntimeStatus {
  let (rid, pkg) = current_tdlib_nuget_target();
  let download_url = tdlib_nuget_download_url();
  let resolved = resolve_tdlib_path(app_data_dir);
  let loaded = TDLIB_ENGINE.get().is_some();
  let version = TDLIB_ENGINE.get().and_then(|b| {
    td_execute_json(b, &json!({ "@type": "getOption", "name": "version" }))
      .and_then(|v| v.get("value").and_then(|x| x.as_str()).map(|s| s.to_string()))
  });

  if let Some(ref p) = resolved {
    TdlibRuntimeStatus {
      available: true,
      loaded,
      path: Some(p.display().to_string()),
      version,
      platform_rid: rid.to_string(),
      package_name: pkg.to_string(),
      download_url,
      message: if loaded {
        "TDLib 运行时已就绪并加载".to_string()
      } else {
        "已检测到 TDLib 动态库".to_string()
      },
    }
  } else {
    TdlibRuntimeStatus {
      available: false,
      loaded: false,
      path: None,
      version: None,
      platform_rid: rid.to_string(),
      package_name: pkg.to_string(),
      download_url,
      message: format!("未检测到 {}，可一键在线下载安装", tdjson_filename()),
    }
  }
}

pub async fn ensure_tdlib_runtime(
  app_data_dir: &Path,
  proxy_url: Option<&Url>,
) -> Result<TdlibRuntimeStatus, String> {
  if let Some(existing) = resolve_tdlib_path(app_data_dir) {
    let bindings = load_tdlib_bindings(&existing)?;
    let _ = bindings;
    return Ok(get_tdlib_runtime_status(app_data_dir));
  }

  let (rid, _) = current_tdlib_nuget_target();
  let url = tdlib_nuget_download_url();
  let mut client_builder = crate::platform::new_reqwest_client_builder()
    .timeout(std::time::Duration::from_secs(120));
  if let Some(px) = proxy_url {
    let req_proxy = reqwest::Proxy::all(px.as_str())
      .map_err(|e| format!("配置下载代理失败 ({}): {e}", px.scheme()))?;
    client_builder = client_builder.proxy(req_proxy);
  }
  let client = client_builder
    .build()
    .map_err(|e| format!("创建下载客户端失败: {e}"))?;

  let resp = client
    .get(&url)
    .send()
    .await
    .map_err(|e| format!("下载 TDLib 运行时失败 ({url}): {e}"))?;
  if !resp.status().is_success() {
    return Err(format!("下载 TDLib 运行时返回 HTTP {}", resp.status()));
  }
  if let Some(len) = resp.content_length() {
    if len as usize > TDLIB_MAX_NUPKG_BYTES {
      return Err(format!("TDLib 下载包体积过大 ({len} bytes)，已拒绝下载"));
    }
  }
  let bytes = resp
    .bytes()
    .await
    .map_err(|e| format!("读取 TDLib 下载数据失败: {e}"))?;
  if bytes.len() > TDLIB_MAX_NUPKG_BYTES {
    return Err(format!("TDLib 下载包超出大小限制 ({} bytes)", bytes.len()));
  }

  if rid == "win-x64" {
    use sha2::{Digest, Sha256};
    let digest = format!("{:x}", Sha256::digest(bytes.as_ref()));
    if digest != TDLIB_WIN_X64_NUPKG_SHA256 {
      return Err(format!(
        "TDLib 运行时校验失败：SHA-256 不匹配 (got {digest})"
      ));
    }
  }

  let target_dir = tdlib_managed_dir(app_data_dir);
  let staging_dir = app_data_dir
    .join("runtime")
    .join(format!("tdlib.staging.{}", uuid::Uuid::new_v4()));
  fs::create_dir_all(&staging_dir)
    .map_err(|e| format!("创建 TDLib 临时目录失败: {e}"))?;

  let prefix = format!("runtimes/{rid}/native/");
  let extract_res = (|| -> Result<usize, String> {
    let reader = Cursor::new(bytes.as_ref());
    let mut archive =
      zip::ZipArchive::new(reader).map_err(|e| format!("解析 TDLib 压缩包失败: {e}"))?;
    let mut count = 0usize;
    for i in 0..archive.len() {
      let file = archive
        .by_index(i)
        .map_err(|e| format!("读取压缩条目失败: {e}"))?;
      let name = file.name().replace('\\', "/");
      if !name.starts_with(&prefix) || file.is_dir() {
        continue;
      }
      let Some(file_name) = Path::new(&name).file_name().and_then(|s| s.to_str()) else {
        continue;
      };
      if file_name.is_empty() || file_name.contains("..") {
        continue;
      }
      let lower_name = file_name.to_ascii_lowercase();
      if !(lower_name.ends_with(".dll")
        || lower_name.ends_with(".so")
        || lower_name.contains(".so.")
        || lower_name.ends_with(".dylib"))
      {
        continue;
      }
      if file.size() > TDLIB_MAX_ENTRY_BYTES {
        return Err(format!("解压条目 {file_name} 超出大小限制"));
      }
      let out_path = staging_dir.join(file_name);
      let mut out = fs::File::create(&out_path)
        .map_err(|e| format!("写入 {} 失败: {e}", out_path.display()))?;
      let mut limited = std::io::Read::take(file, TDLIB_MAX_ENTRY_BYTES + 1);
      let copied = std::io::copy(&mut limited, &mut out)
        .map_err(|e| format!("解压 {} 失败: {e}", out_path.display()))?;
      if copied > TDLIB_MAX_ENTRY_BYTES {
        return Err(format!("解压条目 {file_name} 实际大小超出限制"));
      }
      out.flush().ok();
      count += 1;
    }
    if count == 0 {
      return Err(format!("压缩包中未找到 {prefix} 原生库"));
    }
    Ok(count)
  })();

  if let Err(err) = extract_res {
    let _ = fs::remove_dir_all(&staging_dir);
    return Err(err);
  }

  fs::create_dir_all(&target_dir)
    .map_err(|e| format!("创建 TDLib 目标目录失败: {e}"))?;
  for entry in fs::read_dir(&staging_dir).map_err(|e| format!("读取临时目录失败: {e}"))? {
    let entry = entry.map_err(|e| format!("遍历临时目录失败: {e}"))?;
    let dst = target_dir.join(entry.file_name());
    if dst.exists() {
      let _ = fs::remove_file(&dst);
    }
    fs::rename(entry.path(), &dst).or_else(|_| fs::copy(entry.path(), &dst).map(|_| ()))
      .map_err(|e| format!("安装 {} 失败: {e}", dst.display()))?;
  }
  let _ = fs::remove_dir_all(&staging_dir);

  let dll_path = target_dir.join(tdjson_filename());
  if !dll_path.is_file() {
    return Err(format!("安装完成但未找到 {}", dll_path.display()));
  }
  load_tdlib_bindings(&dll_path)?;
  Ok(get_tdlib_runtime_status(app_data_dir))
}

fn render_qr_svg(link: &str) -> String {
  match QrCode::new(link.as_bytes()) {
    Ok(code) => code
      .render::<svg::Color>()
      .min_dimensions(220, 220)
      .dark_color(svg::Color("#0f172a"))
      .light_color(svg::Color("#ffffff"))
      .build(),
    Err(_) => String::new(),
  }
}

fn extract_message_text(msg: &Value) -> String {
  let Some(content) = msg.get("content") else {
    return String::new();
  };
  let ctype = content.get("@type").and_then(|v| v.as_str()).unwrap_or("");
  match ctype {
    "messageText" => content
      .get("text")
      .and_then(|t| t.get("text"))
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .to_string(),
    "messagePhoto" => {
      let cap = content
        .get("caption")
        .and_then(|c| c.get("text"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
      if cap.is_empty() { "[图片]".to_string() } else { format!("[图片] {cap}") }
    }
    "messageVideo" => "[视频]".to_string(),
    "messageDocument" => {
      let name = content
        .get("document")
        .and_then(|d| d.get("file_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("文件");
      format!("[文件: {name}]")
    }
    "messageVoiceNote" => "[语音]".to_string(),
    "messageSticker" => {
      let emoji = content
        .get("sticker")
        .and_then(|s| s.get("emoji"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
      format!("[贴纸 {emoji}]")
    }
    _ => format!("[{}]", ctype.trim_start_matches("message")),
  }
}

fn format_sender_name(msg: &Value, users: &HashMap<i64, String>, chats: &BTreeMap<i64, TelegramChatItem>) -> String {
  let Some(sender) = msg.get("sender_id") else {
    return "未知".to_string();
  };
  let stype = sender.get("@type").and_then(|v| v.as_str()).unwrap_or("");
  if stype == "messageSenderUser" {
    if let Some(uid) = sender.get("user_id").and_then(|v| v.as_i64()) {
      if let Some(name) = users.get(&uid) {
        return name.clone();
      }
      return format!("User#{uid}");
    }
  } else if stype == "messageSenderChat" {
    if let Some(cid) = sender.get("chat_id").and_then(|v| v.as_i64()) {
      if let Some(chat) = chats.get(&cid) {
        return chat.title.clone();
      }
      return format!("Chat#{cid}");
    }
  }
  "未知".to_string()
}

fn handle_tdlib_event(val: Value) {
  let Some(client_id) = val.get("@client_id").and_then(|v| v.as_i64()).map(|v| v as i32) else {
    return;
  };
  let reg = registry();
  let uuid = {
    let Ok(map) = reg.uuid_by_client_id.lock() else {
      return;
    };
    let Some(u) = map.get(&client_id) else {
      return;
    };
    u.clone()
  };

  let event_type = val.get("@type").and_then(|v| v.as_str()).unwrap_or("");
  let mut should_emit = false;
  let mut trigger_ready_fetch = false;
  let mut remove_closed_client = false;

  {
    let Ok(mut sessions) = reg.sessions_by_uuid.lock() else {
      return;
    };
    let Some(sess) = sessions.get_mut(&uuid) else {
      return;
    };
    if sess.client_id != client_id {
      return;
    }

    match event_type {
      "updateAuthorizationState" => {
        if let Some(state) = val.get("authorization_state") {
          let stype = state.get("@type").and_then(|v| v.as_str()).unwrap_or("");
          match stype {
            "authorizationStateWaitTdlibParameters" => {
              sess.auth_state = TelegramAuthState::WaitTdlibParameters;
              should_emit = true;
            }
            "authorizationStateWaitPhoneNumber" => {
              sess.auth_state = TelegramAuthState::WaitPhoneNumber;
              should_emit = true;
            }
            "authorizationStateWaitOtherDeviceConfirmation" => {
              let link = state
                .get("link")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
              let qr_svg = if link.is_empty() {
                String::new()
              } else {
                render_qr_svg(&link)
              };
              sess.auth_state = TelegramAuthState::WaitOtherDeviceConfirmation { link, qr_svg };
              should_emit = true;
            }
            "authorizationStateWaitCode" => {
              let code_type = state
                .get("code_info")
                .and_then(|c| c.get("type"))
                .and_then(|t| t.get("@type"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
              let timeout = state
                .get("code_info")
                .and_then(|c| c.get("timeout"))
                .and_then(|v| v.as_i64())
                .map(|v| v as i32);
              sess.auth_state = TelegramAuthState::WaitCode { code_type, timeout };
              should_emit = true;
            }
            "authorizationStateWaitPassword" => {
              let password_hint = state
                .get("password_hint")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
              let has_recovery_email_address = state
                .get("has_recovery_email_address")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
              sess.auth_state = TelegramAuthState::WaitPassword {
                password_hint,
                has_recovery_email_address,
              };
              should_emit = true;
            }
            "authorizationStateReady" => {
              sess.auth_state = TelegramAuthState::Ready;
              sess.last_error = None;
              trigger_ready_fetch = true;
              should_emit = true;
            }
            "authorizationStateLoggingOut" => {
              sess.auth_state = TelegramAuthState::LoggingOut;
              should_emit = true;
            }
            "authorizationStateClosed" => {
              sess.auth_state = TelegramAuthState::Closed;
              remove_closed_client = true;
              should_emit = true;
            }
            _ => {}
          }
        }
      }
      "user" => {
        if let Some(uid) = val.get("id").and_then(|v| v.as_i64()) {
          let first = val.get("first_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
          let last = val.get("last_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
          let display = format!("{} {}", first, last).trim().to_string();
          if !display.is_empty() {
            sess.users.insert(uid, display);
          }
          if val.get("@extra").and_then(|v| v.as_str()) == Some("getMe") {
            let username = val
              .get("usernames")
              .and_then(|u| u.get("editable_username"))
              .and_then(|v| v.as_str())
              .filter(|s| !s.is_empty())
              .map(|s| s.to_string())
              .or_else(|| {
                val.get("username")
                  .and_then(|v| v.as_str())
                  .filter(|s| !s.is_empty())
                  .map(|s| s.to_string())
              });
            let phone_number = val
              .get("phone_number")
              .and_then(|v| v.as_str())
              .filter(|s| !s.is_empty())
              .map(|s| s.to_string());
            sess.me = Some(TelegramUserProfile {
              id: uid,
              first_name: first,
              last_name: last,
              username,
              phone_number,
            });
            should_emit = true;
          }
        }
      }
      "updateUser" => {
        if let Some(user) = val.get("user") {
          if let Some(uid) = user.get("id").and_then(|v| v.as_i64()) {
            let first = user.get("first_name").and_then(|v| v.as_str()).unwrap_or("");
            let last = user.get("last_name").and_then(|v| v.as_str()).unwrap_or("");
            let display = format!("{} {}", first, last).trim().to_string();
            if !display.is_empty() {
              sess.users.insert(uid, display);
            }
          }
        }
      }
      "updateNewChat" => {
        if let Some(chat) = val.get("chat") {
          if let Some(cid) = chat.get("id").and_then(|v| v.as_i64()) {
            let title = chat.get("title").and_then(|v| v.as_str()).unwrap_or("未命名会话").to_string();
            let ctype = chat
              .get("type")
              .and_then(|t| t.get("@type"))
              .and_then(|v| v.as_str())
              .unwrap_or("chatTypePrivate")
              .trim_start_matches("chatType")
              .to_lowercase();
            let unread = chat.get("unread_count").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let order = chat
              .get("positions")
              .and_then(|p| p.as_array())
              .and_then(|arr| arr.first())
              .and_then(|pos| pos.get("order"))
              .and_then(|v| v.as_str())
              .and_then(|s| s.parse::<i64>().ok())
              .unwrap_or(0);
            let last_preview = chat.get("last_message").map(extract_message_text);
            let last_date = chat
              .get("last_message")
              .and_then(|m| m.get("date"))
              .and_then(|v| v.as_i64())
              .unwrap_or(0);
            sess.chats.insert(
              cid,
              TelegramChatItem {
                id: cid,
                title,
                chat_type: ctype,
                unread_count: unread,
                order,
                last_message_preview: last_preview,
                last_message_date: last_date,
              },
            );
            should_emit = true;
          }
        }
      }
      "updateChatTitle" => {
        if let (Some(cid), Some(title)) = (
          val.get("chat_id").and_then(|v| v.as_i64()),
          val.get("title").and_then(|v| v.as_str()),
        ) {
          if let Some(chat) = sess.chats.get_mut(&cid) {
            chat.title = title.to_string();
            should_emit = true;
          }
        }
      }
      "updateChatReadInbox" => {
        if let Some(cid) = val.get("chat_id").and_then(|v| v.as_i64()) {
          let unread = val.get("unread_count").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
          if let Some(chat) = sess.chats.get_mut(&cid) {
            chat.unread_count = unread;
            should_emit = true;
          }
        }
      }
      "updateChatPosition" => {
        if let Some(cid) = val.get("chat_id").and_then(|v| v.as_i64()) {
          let order = val
            .get("position")
            .and_then(|p| p.get("order"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
          if let Some(chat) = sess.chats.get_mut(&cid) {
            chat.order = order;
            should_emit = true;
          }
        }
      }
      "updateChatLastMessage" => {
        if let Some(cid) = val.get("chat_id").and_then(|v| v.as_i64()) {
          if let Some(chat) = sess.chats.get_mut(&cid) {
            if let Some(lm) = val.get("last_message") {
              chat.last_message_preview = Some(extract_message_text(lm));
              chat.last_message_date = lm.get("date").and_then(|v| v.as_i64()).unwrap_or(0);
            }
            if let Some(order) = val
              .get("positions")
              .and_then(|p| p.as_array())
              .and_then(|arr| arr.first())
              .and_then(|pos| pos.get("order"))
              .and_then(|v| v.as_str())
              .and_then(|s| s.parse::<i64>().ok())
            {
              chat.order = order;
            }
            should_emit = true;
          }
        }
      }
      "updateNewMessage" => {
        if let Some(msg) = val.get("message") {
          let cid = msg.get("chat_id").and_then(|v| v.as_i64()).unwrap_or(0);
          let mid = msg.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
          if cid != 0 && mid != 0 {
            let item = TelegramMessageItem {
              id: mid,
              chat_id: cid,
              sender_name: format_sender_name(msg, &sess.users, &sess.chats),
              is_outgoing: msg.get("is_outgoing").and_then(|v| v.as_bool()).unwrap_or(false),
              date: msg.get("date").and_then(|v| v.as_i64()).unwrap_or(0),
              text: extract_message_text(msg),
            };
            let list = sess.messages.entry(cid).or_default();
            if !list.iter().any(|m| m.id == mid) {
              list.push(item);
              list.sort_by_key(|m| m.id);
              if list.len() > 200 {
                let drop_n = list.len() - 200;
                list.drain(0..drop_n);
              }
            }
            should_emit = true;
          }
        }
      }
      "messages" => {
        if let Some(arr) = val.get("messages").and_then(|v| v.as_array()) {
          for msg in arr {
            let cid = msg.get("chat_id").and_then(|v| v.as_i64()).unwrap_or(0);
            let mid = msg.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
            if cid != 0 && mid != 0 {
              let item = TelegramMessageItem {
                id: mid,
                chat_id: cid,
                sender_name: format_sender_name(msg, &sess.users, &sess.chats),
                is_outgoing: msg.get("is_outgoing").and_then(|v| v.as_bool()).unwrap_or(false),
                date: msg.get("date").and_then(|v| v.as_i64()).unwrap_or(0),
                text: extract_message_text(msg),
              };
              let list = sess.messages.entry(cid).or_default();
              if !list.iter().any(|m| m.id == mid) {
                list.push(item);
              }
            }
          }
          for list in sess.messages.values_mut() {
            list.sort_by_key(|m| m.id);
          }
          should_emit = true;
        }
      }
      "userFullInfo" => {
        if val.get("@extra").and_then(|v| v.as_str()) == Some("getMyFullInfo") {
          let bio = val
            .get("bio")
            .and_then(|b| b.get("text"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
          sess.bio = Some(bio);
          should_emit = true;
        }
      }
      "sessions" => {
        if let Some(arr) = val.get("sessions").and_then(|v| v.as_array()) {
          sess.active_sessions = arr
            .iter()
            .map(|s| TelegramActiveSession {
              id: s
                .get("id")
                .and_then(|v| v.as_str().map(|x| x.to_string()).or_else(|| v.as_i64().map(|n| n.to_string())))
                .unwrap_or_default(),
              is_current: s.get("is_current").and_then(|v| v.as_bool()).unwrap_or(false),
              device_model: s.get("device_model").and_then(|v| v.as_str()).unwrap_or("").to_string(),
              platform: s.get("platform").and_then(|v| v.as_str()).unwrap_or("").to_string(),
              system_version: s.get("system_version").and_then(|v| v.as_str()).unwrap_or("").to_string(),
              application_name: s.get("application_name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
              application_version: s.get("application_version").and_then(|v| v.as_str()).unwrap_or("").to_string(),
              country: s.get("country").and_then(|v| v.as_str()).unwrap_or("").to_string(),
              ip: s.get("ip_address").and_then(|v| v.as_str()).unwrap_or("").to_string(),
              last_active_date: s.get("last_active_date").and_then(|v| v.as_i64()).unwrap_or(0),
            })
            .collect();
          should_emit = true;
        }
      }
      "storageStatisticsFast" => {
        let files = val.get("files_size").and_then(|v| v.as_i64()).unwrap_or(0);
        let db = val.get("database_size").and_then(|v| v.as_i64()).unwrap_or(0);
        let lang = val
          .get("language_pack_database_size")
          .and_then(|v| v.as_i64())
          .unwrap_or(0);
        let log = val.get("log_size").and_then(|v| v.as_i64()).unwrap_or(0);
        let bytes = files.saturating_add(db).saturating_add(lang).saturating_add(log);
        let mb = (bytes as f64) / (1024.0 * 1024.0);
        sess.storage_summary = Some(format!("{mb:.2} MB"));
        should_emit = true;
      }
      "storageStatistics" => {
        let bytes = val.get("size").and_then(|v| v.as_i64()).unwrap_or(0);
        let mb = (bytes as f64) / (1024.0 * 1024.0);
        sess.storage_summary = Some(format!("{mb:.2} MB"));
        should_emit = true;
      }
      "error" => {
        let code = val.get("code").and_then(|v| v.as_i64()).unwrap_or(0);
        let message = val.get("message").and_then(|v| v.as_str()).unwrap_or("TDLib 错误");
        sess.last_error = Some(format!("[{code}] {message}"));
        should_emit = true;
      }
      _ => {}
    }
  }

  if remove_closed_client {
    if let Ok(mut map) = reg.uuid_by_client_id.lock() {
      if map.get(&client_id).is_some_and(|u| u == &uuid) {
        map.remove(&client_id);
      }
    }
  }

  if trigger_ready_fetch {
    if let Some(bindings) = TDLIB_ENGINE.get() {
      let _ = td_send_json(bindings, client_id, &json!({ "@type": "getMe", "@extra": "getMe" }));
      let _ = td_send_json(
        bindings,
        client_id,
        &json!({ "@type": "loadChats", "chat_list": { "@type": "chatListMain" }, "limit": 50 }),
      );
    }
  }

  if should_emit {
    reg.emit_update(&uuid);
  }
}

fn build_tdlib_proxy_request(proxy_url: &Url) -> Result<(Value, String), String> {
  let scheme = proxy_url.scheme().to_ascii_lowercase();
  let host = proxy_url
    .host_str()
    .ok_or_else(|| "代理地址缺少主机名".to_string())?;
  let port = proxy_url
    .port_or_known_default()
    .ok_or_else(|| "代理地址缺少端口".to_string())?;
  let username = proxy_url.username();
  let password = proxy_url.password().unwrap_or("");

  let proxy_type = match scheme.as_str() {
    "socks5" | "socks5h" => json!({
      "@type": "proxyTypeSocks5",
      "username": username,
      "password": password
    }),
    "http" => json!({
      "@type": "proxyTypeHttp",
      "username": username,
      "password": password,
      "http_only": false
    }),
    other => {
      return Err(format!("TDLib 仅支持 SOCKS5/HTTP 本地出口，当前协议不受支持: {other}"));
    }
  };

  let label = format!("{} {}:{}", scheme.to_uppercase(), host, port);
  let req = json!({
    "@type": "addProxy",
    "proxy": {
      "@type": "proxy",
      "server": host,
      "port": port,
      "type": proxy_type
    },
    "enable": true
  });
  Ok((req, label))
}

fn resolve_or_create_tg_db_key(profile_dir: &Path, db_dir: &Path) -> Result<String, String> {
  let key_path = profile_dir.join(".tg_db_key");
  if key_path.is_file() {
    let raw = fs::read_to_string(&key_path)
      .map_err(|e| format!("读取 Telegram 数据库密钥失败: {e}"))?;
    let trimmed = raw.trim().to_string();
    if !trimmed.is_empty() {
      return Ok(trimmed);
    }
  }
  // Backward compatibility: if an existing unencrypted tg_db already exists without key file, keep empty key.
  if db_dir.join("td.binlog").is_file() {
    return Ok(String::new());
  }
  let mut buf = [0u8; 32];
  rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut buf);
  let hex_key: String = buf.iter().map(|b| format!("{b:02x}")).collect();
  fs::write(&key_path, &hex_key)
    .map_err(|e| format!("写入 Telegram 数据库密钥失败: {e}"))?;
  Ok(hex_key)
}

pub fn start_telegram_session(
  app: &AppHandle,
  app_data_dir: &Path,
  profiles_dir: &Path,
  account: &AccountRecord,
  fingerprint: &TelegramFingerprint,
  effective_proxy: Option<&Url>,
) -> Result<TelegramAccountSnapshot, String> {
  let reg = registry();
  reg.set_app_handle(app.clone());

  let dll_path = resolve_tdlib_path(app_data_dir)
    .ok_or_else(|| format!("未检测到 {}，请先点击安装 TDLib 运行时", tdjson_filename()))?;
  let bindings = load_tdlib_bindings(&dll_path)?;

  let profile_dir = profiles_dir.join(&account.uuid);
  let (db_dir, files_dir) = telegram_profile_dirs(&profile_dir);
  fs::create_dir_all(&db_dir).map_err(|e| format!("创建 tg_db 目录失败: {e}"))?;
  fs::create_dir_all(&files_dir).map_err(|e| format!("创建 tg_files 目录失败: {e}"))?;
  let db_key = resolve_or_create_tg_db_key(&profile_dir, &db_dir)?;

  let proxy_req_and_label = match effective_proxy {
    Some(px) => Some(build_tdlib_proxy_request(px)?),
    None => None,
  };
  let proxy_status = proxy_req_and_label
    .as_ref()
    .map(|(_, label)| label.clone())
    .unwrap_or_else(|| "直连 (未配置代理)".to_string());

  let (client_id, old_client_id) = {
    let mut sessions = reg
      .sessions_by_uuid
      .lock()
      .map_err(|_| "TDLib 会话锁异常".to_string())?;
    if let Some(existing) = sessions.get(&account.uuid) {
      if !matches!(existing.auth_state, TelegramAuthState::Closed | TelegramAuthState::Stopped) {
        return Ok(existing.to_snapshot(true));
      }
    }
    let old_cid = sessions.get(&account.uuid).map(|s| s.client_id);
    let cid = unsafe { (bindings.td_create_client_id)() };
    sessions.insert(
      account.uuid.clone(),
      AccountSessionState {
        client_id: cid,
        uuid: account.uuid.clone(),
        auth_state: TelegramAuthState::WaitTdlibParameters,
        proxy_status: proxy_status.clone(),
        me: None,
        bio: None,
        active_sessions: Vec::new(),
        storage_summary: None,
        chats: BTreeMap::new(),
        messages: BTreeMap::new(),
        users: HashMap::new(),
        last_error: None,
        fingerprint: Some(fingerprint.clone()),
      },
    );
    (cid, old_cid)
  };

  {
    let mut map = reg
      .uuid_by_client_id
      .lock()
      .map_err(|_| "TDLib 会话映射锁异常".to_string())?;
    if let Some(old_cid) = old_client_id {
      map.remove(&old_cid);
    }
    map.insert(client_id, account.uuid.clone());
  }

  if let Some((proxy_req, _)) = proxy_req_and_label {
    td_send_json(&bindings, client_id, &proxy_req)?;
  } else {
    td_send_json(&bindings, client_id, &json!({ "@type": "disableProxy" }))?;
  }

  let api_id = fingerprint.api_id.unwrap_or(DEFAULT_TG_API_ID);
  let api_hash = fingerprint
    .api_hash
    .as_deref()
    .filter(|s| !s.trim().is_empty())
    .unwrap_or(DEFAULT_TG_API_HASH);

  let params_req = json!({
    "@type": "setTdlibParameters",
    "use_test_dc": false,
    "database_directory": db_dir.to_string_lossy(),
    "files_directory": files_dir.to_string_lossy(),
    "database_encryption_key": db_key,
    "use_file_database": true,
    "use_chat_info_database": true,
    "use_message_database": true,
    "use_secret_chats": false,
    "api_id": api_id,
    "api_hash": api_hash,
    "system_language_code": fingerprint.system_language_code,
    "device_model": fingerprint.device_model,
    "system_version": fingerprint.system_version,
    "application_version": fingerprint.application_version,
  });
  td_send_json(&bindings, client_id, &params_req)?;

  get_telegram_account_snapshot(app_data_dir, &account.uuid, Some(fingerprint.clone()), proxy_status)
}

pub fn get_telegram_account_snapshot(
  app_data_dir: &Path,
  uuid: &str,
  fallback_fp: Option<TelegramFingerprint>,
  fallback_proxy_status: String,
) -> Result<TelegramAccountSnapshot, String> {
  let runtime_available = resolve_tdlib_path(app_data_dir).is_some();
  let reg = registry();
  let sessions = reg
    .sessions_by_uuid
    .lock()
    .map_err(|_| "TDLib 会话锁异常".to_string())?;
  if let Some(sess) = sessions.get(uuid) {
    Ok(sess.to_snapshot(runtime_available))
  } else {
    Ok(TelegramAccountSnapshot {
      uuid: uuid.to_string(),
      running: false,
      client_id: None,
      auth_state: TelegramAuthState::Stopped,
      proxy_status: fallback_proxy_status,
      me: None,
      bio: None,
      active_sessions: Vec::new(),
      storage_summary: None,
      chats: Vec::new(),
      active_chat_messages: BTreeMap::new(),
      last_error: None,
      fingerprint: fallback_fp,
      runtime_available,
    })
  }
}

fn send_for_uuid(uuid: &str, req: &Value) -> Result<(), String> {
  let bindings = TDLIB_ENGINE
    .get()
    .ok_or_else(|| "TDLib 运行时尚未加载".to_string())?;
  let client_id = {
    let reg = registry();
    let sessions = reg
      .sessions_by_uuid
      .lock()
      .map_err(|_| "TDLib 会话锁异常".to_string())?;
    let sess = sessions
      .get(uuid)
      .ok_or_else(|| "该 Telegram 账号尚未启动客户端".to_string())?;
    sess.client_id
  };
  td_send_json(bindings, client_id, req)
}

pub fn request_qr_login(uuid: &str) -> Result<(), String> {
  send_for_uuid(
    uuid,
    &json!({
      "@type": "requestQrCodeAuthentication",
      "other_user_ids": []
    }),
  )
}

pub fn send_phone_number(uuid: &str, phone_number: &str) -> Result<(), String> {
  let clean = phone_number.trim();
  if clean.is_empty() {
    return Err("请输入手机号（包含国际区号，如 +86... 或 +1...）".to_string());
  }
  send_for_uuid(
    uuid,
    &json!({
      "@type": "setAuthenticationPhoneNumber",
      "phone_number": clean,
      "settings": {
        "@type": "phoneNumberAuthenticationSettings",
        "allow_flash_call": false,
        "allow_missed_call": false,
        "is_current_phone_number": false,
        "allow_sms_retriever_api": false
      }
    }),
  )
}

pub fn submit_auth_code(uuid: &str, code: &str) -> Result<(), String> {
  let clean = code.trim();
  if clean.is_empty() {
    return Err("请输入收到的验证码".to_string());
  }
  send_for_uuid(
    uuid,
    &json!({
      "@type": "checkAuthenticationCode",
      "code": clean
    }),
  )
}

pub fn submit_auth_password(uuid: &str, password: &str) -> Result<(), String> {
  send_for_uuid(
    uuid,
    &json!({
      "@type": "checkAuthenticationPassword",
      "password": password
    }),
  )
}

pub fn logout_telegram(uuid: &str) -> Result<(), String> {
  send_for_uuid(uuid, &json!({ "@type": "logOut" }))
}

pub fn stop_telegram_session(uuid: &str) -> Result<(), String> {
  let _ = send_for_uuid(uuid, &json!({ "@type": "close" }));
  Ok(())
}

pub fn destroy_telegram_session(uuid: &str) {
  let reg = registry();
  let removed_cid = {
    let Ok(mut sessions) = reg.sessions_by_uuid.lock() else {
      return;
    };
    sessions.remove(uuid).map(|s| s.client_id)
  };
  if let Some(cid) = removed_cid {
    if let Ok(mut map) = reg.uuid_by_client_id.lock() {
      map.remove(&cid);
    }
    if let Some(bindings) = TDLIB_ENGINE.get() {
      let _ = td_send_json(bindings, cid, &json!({ "@type": "close" }));
    }
  }
}

pub fn shutdown_all_telegram_sessions() {
  let reg = registry();
  let all_cids: Vec<i32> = {
    let Ok(mut sessions) = reg.sessions_by_uuid.lock() else {
      return;
    };
    sessions.drain().map(|(_, s)| s.client_id).collect()
  };
  if let Ok(mut map) = reg.uuid_by_client_id.lock() {
    map.clear();
  }
  if let Some(bindings) = TDLIB_ENGINE.get() {
    for cid in all_cids {
      let _ = td_send_json(bindings, cid, &json!({ "@type": "close" }));
    }
  }
}

pub fn load_chats(uuid: &str, limit: i32) -> Result<(), String> {
  send_for_uuid(
    uuid,
    &json!({
      "@type": "loadChats",
      "chat_list": { "@type": "chatListMain" },
      "limit": limit.clamp(1, 100)
    }),
  )
}

pub fn get_chat_history(uuid: &str, chat_id: i64, limit: i32) -> Result<(), String> {
  send_for_uuid(
    uuid,
    &json!({
      "@type": "getChatHistory",
      "chat_id": chat_id,
      "from_message_id": 0,
      "offset": 0,
      "limit": limit.clamp(1, 100),
      "only_local": false
    }),
  )
}

pub fn send_text_message(uuid: &str, chat_id: i64, text: &str) -> Result<(), String> {
  let clean = text.trim();
  if clean.is_empty() {
    return Err("消息内容不能为空".to_string());
  }
  send_for_uuid(
    uuid,
    &json!({
      "@type": "sendMessage",
      "chat_id": chat_id,
      "input_message_content": {
        "@type": "inputMessageText",
        "text": {
          "@type": "formattedText",
          "text": clean
        }
      }
    }),
  )
}

pub fn fetch_settings_data(uuid: &str) -> Result<(), String> {
  let my_uid = {
    let reg = registry();
    let sessions = reg
      .sessions_by_uuid
      .lock()
      .map_err(|_| "TDLib 会话锁异常".to_string())?;
    sessions.get(uuid).and_then(|s| s.me.as_ref().map(|m| m.id))
  };
  send_for_uuid(uuid, &json!({ "@type": "getMe", "@extra": "getMe" }))?;
  if let Some(uid) = my_uid {
    send_for_uuid(
      uuid,
      &json!({ "@type": "getUserFullInfo", "user_id": uid, "@extra": "getMyFullInfo" }),
    )?;
  }
  send_for_uuid(uuid, &json!({ "@type": "getActiveSessions" }))?;
  send_for_uuid(uuid, &json!({ "@type": "getStorageStatisticsFast" }))?;
  Ok(())
}

pub fn update_profile(
  uuid: &str,
  first_name: &str,
  last_name: &str,
  bio: &str,
  username: Option<&str>,
) -> Result<(), String> {
  let fn_clean = first_name.trim();
  if fn_clean.is_empty() {
    return Err("名字 (First Name) 不能为空".to_string());
  }
  send_for_uuid(
    uuid,
    &json!({
      "@type": "setName",
      "first_name": fn_clean,
      "last_name": last_name.trim()
    }),
  )?;
  send_for_uuid(
    uuid,
    &json!({
      "@type": "setBio",
      "bio": bio.trim()
    }),
  )?;
  if let Some(uname) = username {
    let clean_u = uname.trim().trim_start_matches('@');
    send_for_uuid(
      uuid,
      &json!({
        "@type": "setUsername",
        "username": clean_u
      }),
    )?;
  }
  let _ = fetch_settings_data(uuid);
  Ok(())
}

pub fn terminate_device_session(uuid: &str, session_id: &str) -> Result<(), String> {
  let sid: i64 = session_id
    .trim()
    .parse()
    .map_err(|_| "无效的设备会话 ID".to_string())?;
  send_for_uuid(
    uuid,
    &json!({
      "@type": "terminateSession",
      "session_id": sid
    }),
  )?;
  send_for_uuid(uuid, &json!({ "@type": "getActiveSessions" }))?;
  Ok(())
}

pub fn terminate_other_sessions(uuid: &str) -> Result<(), String> {
  send_for_uuid(uuid, &json!({ "@type": "terminateAllOtherSessions" }))?;
  send_for_uuid(uuid, &json!({ "@type": "getActiveSessions" }))?;
  Ok(())
}

pub fn optimize_storage(uuid: &str) -> Result<(), String> {
  send_for_uuid(
    uuid,
    &json!({
      "@type": "optimizeStorage",
      "size": -1,
      "ttl": 7 * 24 * 3600,
      "count": -1,
      "immunity_delay": 0,
      "file_types": [],
      "chat_ids": [],
      "exclude_chat_ids": [],
      "return_deleted_file_statistics": false,
      "chat_limit": 100
    }),
  )?;
  send_for_uuid(uuid, &json!({ "@type": "getStorageStatisticsFast" }))?;
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::storage::generate_telegram_fingerprint;

  #[test]
  fn fingerprint_matches_timezone_locale_and_locks() {
    let fp_cn = generate_telegram_fingerprint(Some("Asia/Shanghai"));
    assert_eq!(fp_cn.system_language_code, "zh-CN");
    assert!(!fp_cn.device_model.is_empty());
    assert!(!fp_cn.system_version.is_empty());
    assert!(!fp_cn.application_version.is_empty());
    assert!(fp_cn.locked_at_ms > 0);

    let fp_us = generate_telegram_fingerprint(Some("America/New_York"));
    assert_eq!(fp_us.system_language_code, "en-US");
  }

  #[test]
  fn proxy_builder_maps_socks5_and_http() {
    let s5 = Url::parse("socks5://user1:pass1@127.0.0.1:10808").unwrap();
    let (req, label) = build_tdlib_proxy_request(&s5).unwrap();
    assert_eq!(req["@type"], "addProxy");
    assert_eq!(req["proxy"]["@type"], "proxy");
    assert_eq!(req["proxy"]["port"], 10808);
    assert_eq!(req["proxy"]["type"]["@type"], "proxyTypeSocks5");
    assert_eq!(req["proxy"]["type"]["username"], "user1");
    assert!(label.contains("SOCKS5"));

    let http = Url::parse("http://127.0.0.1:7890").unwrap();
    let (req2, _) = build_tdlib_proxy_request(&http).unwrap();
    assert_eq!(req2["proxy"]["type"]["@type"], "proxyTypeHttp");
    assert_eq!(req2["proxy"]["type"]["http_only"], false);
  }

  #[test]
  fn qr_svg_renders_valid_svg() {
    let svg = render_qr_svg("tg://login?token=test123");
    assert!(svg.contains("<svg"));
    assert!(svg.contains("</svg>"));

    let state = TelegramAuthState::WaitOtherDeviceConfirmation {
      link: "tg://login?token=test123".to_string(),
      qr_svg: svg,
    };
    let v = serde_json::to_value(&state).unwrap();
    assert_eq!(v["kind"], "waitOtherDeviceConfirmation");
    assert!(v["qrSvg"].as_str().is_some_and(|s| s.contains("<svg")));
  }

  #[test]
  fn proxy_builder_rejects_unsupported_schemes() {
    let https_px = Url::parse("https://127.0.0.1:8443").unwrap();
    assert!(build_tdlib_proxy_request(&https_px).is_err());
    let vless_px = Url::parse("vless://127.0.0.1:443").unwrap();
    assert!(build_tdlib_proxy_request(&vless_px).is_err());
  }

  #[test]
  fn handle_tdlib_event_state_machine_and_stale_client_isolation() {
    let reg = registry();
    let test_uuid = format!("test-tg-{}", uuid::Uuid::new_v4());
    let new_cid = 910_002;
    let stale_cid = 910_001;
    {
      let mut sessions = reg.sessions_by_uuid.lock().unwrap();
      sessions.insert(
        test_uuid.clone(),
        AccountSessionState {
          client_id: new_cid,
          uuid: test_uuid.clone(),
          auth_state: TelegramAuthState::WaitTdlibParameters,
          proxy_status: "SOCKS5 127.0.0.1:1080".to_string(),
          me: None,
          bio: None,
          active_sessions: Vec::new(),
          storage_summary: None,
          chats: BTreeMap::new(),
          messages: BTreeMap::new(),
          users: HashMap::new(),
          last_error: None,
          fingerprint: None,
        },
      );
    }
    {
      let mut map = reg.uuid_by_client_id.lock().unwrap();
      map.insert(stale_cid, test_uuid.clone());
      map.insert(new_cid, test_uuid.clone());
    }

    // Stale client_id closing must NOT overwrite active session!
    handle_tdlib_event(json!({
      "@type": "updateAuthorizationState",
      "@client_id": stale_cid,
      "authorization_state": { "@type": "authorizationStateClosed" }
    }));
    {
      let sessions = reg.sessions_by_uuid.lock().unwrap();
      assert!(matches!(
        sessions.get(&test_uuid).unwrap().auth_state,
        TelegramAuthState::WaitTdlibParameters
      ));
    }

    // Valid state transitions -> Ready -> messages capped at 200 & deduplicated
    handle_tdlib_event(json!({
      "@type": "updateAuthorizationState",
      "@client_id": new_cid,
      "authorization_state": { "@type": "authorizationStateReady" }
    }));
    for i in 1..=205 {
      handle_tdlib_event(json!({
        "@type": "updateNewMessage",
        "@client_id": new_cid,
        "message": {
          "id": i,
          "chat_id": 1001,
          "is_outgoing": i % 2 == 0,
          "date": 1700000000 + i,
          "sender_id": { "@type": "messageSenderUser", "user_id": 42 },
          "content": { "@type": "messageText", "text": { "text": format!("msg-{i}") } }
        }
      }));
    }
    // Duplicate message id should not increase count
    handle_tdlib_event(json!({
      "@type": "updateNewMessage",
      "@client_id": new_cid,
      "message": {
        "id": 205,
        "chat_id": 1001,
        "is_outgoing": false,
        "date": 1700000205,
        "sender_id": { "@type": "messageSenderUser", "user_id": 42 },
        "content": { "@type": "messageText", "text": { "text": "msg-205" } }
      }
    }));

    {
      let sessions = reg.sessions_by_uuid.lock().unwrap();
      let sess = sessions.get(&test_uuid).unwrap();
      assert!(matches!(sess.auth_state, TelegramAuthState::Ready));
      let msgs = sess.messages.get(&1001).unwrap();
      assert_eq!(msgs.len(), 200);
      assert_eq!(msgs.first().unwrap().id, 6);
      assert_eq!(msgs.last().unwrap().id, 205);
    }

    destroy_telegram_session(&test_uuid);
    let _ = reg.uuid_by_client_id.lock().unwrap().remove(&stale_cid);
  }
}
