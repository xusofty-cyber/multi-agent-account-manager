use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::storage::{McpServerConfig, McpTransportKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ToolOpCategory {
  Read,
  Write,
  Exec,
  Credentials,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ApprovalPolicy {
  Allow,
  Ask,
  Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceRuleEntry {
  pub workspace_root: String,
  pub category: ToolOpCategory,
  pub policy: ApprovalPolicy,
  pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceGuardConfig {
  #[serde(default)]
  pub allowed_roots: Vec<String>,
  #[serde(default = "default_read_policy")]
  pub read_policy: ApprovalPolicy,
  #[serde(default = "default_ask_policy")]
  pub write_policy: ApprovalPolicy,
  #[serde(default = "default_ask_policy")]
  pub exec_policy: ApprovalPolicy,
  #[serde(default)]
  pub rules: Vec<WorkspaceRuleEntry>,
}

fn default_read_policy() -> ApprovalPolicy {
  ApprovalPolicy::Allow
}

fn default_ask_policy() -> ApprovalPolicy {
  ApprovalPolicy::Ask
}

impl Default for WorkspaceGuardConfig {
  fn default() -> Self {
    Self {
      allowed_roots: Vec::new(),
      read_policy: ApprovalPolicy::Allow,
      write_policy: ApprovalPolicy::Ask,
      exec_policy: ApprovalPolicy::Ask,
      rules: Vec::new(),
    }
  }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceAuditEntry {
  pub ts_ms: u64,
  pub caller: String,
  pub tool: String,
  pub category: ToolOpCategory,
  pub target: String,
  pub decision: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredMcpSourceItem {
  pub source: String,
  pub config: McpServerConfig,
}

static GUARD_STATE: OnceLock<Mutex<WorkspaceGuardState>> = OnceLock::new();
static AUDIT_IO_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

struct WorkspaceGuardState {
  data_dir: Option<PathBuf>,
  config: WorkspaceGuardConfig,
}

fn now_ms() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_millis() as u64)
    .unwrap_or(0)
}

fn state_lock() -> &'static Mutex<WorkspaceGuardState> {
  GUARD_STATE.get_or_init(|| {
    Mutex::new(WorkspaceGuardState {
      data_dir: None,
      config: WorkspaceGuardConfig::default(),
    })
  })
}

fn audit_io_lock() -> &'static Mutex<()> {
  AUDIT_IO_LOCK.get_or_init(|| Mutex::new(()))
}

pub fn init_workspace_guard(app_data_dir: &Path) {
  let cfg_path = app_data_dir.join("workspace_guard_rules.json");
  let loaded = fs::read_to_string(&cfg_path)
    .ok()
    .and_then(|s| serde_json::from_str::<WorkspaceGuardConfig>(&s).ok())
    .unwrap_or_default();
  if let Ok(mut guard) = state_lock().lock() {
    guard.data_dir = Some(app_data_dir.to_path_buf());
    guard.config = loaded;
  }
}

pub fn get_guard_config() -> WorkspaceGuardConfig {
  state_lock()
    .lock()
    .map(|g| g.config.clone())
    .unwrap_or_default()
}

pub fn save_guard_config(next: WorkspaceGuardConfig) -> Result<WorkspaceGuardConfig, String> {
  let mut guard = state_lock()
    .lock()
    .map_err(|_| "工作区安全配置锁异常".to_string())?;
  guard.config = next.clone();
  if let Some(dir) = &guard.data_dir {
    let cfg_path = dir.join("workspace_guard_rules.json");
    let raw = serde_json::to_string_pretty(&next).map_err(|e| e.to_string())?;
    fs::write(cfg_path, raw).map_err(|e| format!("保存工作区策略失败: {e}"))?;
  }
  Ok(next)
}

/// 判断路径是否命中敏感文件黑名单（.git / .env / 私钥 / 本程序凭据库）
pub fn is_sensitive_path(path: &Path) -> bool {
  for comp in path.components() {
    if let Component::Normal(os_name) = comp {
      let lower = os_name.to_string_lossy().to_ascii_lowercase();
      if lower == ".git"
        || lower == ".ssh"
        || lower == ".aws"
        || lower == ".gnupg"
        || lower == ".kube"
        || lower == ".docker"
      {
        return true;
      }
      if lower == "cookie_vault.json"
        || lower == "cookie_vault.enc"
        || lower == ".vault_key"
        || lower == "workspace_guard_rules.json"
        || lower == "workspace_audit.jsonl"
        || lower == "accounts.json"
        || lower == "secrets.json"
        || lower == ".netrc"
        || lower == ".git-credentials"
      {
        return true;
      }
    }
  }
  if let Some(file_name) = path.file_name().and_then(|s| s.to_str()) {
    let lower = file_name.to_ascii_lowercase();
    if lower == ".env"
      || lower.starts_with(".env.")
      || lower.ends_with(".pem")
      || lower.ends_with(".key")
      || lower.ends_with(".p12")
      || lower.ends_with(".pfx")
      || lower == "id_rsa"
      || lower == "id_ed25519"
    {
      return true;
    }
  }
  false
}

fn expand_tilde(raw: &str) -> String {
  let trimmed = raw.trim();
  if trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\") {
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
      let rest = trimmed.trim_start_matches('~').trim_start_matches(['/', '\\']);
      return PathBuf::from(home).join(rest).to_string_lossy().to_string();
    }
  }
  trimmed.to_string()
}

/// 词法规范化路径（消除 `.` 与 `..`）
fn lexical_normalize(path: &Path) -> PathBuf {
  let mut out = PathBuf::new();
  for comp in path.components() {
    match comp {
      Component::CurDir => {}
      Component::ParentDir => {
        if !matches!(
          out.components().next_back(),
          Some(Component::RootDir | Component::Prefix(_))
        ) {
          if matches!(out.components().next_back(), Some(Component::Normal(_))) {
            out.pop();
          } else {
            out.push(comp);
          }
        }
      }
      other => out.push(other),
    }
  }
  out
}

/// 将目标路径规范化并校验其是否严格位于允许的工作区根目录内，防止 `..` 或符号链接逃逸
pub fn resolve_safe_path(workspace_root: &Path, target: &str) -> Result<PathBuf, String> {
  let root_canon = fs::canonicalize(workspace_root)
    .map_err(|e| format!("工作区根目录不可访问 ({}): {e}", workspace_root.display()))?;
  let expanded = expand_tilde(target);
  let raw_target = Path::new(&expanded);
  let joined = if raw_target.is_absolute() {
    lexical_normalize(raw_target)
  } else {
    lexical_normalize(&root_canon.join(raw_target))
  };

  if !joined.starts_with(&root_canon) {
    return Err(format!(
      "越权路径拒绝：{} 不在工作区 {} 内",
      joined.display(),
      root_canon.display()
    ));
  }

  let resolved = if joined.exists() {
    fs::canonicalize(&joined).map_err(|e| format!("路径解析失败: {e}"))?
  } else {
    let mut existing = joined.as_path();
    let mut tail_parts: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
      if let Some(name) = existing.file_name() {
        tail_parts.push(name.to_os_string());
      } else {
        break;
      }
      match existing.parent() {
        Some(p) => existing = p,
        None => break,
      }
    }
    let mut base = fs::canonicalize(existing).map_err(|e| format!("父目录解析失败: {e}"))?;
    for part in tail_parts.into_iter().rev() {
      base.push(part);
    }
    base
  };

  if !resolved.starts_with(&root_canon) {
    return Err(format!(
      "符号链接逃逸拒绝：{} 不在工作区 {} 内",
      resolved.display(),
      root_canon.display()
    ));
  }
  if is_sensitive_path(&resolved) {
    return Err(format!(
      "敏感路径拦截：{} 属于受保护凭据/配置，禁止 AI 访问",
      resolved.display()
    ));
  }
  Ok(resolved)
}

pub fn classify_tool_category(tool_name: &str) -> ToolOpCategory {
  let lower = tool_name.trim().to_ascii_lowercase();
  if lower.contains("secret") || lower.contains("credential") || lower.contains("vault") || lower.contains("payment") {
    return ToolOpCategory::Credentials;
  }
  if lower.contains("shell") || lower.contains("exec") || lower.contains("run_") || lower.contains("command") {
    return ToolOpCategory::Exec;
  }
  if lower.contains("write")
    || lower.contains("edit")
    || lower.contains("delete")
    || lower.contains("remove")
    || lower.contains("mkdir")
    || lower.contains("click")
    || lower.contains("type")
  {
    return ToolOpCategory::Write;
  }
  ToolOpCategory::Read
}

pub fn classify_tool_category_with_args(tool_name: &str, args: &Value) -> ToolOpCategory {
  let lower = tool_name.trim().to_ascii_lowercase();
  if lower == "desktop_file" {
    let act = args
      .get("action")
      .and_then(|v| v.as_str())
      .unwrap_or("read")
      .trim()
      .to_ascii_lowercase();
    if matches!(act.as_str(), "write" | "append" | "edit" | "delete" | "remove" | "mkdir") {
      return ToolOpCategory::Write;
    }
    return ToolOpCategory::Read;
  }
  classify_tool_category(tool_name)
}

pub fn evaluate_policy(category: ToolOpCategory, workspace_root: Option<&str>) -> ApprovalPolicy {
  if category == ToolOpCategory::Credentials {
    return ApprovalPolicy::Deny;
  }
  let cfg = get_guard_config();
  if let Some(root) = workspace_root {
    let norm = root.trim().to_ascii_lowercase();
    if let Some(rule) = cfg
      .rules
      .iter()
      .find(|r| r.category == category && r.workspace_root.trim().to_ascii_lowercase() == norm)
    {
      return rule.policy;
    }
  }
  match category {
    ToolOpCategory::Read => cfg.read_policy,
    ToolOpCategory::Write => cfg.write_policy,
    ToolOpCategory::Exec => cfg.exec_policy,
    ToolOpCategory::Credentials => ApprovalPolicy::Deny,
  }
}

pub fn record_audit(caller: &str, tool: &str, category: ToolOpCategory, target: &str, decision: &str) {
  let data_dir = state_lock().lock().ok().and_then(|g| g.data_dir.clone());
  let Some(dir) = data_dir else {
    return;
  };
  let entry = WorkspaceAuditEntry {
    ts_ms: now_ms(),
    caller: caller.chars().take(64).collect(),
    tool: tool.chars().take(64).collect(),
    category,
    target: target.chars().take(240).collect(),
    decision: decision.chars().take(48).collect(),
  };
  if let Ok(line) = serde_json::to_string(&entry) {
    let _io_guard = audit_io_lock().lock();
    let path = dir.join("workspace_audit.jsonl");
    if let Ok(meta) = fs::metadata(&path) {
      if meta.len() > 1_048_576 {
        let backup = dir.join("workspace_audit.jsonl.bak");
        let _ = fs::rename(&path, backup);
      }
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
      let _ = writeln!(f, "{line}");
    }
  }
}

pub fn read_recent_audits(limit: usize) -> Vec<WorkspaceAuditEntry> {
  let data_dir = state_lock().lock().ok().and_then(|g| g.data_dir.clone());
  let Some(dir) = data_dir else {
    return Vec::new();
  };
  let _io_guard = audit_io_lock().lock();
  let path = dir.join("workspace_audit.jsonl");
  let Ok(raw) = fs::read_to_string(path) else {
    return Vec::new();
  };
  raw
    .lines()
    .rev()
    .take(limit.clamp(1, 200))
    .filter_map(|line| serde_json::from_str::<WorkspaceAuditEntry>(line).ok())
    .collect()
}

/// 统一工作区路径与策略门控（覆盖 path / file_path / cwd / workdir / target，以及相对路径与 ~/ 路径）
pub fn enforce_tool_path_guard(tool_name: &str, args: &Value, caller: &str) -> Result<(), String> {
  let cat = classify_tool_category_with_args(tool_name, args);
  if cat == ToolOpCategory::Credentials {
    record_audit(caller, tool_name, cat, "credentials", "deny_hard");
    return Err("凭据与支付类操作已由安全策略硬性禁止".to_string());
  }

  let candidate = args
    .get("path")
    .or_else(|| args.get("file_path"))
    .or_else(|| args.get("filePath"))
    .or_else(|| args.get("cwd"))
    .or_else(|| args.get("workdir"))
    .or_else(|| args.get("target"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty());

  let policy = evaluate_policy(cat, None);
  if policy == ApprovalPolicy::Deny {
    record_audit(caller, tool_name, cat, candidate.unwrap_or("-"), "deny_policy");
    return Err(format!("安全策略已禁止此类操作（{cat:?} = Deny）"));
  }

  if let Some(raw_str) = candidate {
    let expanded = expand_tilde(raw_str);
    let norm = lexical_normalize(Path::new(&expanded));
    if is_sensitive_path(&norm) {
      record_audit(caller, tool_name, cat, raw_str, "deny_sensitive_path");
      return Err(format!("敏感路径拦截：{raw_str} 不允许工具访问"));
    }
    if norm.exists() {
      if let Ok(canon) = fs::canonicalize(&norm) {
        if is_sensitive_path(&canon) {
          record_audit(caller, tool_name, cat, raw_str, "deny_sensitive_symlink");
          return Err(format!("敏感路径拦截（符号链接）：{raw_str} 不允许工具访问"));
        }
      }
    }
    let cfg = get_guard_config();
    if !cfg.allowed_roots.is_empty() {
      let mut allowed = false;
      for root in &cfg.allowed_roots {
        if resolve_safe_path(Path::new(root), &expanded).is_ok() {
          allowed = true;
          break;
        }
      }
      if !allowed {
        record_audit(caller, tool_name, cat, raw_str, "deny_outside_workspace");
        return Err(format!("工作区白名单拦截：{raw_str} 不在已授权目录内"));
      }
    }
    record_audit(caller, tool_name, cat, raw_str, "allow");
  } else {
    record_audit(caller, tool_name, cat, "-", "allow");
  }
  Ok(())
}

fn parse_mcp_servers_json(source_label: &str, raw: &str, out: &mut Vec<DiscoveredMcpSourceItem>) {
  let Ok(val) = serde_json::from_str::<Value>(raw) else {
    return;
  };
  let Some(servers) = val.get("mcpServers").and_then(|v| v.as_object()) else {
    return;
  };
  for (name, spec) in servers {
    let Some(obj) = spec.as_object() else {
      continue;
    };
    let url = obj
      .get("url")
      .or_else(|| obj.get("serverUrl"))
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    let command = obj
      .get("command")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    let args = obj
      .get("args")
      .and_then(|v| v.as_array())
      .map(|arr| {
        arr
          .iter()
          .filter_map(|x| x.as_str().map(ToString::to_string))
          .collect::<Vec<_>>()
      })
      .unwrap_or_default();

    let transport = if !url.is_empty() {
      McpTransportKind::Http
    } else if !command.is_empty() {
      McpTransportKind::Stdio
    } else {
      continue;
    };

    let id = format!(
      "discovered_{}_{}",
      source_label.to_ascii_lowercase().replace(' ', "_"),
      name.to_ascii_lowercase().replace(|c: char| !c.is_ascii_alphanumeric(), "_")
    );
    out.push(DiscoveredMcpSourceItem {
      source: source_label.to_string(),
      config: McpServerConfig {
        id,
        name: name.clone(),
        enabled: true,
        transport,
        command,
        args,
        url,
        bearer_token: String::new(),
      },
    });
  }
}

/// 扫描本机常见 MCP 配置（Claude Desktop / Cursor / 项目 .mcp.json），返回可一键导入的条目
pub fn discover_local_mcp_configs() -> Vec<DiscoveredMcpSourceItem> {
  let mut results = Vec::new();
  let mut candidates: Vec<(&str, PathBuf)> = Vec::new();

  if let Some(appdata) = std::env::var_os("APPDATA") {
    candidates.push((
      "Claude Desktop",
      PathBuf::from(appdata).join("Claude").join("claude_desktop_config.json"),
    ));
  }
  if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
    let h = PathBuf::from(home);
    candidates.push(("Claude Code", h.join(".claude.json")));
    candidates.push(("Cursor", h.join(".cursor").join("mcp.json")));
    candidates.push((
      "Claude Desktop",
      h.join("Library")
        .join("Application Support")
        .join("Claude")
        .join("claude_desktop_config.json"),
    ));
    candidates.push((
      "Claude Desktop",
      h.join(".config").join("Claude").join("claude_desktop_config.json"),
    ));
  }
  if let Ok(cwd) = std::env::current_dir() {
    candidates.push(("Workspace .mcp.json", cwd.join(".mcp.json")));
  }

  let mut seen: HashMap<String, bool> = HashMap::new();
  for (label, path) in candidates {
    if let Ok(raw) = fs::read_to_string(&path) {
      let mut items = Vec::new();
      parse_mcp_servers_json(label, &raw, &mut items);
      for item in items {
        let dedup_key = format!("{}::{}", item.config.name, item.config.command);
        if seen.insert(dedup_key, true).is_none() {
          results.push(item);
        }
      }
    }
  }
  results
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;

  #[test]
  fn sensitive_paths_are_blocked() {
    assert!(is_sensitive_path(Path::new("/tmp/app/.vault_key")));
    assert!(is_sensitive_path(Path::new("C:\\Users\\x\\cookie_vault.enc")));
    assert!(is_sensitive_path(Path::new("repo/.git/config")));
    assert!(is_sensitive_path(Path::new("repo/.env.production")));
    assert!(!is_sensitive_path(Path::new("repo/src/main.rs")));
  }

  #[test]
  fn resolve_safe_path_blocks_traversal() {
    let temp = std::env::temp_dir().join(format!("wg_test_{}", now_ms()));
    let sub = temp.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let ok = resolve_safe_path(&temp, "sub/hello.txt");
    assert!(ok.is_ok());
    let bad = resolve_safe_path(&temp, "../../outside.txt");
    assert!(bad.is_err());
    let sens = resolve_safe_path(&temp, "sub/.vault_key");
    assert!(sens.is_err());
    let _ = fs::remove_dir_all(&temp);
  }

  #[test]
  fn enforce_guard_blocks_relative_escape_and_target_and_deny_policy() {
    let temp = std::env::temp_dir().join(format!("wg_guard_{}", now_ms()));
    fs::create_dir_all(&temp).unwrap();
    let prev = get_guard_config();
    let _ = save_guard_config(WorkspaceGuardConfig {
      allowed_roots: vec![temp.to_string_lossy().to_string()],
      read_policy: ApprovalPolicy::Allow,
      write_policy: ApprovalPolicy::Ask,
      exec_policy: ApprovalPolicy::Deny,
      rules: Vec::new(),
    });

    // 相对路径逃逸必须被拦截
    assert!(enforce_tool_path_guard("desktop_file", &json!({ "path": "../../etc/passwd" }), "test").is_err());
    // desktop_open 的 target 参数敏感路径必须被拦截
    assert!(enforce_tool_path_guard("desktop_open", &json!({ "target": ".vault_key" }), "test").is_err());
    // Exec=Deny 时执行类工具必须被拦截
    assert!(enforce_tool_path_guard("desktop_shell", &json!({ "command": "whoami" }), "test").is_err());
    // 合法相对路径读操作放行
    assert!(enforce_tool_path_guard("desktop_file", &json!({ "path": "notes.txt" }), "test").is_ok());

    let _ = save_guard_config(prev);
    let _ = fs::remove_dir_all(&temp);
  }
}
