use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::storage::ExternalAgentRecord;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrcaProbeResult {
  pub ok: bool,
  pub bots: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

fn resolve_orca_binary(agent_cmd: &str) -> String {
  let trimmed = agent_cmd.trim();
  if trimmed.is_empty() {
    if cfg!(target_os = "linux") {
      "orca-ide".to_string()
    } else {
      "orca".to_string()
    }
  } else {
    trimmed.to_string()
  }
}

async fn run_orca_json(
  binary: &str,
  flags: &[&str],
  positional: &[&str],
  env_name: Option<&str>,
  timeout_secs: u64,
) -> Result<Value, String> {
  let bin = binary.to_string();
  let mut owned_args: Vec<String> = flags.iter().map(|s| (*s).to_string()).collect();
  if let Some(env_val) = env_name.map(str::trim).filter(|s| !s.is_empty()) {
    owned_args.push("--environment".to_string());
    owned_args.push(env_val.to_string());
  }
  owned_args.push("--json".to_string());
  if !positional.is_empty() {
    owned_args.push("--".to_string());
    owned_args.extend(positional.iter().map(|s| (*s).to_string()));
  }

  let output = tokio::time::timeout(
    Duration::from_secs(timeout_secs),
    tokio::task::spawn_blocking(move || {
      let mut cmd = Command::new(&bin);
      cmd.args(&owned_args);
      cmd.stdin(Stdio::null());
      cmd.stdout(Stdio::piped());
      cmd.stderr(Stdio::piped());
      #[cfg(windows)]
      {
        #[allow(unused_imports)]
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
      }
      cmd.output().map_err(|e| format!("启动 Orca CLI ({bin}) 失败: {e}"))
    }),
  )
  .await
  .map_err(|_| format!("执行 Orca CLI 超时（{timeout_secs}s）"))?
  .map_err(|e| format!("Orca 任务异常: {e}"))??;

  if !output.status.success() {
    let stderr: String = String::from_utf8_lossy(&output.stderr)
      .trim()
      .chars()
      .take(240)
      .collect();
    return Err(if stderr.is_empty() {
      format!("Orca CLI 退出异常（code {:?}）", output.status.code())
    } else {
      format!("Orca CLI 错误: {stderr}")
    });
  }

  let stdout = String::from_utf8_lossy(&output.stdout);
  serde_json::from_str::<Value>(stdout.trim())
    .map_err(|e| format!("解析 Orca JSON 输出失败: {e}"))
}

pub async fn probe_orca_bots(binary_opt: &str, env_name: Option<&str>) -> OrcaProbeResult {
  let bin = resolve_orca_binary(binary_opt);
  if let Err(e) = run_orca_json(&bin, &["status"], &[], env_name, 10).await {
    return OrcaProbeResult {
      ok: false,
      bots: Vec::new(),
      error: Some(e),
    };
  }
  match run_orca_json(&bin, &["bot", "list"], &[], env_name, 10).await {
    Ok(val) => {
      let mut bots = Vec::new();
      let arr = val
        .as_array()
        .or_else(|| val.get("bots").and_then(|v| v.as_array()));
      if let Some(list) = arr {
        for item in list {
          if let Some(name) = item.get("name").or_else(|| item.get("id")).and_then(|v| v.as_str()) {
            bots.push(name.to_string());
          }
        }
      }
      OrcaProbeResult {
        ok: true,
        bots,
        error: None,
      }
    }
    Err(e) => OrcaProbeResult {
      ok: false,
      bots: Vec::new(),
      error: Some(e),
    },
  }
}

pub async fn execute_orca_turn<F>(
  agent: &ExternalAgentRecord,
  prompt: &str,
  mut on_partial: F,
) -> Result<String, String>
where
  F: FnMut(String),
{
  let bin = resolve_orca_binary(&agent.command);
  let bot_name = agent.model.trim();
  if bot_name.is_empty() {
    return Err("未指定 Orca Bot 名称".to_string());
  }
  let env_name = agent.workdir.as_deref();

  let chats_val = run_orca_json(&bin, &["bot", "chats", "--bot", bot_name], &[], env_name, 15).await?;
  let session_id = chats_val
    .as_array()
    .or_else(|| chats_val.get("chats").and_then(|v| v.as_array()))
    .and_then(|arr| arr.first())
    .and_then(|c| c.get("session_id").or_else(|| c.get("id")))
    .and_then(|v| v.as_str())
    .filter(|s| !s.trim().is_empty())
    .ok_or_else(|| format!("未找到 Orca Bot「{bot_name}」的会话，请先在 Orca 客户端打开一次对话"))?
    .to_string();

  let session_arg = if session_id.starts_with("orca_session_id:") {
    session_id
  } else {
    format!("orca_session_id:{session_id}")
  };

  on_partial(format!("[Orca] 正在向 {bot_name} 派发任务…"));

  // 所有 --flag 均在 `--` 之前，仅将位置参数置于 `--` 之后
  let send_val = run_orca_json(&bin, &["agent", "send"], &[&session_arg, prompt], env_name, 20).await?;
  let req_id = send_val
    .get("request_id")
    .or_else(|| send_val.get("id"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(ToString::to_string)
    .ok_or_else(|| "Orca agent send 未返回有效的 request_id，无法跟踪本轮执行状态".to_string())?;

  let wait_val = run_orca_json(&bin, &["agent", "wait", "--timeout", "180"], &[&req_id], env_name, 190).await?;
  if let Some(status) = wait_val.get("status").and_then(|v| v.as_str()) {
    if matches!(status, "failed" | "error" | "timeout" | "cancelled") {
      return Err(format!("Orca Bot 执行未成功（状态: {status}）"));
    }
  }

  let read_val = run_orca_json(&bin, &["agent", "read", "--limit", "10"], &[&session_arg], env_name, 15).await?;
  let entries = read_val
    .as_array()
    .or_else(|| read_val.get("messages").and_then(|v| v.as_array()))
    .ok_or_else(|| "Orca 未返回消息列表".to_string())?;

  for item in entries.iter().rev() {
    let role = item.get("role").and_then(|v| v.as_str()).unwrap_or("");
    let text = item
      .get("text")
      .or_else(|| item.get("content"))
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim();
    if text.is_empty() || text == "NO_REPLY" {
      continue;
    }
    if role == "assistant" || role == "bot" || role.is_empty() {
      on_partial(text.to_string());
      return Ok(text.to_string());
    }
  }

  Err("Orca Bot 已完成执行，但未读取到有效文本回复".to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn resolve_binary_falls_back_to_platform_default() {
    let default_bin = resolve_orca_binary("   ");
    assert!(default_bin == "orca" || default_bin == "orca-ide");
    assert_eq!(resolve_orca_binary("/usr/local/bin/orca"), "/usr/local/bin/orca");
  }
}
