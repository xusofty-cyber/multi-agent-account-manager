use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::storage::ExternalAgentRecord;

static HERMES_SESSION_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn session_cache() -> &'static Mutex<HashMap<String, String>> {
  HERMES_SESSION_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_key(agent_id: &str, base_url: &str, model: &str) -> String {
  format!("{}::{}::{}", agent_id.trim(), base_url.trim(), model.trim())
}

fn invalidate_cached_session(key: &str) {
  if let Ok(mut guard) = session_cache().lock() {
    guard.remove(key);
  }
}

pub fn normalize_hermes_base_url(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim().trim_end_matches('/');
  if trimmed.is_empty() {
    return Err("Hermes 网关地址不能为空（例如 http://127.0.0.1:8642）".to_string());
  }
  let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
    trimmed.to_string()
  } else {
    format!("http://{trimmed}")
  };
  let parsed = reqwest::Url::parse(&with_scheme)
    .map_err(|e| format!("Hermes 网关地址无效: {e}"))?;
  let host = parsed.host_str().unwrap_or("");
  if host == "169.254.169.254" || host == "metadata.google.internal" {
    return Err("不允许将云元数据地址作为 Hermes 网关".to_string());
  }
  Ok(parsed.as_str().trim_end_matches('/').to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HermesHealthView {
  pub ok: bool,
  pub models: Vec<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

fn build_client() -> Result<reqwest::Client, String> {
  reqwest::Client::builder()
    .timeout(Duration::from_secs(180))
    .connect_timeout(Duration::from_secs(10))
    .build()
    .map_err(|e| format!("创建 HTTP 客户端失败: {e}"))
}

fn apply_auth(req: reqwest::RequestBuilder, api_key: &str) -> reqwest::RequestBuilder {
  let key = api_key.trim();
  if key.is_empty() {
    req
  } else {
    req.bearer_auth(key)
  }
}

pub async fn probe_hermes_gateway(base_url: &str, api_key: &str) -> HermesHealthView {
  let Ok(base) = normalize_hermes_base_url(base_url) else {
    return HermesHealthView {
      ok: false,
      models: Vec::new(),
      error: Some("Hermes 网关地址无效".to_string()),
    };
  };
  let Ok(client) = build_client() else {
    return HermesHealthView {
      ok: false,
      models: Vec::new(),
      error: Some("初始化网络客户端失败".to_string()),
    };
  };
  let health_url = format!("{base}/health");
  let resp = apply_auth(client.get(&health_url), api_key).send().await;
  match resp {
    Ok(r) if r.status().is_success() => {
      let mut models = Vec::new();
      if let Ok(mr) = apply_auth(client.get(format!("{base}/v1/models")), api_key).send().await {
        if let Ok(body) = mr.json::<Value>().await {
          if let Some(arr) = body.get("data").and_then(|v| v.as_array()) {
            for item in arr {
              if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                models.push(id.to_string());
              }
            }
          }
        }
      }
      HermesHealthView {
        ok: true,
        models,
        error: None,
      }
    }
    Ok(r) => HermesHealthView {
      ok: false,
      models: Vec::new(),
      error: Some(format!("Hermes 网关返回 HTTP {}", r.status())),
    },
    Err(e) => HermesHealthView {
      ok: false,
      models: Vec::new(),
      error: Some(format!("无法连接 Hermes 网关: {e}")),
    },
  }
}

pub async fn resolve_hermes_approval(
  base_url: &str,
  api_key: &str,
  run_id: &str,
  decision: &str,
) -> Result<(), String> {
  let base = normalize_hermes_base_url(base_url)?;
  let clean_run = run_id.trim();
  if clean_run.is_empty() || clean_run.contains('/') || clean_run.contains("..") {
    return Err("run_id 格式无效".to_string());
  }
  let client = build_client()?;
  let url = format!("{base}/v1/runs/{clean_run}/approval");
  let resp = apply_auth(client.post(&url), api_key)
    .json(&json!({ "decision": decision.trim() }))
    .send()
    .await
    .map_err(|e| format!("提交 Hermes 审批失败: {e}"))?;
  if !resp.status().is_success() {
    let status = resp.status();
    return Err(format!("Hermes 审批接口返回 {status}"));
  }
  Ok(())
}

async fn ensure_session(
  client: &reqwest::Client,
  base: &str,
  api_key: &str,
  key: &str,
  model: &str,
) -> Result<Option<String>, String> {
  if let Ok(guard) = session_cache().lock() {
    if let Some(existing) = guard.get(key) {
      return Ok(Some(existing.clone()));
    }
  }
  let url = format!("{base}/api/sessions");
  let mut payload = serde_json::Map::new();
  if !model.trim().is_empty() {
    payload.insert("model".to_string(), Value::String(model.trim().to_string()));
  }
  let resp = apply_auth(client.post(&url), api_key)
    .json(&Value::Object(payload))
    .send()
    .await;
  let Ok(r) = resp else {
    return Ok(None);
  };
  if r.status() == reqwest::StatusCode::UNAUTHORIZED || r.status() == reqwest::StatusCode::FORBIDDEN {
    return Err(format!("Hermes 网关鉴权失败（HTTP {}），请检查 Bearer Token", r.status()));
  }
  if !r.status().is_success() {
    return Ok(None);
  }
  let body: Value = r.json().await.unwrap_or(Value::Null);
  let sid = body
    .get("id")
    .or_else(|| body.get("session_id"))
    .and_then(|v| v.as_str())
    .map(ToString::to_string);
  if let Some(ref s) = sid {
    if let Ok(mut guard) = session_cache().lock() {
      if guard.len() > 256 {
        guard.clear();
      }
      guard.insert(key.to_string(), s.clone());
    }
  }
  Ok(sid)
}

#[derive(Default)]
struct SseLineState {
  event_name: String,
  data_lines: Vec<String>,
  full_text: String,
  done: bool,
}

fn process_sse_line<F>(st: &mut SseLineState, line: &str, on_partial: &mut F) -> Result<(), String>
where
  F: FnMut(String),
{
  if line.is_empty() {
    if !st.data_lines.is_empty() {
      let joined = st.data_lines.join("\n");
      st.data_lines.clear();
      let data = joined.trim();
      if data == "[DONE]" {
        st.done = true;
        st.event_name.clear();
        return Ok(());
      }
      if let Ok(val) = serde_json::from_str::<Value>(data) {
        let kind = val
          .get("type")
          .and_then(|v| v.as_str())
          .unwrap_or(&st.event_name);
        match kind {
          "assistant.delta" | "assistant.commentary" => {
            if let Some(delta) = val.get("delta").or_else(|| val.get("text")).and_then(|v| v.as_str()) {
              st.full_text.push_str(delta);
              on_partial(st.full_text.clone());
            }
          }
          "assistant.completed" => {
            if st.full_text.is_empty() {
              if let Some(txt) = val.get("text").or_else(|| val.get("content")).and_then(|v| v.as_str()) {
                st.full_text = txt.to_string();
                on_partial(st.full_text.clone());
              }
            }
          }
          "tool.started" => {
            if let Some(tname) = val.get("tool").or_else(|| val.get("name")).and_then(|v| v.as_str()) {
              st.full_text.push_str(&format!("\n[Hermes 工具执行中: {tname}]\n"));
              on_partial(st.full_text.clone());
            }
          }
          "approval.request" => {
            let run_id = val.get("run_id").and_then(|v| v.as_str()).unwrap_or("");
            let cmd = val.get("command").and_then(|v| v.as_str()).unwrap_or("高危操作");
            st.full_text.push_str(&format!("\n[等待 Hermes 审批 run_id={run_id}: {cmd}]\n"));
            on_partial(st.full_text.clone());
          }
          "error" => {
            let msg = val.get("message").or_else(|| val.get("error")).and_then(|v| v.as_str()).unwrap_or("Hermes 执行出错");
            return Err(msg.to_string());
          }
          _ => {}
        }
      }
    }
    st.event_name.clear();
    return Ok(());
  }

  if let Some(ev) = line.strip_prefix("event:") {
    st.event_name = ev.trim().to_string();
  } else if let Some(data_str) = line.strip_prefix("data:") {
    let trimmed = data_str.trim();
    if trimmed == "[DONE]" {
      st.done = true;
    } else {
      st.data_lines.push(trimmed.to_string());
    }
  }
  Ok(())
}

pub async fn execute_hermes_turn<F>(
  agent: &ExternalAgentRecord,
  prompt: &str,
  mut on_partial: F,
) -> Result<String, String>
where
  F: FnMut(String),
{
  let base = normalize_hermes_base_url(&agent.base_url)?;
  let client = build_client()?;
  let key = cache_key(&agent.id, &base, &agent.model);
  let session_id = ensure_session(&client, &base, &agent.api_key, &key, &agent.model).await?;

  if let Some(sid) = session_id {
    let url = format!("{base}/api/sessions/{sid}/chat/stream");
    let mut body = json!({ "message": prompt });
    if !agent.model.trim().is_empty() {
      body["model"] = Value::String(agent.model.trim().to_string());
    }
    let mut resp = apply_auth(client.post(&url), &agent.api_key)
      .json(&body)
      .send()
      .await
      .map_err(|e| format!("请求 Hermes 会话流失败: {e}"))?;

    if resp.status() == reqwest::StatusCode::UNAUTHORIZED || resp.status() == reqwest::StatusCode::FORBIDDEN {
      invalidate_cached_session(&key);
      return Err(format!("Hermes 会话鉴权失败（HTTP {}）", resp.status()));
    }

    if resp.status().is_success() {
      let mut byte_buf: Vec<u8> = Vec::new();
      let mut sse_state = SseLineState::default();
      while !sse_state.done {
        let Some(chunk) = resp
          .chunk()
          .await
          .map_err(|e| format!("读取 Hermes SSE 流失败: {e}"))?
        else {
          break;
        };
        byte_buf.extend_from_slice(&chunk);
        while let Some(pos) = byte_buf.iter().position(|&b| b == b'\n') {
          let line_bytes: Vec<u8> = byte_buf.drain(..=pos).collect();
          let line_str = String::from_utf8_lossy(&line_bytes);
          let line = line_str.trim_end_matches(['\r', '\n']);
          process_sse_line(&mut sse_state, line, &mut on_partial)?;
          if sse_state.done {
            break;
          }
        }
      }
      process_sse_line(&mut sse_state, "", &mut on_partial)?;
      if !sse_state.full_text.trim().is_empty() {
        return Ok(sse_state.full_text.trim().to_string());
      }
    } else {
      invalidate_cached_session(&key);
    }
  }

  let fallback_url = format!("{base}/v1/chat/completions");
  let model_name = if agent.model.trim().is_empty() {
    "hermes-agent".to_string()
  } else {
    agent.model.trim().to_string()
  };
  let resp = apply_auth(client.post(&fallback_url), &agent.api_key)
    .json(&json!({
      "model": model_name,
      "messages": [{ "role": "user", "content": prompt }],
      "stream": false
    }))
    .send()
    .await
    .map_err(|e| format!("请求 Hermes OpenAI 兼容接口失败: {e}"))?;
  if !resp.status().is_success() {
    let status = resp.status();
    return Err(format!("Hermes 接口返回 {status}"));
  }
  let body: Value = resp
    .json()
    .await
    .map_err(|e| format!("解析 Hermes 响应失败: {e}"))?;
  let content = body["choices"][0]["message"]["content"]
    .as_str()
    .unwrap_or("")
    .trim()
    .to_string();
  if content.is_empty() {
    return Err("Hermes 未返回有效文本内容".to_string());
  }
  on_partial(content.clone());
  Ok(content)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn normalize_url_blocks_metadata_and_adds_scheme() {
    assert_eq!(
      normalize_hermes_base_url("127.0.0.1:8642/").unwrap(),
      "http://127.0.0.1:8642"
    );
    assert!(normalize_hermes_base_url("http://169.254.169.254/latest").is_err());
  }

  #[test]
  fn sse_parser_handles_multiline_json_and_utf8_chunks() {
    let mut st = SseLineState::default();
    let mut out = String::new();
    let payload = "event: assistant.delta\ndata: {\"type\":\"assistant.delta\",\ndata: \"delta\":\"你好世界\"}\n\ndata: [DONE]\n\n";
    let bytes = payload.as_bytes();
    // 模拟中文多字节在字节流中间被切分
    let mut buf = Vec::new();
    for ch in bytes.chunks(7) {
      buf.extend_from_slice(ch);
      while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
        let lb: Vec<u8> = buf.drain(..=pos).collect();
        let ls = String::from_utf8_lossy(&lb);
        process_sse_line(&mut st, ls.trim_end_matches(['\r', '\n']), &mut |p| out = p).unwrap();
      }
    }
    assert_eq!(st.full_text, "你好世界");
    assert!(st.done);
  }
}
