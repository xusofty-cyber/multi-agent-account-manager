use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchTunnelMode {
  Off,
  Tailscale,
  CloudflareQuick,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchTunnelStatus {
  pub mode: DispatchTunnelMode,
  pub active: bool,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub public_url: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tailscale_ip: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub tailscale_dns: Option<String>,
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub error: Option<String>,
}

struct TunnelRuntime {
  mode: DispatchTunnelMode,
  public_url: Option<String>,
  tailscale_https_port: Option<u16>,
  cloudflared_child: Option<Child>,
  last_error: Option<String>,
}

static TUNNEL_RT: OnceLock<Mutex<TunnelRuntime>> = OnceLock::new();
static TUNNEL_LIFECYCLE: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

fn rt_lock() -> &'static Mutex<TunnelRuntime> {
  TUNNEL_RT.get_or_init(|| {
    Mutex::new(TunnelRuntime {
      mode: DispatchTunnelMode::Off,
      public_url: None,
      tailscale_https_port: None,
      cloudflared_child: None,
      last_error: None,
    })
  })
}

fn lifecycle_lock() -> &'static tokio::sync::Mutex<()> {
  TUNNEL_LIFECYCLE.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn configure_no_window(cmd: &mut Command) {
  #[cfg(windows)]
  {
    #[allow(unused_imports)]
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
  }
  let _ = cmd;
}

async fn probe_tailscale() -> (Option<String>, Option<String>, Option<String>) {
  let out = match tokio::time::timeout(
    Duration::from_secs(6),
    tokio::task::spawn_blocking(|| {
      let mut cmd = Command::new("tailscale");
      cmd.args(["status", "--json"]);
      cmd.stdin(Stdio::null());
      cmd.stdout(Stdio::piped());
      cmd.stderr(Stdio::piped());
      configure_no_window(&mut cmd);
      cmd.output()
    }),
  )
  .await
  {
    Ok(Ok(Ok(o))) if o.status.success() => o,
    Ok(Ok(Ok(o))) => {
      let msg = String::from_utf8_lossy(&o.stderr).trim().to_string();
      return (None, None, Some(if msg.is_empty() { "Tailscale 未运行或未登录".to_string() } else { msg }));
    }
    Ok(Ok(Err(e))) => return (None, None, Some(format!("未检测到 tailscale CLI: {e}"))),
    Ok(Err(e)) => return (None, None, Some(format!("Tailscale 检测任务异常: {e}"))),
    Err(_) => return (None, None, Some("查询 Tailscale 状态超时".to_string())),
  };

  let Ok(val) = serde_json::from_slice::<Value>(&out.stdout) else {
    return (None, None, Some("解析 Tailscale 状态 JSON 失败".to_string()));
  };
  let backend_state = val.get("BackendState").and_then(|v| v.as_str()).unwrap_or("");
  if backend_state != "Running" {
    return (None, None, Some(format!("Tailscale 当前状态为 {backend_state}，请先登录连接")));
  }
  let self_node = val.get("Self");
  let ip = self_node
    .and_then(|n| n.get("TailscaleIPs"))
    .and_then(|a| a.as_array())
    .and_then(|arr| arr.iter().find_map(|v| v.as_str().filter(|s| s.starts_with("100."))))
    .map(ToString::to_string);
  let dns = self_node
    .and_then(|n| n.get("DNSName"))
    .and_then(|v| v.as_str())
    .map(|s| s.trim_end_matches('.').to_string())
    .filter(|s| !s.is_empty());
  (ip, dns, None)
}

pub async fn get_status() -> DispatchTunnelStatus {
  let (mode, public_url, last_error, has_child) = if let Ok(mut g) = rt_lock().lock() {
    let mut active_child = false;
    if let Some(child) = g.cloudflared_child.as_mut() {
      match child.try_wait() {
        Ok(None) => active_child = true,
        _ => {
          g.cloudflared_child = None;
          if g.mode == DispatchTunnelMode::CloudflareQuick {
            g.mode = DispatchTunnelMode::Off;
            g.public_url = None;
          }
        }
      }
    }
    (g.mode, g.public_url.clone(), g.last_error.clone(), active_child)
  } else {
    return DispatchTunnelStatus {
      mode: DispatchTunnelMode::Off,
      active: false,
      public_url: None,
      tailscale_ip: None,
      tailscale_dns: None,
      error: Some("隧道状态锁异常".to_string()),
    };
  };

  let (ts_ip, ts_dns) = if mode == DispatchTunnelMode::Tailscale {
    let (ip, dns, _) = probe_tailscale().await;
    (ip, dns)
  } else {
    (None, None)
  };
  let active = match mode {
    DispatchTunnelMode::Off => false,
    DispatchTunnelMode::Tailscale => public_url.is_some(),
    DispatchTunnelMode::CloudflareQuick => has_child && public_url.is_some(),
  };

  DispatchTunnelStatus {
    mode,
    active,
    public_url,
    tailscale_ip: ts_ip,
    tailscale_dns: ts_dns,
    error: last_error,
  }
}

/// 同步清理函数（供 RunEvent::Exit 退出钩子直接调用）
pub fn stop_tunnel_sync() {
  let (child_opt, ts_port) = if let Ok(mut g) = rt_lock().lock() {
    g.mode = DispatchTunnelMode::Off;
    g.public_url = None;
    g.last_error = None;
    (g.cloudflared_child.take(), g.tailscale_https_port.take())
  } else {
    (None, None)
  };

  if let Some(mut child) = child_opt {
    let _ = child.kill();
    let _ = child.wait();
  }
  if let Some(port) = ts_port {
    let mut cmd = Command::new("tailscale");
    cmd.args(["serve", &format!("--https={port}"), "off"]);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    configure_no_window(&mut cmd);
    let _ = cmd.status();
  }
}

async fn stop_tunnel_inner() {
  let (child_opt, ts_port) = if let Ok(mut g) = rt_lock().lock() {
    g.mode = DispatchTunnelMode::Off;
    g.public_url = None;
    g.last_error = None;
    (g.cloudflared_child.take(), g.tailscale_https_port.take())
  } else {
    (None, None)
  };

  if let Some(mut child) = child_opt {
    let _ = tokio::task::spawn_blocking(move || {
      let _ = child.kill();
      let _ = child.wait();
    })
    .await;
  }

  if let Some(port) = ts_port {
    let _ = tokio::task::spawn_blocking(move || {
      let mut cmd = Command::new("tailscale");
      cmd.args(["serve", &format!("--https={port}"), "off"]);
      cmd.stdin(Stdio::null());
      cmd.stdout(Stdio::null());
      cmd.stderr(Stdio::null());
      configure_no_window(&mut cmd);
      let _ = cmd.status();
    })
    .await;
  }
}

pub async fn stop_tunnel() -> DispatchTunnelStatus {
  let _guard = lifecycle_lock().lock().await;
  stop_tunnel_inner().await;
  get_status().await
}

pub async fn start_tunnel(mode: DispatchTunnelMode, local_mcp_port: u16) -> Result<DispatchTunnelStatus, String> {
  let _guard = lifecycle_lock().lock().await;
  stop_tunnel_inner().await;
  if mode == DispatchTunnelMode::Off {
    return Ok(get_status().await);
  }

  match mode {
    DispatchTunnelMode::Off => Ok(get_status().await),
    DispatchTunnelMode::Tailscale => {
      let (ts_ip, ts_dns, err_opt) = probe_tailscale().await;
      if let Some(err) = err_opt {
        return Err(err);
      }
      let dns_host = ts_dns.clone().ok_or_else(|| "Tailscale 未启用 MagicDNS，无法生成 HTTPS 域名".to_string())?;
      let https_port = 443u16;
      let target = format!("http://127.0.0.1:{local_mcp_port}");
      let out = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::task::spawn_blocking(move || {
          let mut cmd = Command::new("tailscale");
          cmd.args(["serve", "--bg", &format!("--https={https_port}"), &target]);
          cmd.stdin(Stdio::null());
          cmd.stdout(Stdio::piped());
          cmd.stderr(Stdio::piped());
          configure_no_window(&mut cmd);
          cmd.output()
        }),
      )
      .await
      .map_err(|_| "配置 tailscale serve 超时".to_string())?
      .map_err(|e| format!("Tailscale 启动异常: {e}"))?
      .map_err(|e| format!("执行 tailscale serve 失败: {e}"))?;

      if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
          "tailscale serve 启动失败".to_string()
        } else {
          format!("tailscale serve 失败: {stderr}")
        });
      }

      let public_url = format!("https://{dns_host}/mcp");
      if let Ok(mut g) = rt_lock().lock() {
        g.mode = DispatchTunnelMode::Tailscale;
        g.public_url = Some(public_url.clone());
        g.tailscale_https_port = Some(https_port);
        g.last_error = None;
      }
      Ok(DispatchTunnelStatus {
        mode: DispatchTunnelMode::Tailscale,
        active: true,
        public_url: Some(public_url),
        tailscale_ip: ts_ip,
        tailscale_dns: ts_dns,
        error: None,
      })
    }
    DispatchTunnelMode::CloudflareQuick => {
      let target = format!("http://127.0.0.1:{local_mcp_port}");
      let mut cmd = Command::new("cloudflared");
      cmd.args(["tunnel", "--no-autoupdate", "--url", &target]);
      cmd.stdin(Stdio::null());
      cmd.stdout(Stdio::null());
      cmd.stderr(Stdio::piped());
      configure_no_window(&mut cmd);

      let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 cloudflared 失败（请确认已安装 cloudflared）: {e}"))?;

      let stderr = child.stderr.take().ok_or_else(|| "无法读取 cloudflared 日志输出".to_string())?;
      let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();

      // 独立线程持续排空 stderr，既提取公网 URL 又避免进程后续写日志阻塞或触发 BrokenPipe
      std::thread::spawn(move || {
        let reader = BufReader::new(stderr);
        let mut sent = false;
        for line in reader.lines().map_while(Result::ok) {
          if !sent {
            if let Some(pos) = line.find("https://") {
              let tail = &line[pos..];
              let url_part: String = tail
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != '|' && *c != '"' && *c != '\'')
                .collect();
              if url_part.contains(".trycloudflare.com") {
                let _ = tx.send(format!("{}/mcp", url_part.trim_end_matches('/')));
                sent = true;
              }
            }
          }
        }
      });

      let found_url = tokio::time::timeout(Duration::from_secs(18), rx.recv())
        .await
        .ok()
        .flatten();

      let Some(public_url) = found_url else {
        let _ = tokio::task::spawn_blocking(move || {
          let _ = child.kill();
          let _ = child.wait();
        })
        .await;
        return Err("未能从 cloudflared 输出中获取 trycloudflare.com 公网地址（已超时回收）".to_string());
      };

      if let Ok(mut g) = rt_lock().lock() {
        g.mode = DispatchTunnelMode::CloudflareQuick;
        g.public_url = Some(public_url);
        g.cloudflared_child = Some(child);
        g.last_error = None;
      }

      Ok(get_status().await)
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn mode_serialization_is_snake_case() {
    let json = serde_json::to_string(&DispatchTunnelMode::CloudflareQuick).unwrap();
    assert_eq!(json, "\"cloudflare_quick\"");
    let parsed: DispatchTunnelMode = serde_json::from_str("\"tailscale\"").unwrap();
    assert_eq!(parsed, DispatchTunnelMode::Tailscale);
  }
}
