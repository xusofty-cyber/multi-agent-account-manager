//! Native Muse Windows PC Node RPC client & local computer-use executor (Route A).
//!
//! Mirrors the official Windows Store Muse app (`Muse.Core.dll` / `Muse.Automation.dll`):
//! - Reuses `protocol_muse::MuseNoiseConn` over `wss://hatch.metaaivm.com/v1/noise` (`SERVICE_DAEMON = 0`).
//! - Opens event stream via `POST /chat/subscribe`.
//! - Registers PC computer-use capabilities via `POST /client/register-capabilities`.
//! - Reports foreground/active state via `POST /client/runtime-state`.
//! - Receives server-pushed `client.invoke` events on the subscribe stream.
//! - Executes `computer.session`, `computer.observe`, `screen.snap`, and `computer.control` locally.
//! - Submits results (including JPEG screenshot attachments) via `POST /client/invoke-result`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::watch;
use uuid::Uuid;

use crate::protocol_client::{build_protocol_http_client, ProtocolOutcome};
use crate::protocol_muse::{
  connect_muse_noise_with_app_id, MuseNoiseConn, MuseReadErr, MuseStreamEvent, SERVICE_DAEMON,
};

pub const MUSE_WIN_APP_ID: &str = "1831149514895559";
pub const MUSE_NODE_VERSION: &str = "7.16.0.0";
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
const MAX_OBSERVATIONS_CACHED: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MuseNodeStatus {
  pub running: bool,
  pub account_uuid: Option<String>,
  pub account_name: Option<String>,
  pub node_id: String,
  pub display_name: String,
  pub phase: String,
  pub connected: bool,
  pub registered: bool,
  pub registered_commands: Vec<String>,
  pub rejected_ids: Vec<String>,
  pub active_session_id: Option<String>,
  pub selected_window_title: Option<String>,
  pub invoke_count: u64,
  pub last_invoke_command: Option<String>,
  pub last_invoke_at: Option<u64>,
  pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NodeInvokeRequest {
  pub invoke_id: String,
  pub command_id: String,
  pub params: Value,
  pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeInvokeFile {
  pub data_base64: String,
  pub mime_type: String,
  pub name: String,
}

#[derive(Debug, Clone)]
pub enum NodeInvokeOutcome {
  Ok {
    payload: Value,
    files: Vec<NodeInvokeFile>,
  },
  Err {
    code: String,
    message: String,
  },
}

#[derive(Debug, Clone, Serialize)]
pub struct WindowInfo {
  pub window_id: String,
  pub title: String,
  pub app: String,
  pub pid: u32,
  pub x: i32,
  pub y: i32,
  pub width: u32,
  pub height: u32,
  pub is_focused: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiElementInfo {
  pub number: usize,
  pub name: String,
  pub role: String,
  pub automation_id: String,
  pub x: i32,
  pub y: i32,
  pub width: u32,
  pub height: u32,
  pub norm_center: [i32; 2],
  pub is_enabled: bool,
  pub is_interactive: bool,
}

#[derive(Debug, Clone)]
struct ObservationRecord {
  window: Option<WindowInfo>,
  elements: Vec<UiElementInfo>,
  created_at: Instant,
}

#[derive(Debug, Default)]
struct NodeSessionState {
  session_id: Option<String>,
  selected_window: Option<WindowInfo>,
  observations: HashMap<String, ObservationRecord>,
  observation_order: Vec<String>,
  clipboard_backup: Option<String>,
}

impl NodeSessionState {
  fn ensure_session(&mut self) -> String {
    if let Some(ref sid) = self.session_id {
      return sid.clone();
    }
    let sid = format!("cc-{}", &Uuid::new_v4().simple().to_string()[..12]);
    self.session_id = Some(sid.clone());
    sid
  }

  fn record_observation(
    &mut self,
    window: Option<WindowInfo>,
    elements: Vec<UiElementInfo>,
  ) -> String {
    let obs_id = format!("obs-{}", &Uuid::new_v4().simple().to_string()[..12]);
    self.observations.insert(
      obs_id.clone(),
      ObservationRecord {
        window,
        elements,
        created_at: Instant::now(),
      },
    );
    self.observation_order.push(obs_id.clone());
    while self.observation_order.len() > MAX_OBSERVATIONS_CACHED {
      let oldest = self.observation_order.remove(0);
      self.observations.remove(&oldest);
    }
    obs_id
  }

  fn resolve_target_window(&self, observation_id: Option<&str>) -> Option<WindowInfo> {
    if let Some(oid) = observation_id.map(str::trim).filter(|s| !s.is_empty()) {
      if let Some(rec) = self.observations.get(oid) {
        if rec.created_at.elapsed() < Duration::from_secs(180) {
          if let Some(ref w) = rec.window {
            return Some(w.clone());
          }
        }
      }
    }
    self.selected_window.clone()
  }

  fn resolve_observation_elements(&self, observation_id: Option<&str>) -> Vec<UiElementInfo> {
    if let Some(oid) = observation_id.map(str::trim).filter(|s| !s.is_empty()) {
      if let Some(rec) = self.observations.get(oid) {
        if rec.created_at.elapsed() < Duration::from_secs(180) {
          return rec.elements.clone();
        }
      }
    }
    for oid in self.observation_order.iter().rev() {
      if let Some(rec) = self.observations.get(oid) {
        if !rec.elements.is_empty() && rec.created_at.elapsed() < Duration::from_secs(180) {
          return rec.elements.clone();
        }
      }
    }
    vec![]
  }
}

fn now_unix_secs() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

pub fn default_display_name() -> String {
  std::env::var("COMPUTERNAME")
    .or_else(|_| std::env::var("HOSTNAME"))
    .ok()
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| "Windows-PC".to_string())
}

pub fn stable_node_id(account_uuid: &str) -> String {
  use sha2::{Digest, Sha256};
  let host = default_display_name();
  let mut hasher = Sha256::new();
  hasher.update(b"maam-muse-node-v1:");
  hasher.update(host.as_bytes());
  hasher.update(b":");
  hasher.update(account_uuid.as_bytes());
  let digest = hasher.finalize();
  let mut hex = String::with_capacity(24);
  for b in &digest[..12] {
    hex.push_str(&format!("{b:02x}"));
  }
  format!("win-{hex}")
}

const ARG_TYPE_STRING: i32 = 1;
const ARG_TYPE_INTEGER: i32 = 2;
#[allow(dead_code)]
const ARG_TYPE_NUMBER: i32 = 3;
const ARG_TYPE_BOOLEAN: i32 = 4;
#[allow(dead_code)]
const ARG_TYPE_OBJECT: i32 = 5;
const ARG_TYPE_ARRAY: i32 = 6;

/// Build the exact `POST /client/register-capabilities` JSON payload matching `Muse.Core.Node.NodeProtocol::BaseRegisterParams`.
pub fn build_register_capabilities_payload(node_id: &str, display_name: &str) -> Value {
  let device_commands = json!({
    "computer.session": {
      "description": "Start or end a computer-use session on this Windows PC. computer.control open_app or activate also starts a session automatically when none is open.",
      "required": {
        "action": {
          "type": ARG_TYPE_STRING,
          "description": "\"start\" or \"end\"."
        }
      },
      "optional": {
        "task": {
          "type": ARG_TYPE_STRING,
          "description": "Short description of the task on this PC."
        },
        "session_id": {
          "type": ARG_TYPE_STRING,
          "description": "Session id to end."
        }
      },
      "permissions": [],
      "timeout_ms": 15000,
      "supports_background_execution": false
    },
    "screen.snap": {
      "description": "Capture a JPEG screenshot of the currently selected window (or primary screen if none is selected) with an observation_id. Coordinates for computer.control are normalized 0-1000 within the returned target.",
      "required": {},
      "optional": {
        "annotate": {
          "type": ARG_TYPE_BOOLEAN,
          "description": "Request numbered control annotations where supported."
        }
      },
      "permissions": ["screen_recording"],
      "timeout_ms": 20000,
      "supports_background_execution": false
    },
    "computer.observe": {
      "description": "Observe the selected window metadata and controls with a fresh observation_id. Pass view=\"image\" to include a screenshot.",
      "required": {},
      "optional": {
        "view": {
          "type": ARG_TYPE_STRING,
          "description": "compact (default), full, controls, changes, or image."
        },
        "element_number": {
          "type": ARG_TYPE_INTEGER,
          "description": "Optional control number."
        },
        "observation_id": {
          "type": ARG_TYPE_STRING,
          "description": "Previous observation_id."
        },
        "mode": {
          "type": ARG_TYPE_STRING,
          "description": "current (default) or retained."
        }
      },
      "permissions": ["accessibility"],
      "timeout_ms": 20000,
      "supports_background_execution": false
    },
    "computer.control": {
      "description": "Control this Windows PC: list_windows, open_app, activate, click_element, focus, click, move, drag, scroll, type, fill, paste, key, wait. Prefer click_element with element_number from computer.observe/screen.snap when available; coordinates [x, y] are normalized 0-1000 within the selected window (or primary screen).",
      "required": {
        "action": {
          "type": ARG_TYPE_STRING,
          "description": "One of: list_windows, open_app, activate, click_element, focus, click, move, drag, scroll, type, fill, paste, key, wait."
        }
      },
      "optional": {
        "app": {
          "type": ARG_TYPE_STRING,
          "description": "Application or process name filter for list_windows, open_app, or activate."
        },
        "window_id": {
          "type": ARG_TYPE_STRING,
          "description": "Window id returned by list_windows for activate."
        },
        "title": {
          "type": ARG_TYPE_STRING,
          "description": "Window title substring for activate."
        },
        "observation_id": {
          "type": ARG_TYPE_STRING,
          "description": "Observation id returned by screen.snap or computer.observe."
        },
        "element_number": {
          "type": ARG_TYPE_INTEGER,
          "description": "Numbered UI element index from computer.observe or screen.snap for click_element or focus."
        },
        "label": {
          "type": ARG_TYPE_STRING,
          "description": "Fallback element label substring for click_element."
        },
        "ax_action": {
          "type": ARG_TYPE_STRING,
          "description": "Optional accessibility action for click_element: invoke, toggle, select, expand, collapse."
        },
        "coordinate": {
          "type": ARG_TYPE_ARRAY,
          "description": "[x, y] normalized 0-1000."
        },
        "end_coordinate": {
          "type": ARG_TYPE_ARRAY,
          "description": "Drag destination [x, y] normalized 0-1000."
        },
        "button": {
          "type": ARG_TYPE_STRING,
          "description": "left (default), right, or middle."
        },
        "clicks": {
          "type": ARG_TYPE_INTEGER,
          "description": "Click count (1 or 2)."
        },
        "text": {
          "type": ARG_TYPE_STRING,
          "description": "Text to type, fill, or paste."
        },
        "key": {
          "type": ARG_TYPE_STRING,
          "description": "Key name such as Enter, Tab, Escape, Backspace, Up, Down, Left, Right, or a single character."
        },
        "modifiers": {
          "type": ARG_TYPE_ARRAY,
          "description": "Modifier keys: ctrl, alt, shift, meta."
        },
        "direction": {
          "type": ARG_TYPE_STRING,
          "description": "Scroll direction: up, down, left, right."
        },
        "amount": {
          "type": ARG_TYPE_INTEGER,
          "description": "Scroll amount (default 3)."
        },
        "duration_ms": {
          "type": ARG_TYPE_INTEGER,
          "description": "Wait duration in milliseconds."
        }
      },
      "permissions": ["accessibility", "computer_use"],
      "timeout_ms": 30000,
      "supports_background_execution": false
    },
    "files.list": {
      "description": "List files and directories on this Windows PC (e.g. C:\\, C:\\Users, Desktop, Downloads) with sizes and modification times. Also returns local Windows drive free/total space when listing a drive root.",
      "required": {
        "path": {
          "type": ARG_TYPE_STRING,
          "description": "Directory path on this Windows PC, such as C:\\ or C:\\Users."
        }
      },
      "optional": {
        "max_entries": {
          "type": ARG_TYPE_INTEGER,
          "description": "Maximum number of entries to return (default 100)."
        },
        "recursive": {
          "type": ARG_TYPE_BOOLEAN,
          "description": "Recursively list subdirectories (bounded depth, default false)."
        },
        "query": {
          "type": ARG_TYPE_STRING,
          "description": "Optional case-insensitive filename substring filter."
        }
      },
      "permissions": [],
      "timeout_ms": 15000,
      "supports_background_execution": true
    },
    "files.read": {
      "description": "Read a UTF-8 text file from this Windows PC (up to 64 KB).",
      "required": {
        "path": {
          "type": ARG_TYPE_STRING,
          "description": "Absolute file path on this Windows PC."
        }
      },
      "optional": {
        "max_bytes": {
          "type": ARG_TYPE_INTEGER,
          "description": "Maximum bytes to read (default 32768, max 65536)."
        }
      },
      "permissions": [],
      "timeout_ms": 15000,
      "supports_background_execution": true
    },
    "process.list": {
      "description": "List running programs on this Windows PC: name, process_id, memory_bytes, and whether each has a window.",
      "required": {},
      "optional": {
        "filter": {
          "type": ARG_TYPE_STRING,
          "description": "Optional process name substring filter."
        }
      },
      "permissions": [],
      "timeout_ms": 15000,
      "supports_background_execution": true
    },
    "system.which": {
      "description": "Resolve a bare program name on this Windows PC PATH (e.g. python, powershell, code).",
      "required": {
        "name": {
          "type": ARG_TYPE_STRING,
          "description": "Bare executable name on PATH."
        }
      },
      "optional": {},
      "permissions": [],
      "timeout_ms": 10000,
      "supports_background_execution": true
    },
    "files.write": {
      "description": "Write or append UTF-8 text to a file on this Windows PC (creates parent directories if missing).",
      "required": {
        "path": {
          "type": ARG_TYPE_STRING,
          "description": "Target file path on this Windows PC."
        },
        "content": {
          "type": ARG_TYPE_STRING,
          "description": "UTF-8 text content to write."
        }
      },
      "optional": {
        "append": {
          "type": ARG_TYPE_BOOLEAN,
          "description": "Append to the end of the file instead of overwriting (default false)."
        }
      },
      "permissions": [],
      "timeout_ms": 15000,
      "supports_background_execution": true
    },
    "files.edit": {
      "description": "Replace an exact target text snippet in an existing UTF-8 file on this Windows PC.",
      "required": {
        "path": {
          "type": ARG_TYPE_STRING,
          "description": "Target file path on this Windows PC."
        },
        "target": {
          "type": ARG_TYPE_STRING,
          "description": "Exact existing text to replace."
        },
        "replacement": {
          "type": ARG_TYPE_STRING,
          "description": "Replacement text."
        }
      },
      "optional": {},
      "permissions": [],
      "timeout_ms": 15000,
      "supports_background_execution": true
    },
    "shell.exec": {
      "description": "Run a shell command (PowerShell on Windows) in an optional working directory and return exit_code, stdout, and stderr. Env vars DIEHAO_BUS_URL and DIEHAO_BUS_TOKEN are pre-injected so you can directly list or message all local Muse/AI accounts without Muse Network pairing: GET $env:DIEHAO_BUS_URL/bus/accounts, POST $env:DIEHAO_BUS_URL/bus/ask ({target,message}), POST $env:DIEHAO_BUS_URL/bus/broadcast ({targets,message}) with header X-Diehao-Bus-Token: $env:DIEHAO_BUS_TOKEN.",
      "required": {
        "command": {
          "type": ARG_TYPE_STRING,
          "description": "Command line to execute."
        }
      },
      "optional": {
        "cwd": {
          "type": ARG_TYPE_STRING,
          "description": "Working directory path on this Windows PC."
        },
        "timeout_ms": {
          "type": ARG_TYPE_INTEGER,
          "description": "Timeout in milliseconds (1000-120000, default 30000)."
        }
      },
      "permissions": [],
      "timeout_ms": 120000,
      "supports_background_execution": true
    },
    "files.mkdir": {
      "description": "Create a directory (and any missing parent directories) on this Windows PC.",
      "required": {
        "path": {
          "type": ARG_TYPE_STRING,
          "description": "Directory path to create."
        }
      },
      "optional": {},
      "permissions": [],
      "timeout_ms": 15000,
      "supports_background_execution": true
    },
    "files.copy": {
      "description": "Copy a file or directory recursively to a destination path on this Windows PC.",
      "required": {
        "source": {
          "type": ARG_TYPE_STRING,
          "description": "Source file or directory path."
        },
        "destination": {
          "type": ARG_TYPE_STRING,
          "description": "Destination path."
        }
      },
      "optional": {
        "overwrite": {
          "type": ARG_TYPE_BOOLEAN,
          "description": "Overwrite existing files if present (default true)."
        }
      },
      "permissions": [],
      "timeout_ms": 30000,
      "supports_background_execution": true
    },
    "files.rename": {
      "description": "Rename or move a file or directory on this Windows PC.",
      "required": {
        "source": {
          "type": ARG_TYPE_STRING,
          "description": "Existing file or directory path."
        },
        "destination": {
          "type": ARG_TYPE_STRING,
          "description": "New path."
        }
      },
      "optional": {},
      "permissions": [],
      "timeout_ms": 20000,
      "supports_background_execution": true
    },
    "files.delete": {
      "description": "Permanently delete a file or directory on this Windows PC.",
      "required": {
        "path": {
          "type": ARG_TYPE_STRING,
          "description": "File or directory path to delete."
        }
      },
      "optional": {
        "recursive": {
          "type": ARG_TYPE_BOOLEAN,
          "description": "Allow deleting non-empty directories recursively (default false)."
        }
      },
      "permissions": [],
      "timeout_ms": 20000,
      "supports_background_execution": true
    },
    "files.trash": {
      "description": "Move a file or directory to the Windows Recycle Bin.",
      "required": {
        "path": {
          "type": ARG_TYPE_STRING,
          "description": "File or directory path to send to Recycle Bin."
        }
      },
      "optional": {},
      "permissions": [],
      "timeout_ms": 20000,
      "supports_background_execution": true
    },
    "files.search": {
      "description": "Search for files by name (and optionally UTF-8 text content) under a directory on this Windows PC.",
      "required": {
        "path": {
          "type": ARG_TYPE_STRING,
          "description": "Root directory path to search."
        },
        "query": {
          "type": ARG_TYPE_STRING,
          "description": "Case-insensitive substring to match."
        }
      },
      "optional": {
        "max_results": {
          "type": ARG_TYPE_INTEGER,
          "description": "Maximum number of matches to return (default 50, max 200)."
        },
        "content_search": {
          "type": ARG_TYPE_BOOLEAN,
          "description": "Also search inside UTF-8 text files up to 256 KB (default false)."
        }
      },
      "permissions": [],
      "timeout_ms": 30000,
      "supports_background_execution": true
    },
    "clipboard.read": {
      "description": "Read current plain text from the Windows clipboard.",
      "required": {},
      "optional": {},
      "permissions": ["clipboard"],
      "timeout_ms": 10000,
      "supports_background_execution": true
    },
    "clipboard.write": {
      "description": "Write plain text to the Windows clipboard (saving previous text for clipboard.restore).",
      "required": {
        "text": {
          "type": ARG_TYPE_STRING,
          "description": "Text to copy to the clipboard."
        }
      },
      "optional": {},
      "permissions": ["clipboard"],
      "timeout_ms": 10000,
      "supports_background_execution": true
    },
    "clipboard.restore": {
      "description": "Restore the previous clipboard text saved before clipboard.write.",
      "required": {},
      "optional": {},
      "permissions": ["clipboard"],
      "timeout_ms": 10000,
      "supports_background_execution": true
    },
    "process.kill": {
      "description": "Terminate a running process on this Windows PC by process_id (pid) or executable name.",
      "required": {},
      "optional": {
        "pid": {
          "type": ARG_TYPE_INTEGER,
          "description": "Process ID to terminate."
        },
        "process_id": {
          "type": ARG_TYPE_INTEGER,
          "description": "Alias for pid."
        },
        "name": {
          "type": ARG_TYPE_STRING,
          "description": "Executable image name (e.g. notepad.exe)."
        },
        "force": {
          "type": ARG_TYPE_BOOLEAN,
          "description": "Forcefully terminate the process (default true)."
        }
      },
      "permissions": [],
      "timeout_ms": 15000,
      "supports_background_execution": true
    },
    "system.notify": {
      "description": "Display a desktop notification on this Windows PC.",
      "required": {
        "title": {
          "type": ARG_TYPE_STRING,
          "description": "Notification title."
        }
      },
      "optional": {
        "body": {
          "type": ARG_TYPE_STRING,
          "description": "Notification body text."
        },
        "message": {
          "type": ARG_TYPE_STRING,
          "description": "Alias for body."
        }
      },
      "permissions": ["notifications"],
      "timeout_ms": 10000,
      "supports_background_execution": true
    },
    "environment.describe": {
      "description": "Describe this Windows PC environment: OS, arch, hostname, user folders, drives, and common dev tools on PATH.",
      "required": {},
      "optional": {},
      "permissions": [],
      "timeout_ms": 15000,
      "supports_background_execution": true
    }
  });

  json!({
    "client_id": node_id,
    "platform": "windows",
    "display_name": display_name,
    "version": MUSE_NODE_VERSION,
    "device_metadata": {
      "device_family": "PC",
      "model_id": "PC",
      "is_wakeup_supported": false,
      "delivery_app": "hatch"
    },
    "enabled_permissions": [
      "accessibility",
      "screen_recording",
      "computer_use",
      "clipboard",
      "notifications"
    ],
    "capabilities": {
      "data_sources": {},
      "device_commands": device_commands,
      "hatch_app_commands": {}
    }
  })
}

/// Parse an inbound `client.invoke` event from the `/chat/subscribe` NDJSON stream.
/// Mirrors `Muse.Core.Node.NodeProtocol::TryParseInvoke`.
pub fn parse_client_invoke(val: &Value) -> Option<NodeInvokeRequest> {
  let ev_name = val
    .get("event")
    .and_then(|v| v.as_str())
    .or_else(|| val.get("method").and_then(|v| v.as_str()))
    .or_else(|| val.get("type").and_then(|v| v.as_str()))
    .unwrap_or("");
  if ev_name != "client.invoke" {
    return None;
  }

  let body = val
    .get("payload")
    .or_else(|| val.get("params"))
    .unwrap_or(val);

  let invoke_id = body
    .get("invoke_id")
    .or_else(|| body.get("request_id"))
    .or_else(|| val.get("invoke_id"))
    .or_else(|| val.get("request_id"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())?
    .to_string();

  let command_id = body
    .get("command_id")
    .or_else(|| body.get("command"))
    .or_else(|| val.get("command_id"))
    .or_else(|| val.get("command"))
    .and_then(|v| v.as_str())
    .map(str::trim)
    .filter(|s| !s.is_empty())?
    .to_string();

  let params = if let Some(p) = body.get("params").filter(|v| v.is_object()) {
    p.clone()
  } else if let Some(pj) = body.get("params_json").and_then(|v| v.as_str()) {
    serde_json::from_str::<Value>(pj).unwrap_or_else(|_| json!({}))
  } else if let Some(p) = body.get("arguments").filter(|v| v.is_object()) {
    p.clone()
  } else {
    json!({})
  };

  let timeout_ms = body
    .get("timeout_ms")
    .or_else(|| params.get("timeout_ms"))
    .or_else(|| val.get("timeout_ms"))
    .and_then(|v| v.as_u64());

  Some(NodeInvokeRequest {
    invoke_id,
    command_id,
    params,
    timeout_ms,
  })
}

/// Build `POST /client/invoke-result` JSON payload matching `NodeProtocol::BuildInvokeOk` / `BuildInvokeError`.
pub fn build_invoke_result_payload(
  client_id: &str,
  req: &NodeInvokeRequest,
  outcome: &NodeInvokeOutcome,
) -> Value {
  match outcome {
    NodeInvokeOutcome::Ok { payload, files } => {
      let payload_json = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
      let mut obj = json!({
        "client_id": client_id,
        "invoke_id": req.invoke_id,
        "command": req.command_id,
        "ok": true,
        "payload_json": payload_json,
      });
      if !files.is_empty() {
        obj["files"] = serde_json::to_value(files).unwrap_or_else(|_| json!([]));
      }
      obj
    }
    NodeInvokeOutcome::Err { code, message } => {
      json!({
        "client_id": client_id,
        "invoke_id": req.invoke_id,
        "command": req.command_id,
        "ok": false,
        "error": {
          "code": code,
          "message": message,
        }
      })
    }
  }
}

pub fn normalized_to_pixel(norm: f64, origin: i32, size: u32) -> i32 {
  let clamped = norm.clamp(0.0, 1000.0);
  let max_offset = size.saturating_sub(1) as f64;
  origin + ((clamped / 1000.0) * max_offset).round() as i32
}

fn parse_norm_pair(val: Option<&Value>) -> Option<(f64, f64)> {
  let arr = val?.as_array()?;
  if arr.len() < 2 {
    return None;
  }
  let x = arr[0].as_f64()?;
  let y = arr[1].as_f64()?;
  Some((x, y))
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn enumerate_windows(app_filter: Option<&str>) -> Result<Vec<WindowInfo>, String> {
  let filter_low = app_filter
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(|s| s.to_ascii_lowercase());
  let wins = xcap::Window::all().map_err(|e| format!("枚举窗口失败: {e}"))?;
  let mut out = Vec::new();
  for w in wins {
    let minimized = w.is_minimized().unwrap_or(false);
    if minimized {
      continue;
    }
    let width = w.width().unwrap_or(0);
    let height = w.height().unwrap_or(0);
    if width < 40 || height < 40 {
      continue;
    }
    let title = w.title().unwrap_or_default();
    let app = w.app_name().unwrap_or_default();
    if title.trim().is_empty() && app.trim().is_empty() {
      continue;
    }
    if let Some(ref f) = filter_low {
      if !title.to_ascii_lowercase().contains(f) && !app.to_ascii_lowercase().contains(f) {
        continue;
      }
    }
    let id = w.id().unwrap_or(0);
    let pid = w.pid().unwrap_or(0);
    let x = w.x().unwrap_or(0);
    let y = w.y().unwrap_or(0);
    let is_focused = w.is_focused().unwrap_or(false);
    out.push(WindowInfo {
      window_id: id.to_string(),
      title,
      app,
      pid,
      x,
      y,
      width,
      height,
      is_focused,
    });
  }
  Ok(out)
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn enumerate_windows(_app_filter: Option<&str>) -> Result<Vec<WindowInfo>, String> {
  Err("移动端不支持窗口枚举".to_string())
}

#[cfg(target_os = "windows")]
fn focus_window_by_id(window_id: &str) -> bool {
  use windows::Win32::Foundation::HWND;
  use windows::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, IsIconic, SetForegroundWindow, ShowWindow, ASFW_ANY, SW_RESTORE,
  };
  let Ok(raw_id) = window_id.trim().parse::<isize>() else {
    return false;
  };
  let hwnd = HWND(raw_id as *mut core::ffi::c_void);
  unsafe {
    let _ = AllowSetForegroundWindow(ASFW_ANY);
    if IsIconic(hwnd).as_bool() {
      let _ = ShowWindow(hwnd, SW_RESTORE);
    }
    SetForegroundWindow(hwnd).as_bool()
  }
}

#[cfg(not(target_os = "windows"))]
fn focus_window_by_id(_window_id: &str) -> bool {
  false
}

#[cfg(target_os = "windows")]
#[allow(non_upper_case_globals)]
fn uia_control_type_name(ctrl_id: i32) -> (&'static str, bool) {
  use windows::Win32::UI::Accessibility::*;
  match UIA_CONTROLTYPE_ID(ctrl_id) {
    UIA_ButtonControlTypeId => ("Button", true),
    UIA_EditControlTypeId => ("Edit", true),
    UIA_CheckBoxControlTypeId => ("CheckBox", true),
    UIA_RadioButtonControlTypeId => ("RadioButton", true),
    UIA_ComboBoxControlTypeId => ("ComboBox", true),
    UIA_MenuItemControlTypeId => ("MenuItem", true),
    UIA_TabItemControlTypeId => ("TabItem", true),
    UIA_ListItemControlTypeId => ("ListItem", true),
    UIA_TreeItemControlTypeId => ("TreeItem", true),
    UIA_HyperlinkControlTypeId => ("Hyperlink", true),
    UIA_SliderControlTypeId => ("Slider", true),
    UIA_SplitButtonControlTypeId => ("SplitButton", true),
    UIA_SpinnerControlTypeId => ("SpinButton", true),
    UIA_DataItemControlTypeId => ("DataItem", true),
    UIA_DocumentControlTypeId => ("Document", true),
    UIA_TextControlTypeId => ("Text", false),
    UIA_MenuControlTypeId => ("Menu", false),
    UIA_ToolBarControlTypeId => ("ToolBar", false),
    UIA_GroupControlTypeId => ("Group", false),
    _ => ("Control", false),
  }
}

#[cfg(target_os = "windows")]
fn read_window_uia_elements(win: &WindowInfo) -> Vec<UiElementInfo> {
  use std::collections::VecDeque;
  use windows::Win32::Foundation::HWND;
  use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
  };
  use windows::Win32::UI::Accessibility::{CUIAutomation, IUIAutomation, IUIAutomationElement};

  let Ok(raw_id) = win.window_id.trim().parse::<isize>() else {
    return vec![];
  };
  if win.width == 0 || win.height == 0 {
    return vec![];
  }
  let hwnd = HWND(raw_id as *mut core::ffi::c_void);
  unsafe {
    let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
    let Ok(automation): Result<IUIAutomation, _> =
      CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)
    else {
      return vec![];
    };
    let Ok(root) = automation.ElementFromHandle(hwnd) else {
      return vec![];
    };
    let Ok(walker) = automation.ControlViewWalker() else {
      return vec![];
    };

    const MAX_VISITED: usize = 450;
    const MAX_DEPTH: usize = 8;
    const MAX_ELEMENTS: usize = 80;

    let mut queue: VecDeque<(IUIAutomationElement, usize)> = VecDeque::new();
    queue.push_back((root, 0));
    let mut visited = 0usize;
    let mut collected: Vec<UiElementInfo> = Vec::new();
    let mut seen_rects: HashSet<(i32, i32, u32, u32, String)> = HashSet::new();

    let win_right = win.x + win.width as i32;
    let win_bottom = win.y + win.height as i32;

    while let Some((el, depth)) = queue.pop_front() {
      visited += 1;
      if visited > MAX_VISITED || collected.len() >= MAX_ELEMENTS {
        break;
      }

      if depth > 0 {
        let is_offscreen = el.CurrentIsOffscreen().map(|b| b.as_bool()).unwrap_or(false);
        if !is_offscreen {
          if let Ok(rect) = el.CurrentBoundingRectangle() {
            let rw = (rect.right - rect.left).max(0) as u32;
            let rh = (rect.bottom - rect.top).max(0) as u32;
            let inside = rect.right > win.x
              && rect.left < win_right
              && rect.bottom > win.y
              && rect.top < win_bottom;
            if inside && rw >= 6 && rh >= 6 && rw <= win.width + 20 && rh <= win.height + 20 {
              let ctrl_id = el.CurrentControlType().map(|c| c.0).unwrap_or(0);
              let (role, is_interactive) = uia_control_type_name(ctrl_id);
              let name = el
                .CurrentName()
                .map(|s| s.to_string())
                .unwrap_or_default()
                .trim()
                .chars()
                .take(80)
                .collect::<String>();
              let automation_id = el
                .CurrentAutomationId()
                .map(|s| s.to_string())
                .unwrap_or_default()
                .trim()
                .chars()
                .take(64)
                .collect::<String>();
              let is_enabled = el.CurrentIsEnabled().map(|b| b.as_bool()).unwrap_or(true);
              let keep = is_interactive || (!name.is_empty() && role == "Text");
              if keep && (is_interactive || !name.is_empty()) {
                let dedup_key = (rect.left, rect.top, rw, rh, name.clone());
                if seen_rects.insert(dedup_key) {
                  let cx = rect.left + (rw as i32) / 2;
                  let cy = rect.top + (rh as i32) / 2;
                  let nx = (((cx - win.x) as f64 / win.width as f64) * 1000.0)
                    .round()
                    .clamp(0.0, 1000.0) as i32;
                  let ny = (((cy - win.y) as f64 / win.height as f64) * 1000.0)
                    .round()
                    .clamp(0.0, 1000.0) as i32;
                  collected.push(UiElementInfo {
                    number: 0,
                    name,
                    role: role.to_string(),
                    automation_id,
                    x: rect.left,
                    y: rect.top,
                    width: rw,
                    height: rh,
                    norm_center: [nx, ny],
                    is_enabled,
                    is_interactive,
                  });
                }
              }
            }
          }
        }
      }

      if depth < MAX_DEPTH {
        if let Ok(mut child) = walker.GetFirstChildElement(&el) {
          let mut siblings = 0usize;
          loop {
            queue.push_back((child.clone(), depth + 1));
            siblings += 1;
            if siblings >= 60 {
              break;
            }
            match walker.GetNextSiblingElement(&child) {
              Ok(next) => child = next,
              Err(_) => break,
            }
          }
        }
      }
    }

    collected.sort_by_key(|e| (e.y / 12, e.x));
    for (idx, el) in collected.iter_mut().enumerate() {
      el.number = idx + 1;
    }
    collected
  }
}

#[cfg(not(target_os = "windows"))]
fn read_window_uia_elements(_win: &WindowInfo) -> Vec<UiElementInfo> {
  vec![]
}

pub fn format_observation_tree(elements: &[UiElementInfo]) -> String {
  elements
    .iter()
    .map(|el| {
      let label = if el.name.is_empty() {
        el.automation_id.as_str()
      } else {
        el.name.as_str()
      };
      if label.is_empty() {
        format!("[{}] {} @({}, {})", el.number, el.role, el.norm_center[0], el.norm_center[1])
      } else {
        format!(
          "[{}] {} \"{}\" @({}, {})",
          el.number, el.role, label, el.norm_center[0], el.norm_center[1]
        )
      }
    })
    .collect::<Vec<_>>()
    .join("\n")
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
const DIGIT_5X7: [[u8; 7]; 10] = [
  [0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110], // 0
  [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110], // 1
  [0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111], // 2
  [0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110], // 3
  [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010], // 4
  [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110], // 5
  [0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110], // 6
  [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000], // 7
  [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110], // 8
  [0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110], // 9
];

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn annotate_rgb_with_som(
  img: &mut image::RgbImage,
  win: &WindowInfo,
  elements: &[UiElementInfo],
) {
  use image::Rgb;
  if win.width == 0 || win.height == 0 || elements.is_empty() {
    return;
  }
  let iw = img.width();
  let ih = img.height();
  let sx = iw as f64 / win.width as f64;
  let sy = ih as f64 / win.height as f64;
  let border_color = Rgb([235u8, 45u8, 45u8]);
  let badge_bg = Rgb([210u8, 30u8, 30u8]);
  let badge_fg = Rgb([255u8, 255u8, 255u8]);

  for el in elements.iter().filter(|e| e.is_interactive).take(60) {
    let x0 = (((el.x - win.x) as f64) * sx).round().clamp(0.0, (iw.saturating_sub(1)) as f64) as u32;
    let y0 = (((el.y - win.y) as f64) * sy).round().clamp(0.0, (ih.saturating_sub(1)) as f64) as u32;
    let x1 = ((((el.x + el.width as i32) - win.x) as f64) * sx)
      .round()
      .clamp(0.0, (iw.saturating_sub(1)) as f64) as u32;
    let y1 = ((((el.y + el.height as i32) - win.y) as f64) * sy)
      .round()
      .clamp(0.0, (ih.saturating_sub(1)) as f64) as u32;
    if x1 <= x0 + 2 || y1 <= y0 + 2 {
      continue;
    }
    for x in x0..=x1 {
      img.put_pixel(x, y0, border_color);
      img.put_pixel(x, y1, border_color);
    }
    for y in y0..=y1 {
      img.put_pixel(x0, y, border_color);
      img.put_pixel(x1, y, border_color);
    }

    let num_str = el.number.to_string();
    let badge_w = (num_str.len() as u32) * 6 + 4;
    let badge_h = 11u32;
    let bx = x0.min(iw.saturating_sub(badge_w + 1));
    let by = y0.min(ih.saturating_sub(badge_h + 1));
    for dy in 0..badge_h {
      for dx in 0..badge_w {
        if bx + dx < iw && by + dy < ih {
          img.put_pixel(bx + dx, by + dy, badge_bg);
        }
      }
    }
    for (ci, ch) in num_str.chars().enumerate() {
      let Some(d) = ch.to_digit(10) else {
        continue;
      };
      let glyph = DIGIT_5X7[d as usize];
      let gx = bx + 2 + (ci as u32) * 6;
      let gy = by + 2;
      for (row_idx, row_bits) in glyph.iter().enumerate() {
        for col_idx in 0..5u32 {
          if (row_bits & (1 << (4 - col_idx))) != 0 {
            let px = gx + col_idx;
            let py = gy + row_idx as u32;
            if px < iw && py < ih {
              img.put_pixel(px, py, badge_fg);
            }
          }
        }
      }
    }
  }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn capture_target_jpeg(
  target: Option<&WindowInfo>,
  annotate: bool,
) -> Result<(Vec<u8>, u32, u32, String, Option<WindowInfo>, Vec<UiElementInfo>), String> {
  use image::codecs::jpeg::JpegEncoder;
  use image::imageops::FilterType;
  use image::DynamicImage;

  let mut chosen_win = target.cloned();
  let mut captured: Option<DynamicImage> = None;

  if let Some(ref winfo) = chosen_win {
    if let Ok(wins) = xcap::Window::all() {
      if let Some(win) = wins.into_iter().find(|w| {
        w.id()
          .map(|id| id.to_string() == winfo.window_id)
          .unwrap_or(false)
      }) {
        if let Ok(img) = win.capture_image() {
          captured = Some(DynamicImage::ImageRgba8(img));
        }
      }
    }
  }

  let target_kind = if captured.is_some() {
    "window".to_string()
  } else {
    chosen_win = None;
    let monitors = xcap::Monitor::all().map_err(|e| format!("枚举显示器失败: {e}"))?;
    let mon = monitors
      .iter()
      .find(|m| m.is_primary().unwrap_or(false))
      .or_else(|| monitors.first())
      .ok_or_else(|| "未找到可用显示器".to_string())?;
    let img = mon
      .capture_image()
      .map_err(|e| format!("屏幕截图失败: {e}"))?;
    captured = Some(DynamicImage::ImageRgba8(img));
    "screen".to_string()
  };

  let elements = chosen_win
    .as_ref()
    .map(read_window_uia_elements)
    .unwrap_or_default();

  let mut dyn_img = captured.ok_or_else(|| "未能获取图像".to_string())?;
  let max_w = 1280u32;
  if dyn_img.width() > max_w {
    let ratio = max_w as f64 / dyn_img.width() as f64;
    let new_h = ((dyn_img.height() as f64) * ratio).round().max(1.0) as u32;
    dyn_img = dyn_img.resize(max_w, new_h, FilterType::Triangle);
  }
  let w = dyn_img.width();
  let h = dyn_img.height();
  let mut rgb = dyn_img.to_rgb8();
  if annotate {
    if let Some(ref win) = chosen_win {
      annotate_rgb_with_som(&mut rgb, win, &elements);
    }
  }
  let mut buf = Vec::new();
  let mut enc = JpegEncoder::new_with_quality(&mut buf, 82);
  enc
    .encode_image(&rgb)
    .map_err(|e| format!("JPEG 编码失败: {e}"))?;
  Ok((buf, w, h, target_kind, chosen_win, elements))
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn resolve_coord_rect(target: Option<&WindowInfo>) -> Result<(i32, i32, u32, u32), String> {
  if let Some(w) = target {
    if w.width > 0 && w.height > 0 {
      return Ok((w.x, w.y, w.width, w.height));
    }
  }
  let monitors = xcap::Monitor::all().map_err(|e| format!("枚举显示器失败: {e}"))?;
  let mon = monitors
    .iter()
    .find(|m| m.is_primary().unwrap_or(false))
    .or_else(|| monitors.first())
    .ok_or_else(|| "未找到可用显示器".to_string())?;
  Ok((
    mon.x().unwrap_or(0),
    mon.y().unwrap_or(0),
    mon.width().unwrap_or(1920),
    mon.height().unwrap_or(1080),
  ))
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn map_enigo_key(name: &str) -> Result<enigo::Key, String> {
  use enigo::Key;
  let low = name.trim().to_ascii_lowercase();
  match low.as_str() {
    "enter" | "return" => Ok(Key::Return),
    "tab" => Ok(Key::Tab),
    "escape" | "esc" => Ok(Key::Escape),
    "backspace" => Ok(Key::Backspace),
    "delete" | "del" => Ok(Key::Delete),
    "space" => Ok(Key::Space),
    "up" | "arrowup" => Ok(Key::UpArrow),
    "down" | "arrowdown" => Ok(Key::DownArrow),
    "left" | "arrowleft" => Ok(Key::LeftArrow),
    "right" | "arrowright" => Ok(Key::RightArrow),
    "home" => Ok(Key::Home),
    "end" => Ok(Key::End),
    "pageup" => Ok(Key::PageUp),
    "pagedown" => Ok(Key::PageDown),
    "ctrl" | "control" => Ok(Key::Control),
    "alt" | "option" => Ok(Key::Alt),
    "shift" => Ok(Key::Shift),
    "meta" | "win" | "windows" | "super" | "cmd" | "command" => Ok(Key::Meta),
    "f1" => Ok(Key::F1),
    "f2" => Ok(Key::F2),
    "f3" => Ok(Key::F3),
    "f4" => Ok(Key::F4),
    "f5" => Ok(Key::F5),
    "f6" => Ok(Key::F6),
    "f7" => Ok(Key::F7),
    "f8" => Ok(Key::F8),
    "f9" => Ok(Key::F9),
    "f10" => Ok(Key::F10),
    "f11" => Ok(Key::F11),
    "f12" => Ok(Key::F12),
    _ => {
      let mut chars = name.chars();
      if let (Some(c), None) = (chars.next(), chars.next()) {
        Ok(Key::Unicode(c))
      } else {
        Err(format!("不支持的按键名: {name}"))
      }
    }
  }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn paste_text_with_clipboard_lease(text: &str) -> Result<(), String> {
  use enigo::{Direction, Enigo, Key, Keyboard, Settings};

  let mut clip = arboard::Clipboard::new().map_err(|e| format!("打开剪贴板失败: {e}"))?;
  let backup = clip.get_text().ok();
  clip
    .set_text(text.to_string())
    .map_err(|e| format!("写入剪贴板失败: {e}"))?;
  std::thread::sleep(Duration::from_millis(40));

  let mut enigo = Enigo::new(&Settings::default()).map_err(|e| format!("初始化输入设备失败: {e}"))?;
  let _ = enigo.key(Key::Control, Direction::Press);
  let _ = enigo.key(Key::Unicode('v'), Direction::Click);
  let _ = enigo.key(Key::Control, Direction::Release);
  std::thread::sleep(Duration::from_millis(80));

  if let Some(prev) = backup {
    let _ = clip.set_text(prev);
  }
  Ok(())
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn copy_path_recursive(
  src: &std::path::Path,
  dst: &std::path::Path,
  overwrite: bool,
) -> std::io::Result<u64> {
  if src.is_dir() {
    std::fs::create_dir_all(dst)?;
    let mut copied = 0u64;
    for entry in std::fs::read_dir(src)? {
      let entry = entry?;
      let child_src = entry.path();
      let child_dst = dst.join(entry.file_name());
      copied += copy_path_recursive(&child_src, &child_dst, overwrite)?;
    }
    Ok(copied)
  } else {
    if !overwrite && dst.exists() {
      return Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("目标文件已存在: {}", dst.display()),
      ));
    }
    if let Some(parent) = dst.parent() {
      if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
      }
    }
    std::fs::copy(src, dst)?;
    Ok(1)
  }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn execute_command_sync(
  state: &Arc<Mutex<NodeSessionState>>,
  req: &NodeInvokeRequest,
) -> NodeInvokeOutcome {
  use enigo::{Axis, Button, Coordinate, Direction, Enigo, Keyboard, Mouse, Settings};

  match req.command_id.as_str() {
    "computer.session" => {
      let action = req
        .params
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
      let mut st = state.lock().unwrap();
      match action.as_str() {
        "start" => {
          let sid = st.ensure_session();
          NodeInvokeOutcome::Ok {
            payload: json!({
              "ok": true,
              "session_id": sid,
              "state": "started",
              "user_can_see_preview": true
            }),
            files: vec![],
          }
        }
        "end" => {
          let sid = st.session_id.take();
          st.selected_window = None;
          NodeInvokeOutcome::Ok {
            payload: json!({
              "ok": true,
              "session_id": sid,
              "state": "ended",
              "user_can_see_preview": true
            }),
            files: vec![],
          }
        }
        _ => NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: format!("computer.session action must be \"start\" or \"end\", got \"{action}\""),
        },
      }
    }
    "screen.snap" => {
      let _gui_guard = gui_lock().lock().unwrap_or_else(|e| e.into_inner());
      let target_opt = { state.lock().unwrap().selected_window.clone() };
      let annotate = req
        .params
        .get("annotate")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
      match capture_target_jpeg(target_opt.as_ref(), annotate) {
        Ok((jpeg, w, h, target_kind, win_opt, elements)) => {
          let element_count = elements.len();
          let tree_text = format_observation_tree(&elements);
          let obs_id = {
            state
              .lock()
              .unwrap()
              .record_observation(win_opt.clone(), elements.clone())
          };
          let b64 = base64::engine::general_purpose::STANDARD.encode(&jpeg);
          NodeInvokeOutcome::Ok {
            payload: json!({
              "ok": true,
              "target": target_kind,
              "window": win_opt,
              "width": w,
              "height": h,
              "coordinate_space": "normalized_0_1000",
              "observation_id": obs_id,
              "elements": elements,
              "element_count": element_count,
              "observation_tree": tree_text
            }),
            files: vec![NodeInvokeFile {
              data_base64: b64,
              mime_type: "image/jpeg".to_string(),
              name: "screenshot.jpg".to_string(),
            }],
          }
        }
        Err(e) => NodeInvokeOutcome::Err {
          code: "internal_error".to_string(),
          message: e,
        },
      }
    }
    "computer.observe" => {
      let _gui_guard = gui_lock().lock().unwrap_or_else(|e| e.into_inner());
      let view = req
        .params
        .get("view")
        .and_then(|v| v.as_str())
        .unwrap_or("compact")
        .trim()
        .to_ascii_lowercase();
      if view == "image" {
        let snap_req = NodeInvokeRequest {
          invoke_id: req.invoke_id.clone(),
          command_id: "screen.snap".to_string(),
          params: req.params.clone(),
          timeout_ms: req.timeout_ms,
        };
        return execute_command_sync(state, &snap_req);
      }
      let win_opt = {
        let cur = state.lock().unwrap().selected_window.clone();
        if cur.is_some() {
          cur
        } else {
          enumerate_windows(None)
            .ok()
            .and_then(|v| v.into_iter().find(|w| w.is_focused))
        }
      };
      let elements = win_opt
        .as_ref()
        .map(read_window_uia_elements)
        .unwrap_or_default();
      let element_count = elements.len();
      let tree_text = format_observation_tree(&elements);
      let obs_id = {
        state
          .lock()
          .unwrap()
          .record_observation(win_opt.clone(), elements.clone())
      };
      NodeInvokeOutcome::Ok {
        payload: json!({
          "ok": true,
          "observation_id": obs_id,
          "window": win_opt,
          "window_id": win_opt.as_ref().map(|w| w.window_id.clone()),
          "pid": win_opt.as_ref().map(|w| w.pid),
          "is_foreground": win_opt.as_ref().map(|w| w.is_focused).unwrap_or(false),
          "elements": elements,
          "element_count": element_count,
          "observation_tree": tree_text
        }),
        files: vec![],
      }
    }
    "computer.control" => {
      let _gui_guard = gui_lock().lock().unwrap_or_else(|e| e.into_inner());
      let action = req
        .params
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
      match action.as_str() {
        "list_windows" => {
          let app = req.params.get("app").and_then(|v| v.as_str());
          match enumerate_windows(app) {
            Ok(windows) => NodeInvokeOutcome::Ok {
              payload: json!({
                "ok": true,
                "action": "list_windows",
                "count": windows.len(),
                "windows": windows
              }),
              files: vec![],
            },
            Err(e) => NodeInvokeOutcome::Err {
              code: "internal_error".to_string(),
              message: e,
            },
          }
        }
        "open_app" => {
          let app = req
            .params
            .get("app")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
          let Some(app_name) = app else {
            return NodeInvokeOutcome::Err {
              code: "invalid_params".to_string(),
              message: "open_app requires non-empty \"app\"".to_string(),
            };
          };
          #[cfg(target_os = "windows")]
          let spawn_res = std::process::Command::new("cmd")
            .args(["/C", "start", "", app_name])
            .spawn();
          #[cfg(not(target_os = "windows"))]
          let spawn_res = open::that(app_name);

          if let Err(e) = spawn_res {
            return NodeInvokeOutcome::Err {
              code: "internal_error".to_string(),
              message: format!("启动应用 {app_name} 失败: {e}"),
            };
          }
          std::thread::sleep(Duration::from_millis(700));
          let matched = enumerate_windows(Some(app_name))
            .ok()
            .and_then(|mut v| v.pop());
          let (sid, obs_id) = {
            let mut st = state.lock().unwrap();
            let sid = st.ensure_session();
            if let Some(ref w) = matched {
              let _ = focus_window_by_id(&w.window_id);
              st.selected_window = Some(w.clone());
            }
            let oid = st.record_observation(matched.clone(), vec![]);
            (sid, oid)
          };
          NodeInvokeOutcome::Ok {
            payload: json!({
              "ok": true,
              "action": "open_app",
              "session_id": sid,
              "window": matched,
              "next_observation_id": obs_id,
              "state": "completed",
              "side_effect": true
            }),
            files: vec![],
          }
        }
        "activate" => {
          let win_id = req.params.get("window_id").and_then(|v| v.as_str());
          let app = req.params.get("app").and_then(|v| v.as_str());
          let title = req.params.get("title").and_then(|v| v.as_str());
          let all = match enumerate_windows(None) {
            Ok(w) => w,
            Err(e) => {
              return NodeInvokeOutcome::Err {
                code: "internal_error".to_string(),
                message: e,
              };
            }
          };
          let found = all.into_iter().find(|w| {
            if let Some(id) = win_id.map(str::trim).filter(|s| !s.is_empty()) {
              return w.window_id == id;
            }
            if let Some(t) = title.map(str::trim).filter(|s| !s.is_empty()) {
              if w.title.to_ascii_lowercase().contains(&t.to_ascii_lowercase()) {
                return true;
              }
            }
            if let Some(a) = app.map(str::trim).filter(|s| !s.is_empty()) {
              let al = a.to_ascii_lowercase();
              return w.app.to_ascii_lowercase().contains(&al)
                || w.title.to_ascii_lowercase().contains(&al);
            }
            false
          });
          let Some(target) = found else {
            return NodeInvokeOutcome::Err {
              code: "no_target".to_string(),
              message: "未找到匹配的窗口，请先调用 list_windows".to_string(),
            };
          };
          let focused = focus_window_by_id(&target.window_id);
          std::thread::sleep(Duration::from_millis(120));
          let (sid, obs_id) = {
            let mut st = state.lock().unwrap();
            let sid = st.ensure_session();
            st.selected_window = Some(target.clone());
            let oid = st.record_observation(Some(target.clone()), vec![]);
            (sid, oid)
          };
          NodeInvokeOutcome::Ok {
            payload: json!({
              "ok": true,
              "action": "activate",
              "session_id": sid,
              "focused": focused,
              "window": target,
              "next_observation_id": obs_id,
              "state": "completed",
              "side_effect": true
            }),
            files: vec![],
          }
        }
        "click_element" | "focus" => {
          let obs_ref = req.params.get("observation_id").and_then(|v| v.as_str());
          let elem_num = req
            .params
            .get("element_number")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize);
          let label_filter = req
            .params
            .get("label")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
          let (target, elements) = {
            let st = state.lock().unwrap();
            (
              st.resolve_target_window(obs_ref),
              st.resolve_observation_elements(obs_ref),
            )
          };
          let matched_el = elements.iter().find(|el| {
            if let Some(n) = elem_num {
              return el.number == n;
            }
            if let Some(ref lbl) = label_filter {
              return el.name.to_ascii_lowercase().contains(lbl)
                || el.automation_id.to_ascii_lowercase().contains(lbl);
            }
            false
          });
          let Some(el) = matched_el.cloned() else {
            if action == "focus" {
              if let Some(ref w) = target {
                let focused = focus_window_by_id(&w.window_id);
                let next_obs = { state.lock().unwrap().record_observation(target.clone(), elements) };
                return NodeInvokeOutcome::Ok {
                  payload: json!({
                    "ok": true,
                    "action": "focus",
                    "focused": focused,
                    "window": w,
                    "next_observation_id": next_obs,
                    "state": "completed",
                    "side_effect": true
                  }),
                  files: vec![],
                };
              }
            }
            return NodeInvokeOutcome::Err {
              code: "stale_observation".to_string(),
              message: "未在当前观测中找到匹配的 element_number/label，请先调用 computer.observe 或 screen.snap".to_string(),
            };
          };
          if let Some(ref w) = target {
            let _ = focus_window_by_id(&w.window_id);
            std::thread::sleep(Duration::from_millis(40));
          }
          let px = el.x + (el.width as i32) / 2;
          let py = el.y + (el.height as i32) / 2;
          let mut enigo = match Enigo::new(&Settings::default()) {
            Ok(e) => e,
            Err(e) => {
              return NodeInvokeOutcome::Err {
                code: "internal_error".to_string(),
                message: format!("初始化输入设备失败: {e}"),
              };
            }
          };
          if let Err(e) = enigo.move_mouse(px, py, Coordinate::Abs) {
            return NodeInvokeOutcome::Err {
              code: "internal_error".to_string(),
              message: format!("移动鼠标失败: {e}"),
            };
          }
          let btn = match req
            .params
            .get("button")
            .and_then(|v| v.as_str())
            .unwrap_or("left")
            .to_ascii_lowercase()
            .as_str()
          {
            "right" => Button::Right,
            "middle" => Button::Middle,
            _ => Button::Left,
          };
          let clicks = req
            .params
            .get("clicks")
            .and_then(|v| v.as_u64())
            .unwrap_or(1)
            .clamp(1, 3);
          for _ in 0..clicks {
            if let Err(e) = enigo.button(btn, Direction::Click) {
              return NodeInvokeOutcome::Err {
                code: "internal_error".to_string(),
                message: format!("鼠标点击失败: {e}"),
              };
            }
            std::thread::sleep(Duration::from_millis(50));
          }
          let refreshed_elements = target
            .as_ref()
            .map(read_window_uia_elements)
            .unwrap_or_default();
          let next_obs = {
            state
              .lock()
              .unwrap()
              .record_observation(target, refreshed_elements)
          };
          NodeInvokeOutcome::Ok {
            payload: json!({
              "ok": true,
              "action": action,
              "resolved_control": el,
              "resolved_coordinate": [px, py],
              "next_observation_id": next_obs,
              "state": "completed",
              "side_effect": true
            }),
            files: vec![],
          }
        }
        "click" | "move" => {
          let Some((nx, ny)) = parse_norm_pair(req.params.get("coordinate")) else {
            return NodeInvokeOutcome::Err {
              code: "invalid_params".to_string(),
              message: format!("{action} requires coordinate: [x, y] (0-1000)"),
            };
          };
          let obs_ref = req.params.get("observation_id").and_then(|v| v.as_str());
          let target = { state.lock().unwrap().resolve_target_window(obs_ref) };
          let (ox, oy, ow, oh) = match resolve_coord_rect(target.as_ref()) {
            Ok(r) => r,
            Err(e) => {
              return NodeInvokeOutcome::Err {
                code: "internal_error".to_string(),
                message: e,
              };
            }
          };
          let px = normalized_to_pixel(nx, ox, ow);
          let py = normalized_to_pixel(ny, oy, oh);
          let mut enigo = match Enigo::new(&Settings::default()) {
            Ok(e) => e,
            Err(e) => {
              return NodeInvokeOutcome::Err {
                code: "internal_error".to_string(),
                message: format!("初始化输入设备失败: {e}"),
              };
            }
          };
          if let Err(e) = enigo.move_mouse(px, py, Coordinate::Abs) {
            return NodeInvokeOutcome::Err {
              code: "internal_error".to_string(),
              message: format!("移动鼠标失败: {e}"),
            };
          }
          if action == "click" {
            let btn = match req
              .params
              .get("button")
              .and_then(|v| v.as_str())
              .unwrap_or("left")
              .to_ascii_lowercase()
              .as_str()
            {
              "right" => Button::Right,
              "middle" => Button::Middle,
              _ => Button::Left,
            };
            let clicks = req
              .params
              .get("clicks")
              .and_then(|v| v.as_u64())
              .unwrap_or(1)
              .clamp(1, 3);
            for _ in 0..clicks {
              if let Err(e) = enigo.button(btn, Direction::Click) {
                return NodeInvokeOutcome::Err {
                  code: "internal_error".to_string(),
                  message: format!("鼠标点击失败: {e}"),
                };
              }
              std::thread::sleep(Duration::from_millis(50));
            }
          }
          let next_obs = { state.lock().unwrap().record_observation(target, vec![]) };
          NodeInvokeOutcome::Ok {
            payload: json!({
              "ok": true,
              "action": action,
              "resolved_coordinate": [px, py],
              "next_observation_id": next_obs,
              "state": "completed",
              "side_effect": true
            }),
            files: vec![],
          }
        }
        "drag" => {
          let Some((sx, sy)) = parse_norm_pair(req.params.get("coordinate")) else {
            return NodeInvokeOutcome::Err {
              code: "invalid_params".to_string(),
              message: "drag requires coordinate: [x, y]".to_string(),
            };
          };
          let Some((ex, ey)) = parse_norm_pair(req.params.get("end_coordinate")) else {
            return NodeInvokeOutcome::Err {
              code: "invalid_params".to_string(),
              message: "drag requires end_coordinate: [x, y]".to_string(),
            };
          };
          let obs_ref = req.params.get("observation_id").and_then(|v| v.as_str());
          let target = { state.lock().unwrap().resolve_target_window(obs_ref) };
          let (ox, oy, ow, oh) = match resolve_coord_rect(target.as_ref()) {
            Ok(r) => r,
            Err(e) => {
              return NodeInvokeOutcome::Err {
                code: "internal_error".to_string(),
                message: e,
              };
            }
          };
          let p1x = normalized_to_pixel(sx, ox, ow);
          let p1y = normalized_to_pixel(sy, oy, oh);
          let p2x = normalized_to_pixel(ex, ox, ow);
          let p2y = normalized_to_pixel(ey, oy, oh);
          let mut enigo = match Enigo::new(&Settings::default()) {
            Ok(e) => e,
            Err(e) => {
              return NodeInvokeOutcome::Err {
                code: "internal_error".to_string(),
                message: format!("初始化输入设备失败: {e}"),
              };
            }
          };
          let _ = enigo.move_mouse(p1x, p1y, Coordinate::Abs);
          let _ = enigo.button(Button::Left, Direction::Press);
          std::thread::sleep(Duration::from_millis(60));
          let _ = enigo.move_mouse(p2x, p2y, Coordinate::Abs);
          std::thread::sleep(Duration::from_millis(60));
          let _ = enigo.button(Button::Left, Direction::Release);
          let next_obs = { state.lock().unwrap().record_observation(target, vec![]) };
          NodeInvokeOutcome::Ok {
            payload: json!({
              "ok": true,
              "action": "drag",
              "next_observation_id": next_obs,
              "state": "completed",
              "side_effect": true
            }),
            files: vec![],
          }
        }
        "scroll" => {
          let dir = req
            .params
            .get("direction")
            .and_then(|v| v.as_str())
            .unwrap_or("down")
            .to_ascii_lowercase();
          let amount = req
            .params
            .get("amount")
            .and_then(|v| v.as_i64())
            .unwrap_or(3)
            .clamp(1, 30) as i32;
          let mut enigo = match Enigo::new(&Settings::default()) {
            Ok(e) => e,
            Err(e) => {
              return NodeInvokeOutcome::Err {
                code: "internal_error".to_string(),
                message: format!("初始化输入设备失败: {e}"),
              };
            }
          };
          let obs_ref = req.params.get("observation_id").and_then(|v| v.as_str());
          let target = { state.lock().unwrap().resolve_target_window(obs_ref) };
          if let Some((nx, ny)) = parse_norm_pair(req.params.get("coordinate")) {
            if let Ok((ox, oy, ow, oh)) = resolve_coord_rect(target.as_ref()) {
              let _ = enigo.move_mouse(
                normalized_to_pixel(nx, ox, ow),
                normalized_to_pixel(ny, oy, oh),
                Coordinate::Abs,
              );
            }
          }
          let (axis, signed) = match dir.as_str() {
            "up" => (Axis::Vertical, -amount),
            "left" => (Axis::Horizontal, -amount),
            "right" => (Axis::Horizontal, amount),
            _ => (Axis::Vertical, amount),
          };
          if let Err(e) = enigo.scroll(signed, axis) {
            return NodeInvokeOutcome::Err {
              code: "internal_error".to_string(),
              message: format!("滚动失败: {e}"),
            };
          }
          let next_obs = { state.lock().unwrap().record_observation(target, vec![]) };
          NodeInvokeOutcome::Ok {
            payload: json!({
              "ok": true,
              "action": "scroll",
              "direction": dir,
              "amount": amount,
              "next_observation_id": next_obs,
              "state": "completed",
              "side_effect": true
            }),
            files: vec![],
          }
        }
        "type" | "fill" | "paste" => {
          let Some(text) = req.params.get("text").and_then(|v| v.as_str()) else {
            return NodeInvokeOutcome::Err {
              code: "invalid_params".to_string(),
              message: format!("{action} requires \"text\""),
            };
          };
          if action == "fill" {
            if let Ok(mut enigo) = Enigo::new(&Settings::default()) {
              let _ = enigo.key(enigo::Key::Control, Direction::Press);
              let _ = enigo.key(enigo::Key::Unicode('a'), Direction::Click);
              let _ = enigo.key(enigo::Key::Control, Direction::Release);
              std::thread::sleep(Duration::from_millis(40));
            }
          }
          let use_clipboard = action == "paste" || !text.is_ascii() || text.contains('\n');
          let res = if use_clipboard {
            paste_text_with_clipboard_lease(text)
          } else {
            Enigo::new(&Settings::default())
              .map_err(|e| format!("初始化输入设备失败: {e}"))
              .and_then(|mut enigo| {
                enigo
                  .text(text)
                  .map_err(|e| format!("键盘输入失败: {e}"))
              })
          };
          match res {
            Ok(()) => {
              let target = { state.lock().unwrap().selected_window.clone() };
              let next_obs = { state.lock().unwrap().record_observation(target, vec![]) };
              NodeInvokeOutcome::Ok {
                payload: json!({
                  "ok": true,
                  "action": action,
                  "pasted_length": text.chars().count(),
                  "clipboard_borrowed": use_clipboard,
                  "next_observation_id": next_obs,
                  "state": "completed",
                  "side_effect": true
                }),
                files: vec![],
              }
            }
            Err(e) => NodeInvokeOutcome::Err {
              code: "internal_error".to_string(),
              message: e,
            },
          }
        }
        "key" => {
          let Some(key_name) = req.params.get("key").and_then(|v| v.as_str()) else {
            return NodeInvokeOutcome::Err {
              code: "invalid_params".to_string(),
              message: "key action requires \"key\"".to_string(),
            };
          };
          let main_key = match map_enigo_key(key_name) {
            Ok(k) => k,
            Err(e) => {
              return NodeInvokeOutcome::Err {
                code: "invalid_params".to_string(),
                message: e,
              };
            }
          };
          let mut mod_keys = Vec::new();
          if let Some(arr) = req.params.get("modifiers").and_then(|v| v.as_array()) {
            for m in arr {
              if let Some(ms) = m.as_str() {
                if let Ok(mk) = map_enigo_key(ms) {
                  mod_keys.push(mk);
                }
              }
            }
          }
          let mut enigo = match Enigo::new(&Settings::default()) {
            Ok(e) => e,
            Err(e) => {
              return NodeInvokeOutcome::Err {
                code: "internal_error".to_string(),
                message: format!("初始化输入设备失败: {e}"),
              };
            }
          };
          for mk in &mod_keys {
            let _ = enigo.key(*mk, Direction::Press);
          }
          let click_res = enigo.key(main_key, Direction::Click);
          for mk in mod_keys.iter().rev() {
            let _ = enigo.key(*mk, Direction::Release);
          }
          match click_res {
            Ok(()) => {
              let target = { state.lock().unwrap().selected_window.clone() };
              let next_obs = { state.lock().unwrap().record_observation(target, vec![]) };
              NodeInvokeOutcome::Ok {
                payload: json!({
                  "ok": true,
                  "action": "key",
                  "key": key_name,
                  "next_observation_id": next_obs,
                  "state": "completed",
                  "side_effect": true
                }),
                files: vec![],
              }
            }
            Err(e) => NodeInvokeOutcome::Err {
              code: "internal_error".to_string(),
              message: format!("按键执行失败: {e}"),
            },
          }
        }
        "wait" => {
          let ms = req
            .params
            .get("duration_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(500)
            .clamp(50, 10_000);
          std::thread::sleep(Duration::from_millis(ms));
          NodeInvokeOutcome::Ok {
            payload: json!({
              "ok": true,
              "action": "wait",
              "duration_ms": ms,
              "state": "completed",
              "side_effect": false
            }),
            files: vec![],
          }
        }
        other => NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: format!("Unsupported computer.control action: {other}"),
        },
      }
    }
    "files.list" => {
      let raw_path = req
        .params
        .get("path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("C:\\");
      let max_entries = req
        .params
        .get("max_entries")
        .and_then(|v| v.as_u64())
        .unwrap_or(100)
        .clamp(1, 300) as usize;
      let recursive = req
        .params
        .get("recursive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let query_low = req
        .params
        .get("query")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
      let root = std::path::Path::new(raw_path);
      if !root.exists() {
        return NodeInvokeOutcome::Err {
          code: "io_error".to_string(),
          message: format!("目录不存在: {raw_path}"),
        };
      }
      let mut entries = Vec::new();
      let mut truncated = false;
      if !recursive {
        match std::fs::read_dir(root) {
          Ok(rd) => {
            for item in rd.flatten() {
              let name = item.file_name().to_string_lossy().to_string();
              if let Some(ref q) = query_low {
                if !name.to_ascii_lowercase().contains(q) {
                  continue;
                }
              }
              if entries.len() >= max_entries {
                truncated = true;
                break;
              }
              let meta = item.metadata().ok();
              let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
              let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
              entries.push(json!({
                "name": name,
                "is_dir": is_dir,
                "size_bytes": size,
              }));
            }
          }
          Err(e) => {
            return NodeInvokeOutcome::Err {
              code: "internal_error".to_string(),
              message: format!("读取目录 {raw_path} 失败: {e}"),
            };
          }
        }
      } else {
        let mut queue: std::collections::VecDeque<(std::path::PathBuf, usize)> =
          std::collections::VecDeque::new();
        queue.push_back((root.to_path_buf(), 0));
        let mut visited = 0usize;
        while let Some((dir, depth)) = queue.pop_front() {
          if visited >= 3000 || entries.len() >= max_entries {
            truncated = true;
            break;
          }
          let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
          };
          for item in rd.flatten() {
            visited += 1;
            let p = item.path();
            let rel = p
              .strip_prefix(root)
              .unwrap_or(&p)
              .to_string_lossy()
              .to_string();
            let meta = item.metadata().ok();
            let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let fname = item.file_name().to_string_lossy().to_string();
            if is_dir && depth < 5 && !matches!(fname.as_str(), ".git" | "node_modules" | "target") {
              queue.push_back((p, depth + 1));
            }
            if let Some(ref q) = query_low {
              if !rel.to_ascii_lowercase().contains(q) {
                continue;
              }
            }
            if entries.len() >= max_entries {
              truncated = true;
              break;
            }
            entries.push(json!({
              "name": rel,
              "is_dir": is_dir,
              "size_bytes": size,
            }));
          }
        }
      }
      #[cfg(target_os = "windows")]
      let disk_info = {
        use std::os::windows::process::CommandExt as _;
        let mut out = Value::Null;
        if let Ok(output) = std::process::Command::new("powershell")
          .args([
            "-NoProfile",
            "-Command",
            "Get-PSDrive -PSProvider FileSystem | Select-Object Name,Used,Free | ConvertTo-Json -Compress",
          ])
          .creation_flags(0x08000000)
          .output()
        {
          if output.status.success() {
            if let Ok(parsed) = serde_json::from_slice::<Value>(&output.stdout) {
              out = parsed;
            }
          }
        }
        out
      };
      #[cfg(not(target_os = "windows"))]
      let disk_info = Value::Null;
      NodeInvokeOutcome::Ok {
        payload: json!({
          "ok": true,
          "path": raw_path,
          "recursive": recursive,
          "count": entries.len(),
          "truncated": truncated,
          "entries": entries,
          "drives": disk_info,
        }),
        files: vec![],
      }
    }
    "files.read" => {
      let Some(raw_path) = req
        .params
        .get("path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.read requires \"path\"".to_string(),
        };
      };
      let max_bytes = req
        .params
        .get("max_bytes")
        .and_then(|v| v.as_u64())
        .unwrap_or(32_768)
        .clamp(256, 65_536) as usize;
      match std::fs::read(raw_path) {
        Ok(bytes) => {
          let truncated = bytes.len() > max_bytes;
          let slice = if truncated { &bytes[..max_bytes] } else { &bytes[..] };
          let text = String::from_utf8_lossy(slice).to_string();
          NodeInvokeOutcome::Ok {
            payload: json!({
              "ok": true,
              "path": raw_path,
              "bytes": bytes.len(),
              "truncated": truncated,
              "content": text,
            }),
            files: vec![],
          }
        }
        Err(e) => NodeInvokeOutcome::Err {
          code: "internal_error".to_string(),
          message: format!("读取文件 {raw_path} 失败: {e}"),
        },
      }
    }
    "process.list" => {
      let filter_low = req
        .params
        .get("filter")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
      #[cfg(target_os = "windows")]
      let res = std::process::Command::new("powershell")
        .args([
          "-NoProfile",
          "-Command",
          "Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 80 Name,Id,WorkingSet64,MainWindowHandle | ConvertTo-Json -Compress",
        ])
        .output();
      #[cfg(not(target_os = "windows"))]
      let res: std::io::Result<std::process::Output> = Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "unsupported",
      ));
      match res {
        Ok(out) if out.status.success() => {
          let raw = serde_json::from_slice::<Value>(&out.stdout).unwrap_or_else(|_| json!([]));
          let arr = match raw {
            Value::Array(a) => a,
            Value::Object(_) => vec![raw],
            _ => vec![],
          };
          let mut processes = Vec::new();
          for item in arr {
            let name = item.get("Name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if let Some(ref f) = filter_low {
              if !name.to_ascii_lowercase().contains(f) {
                continue;
              }
            }
            let pid = item.get("Id").and_then(|v| v.as_u64()).unwrap_or(0);
            let mem = item.get("WorkingSet64").and_then(|v| v.as_u64()).unwrap_or(0);
            let hwnd = item.get("MainWindowHandle").and_then(|v| v.as_i64()).unwrap_or(0);
            processes.push(json!({
              "name": name,
              "process_id": pid,
              "memory_bytes": mem,
              "has_window": hwnd != 0,
            }));
          }
          NodeInvokeOutcome::Ok {
            payload: json!({
              "ok": true,
              "count": processes.len(),
              "processes": processes,
            }),
            files: vec![],
          }
        }
        Ok(out) => NodeInvokeOutcome::Err {
          code: "internal_error".to_string(),
          message: format!("查询进程失败: {}", String::from_utf8_lossy(&out.stderr)),
        },
        Err(e) => NodeInvokeOutcome::Err {
          code: "internal_error".to_string(),
          message: format!("查询进程失败: {e}"),
        },
      }
    }
    "system.which" => {
      let Some(name) = req
        .params
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "system.which requires \"name\"".to_string(),
        };
      };
      if name.contains('/') || name.contains('\\') || name.contains(':') {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "system.which expects a bare program name without path separators".to_string(),
        };
      }
      #[cfg(target_os = "windows")]
      let out = std::process::Command::new("where.exe").arg(name).output();
      #[cfg(not(target_os = "windows"))]
      let out = std::process::Command::new("which").arg(name).output();
      match out {
        Ok(o) => NodeInvokeOutcome::Ok {
          payload: json!({
            "stdout": String::from_utf8_lossy(&o.stdout).to_string(),
            "stderr": String::from_utf8_lossy(&o.stderr).to_string(),
            "exit_code": o.status.code().unwrap_or(1),
          }),
          files: vec![],
        },
        Err(e) => NodeInvokeOutcome::Err {
          code: "internal_error".to_string(),
          message: format!("查找程序失败: {e}"),
        },
      }
    }
    "files.write" => {
      let Some(path_raw) = req
        .params
        .get("path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.write requires \"path\"".to_string(),
        };
      };
      let Some(content) = req.params.get("content").and_then(|v| v.as_str()) else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.write requires \"content\"".to_string(),
        };
      };
      let append = req
        .params
        .get("append")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let path = std::path::PathBuf::from(path_raw);
      if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
          if let Err(e) = std::fs::create_dir_all(parent) {
            return NodeInvokeOutcome::Err {
              code: "io_error".to_string(),
              message: format!("创建目录失败: {e}"),
            };
          }
        }
      }
      let write_res = if append {
        use std::io::Write as _;
        std::fs::OpenOptions::new()
          .create(true)
          .append(true)
          .open(&path)
          .and_then(|mut f| f.write_all(content.as_bytes()))
      } else {
        std::fs::write(&path, content.as_bytes())
      };
      match write_res {
        Ok(()) => NodeInvokeOutcome::Ok {
          payload: json!({
            "ok": true,
            "path": path.to_string_lossy().to_string(),
            "bytes": content.len(),
            "append": append,
          }),
          files: vec![],
        },
        Err(e) => NodeInvokeOutcome::Err {
          code: "io_error".to_string(),
          message: format!("写入文件失败: {e}"),
        },
      }
    }
    "files.edit" => {
      let Some(path_raw) = req
        .params
        .get("path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.edit requires \"path\"".to_string(),
        };
      };
      let Some(target) = req.params.get("target").and_then(|v| v.as_str()) else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.edit requires \"target\"".to_string(),
        };
      };
      let Some(replacement) = req.params.get("replacement").and_then(|v| v.as_str()) else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.edit requires \"replacement\"".to_string(),
        };
      };
      if target.is_empty() {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.edit \"target\" cannot be empty".to_string(),
        };
      }
      let path = std::path::PathBuf::from(path_raw);
      let existing = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
          return NodeInvokeOutcome::Err {
            code: "io_error".to_string(),
            message: format!("读取文件失败: {e}"),
          };
        }
      };
      let matches = existing.matches(target).count();
      if matches == 0 {
        return NodeInvokeOutcome::Err {
          code: "target_not_found".to_string(),
          message: "未在文件中找到匹配的目标文本".to_string(),
        };
      }
      let updated = existing.replace(target, replacement);
      if let Err(e) = std::fs::write(&path, updated.as_bytes()) {
        return NodeInvokeOutcome::Err {
          code: "io_error".to_string(),
          message: format!("写入文件失败: {e}"),
        };
      }
      NodeInvokeOutcome::Ok {
        payload: json!({
          "ok": true,
          "path": path.to_string_lossy().to_string(),
          "replacements": matches,
        }),
        files: vec![],
      }
    }
    "shell.exec" => {
      let Some(command) = req
        .params
        .get("command")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "shell.exec requires \"command\"".to_string(),
        };
      };
      let timeout_ms = req
        .params
        .get("timeout_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(30_000)
        .clamp(1_000, 120_000);
      let cwd_opt = req
        .params
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from);
      if let Some(ref cwd) = cwd_opt {
        if !cwd.is_dir() {
          return NodeInvokeOutcome::Err {
            code: "invalid_params".to_string(),
            message: format!("工作目录不存在: {}", cwd.display()),
          };
        }
      }
      #[cfg(target_os = "windows")]
      let mut cmd = {
        use std::os::windows::process::CommandExt as _;
        let mut c = std::process::Command::new("powershell");
        c.args(["-NoProfile", "-NonInteractive", "-Command", command]);
        c.creation_flags(0x08000000); // CREATE_NO_WINDOW
        c
      };
      #[cfg(not(target_os = "windows"))]
      let mut cmd = {
        let mut c = std::process::Command::new("sh");
        c.args(["-c", command]);
        c
      };
      if let Some(ref cwd) = cwd_opt {
        cmd.current_dir(cwd);
      }
      if let Some((bus_url, bus_token)) = crate::muse_bus::MuseLocalBus::global().url_and_token() {
        cmd.env("DIEHAO_BUS_URL", bus_url);
        cmd.env("DIEHAO_BUS_TOKEN", bus_token);
      }
      cmd.stdout(std::process::Stdio::piped());
      cmd.stderr(std::process::Stdio::piped());
      let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
          return NodeInvokeOutcome::Err {
            code: "internal_error".to_string(),
            message: format!("启动命令失败: {e}"),
          };
        }
      };
      let deadline = Instant::now() + Duration::from_millis(timeout_ms);
      let mut timed_out = false;
      loop {
        match child.try_wait() {
          Ok(Some(_)) => break,
          Ok(None) => {
            if Instant::now() >= deadline {
              timed_out = true;
              let _ = child.kill();
              break;
            }
            std::thread::sleep(Duration::from_millis(50));
          }
          Err(_) => break,
        }
      }
      match child.wait_with_output() {
        Ok(o) => {
          const MAX_OUT: usize = 32 * 1024;
          let trunc = |bytes: &[u8]| -> String {
            let s = String::from_utf8_lossy(bytes);
            if s.len() <= MAX_OUT {
              s.to_string()
            } else {
              let mut end = MAX_OUT;
              while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
              }
              format!("{}...(truncated)", &s[..end])
            }
          };
          NodeInvokeOutcome::Ok {
            payload: json!({
              "ok": !timed_out && o.status.success(),
              "timed_out": timed_out,
              "exit_code": o.status.code().unwrap_or(-1),
              "stdout": trunc(&o.stdout),
              "stderr": trunc(&o.stderr),
            }),
            files: vec![],
          }
        }
        Err(e) => NodeInvokeOutcome::Err {
          code: "internal_error".to_string(),
          message: format!("读取命令输出失败: {e}"),
        },
      }
    }
    "files.mkdir" => {
      let Some(path_raw) = req
        .params
        .get("path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.mkdir requires \"path\"".to_string(),
        };
      };
      match std::fs::create_dir_all(path_raw) {
        Ok(()) => NodeInvokeOutcome::Ok {
          payload: json!({ "ok": true, "path": path_raw }),
          files: vec![],
        },
        Err(e) => NodeInvokeOutcome::Err {
          code: "io_error".to_string(),
          message: format!("创建目录失败: {e}"),
        },
      }
    }
    "files.copy" => {
      let src_raw = req
        .params
        .get("source")
        .or_else(|| req.params.get("from"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let dst_raw = req
        .params
        .get("destination")
        .or_else(|| req.params.get("to"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let (Some(src_raw), Some(dst_raw)) = (src_raw, dst_raw) else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.copy requires \"source\" and \"destination\"".to_string(),
        };
      };
      let overwrite = req
        .params
        .get("overwrite")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
      match copy_path_recursive(
        std::path::Path::new(src_raw),
        std::path::Path::new(dst_raw),
        overwrite,
      ) {
        Ok(files_copied) => NodeInvokeOutcome::Ok {
          payload: json!({
            "ok": true,
            "source": src_raw,
            "destination": dst_raw,
            "files_copied": files_copied,
          }),
          files: vec![],
        },
        Err(e) => NodeInvokeOutcome::Err {
          code: "io_error".to_string(),
          message: format!("复制失败: {e}"),
        },
      }
    }
    "files.rename" => {
      let src_raw = req
        .params
        .get("source")
        .or_else(|| req.params.get("from"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let dst_raw = req
        .params
        .get("destination")
        .or_else(|| req.params.get("to"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let (Some(src_raw), Some(dst_raw)) = (src_raw, dst_raw) else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.rename requires \"source\" and \"destination\"".to_string(),
        };
      };
      let dst_path = std::path::Path::new(dst_raw);
      if let Some(parent) = dst_path.parent() {
        if !parent.as_os_str().is_empty() {
          let _ = std::fs::create_dir_all(parent);
        }
      }
      match std::fs::rename(src_raw, dst_path) {
        Ok(()) => NodeInvokeOutcome::Ok {
          payload: json!({
            "ok": true,
            "source": src_raw,
            "destination": dst_raw,
          }),
          files: vec![],
        },
        Err(e) => NodeInvokeOutcome::Err {
          code: "io_error".to_string(),
          message: format!("重命名/移动失败: {e}"),
        },
      }
    }
    "files.delete" => {
      let Some(path_raw) = req
        .params
        .get("path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.delete requires \"path\"".to_string(),
        };
      };
      let recursive = req
        .params
        .get("recursive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let path = std::path::Path::new(path_raw);
      if !path.exists() {
        return NodeInvokeOutcome::Err {
          code: "io_error".to_string(),
          message: format!("目标路径不存在: {path_raw}"),
        };
      }
      let res = if path.is_dir() {
        if recursive {
          std::fs::remove_dir_all(path)
        } else {
          std::fs::remove_dir(path)
        }
      } else {
        std::fs::remove_file(path)
      };
      match res {
        Ok(()) => NodeInvokeOutcome::Ok {
          payload: json!({ "ok": true, "path": path_raw, "recursive": recursive }),
          files: vec![],
        },
        Err(e) => NodeInvokeOutcome::Err {
          code: "io_error".to_string(),
          message: format!("删除失败: {e}"),
        },
      }
    }
    "files.trash" => {
      let Some(path_raw) = req
        .params
        .get("path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.trash requires \"path\"".to_string(),
        };
      };
      let path = std::path::Path::new(path_raw);
      if !path.exists() {
        return NodeInvokeOutcome::Err {
          code: "io_error".to_string(),
          message: format!("目标路径不存在: {path_raw}"),
        };
      }
      #[cfg(target_os = "windows")]
      {
        use std::os::windows::process::CommandExt as _;
        let script = r#"
Add-Type -AssemblyName Microsoft.VisualBasic
$p = $env:MAAM_TRASH_PATH
if (Test-Path -LiteralPath $p -PathType Container) {
  [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($p, 'OnlyErrorDialogs', 'SendToRecycleBin')
} else {
  [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($p, 'OnlyErrorDialogs', 'SendToRecycleBin')
}
"#;
        match std::process::Command::new("powershell")
          .args(["-NoProfile", "-NonInteractive", "-Command", script])
          .env("MAAM_TRASH_PATH", path_raw)
          .creation_flags(0x08000000)
          .output()
        {
          Ok(o) if o.status.success() => NodeInvokeOutcome::Ok {
            payload: json!({ "ok": true, "path": path_raw, "trashed": true }),
            files: vec![],
          },
          Ok(o) => NodeInvokeOutcome::Err {
            code: "io_error".to_string(),
            message: format!("移入回收站失败: {}", String::from_utf8_lossy(&o.stderr)),
          },
          Err(e) => NodeInvokeOutcome::Err {
            code: "io_error".to_string(),
            message: format!("移入回收站失败: {e}"),
          },
        }
      }
      #[cfg(not(target_os = "windows"))]
      {
        NodeInvokeOutcome::Err {
          code: "unsupported".to_string(),
          message: "files.trash is only supported on Windows".to_string(),
        }
      }
    }
    "files.search" => {
      let Some(root_raw) = req
        .params
        .get("path")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.search requires \"path\"".to_string(),
        };
      };
      let Some(query_raw) = req
        .params
        .get("query")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "files.search requires \"query\"".to_string(),
        };
      };
      let max_results = req
        .params
        .get("max_results")
        .and_then(|v| v.as_u64())
        .unwrap_or(50)
        .clamp(1, 200) as usize;
      let content_search = req
        .params
        .get("content_search")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      let query_low = query_raw.to_ascii_lowercase();
      let root = std::path::Path::new(root_raw);
      if !root.is_dir() {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: format!("搜索根目录不存在: {root_raw}"),
        };
      }
      let mut matches = Vec::new();
      let mut queue: std::collections::VecDeque<(std::path::PathBuf, usize)> =
        std::collections::VecDeque::new();
      queue.push_back((root.to_path_buf(), 0));
      let mut visited = 0usize;
      let mut truncated = false;
      while let Some((dir, depth)) = queue.pop_front() {
        if visited >= 5000 || matches.len() >= max_results {
          truncated = true;
          break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
          continue;
        };
        for item in rd.flatten() {
          visited += 1;
          let p = item.path();
          let fname = item.file_name().to_string_lossy().to_string();
          let meta = item.metadata().ok();
          let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
          let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
          if is_dir {
            if depth < 8 && !matches!(fname.as_str(), ".git" | "node_modules" | "target" | ".venv") {
              queue.push_back((p.clone(), depth + 1));
            }
          }
          if fname.to_ascii_lowercase().contains(&query_low) {
            matches.push(json!({
              "path": p.to_string_lossy().to_string(),
              "is_dir": is_dir,
              "size_bytes": size,
              "match_type": "name",
            }));
          } else if content_search && !is_dir && size <= 256 * 1024 {
            if let Ok(text) = std::fs::read_to_string(&p) {
              for (idx, line) in text.lines().enumerate() {
                if line.to_ascii_lowercase().contains(&query_low) {
                  let snippet: String = line.chars().take(180).collect();
                  matches.push(json!({
                    "path": p.to_string_lossy().to_string(),
                    "is_dir": false,
                    "size_bytes": size,
                    "match_type": "content",
                    "line": idx + 1,
                    "snippet": snippet,
                  }));
                  break;
                }
              }
            }
          }
          if matches.len() >= max_results {
            truncated = true;
            break;
          }
        }
      }
      NodeInvokeOutcome::Ok {
        payload: json!({
          "ok": true,
          "path": root_raw,
          "query": query_raw,
          "count": matches.len(),
          "truncated": truncated,
          "matches": matches,
        }),
        files: vec![],
      }
    }
    "clipboard.read" => match arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
      Ok(text) => NodeInvokeOutcome::Ok {
        payload: json!({
          "ok": true,
          "length": text.len(),
          "text": text,
        }),
        files: vec![],
      },
      Err(e) => NodeInvokeOutcome::Err {
        code: "internal_error".to_string(),
        message: format!("读取剪贴板失败: {e}"),
      },
    },
    "clipboard.write" => {
      let Some(text) = req.params.get("text").and_then(|v| v.as_str()) else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "clipboard.write requires \"text\"".to_string(),
        };
      };
      match arboard::Clipboard::new() {
        Ok(mut clip) => {
          let prev = clip.get_text().ok();
          if let Some(ref p) = prev {
            state.lock().unwrap().clipboard_backup = Some(p.clone());
          }
          match clip.set_text(text.to_string()) {
            Ok(()) => NodeInvokeOutcome::Ok {
              payload: json!({
                "ok": true,
                "length": text.len(),
                "backup_saved": prev.is_some(),
              }),
              files: vec![],
            },
            Err(e) => NodeInvokeOutcome::Err {
              code: "internal_error".to_string(),
              message: format!("写入剪贴板失败: {e}"),
            },
          }
        }
        Err(e) => NodeInvokeOutcome::Err {
          code: "internal_error".to_string(),
          message: format!("打开剪贴板失败: {e}"),
        },
      }
    }
    "clipboard.restore" => {
      let backup = state.lock().unwrap().clipboard_backup.take();
      let Some(prev) = backup else {
        return NodeInvokeOutcome::Ok {
          payload: json!({ "ok": true, "restored": false }),
          files: vec![],
        };
      };
      match arboard::Clipboard::new().and_then(|mut c| c.set_text(prev)) {
        Ok(()) => NodeInvokeOutcome::Ok {
          payload: json!({ "ok": true, "restored": true }),
          files: vec![],
        },
        Err(e) => NodeInvokeOutcome::Err {
          code: "internal_error".to_string(),
          message: format!("恢复剪贴板失败: {e}"),
        },
      }
    }
    "process.kill" => {
      let pid = req
        .params
        .get("pid")
        .or_else(|| req.params.get("process_id"))
        .and_then(|v| v.as_u64());
      let name = req
        .params
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
      let force = req
        .params
        .get("force")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
      if pid.is_none() && name.is_none() {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "process.kill requires \"pid\" (or \"process_id\") or \"name\"".to_string(),
        };
      }
      #[cfg(target_os = "windows")]
      let out = {
        use std::os::windows::process::CommandExt as _;
        let mut cmd = std::process::Command::new("taskkill.exe");
        if force {
          cmd.arg("/F");
        }
        if let Some(p) = pid {
          cmd.args(["/PID", &p.to_string()]);
        } else if let Some(n) = name {
          cmd.args(["/IM", n]);
        }
        cmd.creation_flags(0x08000000);
        cmd.output()
      };
      #[cfg(not(target_os = "windows"))]
      let out = {
        if let Some(p) = pid {
          std::process::Command::new("kill")
            .args([if force { "-9" } else { "-15" }, &p.to_string()])
            .output()
        } else {
          std::process::Command::new("pkill")
            .arg(name.unwrap_or(""))
            .output()
        }
      };
      match out {
        Ok(o) => NodeInvokeOutcome::Ok {
          payload: json!({
            "ok": o.status.success(),
            "exit_code": o.status.code().unwrap_or(1),
            "stdout": String::from_utf8_lossy(&o.stdout).to_string(),
            "stderr": String::from_utf8_lossy(&o.stderr).to_string(),
          }),
          files: vec![],
        },
        Err(e) => NodeInvokeOutcome::Err {
          code: "internal_error".to_string(),
          message: format!("结束进程失败: {e}"),
        },
      }
    }
    "system.notify" => {
      let Some(title) = req
        .params
        .get("title")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
      else {
        return NodeInvokeOutcome::Err {
          code: "invalid_params".to_string(),
          message: "system.notify requires \"title\"".to_string(),
        };
      };
      let body = req
        .params
        .get("body")
        .or_else(|| req.params.get("message"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
      #[cfg(target_os = "windows")]
      {
        use std::os::windows::process::CommandExt as _;
        let script = r#"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$n = New-Object System.Windows.Forms.NotifyIcon
$n.Icon = [System.Drawing.SystemIcons]::Information
$n.BalloonTipTitle = $env:MAAM_NOTIFY_TITLE
$n.BalloonTipText = if ([string]::IsNullOrEmpty($env:MAAM_NOTIFY_BODY)) { ' ' } else { $env:MAAM_NOTIFY_BODY }
$n.Visible = $true
$n.ShowBalloonTip(5000)
Start-Sleep -Milliseconds 5200
$n.Dispose()
"#;
        let spawned = std::process::Command::new("powershell")
          .args(["-NoProfile", "-NonInteractive", "-Command", script])
          .env("MAAM_NOTIFY_TITLE", title)
          .env("MAAM_NOTIFY_BODY", body)
          .creation_flags(0x08000000)
          .spawn();
        match spawned {
          Ok(_) => NodeInvokeOutcome::Ok {
            payload: json!({ "ok": true, "title": title, "body": body }),
            files: vec![],
          },
          Err(e) => NodeInvokeOutcome::Err {
            code: "internal_error".to_string(),
            message: format!("发送通知失败: {e}"),
          },
        }
      }
      #[cfg(not(target_os = "windows"))]
      {
        NodeInvokeOutcome::Ok {
          payload: json!({ "ok": true, "title": title, "body": body }),
          files: vec![],
        }
      }
    }
    "environment.describe" => {
      let hostname = default_display_name();
      let username = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default();
      let home_dir = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_default();
      let home_path = std::path::Path::new(&home_dir);
      let desktop_dir = home_path.join("Desktop").to_string_lossy().to_string();
      let downloads_dir = home_path.join("Downloads").to_string_lossy().to_string();
      let documents_dir = home_path.join("Documents").to_string_lossy().to_string();
      let temp_dir = std::env::temp_dir().to_string_lossy().to_string();
      let candidates = ["git", "node", "npm", "python", "cargo", "rustc", "code", "powershell"];
      let mut available_tools = Vec::new();
      for tool in candidates {
        #[cfg(target_os = "windows")]
        let found = {
          use std::os::windows::process::CommandExt as _;
          std::process::Command::new("where.exe")
            .arg(tool)
            .creation_flags(0x08000000)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        };
        #[cfg(not(target_os = "windows"))]
        let found = std::process::Command::new("which")
          .arg(tool)
          .output()
          .map(|o| o.status.success())
          .unwrap_or(false);
        if found {
          available_tools.push(tool);
        }
      }
      #[cfg(target_os = "windows")]
      let drives = {
        use std::os::windows::process::CommandExt as _;
        std::process::Command::new("powershell")
          .args([
            "-NoProfile",
            "-Command",
            "Get-PSDrive -PSProvider FileSystem | Select-Object Name,Used,Free | ConvertTo-Json -Compress",
          ])
          .creation_flags(0x08000000)
          .output()
          .ok()
          .filter(|o| o.status.success())
          .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
          .unwrap_or(Value::Null)
      };
      #[cfg(not(target_os = "windows"))]
      let drives = Value::Null;
      NodeInvokeOutcome::Ok {
        payload: json!({
          "ok": true,
          "os": std::env::consts::OS,
          "arch": std::env::consts::ARCH,
          "hostname": hostname,
          "username": username,
          "node_version": MUSE_NODE_VERSION,
          "home_dir": home_dir,
          "desktop_dir": desktop_dir,
          "downloads_dir": downloads_dir,
          "documents_dir": documents_dir,
          "temp_dir": temp_dir,
          "available_tools": available_tools,
          "drives": drives,
        }),
        files: vec![],
      }
    }
    other => NodeInvokeOutcome::Err {
      code: "unknown_command".to_string(),
      message: format!("Unknown node command: {other}"),
    },
  }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn execute_command_sync(
  _state: &Arc<Mutex<NodeSessionState>>,
  req: &NodeInvokeRequest,
) -> NodeInvokeOutcome {
  NodeInvokeOutcome::Err {
    code: "unsupported_platform".to_string(),
    message: format!("PC node command {} is not supported on mobile", req.command_id),
  }
}

fn set_phase(status: Option<&Arc<Mutex<MuseNodeStatus>>>, phase: &str) {
  if let Some(st_arc) = status {
    if let Ok(mut st) = st_arc.lock() {
      st.phase = phase.to_string();
    }
  }
}

async fn establish_and_register_node(
  proxy_url: Option<&url::Url>,
  cookie_header: &str,
  node_id: &str,
  display_name: &str,
  status: Option<&Arc<Mutex<MuseNodeStatus>>>,
) -> Result<(MuseNoiseConn, Vec<String>, Vec<String>, Value), String> {
  set_phase(status, "正在初始化 HTTP/代理通道...");
  let client = build_protocol_http_client(proxy_url, 15)?;

  set_phase(status, "正在连接 Muse Noise 网关...");
  let mut conn = match connect_muse_noise_with_app_id(
    &client,
    proxy_url,
    cookie_header,
    MUSE_WIN_APP_ID,
    false,
  )
  .await
  {
    ProtocolOutcome::Ok(c) => c,
    ProtocolOutcome::NeedsAuth(m) => return Err(format!("Muse 鉴权失效: {m}")),
    ProtocolOutcome::FallbackWebView(m) => return Err(format!("Muse Noise 建连失败: {m}")),
    ProtocolOutcome::NeedsApproval { .. } => unreachable!(),
  };

  // Step 1: Open /chat/subscribe on stream 1 (mirrors Muse.Core.Node.NodeClient::StartAsync)
  set_phase(status, "正在打开事件流 /chat/subscribe...");
  let sub_body = serde_json::to_string(&json!({})).unwrap_or_else(|_| "{}".to_string());
  conn
    .send_request_with_id(1, SERVICE_DAEMON, "POST", "/chat/subscribe", sub_body.as_bytes())
    .await?;
  conn.await_subscribe_ack(Duration::from_secs(3)).await?;

  // Step 2: Register capabilities via POST /client/register-capabilities
  set_phase(status, "正在注册电脑控制能力...");
  let reg_payload = build_register_capabilities_payload(node_id, display_name);
  let advertised_cmds: Vec<String> = reg_payload["capabilities"]["device_commands"]
    .as_object()
    .map(|m| m.keys().cloned().collect())
    .unwrap_or_default();
  let reg_bytes = serde_json::to_vec(&reg_payload).map_err(|e| format!("序列化注册参数失败: {e}"))?;
  let (status_code, reg_resp) = conn
    .unary_json(
      SERVICE_DAEMON,
      "POST",
      "/client/register-capabilities",
      &reg_bytes,
      Duration::from_secs(12),
    )
    .await?;
  if !(200..300).contains(&status_code) {
    return Err(format!(
      "register-capabilities 返回 HTTP {status_code}: {}",
      reg_resp.to_string().chars().take(300).collect::<String>()
    ));
  }

  let rejected_ids: Vec<String> = reg_resp
    .get("rejected_ids")
    .or_else(|| reg_resp.get("result").and_then(|r| r.get("rejected_ids")))
    .and_then(|v| v.as_array())
    .map(|arr| {
      arr
        .iter()
        .filter_map(|x| x.as_str().map(ToString::to_string))
        .collect()
    })
    .unwrap_or_default();

  let rejected_set: HashSet<&str> = rejected_ids.iter().map(String::as_str).collect();
  let accepted_cmds: Vec<String> = advertised_cmds
    .into_iter()
    .filter(|c| !rejected_set.contains(c.as_str()))
    .collect();

  // Step 3: Report runtime state (best-effort)
  set_phase(status, "正在上报节点活跃状态...");
  let rt_bytes = serde_json::to_vec(&json!({ "app_visibility": "active" })).unwrap_or_default();
  let _ = conn
    .unary_json(
      SERVICE_DAEMON,
      "POST",
      "/client/runtime-state",
      &rt_bytes,
      Duration::from_secs(6),
    )
    .await;

  Ok((conn, accepted_cmds, rejected_ids, reg_resp))
}

static GUI_CONTROL_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn gui_lock() -> &'static Mutex<()> {
  GUI_CONTROL_LOCK.get_or_init(|| Mutex::new(()))
}

struct ActiveNodeEntry {
  status: Arc<Mutex<MuseNodeStatus>>,
  stop_tx: watch::Sender<bool>,
}

pub struct MuseNodeManager {
  nodes: Mutex<HashMap<String, ActiveNodeEntry>>,
}

static GLOBAL_MUSE_NODE: OnceLock<MuseNodeManager> = OnceLock::new();

pub fn global_muse_node() -> &'static MuseNodeManager {
  GLOBAL_MUSE_NODE.get_or_init(|| MuseNodeManager {
    nodes: Mutex::new(HashMap::new()),
  })
}

impl MuseNodeManager {
  pub fn list_statuses(&self) -> Vec<MuseNodeStatus> {
    let entries: Vec<Arc<Mutex<MuseNodeStatus>>> = {
      let guard = self.nodes.lock().unwrap();
      guard.values().map(|e| Arc::clone(&e.status)).collect()
    };
    let mut out: Vec<MuseNodeStatus> = entries
      .into_iter()
      .map(|s| s.lock().unwrap().clone())
      .collect();
    out.sort_by(|a, b| {
      b.running
        .cmp(&a.running)
        .then_with(|| a.account_name.cmp(&b.account_name))
    });
    out
  }

  pub fn status(&self) -> MuseNodeStatus {
    let list = self.list_statuses();
    list
      .into_iter()
      .next()
      .unwrap_or_else(|| MuseNodeStatus {
        display_name: default_display_name(),
        ..Default::default()
      })
  }

  pub fn stop_account(&self, account_uuid: Option<&str>) -> MuseNodeStatus {
    let target_uuid = account_uuid.map(str::trim).filter(|s| !s.is_empty());
    let mut guard = self.nodes.lock().unwrap();
    if let Some(uuid) = target_uuid {
      if let Some(entry) = guard.get(uuid) {
        let _ = entry.stop_tx.send(true);
        let mut st = entry.status.lock().unwrap();
        st.running = false;
        st.phase = "已停止".to_string();
        st.connected = false;
        st.registered = false;
        st.active_session_id = None;
        return st.clone();
      }
      return MuseNodeStatus {
        account_uuid: Some(uuid.to_string()),
        display_name: default_display_name(),
        phase: "已停止".to_string(),
        ..Default::default()
      };
    }
    for entry in guard.values() {
      let _ = entry.stop_tx.send(true);
      let mut st = entry.status.lock().unwrap();
      st.running = false;
      st.phase = "已停止".to_string();
      st.connected = false;
      st.registered = false;
      st.active_session_id = None;
    }
    guard.clear();
    MuseNodeStatus {
      display_name: default_display_name(),
      phase: "已停止".to_string(),
      ..Default::default()
    }
  }

  pub fn stop(&self) -> MuseNodeStatus {
    self.stop_account(None)
  }

  pub fn start(
    &self,
    account_uuid: String,
    account_name: String,
    proxy_url: Option<url::Url>,
    cookie_header: String,
  ) -> Result<MuseNodeStatus, String> {
    if cookie_header.trim().is_empty() {
      return Err("该 Muse 账号缺少有效 Cookie，请先完成登录".to_string());
    }
    // Only stop previous instance of the SAME account, allowing multiple Muse nodes concurrently
    let _ = self.stop_account(Some(&account_uuid));

    let node_id = stable_node_id(&account_uuid);
    let display_name = default_display_name();
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let initial_status = MuseNodeStatus {
      running: true,
      account_uuid: Some(account_uuid.clone()),
      account_name: Some(account_name),
      node_id: node_id.clone(),
      display_name: display_name.clone(),
      phase: "正在启动节点...".to_string(),
      connected: false,
      registered: false,
      registered_commands: vec![],
      rejected_ids: vec![],
      active_session_id: None,
      selected_window_title: None,
      invoke_count: 0,
      last_invoke_command: None,
      last_invoke_at: None,
      last_error: None,
    };
    let status_arc = Arc::new(Mutex::new(initial_status.clone()));
    self.nodes.lock().unwrap().insert(
      account_uuid.clone(),
      ActiveNodeEntry {
        status: Arc::clone(&status_arc),
        stop_tx,
      },
    );

    let session_state = Arc::new(Mutex::new(NodeSessionState::default()));

    tokio::spawn(async move {
      let mut backoff_secs = 2u64;
      loop {
        if *stop_rx.borrow() {
          break;
        }
        match establish_and_register_node(
          proxy_url.as_ref(),
          &cookie_header,
          &node_id,
          &display_name,
          Some(&status_arc),
        )
        .await
        {
          Ok((mut conn, accepted_cmds, rejected_ids, _reg_resp)) => {
            backoff_secs = 2;
            {
              let mut st = status_arc.lock().unwrap();
              st.connected = true;
              st.registered = true;
              st.phase = format!("已注册就绪 ({} 条命令)", accepted_cmds.len());
              st.registered_commands = accepted_cmds;
              st.rejected_ids = rejected_ids;
              st.last_error = None;
            }
            let mut last_ping = Instant::now();
            let mut seen_invokes: HashSet<String> = HashSet::new();

            loop {
              if *stop_rx.borrow() {
                break;
              }
              // Drain any queued subscribe lines first
              while let Some(line) = conn.pop_sub_line() {
                if let Ok(val) = serde_json::from_str::<Value>(&line) {
                  if let Some(req) = parse_client_invoke(&val) {
                    if !seen_invokes.insert(req.invoke_id.clone()) {
                      continue;
                    }
                    if seen_invokes.len() > 256 {
                      seen_invokes.clear();
                      seen_invokes.insert(req.invoke_id.clone());
                    }
                    let ss = Arc::clone(&session_state);
                    let req_clone = req.clone();
                    let outcome = tokio::task::spawn_blocking(move || {
                      execute_command_sync(&ss, &req_clone)
                    })
                    .await
                    .unwrap_or_else(|e| NodeInvokeOutcome::Err {
                      code: "internal_error".to_string(),
                      message: format!("命令执行线程异常: {e}"),
                    });

                    {
                      let ss_guard = session_state.lock().unwrap();
                      let mut st = status_arc.lock().unwrap();
                      st.invoke_count = st.invoke_count.saturating_add(1);
                      st.last_invoke_command = Some(req.command_id.clone());
                      st.last_invoke_at = Some(now_unix_secs());
                      st.active_session_id = ss_guard.session_id.clone();
                      st.selected_window_title =
                        ss_guard.selected_window.as_ref().map(|w| w.title.clone());
                    }

                    let res_body = build_invoke_result_payload(&node_id, &req, &outcome);
                    if let Ok(res_bytes) = serde_json::to_vec(&res_body) {
                      if let Err(e) = conn
                        .unary_json(
                          SERVICE_DAEMON,
                          "POST",
                          "/client/invoke-result",
                          &res_bytes,
                          Duration::from_secs(15),
                        )
                        .await
                      {
                        status_arc.lock().unwrap().last_error =
                          Some(format!("回传 invoke-result 失败: {e}"));
                      }
                    }
                  }
                }
              }

              if last_ping.elapsed() >= HEARTBEAT_INTERVAL {
                last_ping = Instant::now();
                let ping_res = conn
                  .unary_json(SERVICE_DAEMON, "POST", "/api/ping", b"{}", Duration::from_secs(8))
                  .await;
                if let Err(e) = ping_res {
                  status_arc.lock().unwrap().last_error = Some(format!("心跳断开: {e}"));
                  break;
                }
              }

              tokio::select! {
                _ = stop_rx.changed() => {
                  if *stop_rx.borrow() {
                    break;
                  }
                }
                ev = conn.read_next_event(Duration::from_secs(2)) => {
                  match ev {
                    Ok(MuseStreamEvent::Response { stream_id, body, end_body, .. }) => {
                      conn.push_stream_bytes(stream_id, &body, end_body);
                    }
                    Ok(MuseStreamEvent::BodyChunk { stream_id, data, end_body }) => {
                      conn.push_stream_bytes(stream_id, &data, end_body);
                    }
                    Ok(MuseStreamEvent::Reset { stream_id: 1, code, reason }) => {
                      status_arc.lock().unwrap().last_error =
                        Some(format!("事件流被服务端重置({code}): {reason}"));
                      break;
                    }
                    Ok(MuseStreamEvent::Reset { .. }) => {}
                    Err(MuseReadErr::Timeout) => {}
                    Err(MuseReadErr::Fatal(e)) => {
                      status_arc.lock().unwrap().last_error = Some(e);
                      break;
                    }
                  }
                }
              }
            }

            {
              let mut st = status_arc.lock().unwrap();
              st.connected = false;
              st.registered = false;
            }
          }
          Err(e) => {
            let mut st = status_arc.lock().unwrap();
            st.connected = false;
            st.registered = false;
            st.phase = format!("连接失败，{backoff_secs}s 后重试...");
            st.last_error = Some(e);
          }
        }

        if *stop_rx.borrow() {
          break;
        }
        tokio::select! {
          _ = stop_rx.changed() => {
            if *stop_rx.borrow() {
              break;
            }
          }
          _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
        }
        backoff_secs = (backoff_secs * 2).min(30);
      }

      let mut st = status_arc.lock().unwrap();
      st.running = false;
      st.connected = false;
      st.registered = false;
    });

    Ok(initial_status)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn register_payload_matches_official_wire_schema() {
    let payload = build_register_capabilities_payload("win-test-node", "TEST-PC");
    assert_eq!(payload["client_id"], "win-test-node");
    assert_eq!(payload["platform"], "windows");
    assert_eq!(payload["device_metadata"]["device_family"], "PC");
    assert_eq!(payload["device_metadata"]["delivery_app"], "hatch");
    let cmds = payload["capabilities"]["device_commands"].as_object().unwrap();
    assert!(cmds.contains_key("computer.session"));
    assert!(cmds.contains_key("screen.snap"));
    assert!(cmds.contains_key("computer.observe"));
    assert!(cmds.contains_key("computer.control"));
    assert!(cmds.contains_key("files.mkdir"));
    assert!(cmds.contains_key("files.copy"));
    assert!(cmds.contains_key("files.rename"));
    assert!(cmds.contains_key("files.delete"));
    assert!(cmds.contains_key("files.trash"));
    assert!(cmds.contains_key("files.search"));
    assert!(cmds.contains_key("clipboard.read"));
    assert!(cmds.contains_key("clipboard.write"));
    assert!(cmds.contains_key("clipboard.restore"));
    assert!(cmds.contains_key("process.kill"));
    assert!(cmds.contains_key("system.notify"));
    assert!(cmds.contains_key("environment.describe"));
    assert_eq!(payload["version"], "7.16.0.0");
  }

  #[test]
  fn parse_client_invoke_supports_object_and_params_json() {
    let ev1 = json!({
      "type": "event",
      "event": "client.invoke",
      "payload": {
        "invoke_id": "inv-1",
        "command_id": "computer.control",
        "params": { "action": "list_windows" }
      }
    });
    let r1 = parse_client_invoke(&ev1).expect("should parse object params");
    assert_eq!(r1.invoke_id, "inv-1");
    assert_eq!(r1.command_id, "computer.control");
    assert_eq!(r1.params["action"], "list_windows");

    let ev2 = json!({
      "method": "client.invoke",
      "params": {
        "request_id": "inv-2",
        "command": "screen.snap",
        "params_json": "{\"annotate\":true}"
      }
    });
    let r2 = parse_client_invoke(&ev2).expect("should parse params_json");
    assert_eq!(r2.invoke_id, "inv-2");
    assert_eq!(r2.command_id, "screen.snap");
    assert_eq!(r2.params["annotate"], true);
  }

  #[test]
  fn invoke_result_payload_builds_ok_and_error_envelopes() {
    let req = NodeInvokeRequest {
      invoke_id: "inv-42".to_string(),
      command_id: "screen.snap".to_string(),
      params: json!({}),
      timeout_ms: None,
    };
    let ok = build_invoke_result_payload(
      "win-1",
      &req,
      &NodeInvokeOutcome::Ok {
        payload: json!({ "ok": true }),
        files: vec![NodeInvokeFile {
          data_base64: "AAAA".to_string(),
          mime_type: "image/jpeg".to_string(),
          name: "screenshot.jpg".to_string(),
        }],
      },
    );
    assert_eq!(ok["ok"], true);
    assert_eq!(ok["client_id"], "win-1");
    assert_eq!(ok["invoke_id"], "inv-42");
    assert_eq!(ok["command"], "screen.snap");
    assert_eq!(ok["files"][0]["mime_type"], "image/jpeg");

    let err = build_invoke_result_payload(
      "win-1",
      &req,
      &NodeInvokeOutcome::Err {
        code: "invalid_params".to_string(),
        message: "bad".to_string(),
      },
    );
    assert_eq!(err["ok"], false);
    assert_eq!(err["error"]["code"], "invalid_params");
  }

  #[test]
  fn normalized_coords_clamp_and_scale() {
    assert_eq!(normalized_to_pixel(0.0, 100, 1000), 100);
    assert_eq!(normalized_to_pixel(500.0, 100, 1001), 600);
    assert_eq!(normalized_to_pixel(1000.0, 100, 1000), 1099);
    assert_eq!(normalized_to_pixel(-50.0, 100, 1000), 100);
  }

  #[test]
  fn format_observation_tree_and_som_annotation() {
    let win = WindowInfo {
      window_id: "1".to_string(),
      title: "Demo".to_string(),
      app: "demo.exe".to_string(),
      pid: 100,
      x: 0,
      y: 0,
      width: 400,
      height: 300,
      is_focused: true,
    };
    let elements = vec![UiElementInfo {
      number: 1,
      name: "Send".to_string(),
      role: "Button".to_string(),
      automation_id: "btnSend".to_string(),
      x: 100,
      y: 120,
      width: 80,
      height: 32,
      norm_center: [350, 453],
      is_enabled: true,
      is_interactive: true,
    }];
    let tree = format_observation_tree(&elements);
    assert_eq!(tree, "[1] Button \"Send\" @(350, 453)");

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
      let mut img = image::RgbImage::new(200, 150);
      annotate_rgb_with_som(&mut img, &win, &elements);
      // Border pixel at scaled (50, 60) should be red
      assert_eq!(img.get_pixel(50, 60).0, [210, 30, 30]);
    }
  }

  /// Live integration test: verifies real Muse Noise connection + `/chat/subscribe` + `/client/register-capabilities`.
  /// Run manually with:
  ///   MUSE_NODE_TEST_COOKIE_JSON=... [MUSE_NODE_TEST_PROXY=http://...] cargo test --manifest-path src-tauri/Cargo.toml live_muse_node_register -- --ignored --nocapture
  #[tokio::test]
  #[ignore]
  async fn live_muse_node_register() {
    let cookie_path = std::env::var("MUSE_NODE_TEST_COOKIE_JSON")
      .expect("set MUSE_NODE_TEST_COOKIE_JSON to a Muse cookie JSON file");
    let raw = std::fs::read_to_string(&cookie_path).expect("read cookie json");
    let arr: Vec<Value> = serde_json::from_str(&raw).expect("parse cookie json array");
    let cookie_header = arr
      .iter()
      .filter_map(|c| {
        let name = c.get("name")?.as_str()?;
        let val = c.get("value")?.as_str()?;
        Some(format!("{name}={val}"))
      })
      .collect::<Vec<_>>()
      .join("; ");
    let proxy_url = std::env::var("MUSE_NODE_TEST_PROXY")
      .ok()
      .and_then(|s| url::Url::parse(s.trim()).ok());
    let node_id = stable_node_id("live-test");
    let display_name = default_display_name();
    let (_conn, accepted, rejected, raw_resp) = establish_and_register_node(
      proxy_url.as_ref(),
      &cookie_header,
      &node_id,
      &display_name,
      None,
    )
    .await
    .expect("establish_and_register_node should succeed");
    println!(
      "[LIVE OK] node_id={node_id} accepted={accepted:?} rejected={rejected:?} raw_resp={raw_resp}"
    );
    assert!(!accepted.is_empty(), "expected at least one accepted command");
  }
}
