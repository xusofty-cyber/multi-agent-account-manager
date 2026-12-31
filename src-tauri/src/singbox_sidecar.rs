use crate::storage::{ProxyPool, SubscriptionNode};
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::Duration;
use url::Url;

#[derive(Clone)]
pub struct PoolTestProgressCtx {
  pub run_id: String,
  pub total: usize,
  pub completed: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

const SUBSCRIPTION_USER_AGENTS: &[&str] = &[
  "clash.meta/1.19.15",
  "clash-verge/v2.4.7",
  "Shadowrocket/2650 CFNetwork/3826.500.131 Darwin/24.5.0",
  "sing-box 1.12.24",
];

fn stable_node_id(protocol: &str, server: &str, port: u16, name: &str) -> String {
  let mut hasher = Sha256::new();
  hasher.update(protocol.as_bytes());
  hasher.update(b":");
  hasher.update(server.as_bytes());
  hasher.update(b":");
  hasher.update(port.to_string().as_bytes());
  hasher.update(b":");
  hasher.update(name.as_bytes());
  let digest = hasher.finalize();
  format!(
    "sb_{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
    digest[0], digest[1], digest[2], digest[3], digest[4], digest[5]
  )
}

fn decode_base64_flexible(raw: &str) -> Option<String> {
  let cleaned: String = raw
    .trim()
    .chars()
    .filter(|c| !c.is_ascii_whitespace())
    .collect();
  if cleaned.is_empty() {
    return None;
  }
  let std_normalized = cleaned.replace('-', "+").replace('_', "/");
  let pad_len = (4 - (std_normalized.len() % 4)) % 4;
  let padded = format!("{std_normalized}{}", "=".repeat(pad_len));
  let bytes = base64::engine::general_purpose::STANDARD
    .decode(padded.as_bytes())
    .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(std_normalized.as_bytes()))
    .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(cleaned.as_bytes()))
    .ok()?;
  String::from_utf8(bytes).ok()
}

fn percent_decode(raw: &str) -> String {
  percent_decode_bytes(raw.as_bytes())
}

fn percent_decode_bytes(bytes: &[u8]) -> String {
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len() {
      let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
      if let Some(h) = hex {
        if let Ok(val) = u8::from_str_radix(h, 16) {
          out.push(val);
          i += 3;
          continue;
        }
      }
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8_lossy(&out).to_string()
}

fn val_as_str(v: &Value) -> Option<String> {
  match v {
    Value::String(s) => {
      let t = s.trim();
      if t.is_empty() {
        None
      } else {
        Some(t.to_string())
      }
    }
    Value::Number(n) => Some(n.to_string()),
    _ => None,
  }
}

fn val_as_u16(v: &Value) -> Option<u16> {
  match v {
    Value::Number(n) => n.as_u64().and_then(|x| u16::try_from(x).ok()),
    Value::String(s) => {
      let t = s.trim();
      if let Ok(p) = t.parse::<u16>() {
        return Some(p);
      }
      let first = t.split([',', '-', '/']).next()?.trim();
      first.parse::<u16>().ok()
    }
    _ => None,
  }
}

fn val_as_bool(v: &Value) -> Option<bool> {
  match v {
    Value::Bool(b) => Some(*b),
    Value::Number(n) => n.as_i64().map(|x| x != 0),
    Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
      "1" | "true" | "yes" | "tls" => Some(true),
      "0" | "false" | "no" | "none" | "" => Some(false),
      _ => None,
    },
    _ => None,
  }
}

fn build_tls_object(
  enabled: bool,
  server_name: Option<String>,
  insecure: bool,
  alpn: Vec<String>,
  fingerprint: Option<String>,
  reality_pk: Option<String>,
  reality_sid: Option<String>,
) -> Option<Value> {
  if !enabled && reality_pk.is_none() {
    return None;
  }
  let mut tls = serde_json::Map::new();
  tls.insert("enabled".to_string(), json!(true));
  if let Some(sni) = server_name.filter(|s| !s.is_empty()) {
    tls.insert("server_name".to_string(), json!(sni));
  }
  if insecure {
    tls.insert("insecure".to_string(), json!(true));
  }
  if !alpn.is_empty() {
    tls.insert("alpn".to_string(), json!(alpn));
  }
  let reality_pk = reality_pk.filter(|s| !s.is_empty());
  let effective_fp = fingerprint
    .filter(|s| !s.is_empty())
    .or_else(|| reality_pk.as_ref().map(|_| "chrome".to_string()));
  if let Some(fp) = effective_fp {
    tls.insert(
      "utls".to_string(),
      json!({ "enabled": true, "fingerprint": fp }),
    );
  }
  if let Some(pk) = reality_pk {
    let mut reality = serde_json::Map::new();
    reality.insert("enabled".to_string(), json!(true));
    reality.insert("public_key".to_string(), json!(pk));
    if let Some(sid) = reality_sid.filter(|s| !s.is_empty()) {
      reality.insert("short_id".to_string(), json!(sid));
    }
    tls.insert("reality".to_string(), Value::Object(reality));
  }
  Some(Value::Object(tls))
}

fn normalize_vless_flow(raw: &str) -> Option<&'static str> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => Some("xtls-rprx-vision"),
    _ => None,
  }
}

fn normalize_vmess_security(raw: &str) -> String {
  let low = raw.trim().to_ascii_lowercase();
  match low.as_str() {
    "auto" | "none" | "zero" | "aes-128-gcm" | "chacha20-poly1305" | "aes-128-cfb" | "legacy" => {
      low
    }
    _ => "auto".to_string(),
  }
}

fn normalize_tuic_congestion_control(raw: &str) -> &'static str {
  match raw.trim().to_ascii_lowercase().as_str() {
    "cubic" => "cubic",
    "new_reno" | "new-reno" | "newreno" => "new_reno",
    _ => "bbr",
  }
}

fn build_hy2_obfs(obfs_type: Option<&str>, obfs_pw: Option<&str>) -> Option<Value> {
  let kind = obfs_type?.trim().to_ascii_lowercase();
  if kind != "salamander" {
    return None;
  }
  let pw = obfs_pw?.trim();
  if pw.is_empty() {
    return None;
  }
  Some(json!({ "type": "salamander", "password": pw }))
}

fn extract_uri_password(parsed: &Url) -> String {
  let user = percent_decode(parsed.username());
  match parsed.password() {
    Some(pass) => {
      let pass_dec = percent_decode(pass);
      if user.is_empty() {
        pass_dec
      } else {
        format!("{user}:{pass_dec}")
      }
    }
    None => user,
  }
}

pub(crate) fn sanitize_singbox_outbound(ob: &mut serde_json::Map<String, Value>) {
  ob.remove("detour");
  ob.remove("bind_interface");
  ob.remove("inet4_bind_address");
  ob.remove("inet6_bind_address");
  ob.remove("protect_path");
  ob.remove("routing_mark");

  let kind = ob
    .get("type")
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .to_ascii_lowercase();

  match kind.as_str() {
    "vless" => {
      let fixed_flow = ob
        .get("flow")
        .and_then(|v| v.as_str())
        .and_then(normalize_vless_flow);
      match fixed_flow {
        Some(fl) => {
          ob.insert("flow".to_string(), json!(fl));
        }
        None => {
          ob.remove("flow");
        }
      }
      if let Some(tls) = ob.get_mut("tls").and_then(|v| v.as_object_mut()) {
        let has_reality = tls
          .get("reality")
          .and_then(|r| r.get("enabled"))
          .and_then(|v| v.as_bool())
          .unwrap_or(false);
        if has_reality {
          let has_utls = tls
            .get("utls")
            .and_then(|u| u.get("enabled"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
          if !has_utls {
            tls.insert(
              "utls".to_string(),
              json!({ "enabled": true, "fingerprint": "chrome" }),
            );
          }
        }
      }
    }
    "hysteria2" => {
      let valid_obfs = ob.get("obfs").and_then(|v| v.as_object()).and_then(|o| {
        let t = o.get("type").and_then(|v| v.as_str());
        let p = o.get("password").and_then(|v| v.as_str());
        build_hy2_obfs(t, p)
      });
      match valid_obfs {
        Some(v) => {
          ob.insert("obfs".to_string(), v);
        }
        None => {
          ob.remove("obfs");
        }
      }
    }
    "tuic" => {
      if let Some(cc) = ob.get("congestion_control").and_then(|v| v.as_str()) {
        let norm = normalize_tuic_congestion_control(cc);
        ob.insert("congestion_control".to_string(), json!(norm));
      }
    }
    "vmess" => {
      if let Some(sec) = ob.get("security").and_then(|v| v.as_str()) {
        let norm = normalize_vmess_security(sec);
        ob.insert("security".to_string(), json!(norm));
      }
    }
    "anytls" => {
      let needs_tls = !ob
        .get("tls")
        .and_then(|t| t.get("enabled"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
      if needs_tls {
        let server = ob
          .get("server")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .to_string();
        let mut tls = ob
          .get("tls")
          .and_then(|t| t.as_object())
          .cloned()
          .unwrap_or_default();
        tls.insert("enabled".to_string(), json!(true));
        if !server.is_empty() && !tls.contains_key("server_name") {
          tls.insert("server_name".to_string(), json!(server));
        }
        ob.insert("tls".to_string(), Value::Object(tls));
      }
    }
    _ => {}
  }
}

fn build_transport_object(
  net: Option<&str>,
  path: Option<String>,
  host: Option<String>,
  service_name: Option<String>,
) -> Option<Value> {
  let kind = net?.trim().to_ascii_lowercase();
  match kind.as_str() {
    "ws" => {
      let mut obj = serde_json::Map::new();
      obj.insert("type".to_string(), json!("ws"));
      if let Some(p) = path.filter(|s| !s.is_empty()) {
        obj.insert("path".to_string(), json!(p));
      }
      if let Some(h) = host.filter(|s| !s.is_empty()) {
        obj.insert("headers".to_string(), json!({ "Host": h }));
      }
      Some(Value::Object(obj))
    }
    "grpc" => {
      let mut obj = serde_json::Map::new();
      obj.insert("type".to_string(), json!("grpc"));
      if let Some(sn) = service_name.or(path).filter(|s| !s.is_empty()) {
        obj.insert("service_name".to_string(), json!(sn));
      }
      Some(Value::Object(obj))
    }
    "h2" | "http" => {
      let mut obj = serde_json::Map::new();
      obj.insert("type".to_string(), json!("http"));
      if let Some(p) = path.filter(|s| !s.is_empty()) {
        obj.insert("path".to_string(), json!(p));
      }
      if let Some(h) = host.filter(|s| !s.is_empty()) {
        let hosts: Vec<String> = h
          .split(',')
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string)
          .collect();
        if !hosts.is_empty() {
          obj.insert("host".to_string(), json!(hosts));
        }
      }
      Some(Value::Object(obj))
    }
    "httpupgrade" => {
      let mut obj = serde_json::Map::new();
      obj.insert("type".to_string(), json!("httpupgrade"));
      if let Some(p) = path.filter(|s| !s.is_empty()) {
        obj.insert("path".to_string(), json!(p));
      }
      if let Some(h) = host
        .and_then(|raw| raw.split(',').next().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
      {
        obj.insert("host".to_string(), json!(h));
      }
      Some(Value::Object(obj))
    }
    _ => None,
  }
}

fn make_node(protocol: &str, name: String, server: String, port: u16, outbound: Value) -> SubscriptionNode {
  let clean_name = if name.trim().is_empty() {
    format!("{server}:{port}")
  } else {
    name.trim().to_string()
  };
  let id = stable_node_id(protocol, &server, port, &clean_name);
  SubscriptionNode {
    id,
    name: clean_name,
    protocol: protocol.to_string(),
    server,
    port,
    outbound,
    enabled: true,
    dns_servers: Vec::new(),
  }
}

fn normalize_ss_plugin_name(raw: &str) -> Option<String> {
  match raw.trim().to_ascii_lowercase().as_str() {
    "obfs" | "simple-obfs" | "obfs-local" => Some("obfs-local".to_string()),
    "v2ray-plugin" => Some("v2ray-plugin".to_string()),
    _ => None,
  }
}

fn format_clash_ss_plugin_opts(plugin: &str, opts_val: &Value) -> Option<String> {
  if let Some(s) = val_as_str(opts_val) {
    return Some(s);
  }
  let map = opts_val.as_object()?;
  let mut parts: Vec<String> = Vec::new();
  if plugin == "obfs-local" {
    if let Some(mode) = map.get("mode").or_else(|| map.get("obfs")).and_then(val_as_str) {
      parts.push(format!("obfs={mode}"));
    }
    if let Some(host) = map.get("host").or_else(|| map.get("obfs-host")).and_then(val_as_str) {
      parts.push(format!("obfs-host={host}"));
    }
    if let Some(uri) = map
      .get("uri")
      .or_else(|| map.get("path"))
      .or_else(|| map.get("obfs-uri"))
      .and_then(val_as_str)
    {
      parts.push(format!("obfs-uri={uri}"));
    }
  } else if plugin == "v2ray-plugin" {
    if let Some(mode) = map.get("mode").and_then(val_as_str) {
      parts.push(format!("mode={mode}"));
    }
    if map.get("tls").and_then(val_as_bool).unwrap_or(false) {
      parts.push("tls".to_string());
    }
    if let Some(host) = map.get("host").and_then(val_as_str) {
      parts.push(format!("host={host}"));
    }
    if let Some(path) = map.get("path").and_then(val_as_str) {
      parts.push(format!("path={path}"));
    }
    if let Some(mux) = map.get("mux").and_then(val_as_bool) {
      if !mux {
        parts.push("mux=0".to_string());
      }
    }
    if map
      .get("skip-cert-verify")
      .and_then(val_as_bool)
      .unwrap_or(false)
    {
      parts.push("skip-cert-verify".to_string());
    }
  } else {
    for (k, v) in map {
      if let Some(b) = v.as_bool() {
        if b {
          parts.push(k.clone());
        }
      } else if let Some(s) = val_as_str(v) {
        parts.push(format!("{k}={s}"));
      }
    }
  }
  if parts.is_empty() {
    None
  } else {
    Some(parts.join(";"))
  }
}

fn convert_clash_proxy_to_node(obj: &Value) -> Option<SubscriptionNode> {
  let raw_type = obj.get("type").and_then(val_as_str)?.to_ascii_lowercase();
  let server = obj
    .get("server")
    .and_then(val_as_str)?
    .trim_matches(['[', ']'])
    .to_string();
  if server.is_empty() {
    return None;
  }
  let port = obj.get("port").and_then(val_as_u16).filter(|p| *p > 0)?;
  let name = obj
    .get("name")
    .and_then(val_as_str)
    .unwrap_or_else(|| format!("{server}:{port}"));

  let skip_cert = obj
    .get("skip-cert-verify")
    .and_then(val_as_bool)
    .unwrap_or(false);
  let fp = obj
    .get("client-fingerprint")
    .or_else(|| obj.get("fingerprint"))
    .and_then(val_as_str);
  let alpn: Vec<String> = obj
    .get("alpn")
    .and_then(|v| v.as_array())
    .map(|arr| {
      arr
        .iter()
        .filter_map(val_as_str)
        .collect::<Vec<_>>()
    })
    .unwrap_or_default();

  let net = obj.get("network").and_then(val_as_str);
  let ws_opts = obj.get("ws-opts");
  let grpc_opts = obj.get("grpc-opts");
  let h2_opts = obj.get("h2-opts");
  let http_opts = obj.get("http-opts");
  let httpupgrade_opts = obj.get("httpupgrade-opts");

  let transport = match net.as_deref() {
    Some("ws") => {
      let path = ws_opts.and_then(|w| w.get("path")).and_then(val_as_str);
      let host = ws_opts
        .and_then(|w| w.get("headers"))
        .and_then(|h| h.get("Host").or_else(|| h.get("host")))
        .and_then(val_as_str);
      let mut tr = build_transport_object(Some("ws"), path, host, None);
      if let Some(Value::Object(ref mut map)) = tr {
        if let Some(headers) = ws_opts.and_then(|w| w.get("headers")).and_then(|h| h.as_object()) {
          let mut hdr_map = serde_json::Map::new();
          for (k, v) in headers {
            if let Some(vs) = val_as_str(v) {
              hdr_map.insert(k.clone(), json!(vs));
            }
          }
          if !hdr_map.is_empty() {
            map.insert("headers".to_string(), Value::Object(hdr_map));
          }
        }
        if let Some(max_ed) = ws_opts.and_then(|w| w.get("max-early-data")).and_then(|v| v.as_u64()) {
          if max_ed > 0 {
            map.insert("max_early_data".to_string(), json!(max_ed));
          }
        }
        if let Some(ed_hdr) = ws_opts
          .and_then(|w| w.get("early-data-header-name"))
          .and_then(val_as_str)
        {
          map.insert("early_data_header_name".to_string(), json!(ed_hdr));
        }
      }
      tr
    }
    Some("grpc") => {
      let sn = grpc_opts
        .and_then(|g| g.get("grpc-service-name"))
        .and_then(val_as_str);
      build_transport_object(Some("grpc"), None, None, sn)
    }
    Some("h2") | Some("http") => {
      let first_str_or_arr = |v: &Value| -> Option<String> {
        val_as_str(v).or_else(|| v.as_array().and_then(|arr| arr.first()).and_then(val_as_str))
      };
      let path = h2_opts
        .and_then(|h| h.get("path"))
        .and_then(first_str_or_arr)
        .or_else(|| http_opts.and_then(|h| h.get("path")).and_then(first_str_or_arr));
      let host = h2_opts
        .and_then(|h| h.get("host"))
        .and_then(first_str_or_arr)
        .or_else(|| {
          http_opts
            .and_then(|h| h.get("headers"))
            .and_then(|hdr| hdr.get("Host").or_else(|| hdr.get("host")))
            .and_then(first_str_or_arr)
        });
      build_transport_object(Some("http"), path, host, None)
    }
    Some("httpupgrade") => {
      let opts = httpupgrade_opts.or(ws_opts);
      let path = opts.and_then(|o| o.get("path")).and_then(val_as_str);
      let host = opts
        .and_then(|o| {
          o.get("host").or_else(|| {
            o.get("headers")
              .and_then(|h| h.get("Host").or_else(|| h.get("host")))
          })
        })
        .and_then(val_as_str);
      build_transport_object(Some("httpupgrade"), path, host, None)
    }
    _ => None,
  };

  match raw_type.as_str() {
    "ss" | "shadowsocks" => {
      let method = obj.get("cipher").and_then(val_as_str)?;
      let password = obj.get("password").and_then(val_as_str)?;
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("shadowsocks"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("method".to_string(), json!(method));
      out.insert("password".to_string(), json!(password));
      if let Some(plugin_name) = obj
        .get("plugin")
        .and_then(val_as_str)
        .and_then(|raw| normalize_ss_plugin_name(&raw))
      {
        if let Some(opts_val) = obj.get("plugin-opts").or_else(|| obj.get("plugin_opts")) {
          if let Some(opts_str) = format_clash_ss_plugin_opts(&plugin_name, opts_val) {
            out.insert("plugin_opts".to_string(), json!(opts_str));
          }
        }
        out.insert("plugin".to_string(), json!(plugin_name));
      }
      Some(make_node("ss", name, server, port, Value::Object(out)))
    }
    "vmess" => {
      let uuid = obj.get("uuid").and_then(val_as_str)?;
      let security = obj
        .get("cipher")
        .and_then(val_as_str)
        .map(|s| normalize_vmess_security(&s))
        .unwrap_or_else(|| "auto".to_string());
      let alter_id = obj
        .get("alterId")
        .or_else(|| obj.get("alter_id"))
        .and_then(val_as_u16)
        .unwrap_or(0);
      let tls_enabled = obj.get("tls").and_then(val_as_bool).unwrap_or(false);
      let sni = obj
        .get("servername")
        .or_else(|| obj.get("sni"))
        .and_then(val_as_str);
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("vmess"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("uuid".to_string(), json!(uuid));
      out.insert("security".to_string(), json!(security));
      out.insert("alter_id".to_string(), json!(alter_id));
      if let Some(tls) = build_tls_object(tls_enabled, sni, skip_cert, alpn, fp, None, None) {
        out.insert("tls".to_string(), tls);
      }
      if let Some(tr) = transport {
        out.insert("transport".to_string(), tr);
      }
      Some(make_node("vmess", name, server, port, Value::Object(out)))
    }
    "vless" => {
      let uuid = obj.get("uuid").and_then(val_as_str)?;
      let flow = obj
        .get("flow")
        .and_then(val_as_str)
        .and_then(|s| normalize_vless_flow(&s));
      let tls_enabled = obj.get("tls").and_then(val_as_bool).unwrap_or(false);
      let sni = obj
        .get("servername")
        .or_else(|| obj.get("sni"))
        .and_then(val_as_str);
      let reality = obj.get("reality-opts");
      let r_pk = reality.and_then(|r| r.get("public-key")).and_then(val_as_str);
      let r_sid = reality.and_then(|r| r.get("short-id")).and_then(val_as_str);
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("vless"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("uuid".to_string(), json!(uuid));
      if let Some(fl) = flow {
        out.insert("flow".to_string(), json!(fl));
      }
      if let Some(tls) = build_tls_object(tls_enabled || r_pk.is_some(), sni, skip_cert, alpn, fp, r_pk, r_sid) {
        out.insert("tls".to_string(), tls);
      }
      if let Some(tr) = transport {
        out.insert("transport".to_string(), tr);
      }
      Some(make_node("vless", name, server, port, Value::Object(out)))
    }
    "trojan" => {
      let password = obj.get("password").and_then(val_as_str)?;
      let sni = obj
        .get("sni")
        .or_else(|| obj.get("servername"))
        .and_then(val_as_str)
        .unwrap_or_else(|| server.clone());
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("trojan"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      if let Some(tls) = build_tls_object(true, Some(sni), skip_cert, alpn, fp, None, None) {
        out.insert("tls".to_string(), tls);
      }
      if let Some(tr) = transport {
        out.insert("transport".to_string(), tr);
      }
      Some(make_node("trojan", name, server, port, Value::Object(out)))
    }
    "hysteria2" | "hy2" => {
      let password = obj.get("password").and_then(val_as_str)?;
      let sni = obj
        .get("sni")
        .or_else(|| obj.get("servername"))
        .and_then(val_as_str)
        .unwrap_or_else(|| server.clone());
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("hysteria2"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      let obfs_t = obj.get("obfs").and_then(val_as_str);
      let obfs_p = obj.get("obfs-password").and_then(val_as_str);
      if let Some(obfs_obj) = build_hy2_obfs(obfs_t.as_deref(), obfs_p.as_deref()) {
        out.insert("obfs".to_string(), obfs_obj);
      }
      let parse_mbps = |v: &Value| -> Option<u64> {
        if let Some(n) = v.as_u64() {
          return (n > 0).then_some(n);
        }
        val_as_str(v).and_then(|s| {
          let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
          digits.parse::<u64>().ok().filter(|n| *n > 0)
        })
      };
      if let Some(up) = obj.get("up").and_then(parse_mbps) {
        out.insert("up_mbps".to_string(), json!(up));
      }
      if let Some(down) = obj.get("down").and_then(parse_mbps) {
        out.insert("down_mbps".to_string(), json!(down));
      }
      if let Some(ports_raw) = obj.get("ports").and_then(val_as_str) {
        let server_ports: Vec<String> = ports_raw
          .split([',', '/'])
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .filter_map(|part| {
            if let Some((a, b)) = part.split_once('-').or_else(|| part.split_once(':')) {
              let start = a.trim().parse::<u16>().ok().filter(|p| *p > 0)?;
              let end = b.trim().parse::<u16>().ok().filter(|p| *p >= start)?;
              Some(format!("{start}:{end}"))
            } else {
              let single = part.parse::<u16>().ok().filter(|p| *p > 0)?;
              Some(format!("{single}:{single}"))
            }
          })
          .collect();
        if !server_ports.is_empty() {
          out.remove("server_port");
          out.insert("server_ports".to_string(), json!(server_ports));
        }
      }
      if let Some(tls) = build_tls_object(true, Some(sni), skip_cert, alpn, None, None, None) {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("hysteria2", name, server, port, Value::Object(out)))
    }
    "anytls" => {
      let password = obj.get("password").and_then(val_as_str)?;
      let sni = obj
        .get("sni")
        .or_else(|| obj.get("servername"))
        .and_then(val_as_str)
        .unwrap_or_else(|| server.clone());
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("anytls"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      for (yaml_key, sb_key) in [
        ("idle-session-check-interval", "idle_session_check_interval"),
        ("idle-session-timeout", "idle_session_timeout"),
      ] {
        if let Some(v) = obj.get(yaml_key) {
          if let Some(n) = v.as_u64() {
            if n > 0 {
              out.insert(sb_key.to_string(), json!(format!("{n}s")));
            }
          } else if let Some(s) = val_as_str(v) {
            out.insert(sb_key.to_string(), json!(s));
          }
        }
      }
      if let Some(min_idle) = obj.get("min-idle-session").and_then(|v| v.as_u64()) {
        out.insert("min_idle_session".to_string(), json!(min_idle));
      }
      if let Some(tls) = build_tls_object(true, Some(sni), skip_cert, alpn, fp, None, None) {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("anytls", name, server, port, Value::Object(out)))
    }
    "tuic" => {
      let uuid = obj.get("uuid").and_then(val_as_str)?;
      let password = obj.get("password").and_then(val_as_str).unwrap_or_default();
      let sni = obj
        .get("sni")
        .or_else(|| obj.get("servername"))
        .and_then(val_as_str)
        .unwrap_or_else(|| server.clone());
      let cc = obj
        .get("congestion-controller")
        .or_else(|| obj.get("congestion_control"))
        .and_then(val_as_str)
        .map(|s| normalize_tuic_congestion_control(&s))
        .unwrap_or("bbr");
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("tuic"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("uuid".to_string(), json!(uuid));
      if !password.is_empty() {
        out.insert("password".to_string(), json!(password));
      }
      out.insert("congestion_control".to_string(), json!(cc));
      if let Some(tls) = build_tls_object(true, Some(sni), skip_cert, alpn, None, None, None) {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("tuic", name, server, port, Value::Object(out)))
    }
    "socks5" | "socks" => {
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("socks"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("version".to_string(), json!("5"));
      if let Some(u) = obj.get("username").and_then(val_as_str) {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = obj.get("password").and_then(val_as_str) {
        out.insert("password".to_string(), json!(p));
      }
      Some(make_node("socks5", name, server, port, Value::Object(out)))
    }
    "http" => {
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("http"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      if let Some(u) = obj.get("username").and_then(val_as_str) {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = obj.get("password").and_then(val_as_str) {
        out.insert("password".to_string(), json!(p));
      }
      if obj.get("tls").and_then(val_as_bool).unwrap_or(false) {
        let sni = obj.get("sni").and_then(val_as_str);
        if let Some(tls) = build_tls_object(true, sni, skip_cert, alpn, None, None, None) {
          out.insert("tls".to_string(), tls);
        }
      }
      Some(make_node("http", name, server, port, Value::Object(out)))
    }
    _ => None,
  }
}

fn parse_query_map(url: &Url) -> std::collections::HashMap<String, String> {
  url
    .query_pairs()
    .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
    .collect()
}

fn parse_uri_line(raw_line: &str) -> Option<SubscriptionNode> {
  let line = raw_line.trim();
  if line.is_empty() || line.starts_with('#') {
    return None;
  }
  if let Some(rest) = line.strip_prefix("vmess://") {
    let decoded = decode_base64_flexible(rest)?;
    let v: Value = serde_json::from_str(&decoded).ok()?;
    let server = v
      .get("add")
      .and_then(val_as_str)?
      .trim_matches(['[', ']'])
      .to_string();
    if server.is_empty() {
      return None;
    }
    let port = v.get("port").and_then(val_as_u16).filter(|p| *p > 0)?;
    let uuid = v.get("id").and_then(val_as_str)?;
    let name = v
      .get("ps")
      .and_then(val_as_str)
      .unwrap_or_else(|| format!("{server}:{port}"));
    let alter_id = v.get("aid").and_then(val_as_u16).unwrap_or(0);
    let security = v
      .get("scy")
      .and_then(val_as_str)
      .map(|s| normalize_vmess_security(&s))
      .unwrap_or_else(|| "auto".to_string());
    let net = v.get("net").and_then(val_as_str);
    let host = v.get("host").and_then(val_as_str);
    let path = v.get("path").and_then(val_as_str);
    let tls_enabled = v.get("tls").and_then(val_as_bool).unwrap_or(false);
    let sni = v
      .get("sni")
      .and_then(val_as_str)
      .or_else(|| {
        host
          .as_deref()
          .and_then(|h| h.split(',').next())
          .map(str::trim)
          .filter(|s| !s.is_empty())
          .map(ToString::to_string)
      });
    let fp = v.get("fp").and_then(val_as_str);
    let alpn: Vec<String> = v
      .get("alpn")
      .and_then(val_as_str)
      .map(|s| {
        s.split(',')
          .map(str::trim)
          .filter(|a| !a.is_empty())
          .map(ToString::to_string)
          .collect()
      })
      .unwrap_or_default();
    let skip_cert = v
      .get("skip-cert-verify")
      .or_else(|| v.get("allowInsecure"))
      .or_else(|| v.get("insecure"))
      .and_then(val_as_bool)
      .unwrap_or(false);
    let mut out = serde_json::Map::new();
    out.insert("type".to_string(), json!("vmess"));
    out.insert("server".to_string(), json!(server));
    out.insert("server_port".to_string(), json!(port));
    out.insert("uuid".to_string(), json!(uuid));
    out.insert("security".to_string(), json!(security));
    out.insert("alter_id".to_string(), json!(alter_id));
    if let Some(tls) = build_tls_object(tls_enabled, sni, skip_cert, alpn, fp, None, None) {
      out.insert("tls".to_string(), tls);
    }
    if let Some(tr) = build_transport_object(net.as_deref(), path, host.clone(), None) {
      out.insert("transport".to_string(), tr);
    }
    return Some(make_node("vmess", name, server, port, Value::Object(out)));
  }

  if let Some(rest) = line.strip_prefix("ss://") {
    let (main_part, frag) = match rest.split_once('#') {
      Some((a, b)) => (a, Some(percent_decode(b))),
      None => (rest, None),
    };
    let (without_q, query_str) = main_part.split_once('?').unwrap_or((main_part, ""));
    let (creds, host_port) = if let Some((left, right)) = without_q.split_once('@') {
      let decoded = decode_base64_flexible(left).unwrap_or_else(|| percent_decode(left));
      (decoded, right.to_string())
    } else {
      let decoded = decode_base64_flexible(without_q)?;
      let (left, right) = decoded.rsplit_once('@')?;
      (left.to_string(), right.to_string())
    };
    let (method, password) = creds.split_once(':')?;
    let (server, port_str) = host_port.trim_end_matches('/').rsplit_once(':')?;
    let clean_server = server.trim_matches(['[', ']']).to_string();
    let port: u16 = port_str.parse().ok().filter(|p| *p > 0)?;
    let name = frag.unwrap_or_else(|| format!("{clean_server}:{port}"));
    let mut out = serde_json::Map::new();
    out.insert("type".to_string(), json!("shadowsocks"));
    out.insert("server".to_string(), json!(clean_server));
    out.insert("server_port".to_string(), json!(port));
    out.insert("method".to_string(), json!(method));
    out.insert("password".to_string(), json!(password));
    if !query_str.is_empty() {
      for pair in query_str.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
          if k.eq_ignore_ascii_case("plugin") {
            let decoded = percent_decode(v);
            let (raw_name, raw_opts) = decoded.split_once(';').unwrap_or((decoded.as_str(), ""));
            if let Some(plugin_name) = normalize_ss_plugin_name(raw_name) {
              out.insert("plugin".to_string(), json!(plugin_name));
              let opts_trim = raw_opts.trim();
              if !opts_trim.is_empty() {
                out.insert("plugin_opts".to_string(), json!(opts_trim));
              }
            }
            break;
          }
        }
      }
    }
    return Some(make_node("ss", name, clean_server, port, Value::Object(out)));
  }

  let parsed = Url::parse(line).ok()?;
  let scheme = parsed.scheme().to_ascii_lowercase();
  let server = parsed.host_str()?.trim_matches(['[', ']']).to_string();
  let port = parsed
    .port_or_known_default()
    .or_else(|| match scheme.as_str() {
      "anytls" | "trojan" | "hysteria2" | "hy2" | "tuic" => Some(443),
      _ => None,
    })?;
  let name = parsed
    .fragment()
    .map(percent_decode)
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| format!("{server}:{port}"));
  let q = parse_query_map(&parsed);
  let insecure = q
    .get("insecure")
    .or_else(|| q.get("allowinsecure"))
    .or_else(|| q.get("skip-cert-verify"))
    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
  let sni = q
    .get("sni")
    .or_else(|| q.get("peer"))
    .or_else(|| q.get("servername"))
    .cloned()
    .filter(|s| !s.is_empty());
  let fp = q
    .get("fp")
    .or_else(|| q.get("fingerprint"))
    .or_else(|| q.get("client-fingerprint"))
    .cloned()
    .filter(|s| !s.is_empty());
  let alpn: Vec<String> = q
    .get("alpn")
    .map(|v| {
      v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
    })
    .unwrap_or_default();

  match scheme.as_str() {
    "vless" => {
      let uuid = percent_decode(parsed.username());
      if uuid.is_empty() {
        return None;
      }
      let flow = q.get("flow").and_then(|s| normalize_vless_flow(s));
      let sec = q.get("security").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
      let r_pk = q.get("pbk").cloned().filter(|s| !s.is_empty());
      let r_sid = q.get("sid").cloned().filter(|s| !s.is_empty());
      let tls_enabled = sec == "tls" || sec == "reality" || r_pk.is_some();
      let net = q.get("type").map(String::as_str);
      let tr = build_transport_object(
        net,
        q.get("path").cloned(),
        q.get("host").cloned(),
        q.get("servicename").cloned(),
      );
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("vless"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("uuid".to_string(), json!(uuid));
      if let Some(fl) = flow {
        out.insert("flow".to_string(), json!(fl));
      }
      if let Some(tls) = build_tls_object(tls_enabled, sni, insecure, alpn, fp, r_pk, r_sid) {
        out.insert("tls".to_string(), tls);
      }
      if let Some(t) = tr {
        out.insert("transport".to_string(), t);
      }
      Some(make_node("vless", name, server, port, Value::Object(out)))
    }
    "trojan" => {
      let password = extract_uri_password(&parsed);
      if password.is_empty() {
        return None;
      }
      let net = q.get("type").map(String::as_str);
      let tr = build_transport_object(
        net,
        q.get("path").cloned(),
        q.get("host").cloned(),
        q.get("servicename").cloned(),
      );
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("trojan"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      if let Some(tls) = build_tls_object(true, sni.or_else(|| Some(server.clone())), insecure, alpn, fp, None, None) {
        out.insert("tls".to_string(), tls);
      }
      if let Some(t) = tr {
        out.insert("transport".to_string(), t);
      }
      Some(make_node("trojan", name, server, port, Value::Object(out)))
    }
    "hysteria2" | "hy2" => {
      let password = extract_uri_password(&parsed);
      if password.is_empty() {
        return None;
      }
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("hysteria2"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      if let Some(obfs_obj) = build_hy2_obfs(
        q.get("obfs").map(String::as_str),
        q.get("obfs-password").map(String::as_str),
      ) {
        out.insert("obfs".to_string(), obfs_obj);
      }
      if let Some(tls) = build_tls_object(true, sni.or_else(|| Some(server.clone())), insecure, alpn, None, None, None) {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("hysteria2", name, server, port, Value::Object(out)))
    }
    "tuic" => {
      let uuid = percent_decode(parsed.username());
      if uuid.is_empty() {
        return None;
      }
      let password = parsed.password().map(percent_decode).unwrap_or_default();
      let cc = q
        .get("congestion_control")
        .or_else(|| q.get("congestion-controller"))
        .map(|s| normalize_tuic_congestion_control(s))
        .unwrap_or("bbr");
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("tuic"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("uuid".to_string(), json!(uuid));
      if !password.is_empty() {
        out.insert("password".to_string(), json!(password));
      }
      out.insert("congestion_control".to_string(), json!(cc));
      if let Some(tls) = build_tls_object(true, sni.or_else(|| Some(server.clone())), insecure, alpn, None, None, None) {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("tuic", name, server, port, Value::Object(out)))
    }
    "anytls" => {
      let password = extract_uri_password(&parsed);
      if password.is_empty() {
        return None;
      }
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("anytls"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("password".to_string(), json!(password));
      if let Some(tls) =
        build_tls_object(true, sni.or_else(|| Some(server.clone())), insecure, alpn, fp, None, None)
      {
        out.insert("tls".to_string(), tls);
      }
      Some(make_node("anytls", name, server, port, Value::Object(out)))
    }
    "socks5" | "socks5h" | "socks" => {
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("socks"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      out.insert("version".to_string(), json!("5"));
      let u = percent_decode(parsed.username());
      if !u.is_empty() {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = parsed.password().map(percent_decode).filter(|s| !s.is_empty()) {
        out.insert("password".to_string(), json!(p));
      }
      Some(make_node("socks5", name, server, port, Value::Object(out)))
    }
    "http" | "https" => {
      let mut out = serde_json::Map::new();
      out.insert("type".to_string(), json!("http"));
      out.insert("server".to_string(), json!(server));
      out.insert("server_port".to_string(), json!(port));
      let u = percent_decode(parsed.username());
      if !u.is_empty() {
        out.insert("username".to_string(), json!(u));
      }
      if let Some(p) = parsed.password().map(percent_decode).filter(|s| !s.is_empty()) {
        out.insert("password".to_string(), json!(p));
      }
      if scheme == "https" {
        if let Some(tls) = build_tls_object(true, sni.or_else(|| Some(server.clone())), insecure, vec![], None, None, None) {
          out.insert("tls".to_string(), tls);
        }
      }
      Some(make_node("http", name, server, port, Value::Object(out)))
    }
    _ => None,
  }
}

fn is_subscription_info_placeholder_node(node: &SubscriptionNode) -> bool {
  let server_low = node.server.trim().to_ascii_lowercase();
  if matches!(server_low.as_str(), "127.0.0.1" | "0.0.0.0" | "localhost" | "::1") {
    return true;
  }
  let name = node.name.trim();
  const INFO_PATTERNS: [&str; 12] = [
    "剩余流量",
    "套餐到期",
    "距离下次重置",
    "过期时间",
    "官网地址",
    "最新官网",
    "更新订阅",
    "永久域名",
    "流量重置",
    "联系客服",
    "已用流量",
    "expire:",
  ];
  let name_low = name.to_ascii_lowercase();
  INFO_PATTERNS.iter().any(|p| name.contains(p) || name_low.contains(p))
}

fn push_unique_node(
  nodes: &mut Vec<SubscriptionNode>,
  seen_ids: &mut HashSet<String>,
  n: SubscriptionNode,
) {
  if is_subscription_info_placeholder_node(&n) {
    return;
  }
  if seen_ids.insert(n.id.clone()) {
    nodes.push(n);
  }
}

fn is_plain_public_udp_dns(entry: &str) -> bool {
  let stripped = entry
    .trim()
    .strip_prefix("udp://")
    .unwrap_or_else(|| entry.trim());
  let host = stripped.strip_suffix(":53").unwrap_or(stripped);
  matches!(
    host,
    "223.5.5.5"
      | "223.6.6.6"
      | "119.29.29.29"
      | "114.114.114.114"
      | "8.8.8.8"
      | "8.8.4.4"
      | "1.1.1.1"
      | "1.0.0.1"
  )
}

fn clean_clash_dns_entry(raw: &str) -> Option<String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return None;
  }
  let without_hash = trimmed.split('#').next().unwrap_or(trimmed).trim();
  if without_hash.is_empty() {
    return None;
  }
  let low = without_hash.to_ascii_lowercase();
  if low == "system"
    || low.starts_with("dhcp://")
    || low.starts_with("rcode://")
    || low.starts_with("fake-ip")
  {
    return None;
  }
  Some(without_hash.to_string())
}

fn extract_clash_proxy_server_nameservers(yaml_val: &Value) -> Vec<String> {
  let Some(raw_ns) = yaml_val
    .get("dns")
    .and_then(|d| d.get("proxy-server-nameserver"))
  else {
    return Vec::new();
  };
  let mut out = Vec::new();
  let mut push_one = |s: &str| {
    if let Some(clean) = clean_clash_dns_entry(s) {
      if !out.contains(&clean) && out.len() < 6 {
        out.push(clean);
      }
    }
  };
  match raw_ns {
    Value::Array(items) => {
      for item in items {
        if let Some(s) = item.as_str() {
          push_one(s);
        }
      }
    }
    Value::String(s) => push_one(s),
    _ => {}
  }
  if out.is_empty() || out.iter().all(|s| is_plain_public_udp_dns(s)) {
    return Vec::new();
  }
  out
}

pub fn parse_subscription_content(raw: &str) -> Result<Vec<SubscriptionNode>, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err("订阅内容为空".to_string());
  }

  let mut nodes = Vec::new();
  let mut seen_ids = HashSet::new();

  if trimmed.starts_with('{') {
    if let Ok(json_val) = serde_json::from_str::<Value>(trimmed) {
      if let Some(outbounds) = json_val.get("outbounds").and_then(|v| v.as_array()) {
        for ob in outbounds {
          let Some(proto) = ob.get("type").and_then(val_as_str) else {
            continue;
          };
          let lower = proto.to_ascii_lowercase();
          if !matches!(
            lower.as_str(),
            "vmess"
              | "vless"
              | "shadowsocks"
              | "trojan"
              | "hysteria2"
              | "tuic"
              | "anytls"
              | "socks"
              | "http"
          ) {
            continue;
          }
          let Some(server) = ob.get("server").and_then(val_as_str) else {
            continue;
          };
          let Some(port) = ob.get("server_port").and_then(val_as_u16).filter(|p| *p > 0) else {
            continue;
          };
          let name = ob
            .get("tag")
            .and_then(val_as_str)
            .unwrap_or_else(|| format!("{server}:{port}"));
          let proto_label = if lower == "shadowsocks" { "ss" } else { lower.as_str() };
          let mut cleaned = match ob.clone() {
            Value::Object(map) => map,
            _ => continue,
          };
          sanitize_singbox_outbound(&mut cleaned);
          push_unique_node(
            &mut nodes,
            &mut seen_ids,
            make_node(proto_label, name, server, port, Value::Object(cleaned)),
          );
        }
        if !nodes.is_empty() {
          return Ok(nodes);
        }
      }
    }
  }

  if trimmed.contains("proxies:") {
    let parsed_yaml = serde_yaml::from_str::<Value>(trimmed).ok().or_else(|| {
      let mut section = String::new();
      let mut in_section = false;
      for line in trimmed.lines() {
        let stripped = line.trim_start();
        let is_top = !line.is_empty() && !line.starts_with([' ', '\t', '#']);
        if is_top {
          in_section = stripped.starts_with("proxies:") || stripped.starts_with("dns:");
        }
        if in_section {
          section.push_str(line);
          section.push('\n');
        }
      }
      if section.is_empty() {
        None
      } else {
        serde_yaml::from_str::<Value>(&section).ok()
      }
    });
    if let Some(yaml_val) = parsed_yaml {
      let proxy_ns = extract_clash_proxy_server_nameservers(&yaml_val);
      if let Some(proxies) = yaml_val.get("proxies").and_then(|v| v.as_array()) {
        for p in proxies {
          if let Some(mut node) = convert_clash_proxy_to_node(p) {
            if !proxy_ns.is_empty() && node.server.parse::<std::net::IpAddr>().is_err() {
              node.dns_servers = proxy_ns.clone();
            }
            push_unique_node(&mut nodes, &mut seen_ids, node);
          }
        }
        if !nodes.is_empty() {
          return Ok(nodes);
        }
      }
    }
  }

  let candidate_text = if trimmed.contains("://") {
    trimmed.to_string()
  } else {
    decode_base64_flexible(trimmed).unwrap_or_else(|| trimmed.to_string())
  };

  for line in candidate_text.lines() {
    if let Some(node) = parse_uri_line(line) {
      push_unique_node(&mut nodes, &mut seen_ids, node);
    }
  }

  if nodes.is_empty() {
    return Err("未能从订阅内容中解析出支持的节点（支持 Clash YAML / Base64 URI / sing-box JSON）".to_string());
  }
  Ok(nodes)
}

fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
  let mut parts = vec![err.to_string()];
  let mut cur = err.source();
  while let Some(src) = cur {
    let s = src.to_string();
    if !parts.last().is_some_and(|p| p == &s) {
      parts.push(s);
    }
    cur = src.source();
  }
  parts.join(": ")
}

async fn send_subscription_get(
  url: &str,
  accept_invalid_certs: bool,
  no_proxy: bool,
  user_agent: &str,
) -> Result<reqwest::Response, reqwest::Error> {
  let mut builder = if accept_invalid_certs {
    crate::platform::new_reqwest_client_builder_insecure_http1()
      .no_gzip()
      .no_deflate()
  } else {
    crate::platform::new_reqwest_client_builder()
  }
  .connect_timeout(Duration::from_secs(6))
  .timeout(Duration::from_secs(12))
  .user_agent(user_agent);
  if no_proxy {
    builder = builder.no_proxy();
  }
  let client = builder.build()?;
  let mut req = client
    .get(url)
    .header(reqwest::header::ACCEPT, "*/*");
  if accept_invalid_certs {
    req = req
      .header(reqwest::header::ACCEPT_ENCODING, "identity")
      .header(reqwest::header::CONNECTION, "close");
  }
  req.send().await
}

async fn fetch_via_reqwest(
  url: &str,
  accept_invalid_certs: bool,
  no_proxy: bool,
  user_agent: &str,
) -> Result<Vec<SubscriptionNode>, String> {
  let mut resp = send_subscription_get(url, accept_invalid_certs, no_proxy, user_agent)
    .await
    .map_err(|e| format!("拉取订阅失败: {}", format_error_chain(&e)))?;
  let status = resp.status();
  if !status.is_success() {
    let body_hint = resp.text().await.unwrap_or_default();
    let clean_hint = body_hint.trim();
    return Err(
      if !clean_hint.is_empty() && clean_hint.chars().count() <= 80 && !clean_hint.contains('<') {
        format!("订阅服务器返回异常状态 HTTP {} ({clean_hint})", status.as_u16())
      } else {
        format!("订阅服务器返回异常状态 HTTP {}", status.as_u16())
      },
    );
  }
  let mut buf: Vec<u8> = Vec::new();
  let mut read_err: Option<String> = None;
  loop {
    match resp.chunk().await {
      Ok(Some(chunk)) => {
        buf.extend_from_slice(&chunk);
        if buf.len() > 10 * 1024 * 1024 {
          return Err("订阅内容过大（超过 10MB）".to_string());
        }
      }
      Ok(None) => break,
      Err(e) => {
        read_err = Some(format!("读取订阅响应内容失败: {}", format_error_chain(&e)));
        break;
      }
    }
  }
  if buf.is_empty() {
    if let Some(err) = read_err {
      return Err(err);
    }
    return Err("订阅服务器返回空内容".to_string());
  }
  let body = String::from_utf8_lossy(&buf);
  let clean_body = body.strip_prefix('\u{feff}').unwrap_or(&body);
  match parse_subscription_content(clean_body) {
    Ok(nodes) => Ok(nodes),
    Err(parse_err) => Err(read_err.unwrap_or(parse_err)),
  }
}

#[cfg(desktop)]
async fn fetch_via_system_curl(url: &str, user_agent: &str) -> Result<Vec<SubscriptionNode>, String> {
  let target = url.to_string();
  let ua = user_agent.to_string();
  let out = tokio::task::spawn_blocking(move || {
    let mut cmd = std::process::Command::new("curl");
    cmd
      .args([
        "-sSLk",
        "--compressed",
        "--max-time",
        "25",
        "-A",
        &ua,
        "--",
        &target,
      ])
      .stdin(std::process::Stdio::null())
      .stdout(std::process::Stdio::piped())
      .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x0800_0000;
      cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output()
  })
  .await
  .map_err(|e| format!("curl 调用失败: {e}"))?
  .map_err(|e| format!("执行 curl 失败: {e}"))?;

  if !out.status.success() && out.stdout.is_empty() {
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    return Err(if err.is_empty() {
      format!("curl 请求失败 ({})", out.status)
    } else {
      format!("curl 请求失败: {err}")
    });
  }
  let body = String::from_utf8_lossy(&out.stdout);
  let clean_body = body.strip_prefix('\u{feff}').unwrap_or(&body);
  parse_subscription_content(clean_body)
}

async fn race_subscription_fetch(
  url: &str,
  accept_invalid_certs: bool,
  user_agent: &str,
) -> Result<Vec<SubscriptionNode>, String> {
  let f_proxy = fetch_via_reqwest(url, accept_invalid_certs, false, user_agent);
  let f_direct = fetch_via_reqwest(url, accept_invalid_certs, true, user_agent);
  tokio::pin!(f_proxy);
  tokio::pin!(f_direct);
  tokio::select! {
    res_proxy = &mut f_proxy => match res_proxy {
      Ok(nodes) => Ok(nodes),
      Err(err) => match f_direct.await {
        Ok(nodes) => Ok(nodes),
        Err(_) => Err(err),
      },
    },
    res_direct = &mut f_direct => match res_direct {
      Ok(nodes) => Ok(nodes),
      Err(_) => match f_proxy.await {
        Ok(nodes) => Ok(nodes),
        Err(err) => Err(err),
      },
    },
  }
}

pub async fn fetch_subscription_nodes(source: &str) -> Result<Vec<SubscriptionNode>, String> {
  let trimmed = source.trim();
  if trimmed.is_empty() {
    return Err("请输入订阅链接或节点分享内容".to_string());
  }
  if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
    return tokio::time::timeout(Duration::from_secs(45), async {
      let mut first_err: Option<String> = None;
      for ua in SUBSCRIPTION_USER_AGENTS {
        match tokio::time::timeout(
          Duration::from_secs(5),
          race_subscription_fetch(trimmed, false, ua),
        )
        .await
        {
          Ok(Ok(nodes)) => return Ok(nodes),
          Ok(Err(err)) => {
            if first_err.is_none() {
              first_err = Some(err);
            }
          }
          Err(_) => {
            if first_err.is_none() {
              first_err = Some("拉取订阅超时".to_string());
            }
          }
        }
      }
      let fallback_uas = [
        "clash.meta/1.19.15",
        "Shadowrocket/2650 CFNetwork/3826.500.131 Darwin/24.5.0",
      ];
      for ua in fallback_uas {
        if let Ok(Ok(nodes)) = tokio::time::timeout(
          Duration::from_secs(5),
          race_subscription_fetch(trimmed, true, ua),
        )
        .await
        {
          return Ok(nodes);
        }
      }
      #[cfg(desktop)]
      {
        for ua in fallback_uas {
          if let Ok(Ok(nodes)) = tokio::time::timeout(
            Duration::from_secs(6),
            fetch_via_system_curl(trimmed, ua),
          )
          .await
          {
            return Ok(nodes);
          }
        }
      }
      Err(first_err.unwrap_or_else(|| "拉取订阅失败".to_string()))
    })
    .await
    .unwrap_or_else(|_| Err("拉取订阅超时，请检查网络连接或代理设置".to_string()));
  }
  parse_subscription_content(trimmed)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(not(any(desktop, test)), allow(dead_code))]
pub struct TunDetection {
  pub detected_tun_iface: Option<String>,
  pub physical_iface: Option<String>,
  pub physical_ipv4: Option<String>,
  pub capability_warning: Option<String>,
}

#[cfg(any(desktop, test))]
static LAST_ACTIVE_BYPASS: std::sync::OnceLock<std::sync::Mutex<Option<(String, Option<String>)>>> =
  std::sync::OnceLock::new();
#[cfg(any(desktop, test))]
static LAST_TUN_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
#[cfg(any(desktop, test))]
static LAST_DIRECT_DOH_SERVER: std::sync::OnceLock<std::sync::Mutex<Option<String>>> =
  std::sync::OnceLock::new();

#[cfg(any(desktop, test))]
pub(crate) fn get_last_bypass_iface() -> Option<String> {
  LAST_ACTIVE_BYPASS.get().and_then(|m| {
    m.lock()
      .ok()
      .and_then(|g| g.as_ref().map(|(name, _)| name.clone()))
  })
}

#[cfg(any(desktop, test))]
pub(crate) fn lookup_cached_physical_ipv4(iface: &str) -> Option<String> {
  LAST_ACTIVE_BYPASS.get().and_then(|m| {
    m.lock().ok().and_then(|g| {
      g.as_ref()
        .filter(|(name, _)| name.eq_ignore_ascii_case(iface))
        .and_then(|(_, ip)| ip.clone())
    })
  })
}

#[cfg(any(desktop, test))]
fn set_cached_active_bypass(bypass: Option<(String, Option<String>)>) {
  let lock = LAST_ACTIVE_BYPASS.get_or_init(|| std::sync::Mutex::new(None));
  if let Ok(mut g) = lock.lock() {
    *g = bypass;
  }
}

#[cfg(any(desktop, test))]
fn set_cached_tun_active(active: bool) {
  LAST_TUN_ACTIVE.store(active, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(any(desktop, test))]
pub(crate) fn is_cached_tun_active() -> bool {
  LAST_TUN_ACTIVE.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(any(desktop, test))]
fn set_cached_direct_doh_server(server: Option<String>) {
  let lock = LAST_DIRECT_DOH_SERVER.get_or_init(|| std::sync::Mutex::new(None));
  if let Ok(mut g) = lock.lock() {
    *g = server;
  }
}

#[cfg(any(desktop, test))]
pub(crate) fn get_cached_direct_doh_server() -> Option<String> {
  LAST_DIRECT_DOH_SERVER
    .get()
    .and_then(|m| m.lock().ok().and_then(|g| g.clone()))
}

#[cfg(any(desktop, test))]
fn is_tun_vpn_iface(name: &str) -> bool {
  let low = name.trim().to_ascii_lowercase();
  if low.is_empty() {
    return false;
  }
  const PREFIXES: &[&str] = &[
    "utun",
    "tun",
    "tap",
    "ipsec",
    "wg",
    "tailscale",
    "zt",
    "singbox",
  ];
  if PREFIXES.iter().any(|p| low.starts_with(p)) {
    return true;
  }
  const KEYWORDS: &[&str] = &[
    "wintun",
    "clash",
    "mihomo",
    "sing-box",
    "shadowrocket",
    "wireguard",
    "tailscale",
    "zerotier",
    "vpn",
    "nekoray",
    "v2ray",
    "tap-windows",
    "meta",
    "verge",
    "flclash",
  ];
  KEYWORDS.iter().any(|k| low.contains(k))
}

#[cfg(any(desktop, test))]
fn is_non_physical_iface(name: &str) -> bool {
  let low = name.trim().to_ascii_lowercase();
  if low.is_empty() || is_tun_vpn_iface(&low) {
    return true;
  }
  const PREFIXES: &[&str] = &[
    "lo", "ppp", "bridge", "feth", "gif", "stf", "docker", "br-", "virbr", "veth", "awdl", "llw",
    "anpi", "ap", "tap-",
  ];
  if PREFIXES.iter().any(|p| low.starts_with(p)) {
    return true;
  }
  const SUBSTRINGS: &[&str] = &[
    "virtual",
    "loopback",
    "vethernet",
    "hyper-v",
    "default switch",
    "wsl",
    "vmware",
    "vmnet",
    "virtualbox",
    "vbox",
    "npcap",
    "bluetooth",
    "teredo",
    "isatap",
    "6to4",
    "pseudo",
    "wintun",
    "zerotier",
    "tailscale",
    "wireguard",
    "clash",
    "mihomo",
    "singbox",
    "sing-box",
    "meta",
    "nekoray",
    "v2ray",
  ];
  SUBSTRINGS.iter().any(|s| low.contains(s))
}

#[cfg(any(desktop, test))]
fn is_virtual_tun_iface(name: &str) -> bool {
  is_tun_vpn_iface(name)
}

#[cfg(any(all(desktop, target_os = "macos"), test))]
pub fn parse_macos_scutil_nwi(output: &str, default_route_iface: Option<&str>) -> TunDetection {
  let mut detected_tun: Option<String> = None;
  let mut physical: Option<String> = None;
  let mut cur_iface: Option<String> = None;
  let mut cur_has_ip = false;
  let mut cur_reachable = false;
  let mut cur_vpn_server = false;
  let mut cur_fake_ip = false;

  let flush = |iface: &mut Option<String>,
               has_ip: &mut bool,
               reachable: &mut bool,
               vpn_server: &mut bool,
               fake_ip: &mut bool,
               detected_tun: &mut Option<String>,
               physical: &mut Option<String>| {
    if let Some(name) = iface.take() {
      let is_def = default_route_iface.is_some_and(|d| d == name);
      if is_tun_vpn_iface(&name) && (*vpn_server || *fake_ip || is_def) {
        if detected_tun.is_none() {
          *detected_tun = Some(name);
        }
      } else if !is_non_physical_iface(&name) && *has_ip && *reachable && physical.is_none() {
        *physical = Some(name);
      }
    }
    *has_ip = false;
    *reachable = false;
    *vpn_server = false;
    *fake_ip = false;
  };

  for line in output.lines() {
    let trimmed = line.trim();
    if trimmed.is_empty()
      || trimmed.starts_with("Network information")
      || trimmed.starts_with("IPv4 network interface")
      || trimmed.starts_with("IPv6 network interface")
      || trimmed.starts_with("REACH ")
      || trimmed.starts_with("Network interfaces:")
    {
      flush(
        &mut cur_iface,
        &mut cur_has_ip,
        &mut cur_reachable,
        &mut cur_vpn_server,
        &mut cur_fake_ip,
        &mut detected_tun,
        &mut physical,
      );
      continue;
    }
    if let Some((lhs, rhs)) = trimmed.split_once(':') {
      let key = lhs.trim();
      let val = rhs.trim();
      if key.eq_ignore_ascii_case("flags") {
        if val.contains("IPv4") || val.contains("IPv6") {
          cur_has_ip = true;
        }
      } else if key.eq_ignore_ascii_case("reach") {
        if val.contains("Reachable") {
          cur_reachable = true;
        }
      } else if key.eq_ignore_ascii_case("vpn server") {
        if !val.is_empty() {
          cur_vpn_server = true;
        }
      } else if key.eq_ignore_ascii_case("address") {
        if val.starts_with("198.18.") || val.starts_with("fd00:") {
          cur_fake_ip = true;
        }
      } else if !key.contains(' ') && !key.is_empty() && val.to_ascii_lowercase().starts_with("flags") {
        flush(
          &mut cur_iface,
          &mut cur_has_ip,
          &mut cur_reachable,
          &mut cur_vpn_server,
          &mut cur_fake_ip,
          &mut detected_tun,
          &mut physical,
        );
        cur_iface = Some(key.to_string());
        if val.contains("IPv4") || val.contains("IPv6") {
          cur_has_ip = true;
        }
      }
    }
  }
  flush(
    &mut cur_iface,
    &mut cur_has_ip,
    &mut cur_reachable,
    &mut cur_vpn_server,
    &mut cur_fake_ip,
    &mut detected_tun,
    &mut physical,
  );
  if detected_tun.is_none() {
    if let Some(def) = default_route_iface {
      if is_tun_vpn_iface(def) {
        detected_tun = Some(def.to_string());
      }
    }
  }
  if detected_tun.is_none() {
    return TunDetection::default();
  }
  TunDetection {
    detected_tun_iface: detected_tun,
    physical_iface: physical,
    physical_ipv4: None,
    capability_warning: None,
  }
}

#[cfg(any(all(desktop, target_os = "macos"), test))]
pub fn parse_macos_bypass_interface(netstat_output: &str) -> Option<String> {
  parse_macos_tun_detection_netstat(netstat_output).physical_iface
}

#[cfg(any(all(desktop, target_os = "macos"), test))]
pub fn parse_macos_tun_detection_netstat(netstat_output: &str) -> TunDetection {
  let mut default_routes: Vec<(&str, &str)> = Vec::new();
  let mut detected_tun: Option<String> = None;
  let mut netif_col: Option<usize> = None;
  for line in netstat_output.lines() {
    let columns: Vec<&str> = line.split_whitespace().collect();
    if columns.is_empty() {
      continue;
    }
    if columns[0].eq_ignore_ascii_case("destination") {
      netif_col = columns.iter().position(|c| c.eq_ignore_ascii_case("netif"));
      continue;
    }
    if columns.len() < 4 {
      continue;
    }
    let destination = columns[0];
    let gateway = columns[1];
    let flags = columns[2];
    if !flags.contains('U') || flags.contains(['R', 'B']) {
      continue;
    }
    let iface = netif_col
      .and_then(|idx| columns.get(idx).copied())
      .or_else(|| columns.get(3).copied())
      .unwrap_or("");
    if iface.is_empty() || iface.chars().all(|c| c.is_ascii_digit()) {
      continue;
    }
    if destination == "default" {
      default_routes.push((gateway, iface));
      if is_tun_vpn_iface(iface) && detected_tun.is_none() {
        detected_tun = Some(iface.to_string());
      }
    } else if is_tun_vpn_iface(iface) {
      let is_split = if destination.starts_with("198.18.")
        || destination.starts_with("198.18/")
        || destination.starts_with("198.19.")
        || destination.starts_with("0/1")
        || destination.starts_with("128/1")
        || destination.starts_with("0.0.0.0/1")
        || destination.starts_with("128.0.0.0/1")
        || destination.starts_with("::/1")
        || destination.starts_with("8000::/1")
      {
        true
      } else if let Some((network, prefix)) = destination.split_once('/') {
        let first_octet = network.split('.').next().unwrap_or("");
        matches!(
          (first_octet, prefix),
          ("0" | "128", "1")
            | ("0" | "64" | "128" | "192", "2")
            | ("1", "8")
            | ("2", "7")
            | ("4", "6")
            | ("8", "5")
            | ("16", "4")
            | ("32", "3")
            | ("198", "15")
        )
      } else {
        matches!(destination, "1" | "2" | "4" | "8" | "16" | "32" | "64" | "128")
      };
      if is_split && detected_tun.is_none() {
        detected_tun = Some(iface.to_string());
      }
    }
  }
  if detected_tun.is_none() {
    return TunDetection::default();
  }
  let mut physical = None;
  for (gw, iface) in default_routes {
    if is_non_physical_iface(iface) {
      continue;
    }
    if let Ok(ip) = gw.split('%').next().unwrap_or(gw).parse::<std::net::IpAddr>() {
      if !ip.is_unspecified() {
        physical = Some(iface.to_string());
        break;
      }
    }
  }
  TunDetection {
    detected_tun_iface: detected_tun,
    physical_iface: physical,
    physical_ipv4: None,
    capability_warning: None,
  }
}

#[cfg(any(all(desktop, target_os = "linux"), test))]
pub fn parse_linux_tun_detection(stdout: &str, has_cap_net_raw: bool) -> TunDetection {
  let mut detected_tun: Option<String> = None;
  let mut best_default: Option<(u64, String)> = None;
  let mut fallback_phys: Option<String> = None;

  for line in stdout.lines() {
    let toks: Vec<&str> = line.split_whitespace().collect();
    let Some(dev_idx) = toks.iter().position(|t| *t == "dev") else {
      continue;
    };
    let Some(iface) = toks.get(dev_idx + 1).copied() else {
      continue;
    };
    let dest = toks.first().copied().unwrap_or("");
    let is_tun_route = matches!(
      dest,
      "default" | "0.0.0.0/1" | "128.0.0.0/1" | "::/1" | "8000::/1"
    ) || dest.starts_with("198.18.");
    if is_tun_vpn_iface(iface) {
      if is_tun_route && detected_tun.is_none() {
        detected_tun = Some(iface.to_string());
      }
      continue;
    }
    if is_non_physical_iface(iface) {
      continue;
    }
    if dest == "default" {
      let metric = toks
        .iter()
        .position(|t| *t == "metric")
        .and_then(|mi| toks.get(mi + 1))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
      if best_default.as_ref().is_none_or(|(m, _)| metric < *m) {
        best_default = Some((metric, iface.to_string()));
      }
    } else if fallback_phys.is_none() {
      fallback_phys = Some(iface.to_string());
    }
  }

  let Some(tun_iface) = detected_tun else {
    return TunDetection::default();
  };
  if !has_cap_net_raw {
    return TunDetection {
      detected_tun_iface: Some(tun_iface),
      physical_iface: None,
      physical_ipv4: None,
      capability_warning: Some("当前非 root 且缺少 CAP_NET_RAW 权限，无法绑定物理网卡绕过 TUN".to_string()),
    };
  }
  TunDetection {
    detected_tun_iface: Some(tun_iface),
    physical_iface: best_default.map(|(_, iface)| iface).or(fallback_phys),
    physical_ipv4: None,
    capability_warning: None,
  }
}

#[cfg(any(all(desktop, target_os = "linux"), test))]
pub fn parse_linux_bypass_interface(stdout: &str) -> Option<String> {
  parse_linux_tun_detection(stdout, true).physical_iface
}

#[cfg(all(desktop, target_os = "linux"))]
fn process_has_cap_net_raw() -> bool {
  let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
    return false;
  };
  for line in status.lines() {
    if let Some(hex_str) = line.strip_prefix("CapEff:") {
      if let Ok(mask) = u64::from_str_radix(hex_str.trim(), 16) {
        return (mask & (1u64 << 13)) != 0;
      }
    }
  }
  false
}

#[cfg(any(all(desktop, target_os = "windows"), test))]
pub fn parse_windows_bypass_interface(json_output: &str) -> Option<String> {
  let trimmed = json_output.trim();
  if trimmed.is_empty() {
    return None;
  }
  let val: Value = serde_json::from_str(trimmed).ok()?;
  let items: Vec<&Value> = match &val {
    Value::Array(arr) => arr.iter().collect(),
    Value::Object(_) => vec![&val],
    _ => return None,
  };
  let is_virtual_item = |item: &Value| -> bool {
    let name = item.get("Name").and_then(|v| v.as_str()).unwrap_or("");
    let desc = item.get("Desc").and_then(|v| v.as_str()).unwrap_or("");
    let is_virt = item.get("Virtual").and_then(|v| v.as_bool()).unwrap_or(false);
    is_virt || is_virtual_tun_iface(name) || is_virtual_tun_iface(desc)
  };
  let first = *items.first()?;
  let has_prefix_info = items
    .iter()
    .any(|item| item.get("Prefix").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty()));
  let has_tun_takeover = if has_prefix_info {
    items.iter().any(|item| {
      let prefix = item.get("Prefix").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
      is_virtual_item(item) && matches!(prefix, "" | "0.0.0.0/0" | "0.0.0.0/1" | "128.0.0.0/1")
    })
  } else {
    is_virtual_item(first)
  };
  if !has_tun_takeover {
    return None;
  }
  for item in items {
    if is_virtual_item(item) {
      continue;
    }
    let prefix = item.get("Prefix").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    if !prefix.is_empty() && prefix != "0.0.0.0/0" {
      continue;
    }
    let name = item.get("Name").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    let gw = item.get("Gw").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    if name.is_empty() {
      continue;
    }
    if let Ok(ip) = gw.split('%').next().unwrap_or(gw).parse::<std::net::IpAddr>() {
      if !ip.is_unspecified() {
        return Some(name.to_string());
      }
    }
  }
  None
}

#[cfg(any(desktop, mobile, test))]
pub(crate) fn has_ipv4_route() -> bool {
  std::net::UdpSocket::bind("0.0.0.0:0")
    .and_then(|sock| {
      sock
        .connect("223.5.5.5:53")
        .or_else(|_| sock.connect("1.1.1.1:53"))
    })
    .is_ok()
}

#[cfg(any(desktop, mobile, test))]
fn resolve_domain_strategy(enable_ipv6: bool, ipv4_route: bool) -> &'static str {
  if !ipv4_route {
    "ipv6_only"
  } else if enable_ipv6 {
    "prefer_ipv4"
  } else {
    "ipv4_only"
  }
}

#[cfg(any(desktop, mobile, test))]
fn bypass_dns_tag_for_server(server: Option<&str>, ipv4_route: bool) -> &'static str {
  if ipv4_route {
    match server.unwrap_or("223.5.5.5").trim() {
      "119.29.29.29" => "bypass_dns_dnspod",
      "8.8.8.8" => "bypass_dns_google",
      _ => "bypass_dns_ali",
    }
  } else {
    match server.unwrap_or("2400:3200::1").trim() {
      "2001:4860:4860::8888" => "bypass_dns_v6_google",
      _ => "bypass_dns_v6_ali",
    }
  }
}

#[cfg(any(desktop, mobile, test))]
fn build_dns_config_for_tun(
  has_bypass: bool,
  _bypass_dns_server: Option<&str>,
  enable_ipv6: bool,
  ipv4_route: bool,
  allow_local: bool,
  tun_active: bool,
  direct_doh_server: Option<&str>,
) -> Value {
  let strategy = resolve_domain_strategy(enable_ipv6, ipv4_route);
  let (direct_tag, mut servers) = if ipv4_route {
    if !has_bypass && tun_active && !allow_local {
      if let Some(doh_ip) = direct_doh_server.map(str::trim).filter(|s| !s.is_empty()) {
        (
          "direct_dns",
          vec![json!({
            "type": "https",
            "tag": "direct_dns",
            "server": doh_ip,
            "server_port": 443,
            "path": "/dns-query",
            "detour": "direct"
          })],
        )
      } else {
        (
          "direct_dns",
          vec![json!({
            "type": "local",
            "tag": "direct_dns",
            "detour": "direct"
          })],
        )
      }
    } else if allow_local {
      (
        "direct_dns",
        vec![json!({
          "type": "local",
          "tag": "direct_dns",
          "detour": "direct"
        })],
      )
    } else {
      (
        "direct_dns",
        vec![json!({
          "type": "udp",
          "tag": "direct_dns",
          "server": "223.5.5.5",
          "detour": "direct"
        })],
      )
    }
  } else if !has_bypass && tun_active && !allow_local {
    if let Some(doh_ip) = direct_doh_server.map(str::trim).filter(|s| !s.is_empty()) {
      (
        "direct_dns_v6",
        vec![json!({
          "type": "https",
          "tag": "direct_dns_v6",
          "server": doh_ip,
          "server_port": 443,
          "path": "/dns-query",
          "detour": "direct"
        })],
      )
    } else {
      (
        "direct_dns_v6",
        vec![json!({
          "type": "local",
          "tag": "direct_dns_v6",
          "detour": "direct"
        })],
      )
    }
  } else if allow_local {
    (
      "direct_dns_v6",
      vec![json!({
        "type": "local",
        "tag": "direct_dns_v6",
        "detour": "direct"
      })],
    )
  } else {
    (
      "direct_dns_v6",
      vec![json!({
        "type": "udp",
        "tag": "direct_dns_v6",
        "server": "2400:3200::1",
        "detour": "direct"
      })],
    )
  };
  if has_bypass {
    if ipv4_route {
      servers.push(json!({
        "type": "udp",
        "tag": "bypass_dns_ali",
        "server": "223.5.5.5",
        "detour": "direct_bypass"
      }));
      servers.push(json!({
        "type": "udp",
        "tag": "bypass_dns_dnspod",
        "server": "119.29.29.29",
        "detour": "direct_bypass"
      }));
      servers.push(json!({
        "type": "udp",
        "tag": "bypass_dns_google",
        "server": "8.8.8.8",
        "detour": "direct_bypass"
      }));
    } else {
      servers.push(json!({
        "type": "udp",
        "tag": "bypass_dns_v6_ali",
        "server": "2400:3200::1",
        "detour": "direct_bypass"
      }));
      servers.push(json!({
        "type": "udp",
        "tag": "bypass_dns_v6_google",
        "server": "2001:4860:4860::8888",
        "detour": "direct_bypass"
      }));
    }
  }
  json!({
    "servers": servers,
    "final": direct_tag,
    "strategy": strategy
  })
}

#[cfg(any(desktop, mobile, test))]
fn build_dns_config_with_mode(
  has_bypass: bool,
  bypass_dns_server: Option<&str>,
  enable_ipv6: bool,
  ipv4_route: bool,
  allow_local: bool,
) -> Value {
  #[cfg(any(desktop, test))]
  let tun_active = is_cached_tun_active();
  #[cfg(not(any(desktop, test)))]
  let tun_active = false;
  #[cfg(any(desktop, test))]
  let direct_doh_server = get_cached_direct_doh_server();
  #[cfg(not(any(desktop, test)))]
  let direct_doh_server: Option<String> = None;
  let effective_allow_local = if cfg!(target_os = "windows") && tun_active && !has_bypass {
    false
  } else {
    allow_local
  };
  build_dns_config_for_tun(
    has_bypass,
    bypass_dns_server,
    enable_ipv6,
    ipv4_route,
    effective_allow_local,
    tun_active,
    direct_doh_server.as_deref(),
  )
}

#[cfg(any(desktop, mobile, test))]
#[allow(dead_code)]
fn build_dns_block_with_mode(
  detour: &str,
  enable_ipv6: bool,
  ipv4_route: bool,
  allow_local: bool,
) -> Value {
  build_dns_config_with_mode(
    detour == "direct_bypass",
    None,
    enable_ipv6,
    ipv4_route,
    allow_local,
  )
}

#[cfg(any(desktop, mobile, test))]
#[allow(dead_code)]
fn build_dns_block(detour: &str, enable_ipv6: bool, ipv4_route: bool) -> Value {
  build_dns_block_with_mode(detour, enable_ipv6, ipv4_route, !cfg!(target_os = "android"))
}

#[cfg(any(desktop, mobile, test))]
#[allow(dead_code)]
fn build_bypass_dns_block(enable_ipv6: bool, ipv4_route: bool) -> Value {
  build_dns_block("direct_bypass", enable_ipv6, ipv4_route)
}

#[cfg(any(desktop, mobile, test))]
#[allow(dead_code)]
fn build_direct_dns_block(enable_ipv6: bool, ipv4_route: bool) -> Value {
  build_dns_block("direct", enable_ipv6, ipv4_route)
}

#[cfg(any(desktop, mobile, test))]
fn parse_dns_question(packet: &[u8]) -> Option<(String, u16)> {
  if packet.len() < 12 {
    return None;
  }
  let mut idx = 12usize;
  let mut labels = Vec::new();
  loop {
    let len = *packet.get(idx)? as usize;
    if len == 0 {
      idx += 1;
      break;
    }
    if len & 0xC0 != 0 {
      return None;
    }
    idx += 1;
    let end = idx.checked_add(len)?;
    let part = std::str::from_utf8(packet.get(idx..end)?).ok()?;
    labels.push(part.to_ascii_lowercase());
    idx = end;
  }
  let qtype_hi = *packet.get(idx)?;
  let qtype_lo = *packet.get(idx + 1)?;
  Some((labels.join("."), u16::from_be_bytes([qtype_hi, qtype_lo])))
}

#[cfg(any(desktop, mobile, test))]
fn parse_dns_rcode_and_ancount(packet: &[u8]) -> (u8, u16) {
  if packet.len() < 12 {
    return (2, 0);
  }
  let rcode = packet[3] & 0x0f;
  let ancount = u16::from_be_bytes([packet[6], packet[7]]);
  (rcode, ancount)
}

#[cfg(any(desktop, mobile, test))]
fn rewrite_dns_txid(packet: &[u8], txid: [u8; 2]) -> Vec<u8> {
  let mut out = packet.to_vec();
  if out.len() >= 2 {
    out[0] = txid[0];
    out[1] = txid[1];
  }
  out
}

#[cfg(any(desktop, mobile, test))]
async fn query_doh_upstream(
  client: &reqwest::Client,
  url: &str,
  query: &[u8],
) -> Option<Vec<u8>> {
  let post_res = client
    .post(url)
    .header("Content-Type", "application/dns-message")
    .header("Accept", "application/dns-message")
    .body(query.to_vec())
    .send()
    .await;
  if let Ok(resp) = post_res {
    if resp.status().is_success() {
      if let Ok(bytes) = resp.bytes().await {
        if bytes.len() >= 12 {
          let (rcode, ancount) = parse_dns_rcode_and_ancount(&bytes);
          if rcode == 0 && ancount > 0 {
            return Some(bytes.to_vec());
          }
        }
      }
    }
  }
  let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(query);
  let sep = if url.contains('?') { '&' } else { '?' };
  let get_url = format!("{url}{sep}dns={b64}");
  let resp = client
    .get(&get_url)
    .header("Accept", "application/dns-message")
    .send()
    .await
    .ok()?;
  if !resp.status().is_success() {
    return None;
  }
  let bytes = resp.bytes().await.ok()?;
  (bytes.len() >= 12).then(|| bytes.to_vec())
}

#[cfg(any(desktop, mobile, test))]
async fn query_udp_upstream(upstream: &str, query: &[u8]) -> Option<Vec<u8>> {
  let stripped = upstream
    .trim()
    .strip_prefix("udp://")
    .unwrap_or_else(|| upstream.trim());
  let addr = if stripped.contains(':') && !stripped.starts_with('[') {
    stripped.to_string()
  } else if stripped.starts_with('[') && stripped.contains("]:") {
    stripped.to_string()
  } else {
    format!("{stripped}:53")
  };
  let bind_addr = if addr.starts_with('[') {
    "[::]:0".to_string()
  } else {
    #[cfg(desktop)]
    {
      if let Some(iface) = get_last_bypass_iface() {
        lookup_cached_physical_ipv4(&iface)
          .filter(|_| cfg!(target_os = "windows"))
          .map(|ip| format!("{ip}:0"))
          .unwrap_or_else(|| "0.0.0.0:0".to_string())
      } else {
        "0.0.0.0:0".to_string()
      }
    }
    #[cfg(not(desktop))]
    {
      "0.0.0.0:0".to_string()
    }
  };
  let std_sock = std::net::UdpSocket::bind(&bind_addr).ok()?;
  #[cfg(desktop)]
  {
    if let Some(iface) = get_last_bypass_iface() {
      let _ = desktop_runtime::bind_udp_socket_to_iface(&std_sock, &iface, !addr.starts_with('['));
    }
  }
  std_sock.set_nonblocking(true).ok()?;
  let sock = tokio::net::UdpSocket::from_std(std_sock).ok()?;
  sock.connect(&addr).await.ok()?;
  tokio::time::timeout(Duration::from_secs(3), sock.send(query))
    .await
    .ok()?
    .ok()?;
  let mut buf = vec![0u8; 4096];
  let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
    .await
    .ok()?
    .ok()?;
  buf.truncate(n);
  (buf.len() >= 12).then_some(buf)
}

#[cfg(any(desktop, mobile, test))]
async fn race_sub_dns_upstreams(
  client: &reqwest::Client,
  servers: &[String],
  query: &[u8],
) -> Option<Vec<u8>> {
  let targets: Vec<String> = servers.iter().take(3).cloned().collect();
  if targets.is_empty() {
    return None;
  }
  let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(targets.len());
  for upstream in targets {
    let tx_c = tx.clone();
    let client_c = client.clone();
    let query_c = query.to_vec();
    tokio::spawn(async move {
      let res = if upstream.starts_with("https://") || upstream.starts_with("http://") {
        query_doh_upstream(&client_c, &upstream, &query_c).await
      } else {
        query_udp_upstream(&upstream, &query_c).await
      };
      if let Some(bytes) = res {
        let _ = tx_c.send(bytes).await;
      }
    });
  }
  drop(tx);
  let mut fallback: Option<Vec<u8>> = None;
  while let Some(bytes) = rx.recv().await {
    let (rcode, ancount) = parse_dns_rcode_and_ancount(&bytes);
    if rcode == 0 && ancount > 0 {
      return Some(bytes);
    }
    if rcode == 0 && fallback.is_none() {
      fallback = Some(bytes);
    }
  }
  fallback
}

#[cfg(any(desktop, mobile, test))]
async fn run_sub_dns_forwarder(sock: std::sync::Arc<tokio::net::UdpSocket>, servers: Vec<String>) {
  let Ok(client) = reqwest::Client::builder()
    .danger_accept_invalid_certs(true)
    .no_proxy()
    .connect_timeout(Duration::from_secs(3))
    .timeout(Duration::from_secs(4))
    .build()
  else {
    return;
  };
  let cache: std::sync::Arc<
    std::sync::Mutex<std::collections::HashMap<(String, u16), (Vec<u8>, std::time::Instant)>>,
  > = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
  let mut buf = vec![0u8; 4096];
  loop {
    let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
      continue;
    };
    if n < 12 {
      continue;
    }
    let query = buf[..n].to_vec();
    let txid = [query[0], query[1]];
    let sock_c = std::sync::Arc::clone(&sock);
    let client_c = client.clone();
    let servers_c = servers.clone();
    let cache_c = std::sync::Arc::clone(&cache);
    tokio::spawn(async move {
      let qkey = parse_dns_question(&query);
      if let Some(ref k) = qkey {
        let hit = cache_c.lock().ok().and_then(|mut map| {
          if let Some((resp, exp)) = map.get(k) {
            if *exp > std::time::Instant::now() {
              return Some(resp.clone());
            }
            map.remove(k);
          }
          None
        });
        if let Some(cached) = hit {
          let _ = sock_c.send_to(&rewrite_dns_txid(&cached, txid), peer).await;
          return;
        }
      }
      if let Some(resp) = race_sub_dns_upstreams(&client_c, &servers_c, &query).await {
        if let Some(k) = qkey {
          let (rcode, ancount) = parse_dns_rcode_and_ancount(&resp);
          let ttl = if rcode == 0 && ancount > 0 { 45 } else { 10 };
          if let Ok(mut map) = cache_c.lock() {
            if map.len() >= 512 {
              let now = std::time::Instant::now();
              map.retain(|_, (_, exp)| *exp > now);
              if map.len() >= 512 {
                map.clear();
              }
            }
            map.insert(k, (resp.clone(), std::time::Instant::now() + Duration::from_secs(ttl)));
          }
        }
        let _ = sock_c.send_to(&rewrite_dns_txid(&resp, txid), peer).await;
      }
    });
  }
}

#[cfg(any(desktop, mobile, test))]
fn get_or_start_sub_dns_forwarder(servers: &[String]) -> Option<u16> {
  static SUB_DNS_FORWARDERS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<Vec<String>, u16>>,
  > = std::sync::OnceLock::new();
  if servers.is_empty() {
    return None;
  }
  let key: Vec<String> = servers.to_vec();
  let map = SUB_DNS_FORWARDERS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
  {
    let guard = map.lock().ok()?;
    if let Some(&port) = guard.get(&key) {
      return Some(port);
    }
  }
  let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").ok()?;
  std_sock.set_nonblocking(true).ok()?;
  let port = std_sock.local_addr().ok()?.port();
  let servers_owned = key.clone();
  if let Ok(handle) = tokio::runtime::Handle::try_current() {
    let tokio_sock = tokio::net::UdpSocket::from_std(std_sock).ok()?;
    handle.spawn(run_sub_dns_forwarder(std::sync::Arc::new(tokio_sock), servers_owned));
  } else {
    std::thread::Builder::new()
      .name("sub-dns-fwd".to_string())
      .spawn(move || {
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
          .enable_all()
          .build()
        {
          rt.block_on(async move {
            if let Ok(tokio_sock) = tokio::net::UdpSocket::from_std(std_sock) {
              run_sub_dns_forwarder(std::sync::Arc::new(tokio_sock), servers_owned).await;
            }
          });
        }
      })
      .ok()?;
  }
  if let Ok(mut guard) = map.lock() {
    guard.insert(key, port);
  }
  Some(port)
}

#[derive(Debug, Clone)]
#[cfg_attr(not(desktop), allow(dead_code))]
pub struct RelayOutboundSpec {
  pub outbound: Value,
  pub bypass_tun: bool,
  pub label: String,
  pub dns_servers: Vec<String>,
}

#[cfg(any(desktop, mobile, test))]
pub(crate) fn proxy_matches_relay_endpoint(resolved: &str, relay_spec: &RelayOutboundSpec) -> bool {
  let Ok(parsed) = Url::parse(resolved) else {
    return false;
  };
  let Some(host) = parsed.host_str() else {
    return false;
  };
  let Some(port) = parsed.port_or_known_default() else {
    return false;
  };
  let Some(relay_host) = relay_spec.outbound.get("server").and_then(val_as_str) else {
    return false;
  };
  let Some(relay_port) = relay_spec.outbound.get("server_port").and_then(val_as_u16) else {
    return false;
  };
  host.trim_matches(['[', ']'])
    .eq_ignore_ascii_case(relay_host.trim_matches(['[', ']']))
    && port == relay_port
}

#[derive(Debug, Clone)]
#[cfg_attr(not(desktop), allow(dead_code))]
pub struct ChainedAccountSpec {
  pub account_uuid: String,
  pub landing_url: String,
  pub relay_override: Option<RelayOutboundSpec>,
}

pub fn parse_manual_relay_outbound(raw: &str, tag: &str) -> Result<(Value, String), String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err("前置线路代理地址不能为空".to_string());
  }
  if let Some(node) = parse_uri_line(trimmed) {
    let mut ob = match node.outbound {
      Value::Object(map) => map,
      _ => return Err("前置线路节点配置无效".to_string()),
    };
    sanitize_singbox_outbound(&mut ob);
    ob.insert("tag".to_string(), json!(tag));
    return Ok((Value::Object(ob), node.name));
  }
  let ob = build_manual_proxy_outbound(trimmed, tag, None, None)?;
  Ok((ob, trimmed.to_string()))
}

pub fn normalize_manual_relay_input(raw: &str) -> Result<String, String> {
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Err("前置线路代理地址不能为空".to_string());
  }
  if parse_uri_line(trimmed).is_some() {
    return Ok(trimmed.to_string());
  }
  let parsed = crate::platform::parse_account_proxy(trimmed)?
    .ok_or_else(|| "前置线路代理地址无效".to_string())?;
  Ok(crate::platform::format_account_proxy(&parsed))
}

pub fn build_manual_proxy_outbound(
  raw_url: &str,
  tag: &str,
  detour: Option<&str>,
  bind_interface: Option<&str>,
) -> Result<Value, String> {
  let parsed = crate::platform::parse_account_proxy(raw_url)?
    .ok_or_else(|| "代理地址不能为空".to_string())?;
  let server = parsed
    .host_str()
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or_else(|| "代理地址缺少主机名".to_string())?
    .trim_matches(['[', ']'])
    .to_string();
  let port = parsed
    .port_or_known_default()
    .ok_or_else(|| "代理地址缺少端口".to_string())?;

  let mut out = serde_json::Map::new();
  out.insert("tag".to_string(), json!(tag));
  out.insert("server".to_string(), json!(server));
  out.insert("server_port".to_string(), json!(port));

  match parsed.scheme().to_ascii_lowercase().as_str() {
    "http" => {
      out.insert("type".to_string(), json!("http"));
    }
    "https" => {
      out.insert("type".to_string(), json!("http"));
      out.insert("tls".to_string(), json!({ "enabled": true }));
    }
    "socks" | "socks5" | "socks5h" => {
      out.insert("type".to_string(), json!("socks"));
      out.insert("version".to_string(), json!("5"));
    }
    other => return Err(format!("不支持的链式代理协议: {other}")),
  }

  let user = percent_decode(parsed.username());
  if !user.is_empty() {
    out.insert("username".to_string(), json!(user));
  }
  if let Some(pass_raw) = parsed.password() {
    let pass = percent_decode(pass_raw);
    if !pass.is_empty() {
      out.insert("password".to_string(), json!(pass));
    }
  }

  if let Some(d) = detour.map(str::trim).filter(|s| !s.is_empty()) {
    out.insert("detour".to_string(), json!(d));
  } else if let Some(iface) = bind_interface.map(str::trim).filter(|s| !s.is_empty()) {
    apply_bypass_target_to_outbound(&mut out, SingboxBypassTarget::Interface(iface));
  }

  Ok(Value::Object(out))
}

pub fn resolve_relay_outbound(
  relay: &crate::storage::RelayProxyConfig,
  pools: &[ProxyPool],
) -> Option<RelayOutboundSpec> {
  if !relay.enabled {
    return None;
  }
  if let Some(pid) = relay.pool_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
    let pool = pools.iter().find(|p| p.id == pid)?;
    let bypass = relay.bypass_tun && pool.bypass_tun;
    let pref = relay.node_id.as_deref().map(str::trim).filter(|s| !s.is_empty());

    if let Some(pref_id) = pref {
      if let Some(node) = pool.subscription_nodes.iter().find(|n| n.enabled && n.id == pref_id) {
        return Some(RelayOutboundSpec {
          outbound: node.outbound.clone(),
          bypass_tun: bypass,
          label: format!("{} / {}", pool.name, node.name),
          dns_servers: node.dns_servers.clone(),
        });
      }
      if let Some(manual_raw) = pref_id.strip_prefix("manual:") {
        if let Ok((ob, _)) = parse_manual_relay_outbound(manual_raw, "out_relay") {
          return Some(RelayOutboundSpec {
            outbound: ob,
            bypass_tun: bypass,
            label: format!("{} / {}", pool.name, manual_raw),
            dns_servers: Vec::new(),
          });
        }
      }
    }

    if let Some(node) = pool.subscription_nodes.iter().find(|n| n.enabled) {
      return Some(RelayOutboundSpec {
        outbound: node.outbound.clone(),
        bypass_tun: bypass,
        label: format!("{} / {}", pool.name, node.name),
        dns_servers: node.dns_servers.clone(),
      });
    }
    if let Some(first_proxy) = pool.proxies.first() {
      if let Ok((ob, label)) = parse_manual_relay_outbound(first_proxy, "out_relay") {
        return Some(RelayOutboundSpec {
          outbound: ob,
          bypass_tun: bypass,
          label: format!("{} / {}", pool.name, label),
          dns_servers: Vec::new(),
        });
      }
    }
    return None;
  }

  let manual = relay
    .manual_url
    .as_deref()
    .map(str::trim)
    .filter(|s| !s.is_empty())?;
  let (ob, label) = parse_manual_relay_outbound(manual, "out_relay").ok()?;
  Some(RelayOutboundSpec {
    outbound: ob,
    bypass_tun: relay.bypass_tun,
    label,
    dns_servers: Vec::new(),
  })
}

#[cfg(any(desktop, test))]
#[allow(dead_code)]
pub fn build_singbox_config(
  entries: &[(u16, &SubscriptionNode, bool)],
  bypass_iface: Option<&str>,
) -> Value {
  build_singbox_config_full(entries, None, None, &[], bypass_iface, false)
}

#[cfg(any(desktop, mobile, test))]
fn apply_outbound_domain_resolver(
  ob: &mut serde_json::Map<String, Value>,
  dns_tag: &str,
  strategy: &str,
) {
  ob.remove("domain_strategy");
  ob.entry("domain_resolver".to_string())
    .or_insert_with(|| json!({ "server": dns_tag, "strategy": strategy }));
}

#[cfg(any(desktop, mobile, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingboxBypassTarget<'a> {
  Interface(&'a str),
  #[cfg_attr(not(target_os = "android"), allow(dead_code))]
  ProtectPath(&'a str),
}

#[cfg(any(desktop, mobile, test))]
pub(crate) fn apply_singbox_bypass_fields(
  ob: &mut serde_json::Map<String, Value>,
  iface: &str,
  ipv4: Option<&str>,
) {
  ob.insert("bind_interface".to_string(), json!(iface));
  if cfg!(target_os = "windows") || cfg!(test) {
    if let Some(ip) = ipv4.map(str::trim).filter(|s| !s.is_empty()) {
      ob.insert("inet4_bind_address".to_string(), json!(ip));
    }
  }
}

#[cfg(any(desktop, mobile, test))]
fn apply_bypass_target_to_outbound(
  ob: &mut serde_json::Map<String, Value>,
  target: SingboxBypassTarget<'_>,
) {
  match target {
    SingboxBypassTarget::Interface(iface) => {
      #[cfg(any(desktop, test))]
      let ipv4 = if cfg!(target_os = "windows") {
        lookup_cached_physical_ipv4(iface)
      } else {
        None
      };
      #[cfg(not(any(desktop, test)))]
      let ipv4: Option<String> = None;
      apply_singbox_bypass_fields(ob, iface, ipv4.as_deref());
    }
    SingboxBypassTarget::ProtectPath(path) => {
      ob.insert("protect_path".to_string(), json!(path));
    }
  }
}

#[cfg(any(desktop, mobile, test))]
pub fn build_singbox_config_full(
  entries: &[(u16, &SubscriptionNode, bool)],
  relay: Option<&RelayOutboundSpec>,
  relay_port: Option<u16>,
  chained: &[(u16, &ChainedAccountSpec)],
  bypass_iface: Option<&str>,
  enable_ipv6: bool,
) -> Value {
  build_singbox_config_with_bypass(
    entries,
    relay,
    relay_port,
    chained,
    bypass_iface.map(SingboxBypassTarget::Interface),
    enable_ipv6,
  )
}

#[cfg(any(desktop, mobile, test))]
pub fn build_singbox_config_with_bypass(
  entries: &[(u16, &SubscriptionNode, bool)],
  relay: Option<&RelayOutboundSpec>,
  relay_port: Option<u16>,
  chained: &[(u16, &ChainedAccountSpec)],
  bypass_target: Option<SingboxBypassTarget<'_>>,
  enable_ipv6: bool,
) -> Value {
  build_singbox_config_ext(
    entries,
    relay,
    relay_port,
    chained,
    bypass_target,
    enable_ipv6,
    None,
    None,
  )
}

#[cfg(any(desktop, mobile, test))]
#[allow(clippy::too_many_arguments)]
pub fn build_singbox_config_ext(
  entries: &[(u16, &SubscriptionNode, bool)],
  relay: Option<&RelayOutboundSpec>,
  relay_port: Option<u16>,
  chained: &[(u16, &ChainedAccountSpec)],
  bypass_target: Option<SingboxBypassTarget<'_>>,
  enable_ipv6: bool,
  clash_api_port: Option<u16>,
  bypass_dns_server: Option<&str>,
) -> Value {
  let ipv4_route = has_ipv4_route();
  let domain_strategy = resolve_domain_strategy(enable_ipv6, ipv4_route);
  let direct_dns_tag = if ipv4_route { "direct_dns" } else { "direct_dns_v6" };
  let bypass_dns_tag = bypass_dns_tag_for_server(bypass_dns_server, ipv4_route);
  let mut inbounds = Vec::with_capacity(entries.len() + chained.len() + 1);
  let mut outbounds = Vec::with_capacity(entries.len() + chained.len() + 3);
  let mut rules = Vec::with_capacity(entries.len() + chained.len() + 1);
  let mut any_bypass = false;
  let mut custom_dns_map: std::collections::HashMap<Vec<String>, String> =
    std::collections::HashMap::new();
  let mut custom_dns_servers: Vec<Value> = Vec::new();
  let mut register_custom_dns = |server: &str, dns_servers: &[String]| -> Option<String> {
    if dns_servers.is_empty() || server.parse::<std::net::IpAddr>().is_ok() {
      return None;
    }
    if let Some(tag) = custom_dns_map.get(dns_servers) {
      return Some(tag.clone());
    }
    let fwd_port = get_or_start_sub_dns_forwarder(dns_servers)?;
    let tag = format!("sub_dns_{}", custom_dns_servers.len());
    custom_dns_servers.push(json!({
      "type": "udp",
      "tag": tag,
      "server": "127.0.0.1",
      "server_port": fwd_port,
    }));
    custom_dns_map.insert(dns_servers.to_vec(), tag.clone());
    Some(tag)
  };

  for (idx, (port, node, bypass_tun)) in entries.iter().enumerate() {
    let in_tag = format!("in_{idx}");
    let out_tag = format!("out_{idx}");
    inbounds.push(json!({
      "type": "mixed",
      "tag": in_tag,
      "listen": "127.0.0.1",
      "listen_port": port,
    }));
    let mut ob = match node.outbound.clone() {
      Value::Object(map) => map,
      _ => serde_json::Map::new(),
    };
    sanitize_singbox_outbound(&mut ob);
    ob.insert("tag".to_string(), json!(out_tag));
    let use_bypass = *bypass_tun && bypass_target.is_some();
    let custom_tag = register_custom_dns(&node.server, &node.dns_servers);
    let resolver_tag = custom_tag
      .as_deref()
      .unwrap_or(if use_bypass { bypass_dns_tag } else { direct_dns_tag });
    apply_outbound_domain_resolver(&mut ob, resolver_tag, domain_strategy);
    if use_bypass {
      if let Some(target) = bypass_target {
        apply_bypass_target_to_outbound(&mut ob, target);
        any_bypass = true;
      }
    }
    outbounds.push(Value::Object(ob));
    rules.push(json!({
      "inbound": [in_tag],
      "outbound": out_tag,
    }));
  }

  if let Some(relay_spec) = relay {
    let mut ob = match relay_spec.outbound.clone() {
      Value::Object(map) => map,
      _ => serde_json::Map::new(),
    };
    sanitize_singbox_outbound(&mut ob);
    ob.insert("tag".to_string(), json!("out_relay"));
    let relay_server = ob.get("server").and_then(val_as_str).unwrap_or_default();
    let use_bypass = relay_spec.bypass_tun && bypass_target.is_some();
    let custom_tag = register_custom_dns(&relay_server, &relay_spec.dns_servers);
    let resolver_tag = custom_tag
      .as_deref()
      .unwrap_or(if use_bypass { bypass_dns_tag } else { direct_dns_tag });
    apply_outbound_domain_resolver(&mut ob, resolver_tag, domain_strategy);
    if use_bypass {
      if let Some(target) = bypass_target {
        apply_bypass_target_to_outbound(&mut ob, target);
        any_bypass = true;
      }
    }
    outbounds.push(Value::Object(ob));

    if let Some(rp) = relay_port {
      inbounds.push(json!({
        "type": "mixed",
        "tag": "in_relay",
        "listen": "127.0.0.1",
        "listen_port": rp,
      }));
      rules.push(json!({
        "inbound": ["in_relay"],
        "outbound": "out_relay",
      }));
    }
  }

  for (idx, (port, spec)) in chained.iter().enumerate() {
    let (detour_tag, detour_uses_bypass) = if let Some(ref override_spec) = spec.relay_override {
      let relay_tag = format!("out_relay_chain_{idx}");
      let mut r_ob = match override_spec.outbound.clone() {
        Value::Object(map) => map,
        _ => serde_json::Map::new(),
      };
      sanitize_singbox_outbound(&mut r_ob);
      r_ob.insert("tag".to_string(), json!(relay_tag));
      let r_server = r_ob.get("server").and_then(val_as_str).unwrap_or_default();
      let use_bypass = override_spec.bypass_tun && bypass_target.is_some();
      let custom_tag = register_custom_dns(&r_server, &override_spec.dns_servers);
      let resolver_tag = custom_tag
        .as_deref()
        .unwrap_or(if use_bypass { bypass_dns_tag } else { direct_dns_tag });
      apply_outbound_domain_resolver(&mut r_ob, resolver_tag, domain_strategy);
      if use_bypass {
        if let Some(target) = bypass_target {
          apply_bypass_target_to_outbound(&mut r_ob, target);
          any_bypass = true;
        }
      }
      outbounds.push(Value::Object(r_ob));
      (relay_tag, use_bypass)
    } else if let Some(r) = relay {
      ("out_relay".to_string(), r.bypass_tun && bypass_target.is_some())
    } else {
      continue;
    };
    let in_tag = format!("in_chain_{idx}");
    let out_tag = format!("out_chain_{idx}");
    if let Ok(mut ob_val) =
      build_manual_proxy_outbound(&spec.landing_url, &out_tag, Some(&detour_tag), None)
    {
      if let Some(map) = ob_val.as_object_mut() {
        let resolver_tag = if detour_uses_bypass { bypass_dns_tag } else { direct_dns_tag };
        apply_outbound_domain_resolver(map, resolver_tag, domain_strategy);
      }
      inbounds.push(json!({
        "type": "mixed",
        "tag": in_tag,
        "listen": "127.0.0.1",
        "listen_port": port,
      }));
      outbounds.push(ob_val);
      rules.push(json!({
        "inbound": [in_tag],
        "outbound": out_tag,
      }));
    }
  }

  let direct_resolver = json!({ "server": direct_dns_tag, "strategy": domain_strategy });
  outbounds.push(json!({
    "type": "direct",
    "tag": "direct",
    "domain_resolver": direct_resolver,
  }));
  if any_bypass {
    if let Some(target) = bypass_target {
      let mut bypass_direct = serde_json::Map::new();
      bypass_direct.insert("type".to_string(), json!("direct"));
      bypass_direct.insert("tag".to_string(), json!("direct_bypass"));
      apply_bypass_target_to_outbound(&mut bypass_direct, target);
      bypass_direct.insert(
        "domain_resolver".to_string(),
        json!({ "server": bypass_dns_tag, "strategy": domain_strategy }),
      );
      outbounds.push(Value::Object(bypass_direct));
    }
  }

  let mut root = json!({
    "log": { "level": "error" },
    "inbounds": inbounds,
    "outbounds": outbounds,
    "route": {
      "default_domain_resolver": direct_resolver,
      "rules": rules,
      "final": "direct",
    }
  });
  if let Some(obj) = root.as_object_mut() {
    let mut dns_obj = build_dns_config_with_mode(
      any_bypass && bypass_target.is_some(),
      bypass_dns_server,
      enable_ipv6,
      ipv4_route,
      !cfg!(target_os = "android"),
    );
    if !custom_dns_servers.is_empty() {
      if let Some(arr) = dns_obj.get_mut("servers").and_then(|v| v.as_array_mut()) {
        arr.extend(custom_dns_servers);
      }
    }
    obj.insert("dns".to_string(), dns_obj);
    if let Some(api_port) = clash_api_port {
      obj.insert(
        "experimental".to_string(),
        json!({
          "clash_api": {
            "external_controller": format!("127.0.0.1:{api_port}"),
          }
        }),
      );
    }
  }
  root
}

#[cfg(any(desktop, test))]
pub fn build_singbox_test_config(
  nodes: &[&SubscriptionNode],
  clash_api_port: u16,
  bypass_iface: Option<&str>,
  enable_ipv6: bool,
) -> Value {
  build_singbox_test_config_with_dns(nodes, clash_api_port, bypass_iface, enable_ipv6, None)
}

#[cfg(any(desktop, test))]
pub fn build_singbox_test_config_with_dns(
  nodes: &[&SubscriptionNode],
  clash_api_port: u16,
  bypass_iface: Option<&str>,
  enable_ipv6: bool,
  bypass_dns_server: Option<&str>,
) -> Value {
  let ipv4_route = has_ipv4_route();
  let domain_strategy = resolve_domain_strategy(enable_ipv6, ipv4_route);
  let direct_dns_tag = if ipv4_route { "direct_dns" } else { "direct_dns_v6" };
  let bypass_dns_tag = bypass_dns_tag_for_server(bypass_dns_server, ipv4_route);
  let direct_resolver = json!({ "server": direct_dns_tag, "strategy": domain_strategy });
  let bypass_resolver = json!({ "server": bypass_dns_tag, "strategy": domain_strategy });
  let active_resolver = if bypass_iface.is_some() {
    &bypass_resolver
  } else {
    &direct_resolver
  };
  let active_tag = if bypass_iface.is_some() {
    bypass_dns_tag
  } else {
    direct_dns_tag
  };
  let mut custom_dns_map: std::collections::HashMap<Vec<String>, String> =
    std::collections::HashMap::new();
  let mut custom_dns_servers: Vec<Value> = Vec::new();
  let mut register_custom_dns = |server: &str, dns_servers: &[String]| -> Option<String> {
    if dns_servers.is_empty() || server.parse::<std::net::IpAddr>().is_ok() {
      return None;
    }
    if let Some(tag) = custom_dns_map.get(dns_servers) {
      return Some(tag.clone());
    }
    let fwd_port = get_or_start_sub_dns_forwarder(dns_servers)?;
    let tag = format!("sub_dns_{}", custom_dns_servers.len());
    custom_dns_servers.push(json!({
      "type": "udp",
      "tag": tag,
      "server": "127.0.0.1",
      "server_port": fwd_port,
    }));
    custom_dns_map.insert(dns_servers.to_vec(), tag.clone());
    Some(tag)
  };
  let mut outbounds = Vec::with_capacity(nodes.len() + 2);
  for (idx, node) in nodes.iter().enumerate() {
    let out_tag = format!("out_{idx}");
    let mut ob = match node.outbound.clone() {
      Value::Object(map) => map,
      _ => serde_json::Map::new(),
    };
    sanitize_singbox_outbound(&mut ob);
    ob.insert("tag".to_string(), json!(out_tag));
    let custom_tag = register_custom_dns(&node.server, &node.dns_servers);
    let resolver_tag = custom_tag.as_deref().unwrap_or(active_tag);
    apply_outbound_domain_resolver(&mut ob, resolver_tag, domain_strategy);
    if let Some(iface) = bypass_iface {
      apply_bypass_target_to_outbound(&mut ob, SingboxBypassTarget::Interface(iface));
    }
    outbounds.push(Value::Object(ob));
  }
  outbounds.push(json!({
    "type": "direct",
    "tag": "direct",
    "domain_resolver": direct_resolver,
  }));
  if let Some(iface) = bypass_iface {
    let mut bypass_direct = serde_json::Map::new();
    bypass_direct.insert("type".to_string(), json!("direct"));
    bypass_direct.insert("tag".to_string(), json!("direct_bypass"));
    apply_bypass_target_to_outbound(&mut bypass_direct, SingboxBypassTarget::Interface(iface));
    bypass_direct.insert("domain_resolver".to_string(), bypass_resolver.clone());
    outbounds.push(Value::Object(bypass_direct));
  }

  let route = match bypass_iface {
    Some(iface) => json!({
      "default_interface": iface,
      "default_domain_resolver": active_resolver,
      "final": "direct",
    }),
    None => json!({
      "default_domain_resolver": direct_resolver,
      "final": "direct",
    }),
  };

  let mut root = json!({
    "log": { "level": "error" },
    "inbounds": [],
    "outbounds": outbounds,
    "route": route,
    "experimental": {
      "clash_api": {
        "external_controller": format!("127.0.0.1:{clash_api_port}"),
      }
    }
  });
  if let Some(obj) = root.as_object_mut() {
    let mut dns_obj = build_dns_config_with_mode(
      bypass_iface.is_some(),
      bypass_dns_server,
      enable_ipv6,
      ipv4_route,
      true,
    );
    if !custom_dns_servers.is_empty() {
      if let Some(arr) = dns_obj.get_mut("servers").and_then(|v| v.as_array_mut()) {
        arr.extend(custom_dns_servers);
      }
    }
    obj.insert("dns".to_string(), dns_obj);
  }
  root
}

pub fn parse_manual_singbox_node(raw_line: &str) -> Option<SubscriptionNode> {
  let trimmed = raw_line.trim();
  let low = trimmed.to_ascii_lowercase();
  if low.starts_with("http://")
    || low.starts_with("https://")
    || low.starts_with("socks://")
    || low.starts_with("socks5://")
    || low.starts_with("socks5h://")
  {
    return None;
  }
  let mut node = parse_uri_line(trimmed)?;
  node.id = format!("manual:{trimmed}");
  node.enabled = true;
  Some(node)
}

#[allow(dead_code)]
pub fn collect_active_pool_nodes_for_accounts<'a>(
  pool: &'a ProxyPool,
  accounts: &[crate::storage::AccountRecord],
) -> Vec<&'a SubscriptionNode> {
  #[cfg(desktop)]
  const MAX_ACTIVE_NODES_PER_POOL: usize = 64;
  #[cfg(not(desktop))]
  const MAX_ACTIVE_NODES_PER_POOL: usize = 24;

  let pinned_ids: std::collections::HashSet<&str> = accounts
    .iter()
    .filter(|a| a.proxy_pool_id.as_deref() == Some(pool.id.as_str()))
    .filter_map(|a| a.proxy_pool_node_id.as_deref())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .collect();

  let mut selected: Vec<&'a SubscriptionNode> = Vec::new();
  for node in &pool.subscription_nodes {
    if node.enabled && pinned_ids.contains(node.id.as_str()) {
      selected.push(node);
    }
  }
  for node in &pool.subscription_nodes {
    if selected.len() >= MAX_ACTIVE_NODES_PER_POOL {
      break;
    }
    if node.enabled && !pinned_ids.contains(node.id.as_str()) {
      selected.push(node);
    }
  }
  selected
}

pub fn collect_active_pool_nodes_owned(
  pool: &ProxyPool,
  accounts: &[crate::storage::AccountRecord],
) -> Vec<SubscriptionNode> {
  #[cfg(desktop)]
  const MAX_ACTIVE_NODES_PER_POOL: usize = 64;
  #[cfg(not(desktop))]
  const MAX_ACTIVE_NODES_PER_POOL: usize = 24;

  let pinned_ids: std::collections::HashSet<&str> = accounts
    .iter()
    .filter(|a| a.proxy_pool_id.as_deref() == Some(pool.id.as_str()))
    .filter_map(|a| a.proxy_pool_node_id.as_deref())
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .collect();

  let manual_nodes: Vec<SubscriptionNode> = pool
    .proxies
    .iter()
    .filter_map(|p| parse_manual_singbox_node(p))
    .collect();

  let mut selected: Vec<SubscriptionNode> = Vec::new();
  for node in &manual_nodes {
    if pinned_ids.contains(node.id.as_str()) {
      selected.push(node.clone());
    }
  }
  for node in &pool.subscription_nodes {
    if node.enabled && pinned_ids.contains(node.id.as_str()) {
      selected.push(node.clone());
    }
  }
  for node in manual_nodes {
    if selected.len() >= MAX_ACTIVE_NODES_PER_POOL {
      break;
    }
    if !pinned_ids.contains(node.id.as_str()) {
      selected.push(node);
    }
  }
  for node in &pool.subscription_nodes {
    if selected.len() >= MAX_ACTIVE_NODES_PER_POOL {
      break;
    }
    if node.enabled && !pinned_ids.contains(node.id.as_str()) {
      selected.push(node.clone());
    }
  }
  selected
}

pub(crate) fn apply_probe_route_info(
  mut result: crate::platform::ProxyTestResult,
  route_tag: &str,
  exit_info: Option<(String, Option<String>)>,
) -> crate::platform::ProxyTestResult {
  result.route_label = Some(route_tag.to_string());
  if let Some((ip, loc)) = exit_info {
    let loc_part = loc
      .as_ref()
      .map(|l| format!(" ({l})"))
      .unwrap_or_default();
    result.exit_ip = Some(ip.clone());
    result.exit_location = loc;
    result.message = format!("{route_tag} · {} · 出口 IP {ip}{loc_part}", result.message);
  } else if result.ok {
    result.message = format!("{route_tag} · {} · 出口 IP 获取超时", result.message);
  } else {
    result.message = format!("{route_tag} · {}", result.message);
  }
  result
}

#[derive(Debug, Clone)]
pub struct PoolLocalNode {
  pub node_id: String,
  pub name: String,
  pub url: Url,
}

#[cfg(desktop)]
mod desktop_runtime {
  use super::*;
  use std::collections::HashMap;
  use std::path::PathBuf;
  use std::process::{Child, Command, Stdio};
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Mutex, OnceLock};
  use tauri::{AppHandle, Manager};

  pub struct ChildGuard {
    child: Option<Child>,
    config_path: PathBuf,
  }

  impl ChildGuard {
    fn new(child: Child, config_path: PathBuf) -> Self {
      Self {
        child: Some(child),
        config_path,
      }
    }

    fn child_mut(&mut self) -> Option<&mut Child> {
      self.child.as_mut()
    }
  }

  impl Drop for ChildGuard {
    fn drop(&mut self) {
      if let Some(mut c) = self.child.take() {
        let _ = c.kill();
        let _ = c.wait();
      }
      let _ = std::fs::remove_file(&self.config_path);
    }
  }

  struct ManagedChild {
    config_hash: String,
    config_path: PathBuf,
    bin_path: PathBuf,
    ports: Vec<u16>,
    clash_api_port: u16,
    bypass_iface: Option<String>,
    enable_ipv6: bool,
    node_outbound_tags: HashMap<(String, String), (String, String, bool)>,
    child: Child,
  }

  static SYNC_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
  static CONFIG_SEQ: AtomicU64 = AtomicU64::new(1);
  static SHUTDOWN_REQUESTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
  static ACTIVE_BYPASS_REQUIRED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
  static LAST_ROUTE_FINGERPRINT: OnceLock<
    Mutex<Option<(Option<std::net::IpAddr>, Option<std::net::IpAddr>, Option<std::net::IpAddr>)>>,
  > = OnceLock::new();
  static WATCHDOG_STARTED: OnceLock<()> = OnceLock::new();
  static CHILD_STATE: OnceLock<Mutex<Option<ManagedChild>>> = OnceLock::new();
  static POOL_LOCAL_URLS: OnceLock<std::sync::RwLock<HashMap<String, Vec<PoolLocalNode>>>> =
    OnceLock::new();
  static POOL_SKIPPED_NODES: OnceLock<std::sync::RwLock<HashMap<(String, String), String>>> =
    OnceLock::new();
  static CHAINED_ACCOUNT_URLS: OnceLock<std::sync::RwLock<HashMap<String, Url>>> =
    OnceLock::new();
  static RELAY_LOCAL_URL: OnceLock<std::sync::RwLock<Option<Url>>> = OnceLock::new();
  static RUNTIME_STDERR_LINES: OnceLock<Mutex<std::collections::VecDeque<(std::time::Instant, String)>>> =
    OnceLock::new();

  fn sanitize_singbox_stderr_line(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
      return None;
    }
    let cleaned = trimmed
      .strip_prefix("ERROR[")
      .or_else(|| trimmed.strip_prefix("WARN["))
      .or_else(|| trimmed.strip_prefix("FATAL["))
      .and_then(|rest| rest.split_once(']').map(|(_, after)| after.trim()))
      .unwrap_or(trimmed);
    if cleaned.is_empty() {
      return None;
    }
    Some(cleaned.chars().take(160).collect())
  }

  fn spawn_stderr_drainer(
    child: &mut Child,
    capture_ring: bool,
  ) -> Option<(Option<std::sync::Arc<Mutex<Vec<String>>>>, std::thread::JoinHandle<()>)> {
    let stderr = child.stderr.take()?;
    let local_buf = if capture_ring {
      None
    } else {
      Some(std::sync::Arc::new(Mutex::new(Vec::<String>::new())))
    };
    let local_buf_clone = local_buf.clone();
    let handle = std::thread::spawn(move || {
      use std::io::{BufRead, BufReader};
      let reader = BufReader::new(stderr);
      for line in reader.lines().map_while(Result::ok) {
        let Some(cleaned) = sanitize_singbox_stderr_line(&line) else {
          continue;
        };
        if capture_ring {
          let ring = RUNTIME_STDERR_LINES.get_or_init(|| Mutex::new(std::collections::VecDeque::new()));
          if let Ok(mut guard) = ring.lock() {
            while guard.len() >= 16 {
              guard.pop_front();
            }
            guard.push_back((std::time::Instant::now(), cleaned));
          }
        } else if let Some(ref buf) = local_buf_clone {
          if let Ok(mut guard) = buf.lock() {
            if guard.len() >= 16 {
              guard.remove(0);
            }
            guard.push(cleaned);
          }
        }
      }
    });
    Some((local_buf, handle))
  }

  pub fn recent_runtime_stderr_hint() -> Option<String> {
    let ring = RUNTIME_STDERR_LINES.get()?;
    let guard = ring.lock().ok()?;
    let now = std::time::Instant::now();
    guard
      .iter()
      .rev()
      .find(|(ts, _)| now.duration_since(*ts) <= Duration::from_secs(12))
      .map(|(_, line)| line.clone())
  }

  pub fn is_runtime_alive() -> bool {
    let Some(lock) = CHILD_STATE.get() else {
      return false;
    };
    let Ok(mut guard) = lock.lock() else {
      return false;
    };
    let Some(ref mut managed) = *guard else {
      return false;
    };
    matches!(managed.child.try_wait(), Ok(None))
  }

  pub fn is_managed_local_port(port: u16) -> bool {
    if port == 0 {
      return false;
    }
    if let Some(lock) = CHILD_STATE.get() {
      if let Ok(guard) = lock.lock() {
        if let Some(ref managed) = *guard {
          if managed.ports.contains(&port) {
            return true;
          }
        }
      }
    }
    if let Some(lock) = POOL_LOCAL_URLS.get() {
      if let Ok(guard) = lock.read() {
        if guard
          .values()
          .any(|nodes| nodes.iter().any(|n| n.url.port() == Some(port)))
        {
          return true;
        }
      }
    }
    false
  }

  pub fn resolve_singbox_binary() -> Result<PathBuf, String> {
    #[cfg(windows)]
    let exe_name = "sing-box.exe";
    #[cfg(not(windows))]
    let exe_name = "sing-box";

    if let Ok(cur_exe) = std::env::current_exe() {
      if let Some(dir) = cur_exe.parent() {
        let bundled = dir.join(exe_name);
        if bundled.is_file() {
          return Ok(bundled);
        }
      }
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target_triple = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
      "aarch64-apple-darwin"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
      "x86_64-apple-darwin"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
      "x86_64-pc-windows-msvc"
    } else if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
      "aarch64-pc-windows-msvc"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
      "x86_64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
      "aarch64-unknown-linux-gnu"
    } else {
      ""
    };
    if !target_triple.is_empty() {
      let dev_name = if cfg!(windows) {
        format!("sing-box-{target_triple}.exe")
      } else {
        format!("sing-box-{target_triple}")
      };
      let dev_path = manifest_dir.join("binaries").join(&dev_name);
      if dev_path.is_file() {
        return Ok(dev_path);
      }
    }

    if which_in_path(exe_name).is_some() {
      return Ok(PathBuf::from(exe_name));
    }

    Err("未找到内置 sing-box 核心可执行文件，请检查安装完整性或运行 scripts/fetch-sing-box.mjs".to_string())
  }

  fn which_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
      let cand = dir.join(bin);
      if cand.is_file() {
        return Some(cand);
      }
    }
    None
  }

  fn allocate_free_ports(count: usize) -> Result<Vec<u16>, String> {
    let mut held = Vec::with_capacity(count);
    let mut ports = Vec::with_capacity(count);
    for _ in 0..count {
      let l = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("分配本地代理端口失败: {e}"))?;
      let port = l
        .local_addr()
        .map_err(|e| format!("读取本地代理端口失败: {e}"))?
        .port();
      ports.push(port);
      held.push(l);
    }
    drop(held);
    Ok(ports)
  }

  fn spawn_singbox_process(bin: &PathBuf, config_path: &PathBuf) -> Result<Child, String> {
    let mut cmd = Command::new(bin);
    cmd
      .arg("run")
      .arg("-c")
      .arg(config_path)
      .stdin(Stdio::null())
      .stdout(Stdio::null())
      .stderr(Stdio::piped());
    #[cfg(windows)]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x0800_0000;
      cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let child = cmd
      .spawn()
      .map_err(|e| format!("启动 sing-box 内核失败: {e}"))?;
    #[cfg(windows)]
    crate::platform::assign_child_to_kill_on_close_job(&child);
    Ok(child)
  }

  async fn wait_ports_ready(ports: &[u16], child: &mut Child) -> Result<(), String> {
    let mut check_ports: Vec<u16> = Vec::new();
    if let Some(&first) = ports.first() {
      check_ports.push(first);
    }
    if let Some(&last) = ports.last() {
      if !check_ports.contains(&last) {
        check_ports.push(last);
      }
    }
    if check_ports.is_empty() {
      return Ok(());
    }
    for _ in 0..25 {
      if let Ok(Some(status)) = child.try_wait() {
        let mut stderr_msg = String::new();
        if let Some(mut err) = child.stderr.take() {
          use std::io::Read;
          let _ = err.read_to_string(&mut stderr_msg);
        }
        let detail = stderr_msg.trim();
        return Err(if detail.is_empty() {
          format!("sing-box 启动后异常退出 ({status})")
        } else {
          format!("sing-box 启动失败: {}", detail.chars().take(240).collect::<String>())
        });
      }
      let mut all_ready = true;
      for port in &check_ports {
        let addr = format!("127.0.0.1:{port}");
        if tokio::net::TcpStream::connect(&addr).await.is_err() {
          all_ready = false;
          break;
        }
      }
      if all_ready {
        return Ok(());
      }
      tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err("等待 sing-box 本地端口就绪超时".to_string())
  }

  fn ensure_watchdog_started() {
    WATCHDOG_STARTED.get_or_init(|| {
      tokio::spawn(async {
        let mut backoff_secs: u64 = 15;
        let mut consecutive_failures: u8 = 0;
        let mut last_healthy = std::time::Instant::now();
        loop {
          tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
          if SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
            backoff_secs = 15;
            consecutive_failures = 0;
            continue;
          }
          if consecutive_failures >= 5 {
            continue;
          }
          let exited_info = CHILD_STATE.get().and_then(|lock| {
            lock.lock().ok().and_then(|mut guard| {
              let managed = guard.as_mut()?;
              if matches!(managed.child.try_wait(), Ok(Some(_))) && managed.config_path.is_file() {
                Some((
                  managed.config_hash.clone(),
                  managed.bin_path.clone(),
                  managed.config_path.clone(),
                  managed.ports.clone(),
                ))
              } else {
                if last_healthy.elapsed() >= Duration::from_secs(60) {
                  backoff_secs = 15;
                  consecutive_failures = 0;
                }
                None
              }
            })
          });
          let Some((expected_hash, bin_path, config_path, ports)) = exited_info else {
            continue;
          };
          match spawn_singbox_process(&bin_path, &config_path) {
            Ok(mut new_child) => {
              if wait_ports_ready(&ports, &mut new_child).await.is_ok() {
                let _ = spawn_stderr_drainer(&mut new_child, true);
                let mut swapped = false;
                if let Some(lock) = CHILD_STATE.get() {
                  if let Ok(mut guard) = lock.lock() {
                    if let Some(ref mut managed) = *guard {
                      if managed.config_hash == expected_hash {
                        managed.child = new_child;
                        swapped = true;
                      } else {
                        let _ = new_child.kill();
                        let _ = new_child.wait();
                      }
                    } else {
                      let _ = new_child.kill();
                      let _ = new_child.wait();
                    }
                  }
                }
                if swapped {
                  eprintln!("[sing-box] 检测到核心进程退出，已自动拉起恢复监听");
                  backoff_secs = 15;
                  consecutive_failures = 0;
                  last_healthy = std::time::Instant::now();
                  continue;
                }
              } else {
                let _ = new_child.kill();
                let _ = new_child.wait();
              }
            }
            Err(_) => {}
          }
          consecutive_failures = consecutive_failures.saturating_add(1);
          backoff_secs = (backoff_secs.saturating_mul(2)).min(300);
        }
      });
    });
  }

  pub fn shutdown_all() {
    SHUTDOWN_REQUESTED.store(true, Ordering::Relaxed);
    ACTIVE_BYPASS_REQUIRED.store(false, Ordering::Relaxed);
    if let Some(lock) = LAST_ROUTE_FINGERPRINT.get() {
      if let Ok(mut guard) = lock.lock() {
        *guard = None;
      }
    }
    if let Some(lock) = CHILD_STATE.get() {
      if let Ok(mut guard) = lock.lock() {
        if let Some(mut managed) = guard.take() {
          let _ = managed.child.kill();
          let _ = managed.child.wait();
          let _ = std::fs::remove_file(&managed.config_path);
        }
      }
    }
    if let Some(map) = POOL_LOCAL_URLS.get() {
      if let Ok(mut w) = map.write() {
        w.clear();
      }
    }
    if let Some(map) = POOL_SKIPPED_NODES.get() {
      if let Ok(mut w) = map.write() {
        w.clear();
      }
    }
    if let Some(map) = CHAINED_ACCOUNT_URLS.get() {
      if let Ok(mut w) = map.write() {
        w.clear();
      }
    }
    if let Some(lock) = RELAY_LOCAL_URL.get() {
      if let Ok(mut w) = lock.write() {
        *w = None;
      }
    }
  }

  fn check_singbox_config(bin: &PathBuf, config_path: &PathBuf) -> Result<(), String> {
    let mut cmd = Command::new(bin);
    cmd
      .arg("check")
      .arg("-c")
      .arg(config_path)
      .stdin(Stdio::null())
      .stdout(Stdio::null())
      .stderr(Stdio::piped());
    #[cfg(windows)]
    {
      use std::os::windows::process::CommandExt;
      const CREATE_NO_WINDOW: u32 = 0x0800_0000;
      cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let output = cmd
      .output()
      .map_err(|e| format!("校验 sing-box 配置失败: {e}"))?;
    if output.status.success() {
      Ok(())
    } else {
      let stderr = String::from_utf8_lossy(&output.stderr);
      let detail = stderr.trim();
      Err(if detail.is_empty() {
        format!("sing-box 配置校验失败 ({})", output.status)
      } else {
        detail.chars().take(240).collect()
      })
    }
  }

  fn check_nodes_subset(
    dir: &PathBuf,
    bin: &PathBuf,
    nodes: &[&SubscriptionNode],
    bypass_iface: Option<&str>,
    enable_ipv6: bool,
  ) -> Result<(), String> {
    let entries: Vec<(u16, &SubscriptionNode, bool)> = nodes
      .iter()
      .map(|n| (0, *n, bypass_iface.is_some()))
      .collect();
    let mut cfg = build_singbox_config_full(&entries, None, None, &[], bypass_iface, enable_ipv6);
    cfg["inbounds"] = json!([]);
    cfg["route"]["rules"] = json!([]);
    let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!("sing-box-check-{seq}.json"));
    let bytes = serde_json::to_vec(&cfg).map_err(|e| format!("序列化校验配置失败: {e}"))?;
    std::fs::write(&tmp_path, bytes).map_err(|e| format!("写入校验配置失败: {e}"))?;
    let res = check_singbox_config(bin, &tmp_path);
    let _ = std::fs::remove_file(&tmp_path);
    res
  }

  fn partition_valid_nodes_recursive(
    dir: &PathBuf,
    bin: &PathBuf,
    nodes: &[&SubscriptionNode],
    indices: &[usize],
    bypass_iface: Option<&str>,
    enable_ipv6: bool,
    valid: &mut Vec<usize>,
    invalid: &mut Vec<(usize, String)>,
  ) {
    if indices.is_empty() {
      return;
    }
    let subset: Vec<&SubscriptionNode> = indices.iter().map(|&i| nodes[i]).collect();
    match check_nodes_subset(dir, bin, &subset, bypass_iface, enable_ipv6) {
      Ok(()) => {
        valid.extend_from_slice(indices);
      }
      Err(err) => {
        if indices.len() == 1 {
          invalid.push((indices[0], err));
        } else {
          let mid = indices.len() / 2;
          partition_valid_nodes_recursive(
            dir,
            bin,
            nodes,
            &indices[..mid],
            bypass_iface,
            enable_ipv6,
            valid,
            invalid,
          );
          partition_valid_nodes_recursive(
            dir,
            bin,
            nodes,
            &indices[mid..],
            bypass_iface,
            enable_ipv6,
            valid,
            invalid,
          );
        }
      }
    }
  }

  fn partition_valid_nodes_desktop(
    dir: &PathBuf,
    bin: &PathBuf,
    nodes: &[&SubscriptionNode],
    bypass_iface: Option<&str>,
    enable_ipv6: bool,
  ) -> (Vec<usize>, Vec<(usize, String)>) {
    let all: Vec<usize> = (0..nodes.len()).collect();
    let mut valid = Vec::with_capacity(nodes.len());
    let mut invalid = Vec::new();
    partition_valid_nodes_recursive(
      dir,
      bin,
      nodes,
      &all,
      bypass_iface,
      enable_ipv6,
      &mut valid,
      &mut invalid,
    );
    (valid, invalid)
  }

  async fn check_nodes_subset_async(
    dir: PathBuf,
    bin: PathBuf,
    nodes: Vec<SubscriptionNode>,
    bypass_iface: Option<String>,
    enable_ipv6: bool,
  ) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
      let refs: Vec<&SubscriptionNode> = nodes.iter().collect();
      check_nodes_subset(&dir, &bin, &refs, bypass_iface.as_deref(), enable_ipv6)
    })
    .await
    .map_err(|e| format!("校验节点任务异常: {e}"))?
  }

  async fn partition_valid_nodes_desktop_async(
    dir: PathBuf,
    bin: PathBuf,
    nodes: Vec<SubscriptionNode>,
    bypass_iface: Option<String>,
    enable_ipv6: bool,
  ) -> Result<(Vec<usize>, Vec<(usize, String)>), String> {
    tokio::task::spawn_blocking(move || {
      let refs: Vec<&SubscriptionNode> = nodes.iter().collect();
      partition_valid_nodes_desktop(&dir, &bin, &refs, bypass_iface.as_deref(), enable_ipv6)
    })
    .await
    .map_err(|e| format!("批量校验节点任务异常: {e}"))
  }

  pub fn get_pool_local_nodes(pool_id: &str) -> Vec<PoolLocalNode> {
    POOL_LOCAL_URLS
      .get()
      .and_then(|m| m.read().ok())
      .and_then(|r| r.get(pool_id).cloned())
      .unwrap_or_default()
  }

  pub fn get_skipped_pool_node_reason(pool_id: &str, node_id: &str) -> Option<String> {
    POOL_SKIPPED_NODES
      .get()
      .and_then(|m| m.read().ok())
      .and_then(|r| r.get(&(pool_id.to_string(), node_id.to_string())).cloned())
  }

  pub fn get_pool_local_proxies(pool_id: &str) -> Vec<Url> {
    get_pool_local_nodes(pool_id)
      .into_iter()
      .map(|n| n.url)
      .collect()
  }

  pub fn get_chained_account_proxy(account_uuid: &str) -> Option<Url> {
    CHAINED_ACCOUNT_URLS
      .get()
      .and_then(|m| m.read().ok())
      .and_then(|r| r.get(account_uuid).cloned())
  }

  #[allow(dead_code)]
  pub fn get_relay_local_proxy() -> Option<Url> {
    RELAY_LOCAL_URL
      .get()
      .and_then(|m| m.read().ok())
      .and_then(|r| r.clone())
  }

  fn runtime_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
      .path()
      .app_data_dir()
      .map_err(|e| format!("获取应用数据目录失败: {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建数据目录失败: {e}"))?;
    Ok(dir)
  }

  fn probe_default_route_fingerprint(
  ) -> (Option<std::net::IpAddr>, Option<std::net::IpAddr>, Option<std::net::IpAddr>) {
    let probe = |bind: &str, target: &str| -> Option<std::net::IpAddr> {
      let sock = std::net::UdpSocket::bind(bind).ok()?;
      sock.connect(target).ok()?;
      sock.local_addr().ok().map(|a| a.ip())
    };
    (
      probe("0.0.0.0:0", "1.1.1.1:53"),
      probe("0.0.0.0:0", "223.5.5.5:53"),
      probe("[::]:0", "[2606:4700:4700::1111]:53"),
    )
  }

  pub fn has_bypass_route_changed() -> bool {
    if SHUTDOWN_REQUESTED.load(Ordering::Relaxed)
      || (!cfg!(target_os = "windows") && !ACTIVE_BYPASS_REQUIRED.load(Ordering::Relaxed))
    {
      return false;
    }
    let alive = CHILD_STATE
      .get()
      .and_then(|lock| {
        lock.lock().ok().map(|mut guard| {
          guard
            .as_mut()
            .is_some_and(|m| matches!(m.child.try_wait(), Ok(None)))
        })
      })
      .unwrap_or(false);
    if !alive {
      return false;
    }
    let current = probe_default_route_fingerprint();
    let prev = LAST_ROUTE_FINGERPRINT
      .get()
      .and_then(|lock| lock.lock().ok().and_then(|g| *g));
    prev.is_some_and(|p| p != current)
  }

  pub fn detect_tun_and_physical() -> TunDetection {
    #[cfg(target_os = "macos")]
    {
      let default_iface = Command::new("route")
        .args(["-n", "get", "default"])
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
          let s = String::from_utf8_lossy(&o.stdout);
          s.lines()
            .find_map(|l| l.trim().strip_prefix("interface:").map(|v| v.trim().to_string()))
            .filter(|v| !v.is_empty())
        });
      if let Ok(out) = Command::new("scutil")
        .args(["--nwi"])
        .stdin(Stdio::null())
        .output()
      {
        if out.status.success() {
          let stdout = String::from_utf8_lossy(&out.stdout);
          let det = parse_macos_scutil_nwi(&stdout, default_iface.as_deref());
          if det.detected_tun_iface.is_some() && det.physical_iface.is_some() {
            return det;
          }
          if det.detected_tun_iface.is_some() {
            for family in ["inet", "inet6"] {
              if let Ok(no) = Command::new("netstat")
                .args(["-rn", "-f", family])
                .stdin(Stdio::null())
                .output()
              {
                if no.status.success() {
                  let nout = String::from_utf8_lossy(&no.stdout);
                  let ndet = parse_macos_tun_detection_netstat(&nout);
                  if ndet.physical_iface.is_some() {
                    return TunDetection {
                      detected_tun_iface: det.detected_tun_iface.or(ndet.detected_tun_iface),
                      physical_iface: ndet.physical_iface,
                      physical_ipv4: None,
                      capability_warning: None,
                    };
                  }
                }
              }
            }
            return det;
          }
        }
      }
      for family in ["inet", "inet6"] {
        let Ok(out) = Command::new("netstat")
          .args(["-rn", "-f", family])
          .stdin(Stdio::null())
          .output()
        else {
          continue;
        };
        if out.status.success() {
          let stdout = String::from_utf8_lossy(&out.stdout);
          let det = parse_macos_tun_detection_netstat(&stdout);
          if det.detected_tun_iface.is_some() {
            return det;
          }
        }
      }
      return TunDetection::default();
    }
    #[cfg(target_os = "windows")]
    {
      use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
        GetUnicastIpAddressTable, InitializeIpInterfaceEntry, MIB_IF_ROW2,
        MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_TABLE,
      };
      use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
      use windows::Win32::Networking::WinSock::{
        IpDadStatePreferred, AF_INET, AF_INET6, AF_UNSPEC,
      };

      const IF_TYPE_PROP_VIRTUAL: u32 = 53;
      const IF_TYPE_TUNNEL: u32 = 131;

      unsafe {
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_UNSPEC, &mut table_ptr).0 != 0 || table_ptr.is_null() {
          return TunDetection::default();
        }
        let table = &*table_ptr;
        let rows = std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize);
        let mut detected_tun: Option<String> = None;
        let mut best_phys: Option<((bool, u32), String, u64, u32)> = None;

        for row in rows {
          let family = row.DestinationPrefix.Prefix.si_family;
          let prefix_len = row.DestinationPrefix.PrefixLength;
          let is_default_or_split = if family == AF_INET {
            let octets = row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_un_b;
            prefix_len == 0
              || prefix_len == 1
              || (prefix_len <= 15 && octets.s_b1 == 198 && octets.s_b2 == 18)
          } else if family == AF_INET6 {
            prefix_len == 0 || prefix_len == 1
          } else {
            false
          };
          if !is_default_or_split {
            continue;
          }
          let mut if_row = MIB_IF_ROW2::default();
          if_row.InterfaceLuid = row.InterfaceLuid;
          if GetIfEntry2(&mut if_row).0 != 0 || if_row.OperStatus != IfOperStatusUp {
            continue;
          }
          let alias_len = if_row
            .Alias
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(if_row.Alias.len());
          let alias = String::from_utf16_lossy(&if_row.Alias[..alias_len])
            .trim()
            .to_string();
          let desc_len = if_row
            .Description
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(if_row.Description.len());
          let desc = String::from_utf16_lossy(&if_row.Description[..desc_len])
            .trim()
            .to_string();
          let is_tun = if_row.Type == IF_TYPE_PROP_VIRTUAL
            || if_row.Type == IF_TYPE_TUNNEL
            || is_tun_vpn_iface(&alias)
            || is_tun_vpn_iface(&desc);
          if is_tun {
            if detected_tun.is_none() {
              detected_tun = Some(if !alias.is_empty() { alias } else { desc });
            }
            continue;
          }
          if prefix_len != 0
            || is_non_physical_iface(&alias)
            || is_non_physical_iface(&desc)
            || alias.is_empty()
          {
            continue;
          }
          let valid_gw = if family == AF_INET {
            let gw = row.NextHop.Ipv4.sin_addr.S_un.S_addr;
            gw != 0
          } else if family == AF_INET6 {
            let gw = row.NextHop.Ipv6.sin6_addr.u.Byte;
            gw.iter().any(|&b| b != 0)
          } else {
            false
          };
          if valid_gw {
            let is_v4 = family == AF_INET;
            let mut ip_if_row = MIB_IPINTERFACE_ROW::default();
            InitializeIpInterfaceEntry(&mut ip_if_row);
            ip_if_row.Family = family;
            ip_if_row.InterfaceLuid = row.InterfaceLuid;
            let iface_metric = if GetIpInterfaceEntry(&mut ip_if_row).0 == 0 {
              ip_if_row.Metric
            } else {
              0
            };
            let total_metric = row.Metric.saturating_add(iface_metric);
            let rank = (!is_v4, total_metric);
            if best_phys.as_ref().is_none_or(|(r, _, _, _)| rank < *r) {
              best_phys = Some((rank, alias, row.InterfaceLuid.Value, row.InterfaceIndex));
            }
          }
        }
        FreeMibTable(table_ptr.cast());
        if detected_tun.is_none() {
          return TunDetection::default();
        }
        let (physical_iface, physical_ipv4) = if let Some((_, alias, luid_val, if_idx)) = best_phys {
          let mut preferred_ip: Option<String> = None;
          let mut fallback_ip: Option<String> = None;
          let mut addr_ptr: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
          if GetUnicastIpAddressTable(AF_INET, &mut addr_ptr).0 == 0 && !addr_ptr.is_null() {
            let addr_table = &*addr_ptr;
            let addrs = std::slice::from_raw_parts(
              addr_table.Table.as_ptr(),
              addr_table.NumEntries as usize,
            );
            for a in addrs {
              if a.InterfaceLuid.Value != luid_val && a.InterfaceIndex != if_idx {
                continue;
              }
              let b = a.Address.Ipv4.sin_addr.S_un.S_un_b;
              let ip = std::net::Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4);
              if ip.is_unspecified() || ip.is_loopback() || ip.is_link_local() {
                continue;
              }
              if a.DadState == IpDadStatePreferred {
                preferred_ip = Some(ip.to_string());
                break;
              }
              if fallback_ip.is_none() {
                fallback_ip = Some(ip.to_string());
              }
            }
            FreeMibTable(addr_ptr.cast());
          }
          (Some(alias), preferred_ip.or(fallback_ip))
        } else {
          (None, None)
        };
        return TunDetection {
          detected_tun_iface: detected_tun,
          physical_iface,
          physical_ipv4,
          capability_warning: None,
        };
      }
    }
    #[cfg(target_os = "linux")]
    {
      let mut combined = String::new();
      for args in [["-4", "route", "show"], ["-6", "route", "show"]] {
        if let Ok(out) = Command::new("ip").args(args).stdin(Stdio::null()).output() {
          if out.status.success() {
            combined.push_str(&String::from_utf8_lossy(&out.stdout));
            combined.push('\n');
          }
        }
      }
      if combined.trim().is_empty() {
        return TunDetection::default();
      }
      let has_cap = process_has_cap_net_raw();
      return parse_linux_tun_detection(&combined, has_cap);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
      TunDetection::default()
    }
  }

  #[allow(dead_code)]
  fn detect_physical_bypass_interface() -> Option<String> {
    detect_tun_and_physical().physical_iface
  }

  pub async fn detect_tun_and_physical_async() -> TunDetection {
    tokio::task::spawn_blocking(detect_tun_and_physical)
      .await
      .unwrap_or_default()
  }

  pub(super) fn bind_udp_socket_to_iface(sock: &std::net::UdpSocket, iface: &str, ipv4: bool) -> bool {
    #[cfg(target_os = "macos")]
    {
      use std::ffi::CString;
      use std::os::unix::io::AsRawFd;
      extern "C" {
        fn if_nametoindex(ifname: *const std::ffi::c_char) -> u32;
        fn setsockopt(
          fd: i32,
          level: i32,
          name: i32,
          value: *const std::ffi::c_void,
          option_len: u32,
        ) -> i32;
      }
      const IPPROTO_IP: i32 = 0;
      const IPPROTO_IPV6: i32 = 41;
      const IP_BOUND_IF: i32 = 25;
      const IPV6_BOUND_IF: i32 = 125;
      let Ok(c_name) = CString::new(iface) else {
        return false;
      };
      let idx = unsafe { if_nametoindex(c_name.as_ptr()) };
      if idx == 0 {
        return false;
      }
      let (level, opt) = if ipv4 {
        (IPPROTO_IP, IP_BOUND_IF)
      } else {
        (IPPROTO_IPV6, IPV6_BOUND_IF)
      };
      let rc = unsafe {
        setsockopt(
          sock.as_raw_fd(),
          level,
          opt,
          (&idx as *const u32).cast(),
          std::mem::size_of::<u32>() as u32,
        )
      };
      rc == 0
    }
    #[cfg(target_os = "linux")]
    {
      use std::os::unix::io::AsRawFd;
      extern "C" {
        fn setsockopt(
          fd: i32,
          level: i32,
          name: i32,
          value: *const std::ffi::c_void,
          option_len: u32,
        ) -> i32;
      }
      const SOL_SOCKET: i32 = 1;
      const SO_BINDTODEVICE: i32 = 25;
      let _ = ipv4;
      let bytes = iface.as_bytes();
      let rc = unsafe {
        setsockopt(
          sock.as_raw_fd(),
          SOL_SOCKET,
          SO_BINDTODEVICE,
          bytes.as_ptr().cast(),
          bytes.len() as u32,
        )
      };
      rc == 0
    }
    #[cfg(target_os = "windows")]
    {
      use std::os::windows::io::AsRawSocket;
      use windows::core::PCWSTR;
      use windows::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex,
      };
      use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
      use windows::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET,
      };
      let wide: Vec<u16> = iface.encode_utf16().chain(std::iter::once(0)).collect();
      let mut luid = NET_LUID_LH::default();
      if unsafe { ConvertInterfaceAliasToLuid(PCWSTR(wide.as_ptr()), &mut luid) }.0 != 0 {
        return false;
      }
      let mut idx: u32 = 0;
      if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut idx) }.0 != 0 || idx == 0 {
        return false;
      }
      let (level, opt, bytes) = if ipv4 {
        (IPPROTO_IP.0, IP_UNICAST_IF, idx.to_be_bytes())
      } else {
        (IPPROTO_IPV6.0, IPV6_UNICAST_IF, idx.to_ne_bytes())
      };
      unsafe { setsockopt(SOCKET(sock.as_raw_socket() as usize), level, opt, Some(&bytes)) == 0 }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
      let _ = (sock, iface, ipv4);
      true
    }
  }

  fn build_dns_probe_packet(tx_id: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(32);
    p.extend_from_slice(&tx_id.to_be_bytes());
    p.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in ["www", "gstatic", "com"] {
      p.push(label.len() as u8);
      p.extend_from_slice(label.as_bytes());
    }
    p.push(0x00);
    p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    p
  }

  #[cfg(target_os = "windows")]
  fn bind_tcp_socket_to_iface(sock: &tokio::net::TcpSocket, iface: &str, ipv4: bool) -> bool {
    use std::os::windows::io::AsRawSocket;
    use windows::core::PCWSTR;
    use windows::Win32::NetworkManagement::IpHelper::{
      ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex,
    };
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows::Win32::Networking::WinSock::{
      setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET,
    };
    let wide: Vec<u16> = iface.encode_utf16().chain(std::iter::once(0)).collect();
    let mut luid = NET_LUID_LH::default();
    if unsafe { ConvertInterfaceAliasToLuid(PCWSTR(wide.as_ptr()), &mut luid) }.0 != 0 {
      return false;
    }
    let mut idx: u32 = 0;
    if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut idx) }.0 != 0 || idx == 0 {
      return false;
    }
    let (level, opt, bytes) = if ipv4 {
      (IPPROTO_IP.0, IP_UNICAST_IF, idx.to_be_bytes())
    } else {
      (IPPROTO_IPV6.0, IPV6_UNICAST_IF, idx.to_ne_bytes())
    };
    unsafe { setsockopt(SOCKET(sock.as_raw_socket() as usize), level, opt, Some(&bytes)) == 0 }
  }

  #[cfg(target_os = "windows")]
  async fn precheck_tcp_bypass(bypass_iface: &str, physical_ipv4: Option<&str>) -> bool {
    let Some(ip_str) = physical_ipv4.map(str::trim).filter(|s| !s.is_empty()) else {
      return false;
    };
    let Ok(local_ip) = ip_str.parse::<std::net::Ipv4Addr>() else {
      return false;
    };
    let targets: [&str; 4] = [
      "223.5.5.5:443",
      "119.29.29.29:443",
      "223.6.6.6:443",
      "1.1.1.1:443",
    ];
    let mut set: tokio::task::JoinSet<bool> = tokio::task::JoinSet::new();
    for target in targets {
      let iface = bypass_iface.to_string();
      let addr_s = target.to_string();
      set.spawn(async move {
        let Ok(remote) = addr_s.parse::<std::net::SocketAddr>() else {
          return false;
        };
        let Ok(sock) = tokio::net::TcpSocket::new_v4() else {
          return false;
        };
        if !bind_tcp_socket_to_iface(&sock, &iface, true) {
          return false;
        }
        if sock
          .bind(std::net::SocketAddr::new(
            std::net::IpAddr::V4(local_ip),
            0,
          ))
          .is_err()
        {
          return false;
        }
        sock.connect(remote).await.is_ok()
      });
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    let mut ok = false;
    while !set.is_empty() {
      match tokio::time::timeout_at(deadline, set.join_next()).await {
        Ok(Some(Ok(true))) => {
          ok = true;
          break;
        }
        Ok(Some(_)) => continue,
        _ => break,
      }
    }
    set.abort_all();
    ok
  }

  async fn precheck_bypass_dns_and_link(
    bypass_iface: &str,
    ipv4_route: bool,
    physical_ipv4: Option<&str>,
  ) -> Option<String> {
    let servers: &[(&str, &str)] = if ipv4_route {
      &[
        ("223.5.5.5", "223.5.5.5:53"),
        ("119.29.29.29", "119.29.29.29:53"),
        ("8.8.8.8", "8.8.8.8:53"),
      ]
    } else {
      &[
        ("2400:3200::1", "[2400:3200::1]:53"),
        ("2001:4860:4860::8888", "[2001:4860:4860::8888]:53"),
      ]
    };
    let mut set: tokio::task::JoinSet<Option<String>> = tokio::task::JoinSet::new();
    for (idx, &(ip, addr)) in servers.iter().enumerate() {
      let iface = bypass_iface.to_string();
      let ip_s = ip.to_string();
      let addr_s = addr.to_string();
      let local_v4 = physical_ipv4.map(str::to_string);
      let tx_id = 0x51a0u16.wrapping_add(idx as u16);
      set.spawn(async move {
        let bind_addr = if ipv4_route {
          #[cfg(target_os = "windows")]
          {
            local_v4
              .as_deref()
              .map(|v| format!("{v}:0"))
              .unwrap_or_else(|| "0.0.0.0:0".to_string())
          }
          #[cfg(not(target_os = "windows"))]
          {
            let _ = local_v4;
            "0.0.0.0:0".to_string()
          }
        } else {
          let _ = local_v4;
          "[::]:0".to_string()
        };
        let std_sock = std::net::UdpSocket::bind(&bind_addr).ok()?;
        if !bind_udp_socket_to_iface(&std_sock, &iface, ipv4_route) {
          return None;
        }
        std_sock.set_nonblocking(true).ok()?;
        let sock = tokio::net::UdpSocket::from_std(std_sock).ok()?;
        let pkt = build_dns_probe_packet(tx_id);
        sock.send_to(&pkt, &addr_s).await.ok()?;
        let mut buf = [0u8; 512];
        let (n, _) = sock.recv_from(&mut buf).await.ok()?;
        if n >= 12 && buf[0] == (tx_id >> 8) as u8 && buf[1] == (tx_id & 0xff) as u8 && (buf[2] & 0x80) != 0 {
          Some(ip_s)
        } else {
          None
        }
      });
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    let mut winner = None;
    while !set.is_empty() {
      match tokio::time::timeout_at(deadline, set.join_next()).await {
        Ok(Some(Ok(Some(ip)))) => {
          winner = Some(ip);
          break;
        }
        Ok(Some(_)) => continue,
        _ => break,
      }
    }
    set.abort_all();
    #[cfg(target_os = "windows")]
    if winner.is_some() && ipv4_route && !precheck_tcp_bypass(bypass_iface, physical_ipv4).await {
      return None;
    }
    winner
  }

  async fn precheck_direct_doh_server(ipv4_route: bool) -> Option<String> {
    let candidates: &[(&str, &str)] = if ipv4_route {
      &[
        ("223.5.5.5", "223.5.5.5:443"),
        ("1.1.1.1", "1.1.1.1:443"),
        ("8.8.8.8", "8.8.8.8:443"),
      ]
    } else {
      &[
        ("2400:3200::1", "[2400:3200::1]:443"),
        ("2606:4700:4700::1111", "[2606:4700:4700::1111]:443"),
      ]
    };
    let mut set: tokio::task::JoinSet<Option<String>> = tokio::task::JoinSet::new();
    for &(ip, addr) in candidates {
      let ip_s = ip.to_string();
      let addr_s = addr.to_string();
      set.spawn(async move {
        tokio::net::TcpStream::connect(&addr_s)
          .await
          .ok()
          .map(|_| ip_s)
      });
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1000);
    let mut winner = None;
    while !set.is_empty() {
      match tokio::time::timeout_at(deadline, set.join_next()).await {
        Ok(Some(Ok(Some(ip)))) => {
          winner = Some(ip);
          break;
        }
        Ok(Some(_)) => continue,
        _ => break,
      }
    }
    set.abort_all();
    winner
  }

  pub async fn evaluate_bypass_diag(
    want_bypass: bool,
    enable_ipv6: bool,
  ) -> (Option<String>, Option<String>, crate::platform::NetworkDiag) {
    let _ = enable_ipv6;
    let ipv4_route = has_ipv4_route();
    let det = detect_tun_and_physical_async().await;
    set_cached_tun_active(det.detected_tun_iface.is_some());
    let mut warnings = Vec::new();
    let mut active_bypass_iface: Option<String> = None;
    let mut chosen_dns: Option<String> = None;

    let tun_bypass_status = if let Some(ref tun) = det.detected_tun_iface {
      if !want_bypass {
        warnings.push(format!("检测到本机 TUN ({tun}) 未绕过，可能二次套娃导致延迟偏高"));
        "tun_not_bypassed".to_string()
      } else if let Some(ref cap_warn) = det.capability_warning {
        warnings.push(cap_warn.clone());
        "bypass_fallback".to_string()
      } else if let Some(ref phys) = det.physical_iface {
        if let Some(dns_ip) =
          precheck_bypass_dns_and_link(phys, ipv4_route, det.physical_ipv4.as_deref()).await
        {
          active_bypass_iface = Some(phys.clone());
          chosen_dns = Some(dns_ip);
          "bypassed".to_string()
        } else {
          warnings.push("绑定物理网卡失败已回退系统路由".to_string());
          "bypass_fallback".to_string()
        }
      } else {
        warnings.push(format!("检测到本机 TUN ({tun}) 但未找到可用物理网卡，已走系统路由"));
        "tun_not_bypassed".to_string()
      }
    } else {
      "no_tun".to_string()
    };

    if let Some(ref iface) = active_bypass_iface {
      set_cached_active_bypass(Some((iface.clone(), det.physical_ipv4.clone())));
      set_cached_direct_doh_server(None);
    } else {
      set_cached_active_bypass(None);
      if cfg!(target_os = "windows") && det.detected_tun_iface.is_some() {
        let doh_ip = precheck_direct_doh_server(ipv4_route).await;
        set_cached_direct_doh_server(doh_ip);
      } else {
        set_cached_direct_doh_server(None);
      }
    }

    let dns_mode = if active_bypass_iface.is_some() {
      let chosen = chosen_dns
        .as_deref()
        .unwrap_or(if ipv4_route { "223.5.5.5" } else { "2400:3200::1" });
      Some(format!("bypass-udp({chosen})"))
    } else if cfg!(target_os = "windows") && det.detected_tun_iface.is_some() {
      if let Some(doh_ip) = get_cached_direct_doh_server() {
        Some(format!("doh-anti-fakeip({doh_ip})"))
      } else if ipv4_route {
        Some("local".to_string())
      } else {
        Some("local-v6".to_string())
      }
    } else if ipv4_route {
      Some("local".to_string())
    } else {
      Some("local-v6".to_string())
    };

    let diag = crate::platform::NetworkDiag {
      detected_tun_iface: det.detected_tun_iface,
      physical_iface: det.physical_iface,
      tun_bypass_status,
      system_proxy_url: None,
      dns_mode,
      node_endpoint: None,
      warnings,
    };
    (active_bypass_iface, chosen_dns, diag)
  }

  #[allow(dead_code)]
  pub async fn sync_pools(app: &AppHandle, pools: &[ProxyPool]) -> Result<(), String> {
    sync_runtime(
      app,
      pools,
      &crate::storage::RelayProxyConfig::default(),
      &[],
    )
    .await
  }

  pub async fn sync_runtime(
    app: &AppHandle,
    pools: &[ProxyPool],
    relay: &crate::storage::RelayProxyConfig,
    accounts: &[crate::storage::AccountRecord],
  ) -> Result<(), String> {
    let _sync_guard = SYNC_LOCK.lock().await;
    SHUTDOWN_REQUESTED.store(false, Ordering::Relaxed);

    let owned_pool_nodes: Vec<(String, Vec<SubscriptionNode>, bool)> = pools
      .iter()
      .map(|pool| {
        (
          pool.id.clone(),
          collect_active_pool_nodes_owned(pool, accounts),
          pool.bypass_tun,
        )
      })
      .collect();
    let mut flat_items: Vec<(String, &SubscriptionNode, bool)> = Vec::new();
    for (pool_id, nodes, bypass_tun) in &owned_pool_nodes {
      for node in nodes {
        flat_items.push((pool_id.clone(), node, *bypass_tun));
      }
    }

    let relay_spec = resolve_relay_outbound(relay, pools);
    let chained_specs: Vec<ChainedAccountSpec> = accounts
      .iter()
      .filter(|a| a.proxy_pool_id.is_none() && a.proxy_via_relay)
      .filter_map(|a| {
        let raw = a.proxy_url.as_deref()?.trim();
        if raw.is_empty() {
          return None;
        }
        let resolved = crate::platform::resolve_proxy_url_template_with_session(
          raw,
          a.provider_id.as_str(),
          &a.uuid,
          Some(&a.alias),
          a.proxy_session_nonce.as_deref(),
          false,
        );
        if build_manual_proxy_outbound(&resolved, "check", Some("out_relay"), None).is_err() {
          return None;
        }
        let relay_override = match a
          .proxy_relay_url
          .as_deref()
          .map(str::trim)
          .filter(|s| !s.is_empty())
        {
          Some(custom_relay) => {
            let (ob, label) = parse_manual_relay_outbound(custom_relay, "out_relay").ok()?;
            Some(RelayOutboundSpec {
              outbound: ob,
              bypass_tun: relay.bypass_tun,
              label,
              dns_servers: Vec::new(),
            })
          }
          None => {
            if relay_spec.is_none() {
              return None;
            }
            None
          }
        };
        Some(ChainedAccountSpec {
          account_uuid: a.uuid.clone(),
          landing_url: resolved,
          relay_override,
        })
      })
      .collect();

    if flat_items.is_empty() && relay_spec.is_none() && chained_specs.is_empty() {
      shutdown_all();
      return Ok(());
    }

    let any_bypass = flat_items.iter().any(|(_, _, bypass)| *bypass)
      || relay_spec.as_ref().is_some_and(|r| r.bypass_tun)
      || chained_specs
        .iter()
        .any(|cs| cs.relay_override.as_ref().is_some_and(|r| r.bypass_tun));
    ACTIVE_BYPASS_REQUIRED.store(any_bypass, Ordering::Relaxed);
    let route_fp = if any_bypass || cfg!(target_os = "windows") {
      Some(probe_default_route_fingerprint())
    } else {
      None
    };
    let (bypass_iface, bypass_dns_server) = if any_bypass {
      let (iface, dns, _diag) = evaluate_bypass_diag(true, relay.enable_ipv6).await;
      (iface, dns)
    } else if cfg!(target_os = "windows") {
      let _ = evaluate_bypass_diag(false, relay.enable_ipv6).await;
      (None, None)
    } else {
      set_cached_active_bypass(None);
      set_cached_direct_doh_server(None);
      (None, None)
    };
    let active_bypass_ipv4 = bypass_iface
      .as_deref()
      .and_then(lookup_cached_physical_ipv4);

    let mut hasher = Sha256::new();
    hasher.update(if relay.enable_ipv6 { b"v6:1\n" } else { b"v6:0\n" });
    hasher.update(if has_ipv4_route() { b"v4:1\n" } else { b"v4:0\n" });
    hasher.update(if is_cached_tun_active() {
      b"tun:1\n"
    } else {
      b"tun:0\n"
    });
    hasher.update(bypass_iface.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\n");
    hasher.update(active_bypass_ipv4.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\n");
    hasher.update(bypass_dns_server.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\n");
    hasher.update(
      get_cached_direct_doh_server()
        .as_deref()
        .unwrap_or("")
        .as_bytes(),
    );
    hasher.update(b"\n");
    for (pid, node, bypass) in &flat_items {
      hasher.update(pid.as_bytes());
      hasher.update(b"|");
      hasher.update(node.id.as_bytes());
      hasher.update(b"|");
      hasher.update(if *bypass { b"1" } else { b"0" });
      hasher.update(b"|");
      hasher.update(node.outbound.to_string().as_bytes());
      if !node.dns_servers.is_empty() {
        hasher.update(b"|dns:");
        hasher.update(node.dns_servers.join(",").as_bytes());
      }
      hasher.update(b"\n");
    }
    if let Some(ref rs) = relay_spec {
      hasher.update(b"RELAY|");
      hasher.update(if rs.bypass_tun { b"1" } else { b"0" });
      hasher.update(b"|");
      hasher.update(rs.outbound.to_string().as_bytes());
      if !rs.dns_servers.is_empty() {
        hasher.update(b"|dns:");
        hasher.update(rs.dns_servers.join(",").as_bytes());
      }
      hasher.update(b"\n");
    }
    for cs in &chained_specs {
      hasher.update(b"CHAIN|");
      hasher.update(cs.account_uuid.as_bytes());
      hasher.update(b"|");
      hasher.update(cs.landing_url.as_bytes());
      if let Some(ref ov) = cs.relay_override {
        hasher.update(b"|OV|");
        hasher.update(if ov.bypass_tun { b"1" } else { b"0" });
        hasher.update(b"|");
        hasher.update(ov.outbound.to_string().as_bytes());
      }
      hasher.update(b"\n");
    }
    let next_hash = format!("{:x}", hasher.finalize());

    {
      let lock = CHILD_STATE.get_or_init(|| Mutex::new(None));
      if let Ok(mut guard) = lock.lock() {
        if let Some(ref mut existing) = *guard {
          if existing.config_hash == next_hash && matches!(existing.child.try_wait(), Ok(None)) {
            let fp_lock = LAST_ROUTE_FINGERPRINT.get_or_init(|| Mutex::new(None));
            if let Ok(mut fp_guard) = fp_lock.lock() {
              *fp_guard = route_fp;
            }
            return Ok(());
          }
        }
      }
    }

    let bin = resolve_singbox_binary()?;
    let rt_dir = runtime_dir(app)?;

    let mut active_items = flat_items;
    let mut next_skipped: HashMap<(String, String), String> = HashMap::new();
    if !active_items.is_empty() {
      let node_owned: Vec<SubscriptionNode> =
        active_items.iter().map(|(_, n, _)| (*n).clone()).collect();
      if check_nodes_subset_async(
        rt_dir.clone(),
        bin.clone(),
        node_owned.clone(),
        bypass_iface.clone(),
        relay.enable_ipv6,
      )
      .await
      .is_err()
      {
        let (valid_indices, invalid_indices) = partition_valid_nodes_desktop_async(
          rt_dir.clone(),
          bin.clone(),
          node_owned,
          bypass_iface.clone(),
          relay.enable_ipv6,
        )
        .await?;
        for (idx, reason) in &invalid_indices {
          let (pid, n, _) = &active_items[*idx];
          eprintln!("[sing-box] skipped invalid node {} ({}): {}", n.name, n.protocol, reason);
          next_skipped.insert((pid.clone(), n.id.clone()), reason.clone());
        }
        active_items = valid_indices
          .into_iter()
          .map(|i| active_items[i].clone())
          .collect();
        if active_items.is_empty() && relay_spec.is_none() && chained_specs.is_empty() {
          shutdown_all();
          let skipped_lock =
            POOL_SKIPPED_NODES.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
          if let Ok(mut w) = skipped_lock.write() {
            *w = next_skipped;
          }
          let first_reason = invalid_indices
            .first()
            .map(|(_, r)| r.as_str())
            .unwrap_or("节点配置无效");
          return Err(format!("订阅节点均未通过 sing-box 校验: {first_reason}"));
        }
        let skipped_lock =
          POOL_SKIPPED_NODES.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
        if let Ok(mut w) = skipped_lock.write() {
          *w = next_skipped.clone();
        }
      }
    }
    let skipped_lock = POOL_SKIPPED_NODES.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
    if let Ok(mut w) = skipped_lock.write() {
      *w = next_skipped;
    }

    let total_ports = active_items.len()
      + if relay_spec.is_some() { 1 } else { 0 }
      + chained_specs.len()
      + 1;

    let mut last_start_err: Option<String> = None;
    let mut started_tuple: Option<(Vec<u16>, Option<u16>, Vec<u16>, u16, PathBuf, Child)> = None;
    let mut use_clash_api = true;
    for attempt in 0..3 {
      let ports = allocate_free_ports(total_ports)?;
      let pool_ports = ports[..active_items.len()].to_vec();
      let mut cursor = active_items.len();
      let relay_port = if relay_spec.is_some() {
        let p = ports[cursor];
        cursor += 1;
        Some(p)
      } else {
        None
      };
      let chain_ports = ports[cursor..cursor + chained_specs.len()].to_vec();
      let clash_api_port = if use_clash_api {
        ports[cursor + chained_specs.len()]
      } else {
        0
      };
      let wait_ports: Vec<u16> = if use_clash_api {
        ports.clone()
      } else {
        ports[..cursor + chained_specs.len()].to_vec()
      };

      let cfg_entries: Vec<(u16, &SubscriptionNode, bool)> = pool_ports
        .iter()
        .zip(active_items.iter())
        .map(|(p, (_, n, bypass))| (*p, *n, *bypass))
        .collect();
      let chained_entries: Vec<(u16, &ChainedAccountSpec)> = chain_ports
        .iter()
        .zip(chained_specs.iter())
        .map(|(p, s)| (*p, s))
        .collect();
      let cfg_json = build_singbox_config_ext(
        &cfg_entries,
        relay_spec.as_ref(),
        relay_port,
        &chained_entries,
        bypass_iface.as_deref().map(SingboxBypassTarget::Interface),
        relay.enable_ipv6,
        use_clash_api.then_some(clash_api_port),
        bypass_dns_server.as_deref(),
      );
      let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
      let cfg_path = rt_dir.join(format!("sing-box-runtime-{seq}.json"));
      let cfg_bytes =
        serde_json::to_vec_pretty(&cfg_json).map_err(|e| format!("序列化 sing-box 配置失败: {e}"))?;
      std::fs::write(&cfg_path, cfg_bytes)
        .map_err(|e| format!("写入 sing-box 配置失败: {e}"))?;

      let mut child = match spawn_singbox_process(&bin, &cfg_path) {
        Ok(c) => c,
        Err(err) => {
          let _ = std::fs::remove_file(&cfg_path);
          last_start_err = Some(err);
          continue;
        }
      };
      if let Err(err) = wait_ports_ready(&wait_ports, &mut child).await {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&cfg_path);
        let low = err.to_ascii_lowercase();
        if use_clash_api && (low.contains("clash api") || low.contains("clash_api")) {
          use_clash_api = false;
        }
        last_start_err = Some(err);
        if attempt < 2 {
          tokio::time::sleep(Duration::from_millis(80)).await;
        }
        continue;
      }
      started_tuple = Some((pool_ports, relay_port, chain_ports, clash_api_port, cfg_path, child));
      break;
    }

    let Some((pool_ports, relay_port, chain_ports, clash_api_port, cfg_path, mut child)) = started_tuple else {
      return Err(last_start_err.unwrap_or_else(|| "启动 sing-box 内核失败".to_string()));
    };
    let _ = spawn_stderr_drainer(&mut child, true);

    let mut next_map: HashMap<String, Vec<PoolLocalNode>> = HashMap::new();
    let mut node_outbound_tags: HashMap<(String, String), (String, String, bool)> = HashMap::new();
    for (idx, ((pid, node, uses_bypass), port)) in active_items.iter().zip(pool_ports.iter()).enumerate() {
      let mut ob_hasher = Sha256::new();
      ob_hasher.update(node.outbound.to_string().as_bytes());
      if !node.dns_servers.is_empty() {
        ob_hasher.update(b"|dns:");
        ob_hasher.update(node.dns_servers.join(",").as_bytes());
      }
      let ob_hash = format!("{:x}", ob_hasher.finalize());
      node_outbound_tags.insert(
        (pid.clone(), node.id.clone()),
        (format!("out_{idx}"), ob_hash, *uses_bypass),
      );
      if let Ok(u) = Url::parse(&format!("http://127.0.0.1:{port}")) {
        next_map.entry(pid.clone()).or_default().push(PoolLocalNode {
          node_id: node.id.clone(),
          name: node.name.clone(),
          url: u,
        });
      }
    }

    let next_relay_url = relay_port.and_then(|p| Url::parse(&format!("http://127.0.0.1:{p}")).ok());
    let mut next_chained_map: HashMap<String, Url> = HashMap::new();
    for (spec, port) in chained_specs.iter().zip(chain_ports.iter()) {
      if let Ok(u) = Url::parse(&format!("http://127.0.0.1:{port}")) {
        next_chained_map.insert(spec.account_uuid.clone(), u);
      }
    }

    let url_lock = POOL_LOCAL_URLS.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
    if let Ok(mut w) = url_lock.write() {
      *w = next_map;
    }
    let relay_lock = RELAY_LOCAL_URL.get_or_init(|| std::sync::RwLock::new(None));
    if let Ok(mut w) = relay_lock.write() {
      *w = next_relay_url;
    }
    let chain_lock = CHAINED_ACCOUNT_URLS.get_or_init(|| std::sync::RwLock::new(HashMap::new()));
    if let Ok(mut w) = chain_lock.write() {
      *w = next_chained_map;
    }

    let mut all_ports: Vec<u16> = Vec::with_capacity(
      pool_ports.len() + usize::from(relay_port.is_some()) + chain_ports.len() + usize::from(clash_api_port > 0),
    );
    all_ports.extend_from_slice(&pool_ports);
    if let Some(rp) = relay_port {
      all_ports.push(rp);
    }
    all_ports.extend_from_slice(&chain_ports);
    if clash_api_port > 0 {
      all_ports.push(clash_api_port);
    }

    let prev_child = {
      let child_lock = CHILD_STATE.get_or_init(|| Mutex::new(None));
      child_lock.lock().ok().and_then(|mut guard| {
        guard.replace(ManagedChild {
          config_hash: next_hash,
          config_path: cfg_path,
          bin_path: bin,
          ports: all_ports,
          clash_api_port,
          bypass_iface,
          enable_ipv6: relay.enable_ipv6,
          node_outbound_tags,
          child,
        })
      })
    };
    if let Some(mut old) = prev_child {
      let _ = old.child.kill();
      let _ = old.child.wait();
      let _ = std::fs::remove_file(&old.config_path);
    }
    {
      let fp_lock = LAST_ROUTE_FINGERPRINT.get_or_init(|| Mutex::new(None));
      if let Ok(mut fp_guard) = fp_lock.lock() {
        *fp_guard = route_fp;
      }
    }
    ensure_watchdog_started();

    Ok(())
  }

  pub async fn probe_chained_proxy_temp_with_guard(
    app: &AppHandle,
    relay_spec: &RelayOutboundSpec,
    landing_url: &str,
    entry_url: &str,
    enable_ipv6: bool,
    bypass_iface: Option<&str>,
    bypass_dns_server: Option<&str>,
  ) -> Result<(crate::platform::ProxyTestResult, String, Option<ChildGuard>), String> {
    let _ = build_manual_proxy_outbound(landing_url, "out_chain_0", Some("out_relay"), None)?;
    let landing_target = Url::parse(landing_url)
      .ok()
      .and_then(|u| {
        u.host_str().map(|h| match u.port() {
          Some(p) => format!("{h}:{p}"),
          None => h.to_string(),
        })
      })
      .unwrap_or_else(|| "落地代理".to_string());
    let target_host = Url::parse(entry_url)
      .ok()
      .and_then(|u| u.host_str().map(str::to_string))
      .unwrap_or_default();
    let _ = target_host;
    let bin = resolve_singbox_binary()?;
    let port = *allocate_free_ports(1)?
      .first()
      .ok_or_else(|| "分配本地链式测速端口失败".to_string())?;
    let chain_spec = ChainedAccountSpec {
      account_uuid: "probe".to_string(),
      landing_url: landing_url.to_string(),
      relay_override: None,
    };
    let chained = [(port, &chain_spec)];
    let cfg_json = build_singbox_config_ext(
      &[],
      Some(relay_spec),
      None,
      &chained,
      bypass_iface.map(SingboxBypassTarget::Interface),
      enable_ipv6,
      None,
      bypass_dns_server,
    );
    let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
    let cfg_path = runtime_dir(app)?.join(format!("sing-box-chain-test-{seq}.json"));
    let cfg_bytes =
      serde_json::to_vec_pretty(&cfg_json).map_err(|e| format!("序列化链式测速配置失败: {e}"))?;
    std::fs::write(&cfg_path, cfg_bytes)
      .map_err(|e| format!("写入链式测速配置失败: {e}"))?;

    let child = match spawn_singbox_process(&bin, &cfg_path) {
      Ok(c) => c,
      Err(err) => {
        let _ = std::fs::remove_file(&cfg_path);
        return Err(err);
      }
    };
    let mut guard = ChildGuard::new(child, cfg_path);
    if let Some(c) = guard.child_mut() {
      if let Err(err) = wait_ports_ready(&[port], c).await {
        return Err(err);
      }
    }
    let drainer = guard.child_mut().and_then(|c| spawn_stderr_drainer(c, false));

    let local_proxy = format!("http://127.0.0.1:{port}");
    let mut result = crate::platform::test_account_proxy(entry_url, &local_proxy).await?;

    if !result.ok {
      drop(guard);
      let stderr_buf = if let Some((buf, handle)) = drainer {
        let _ = handle.join();
        buf
      } else {
        None
      };
      if let Some(hint) = stderr_buf
        .as_ref()
        .and_then(|b| b.lock().ok())
        .and_then(|lines| lines.last().cloned())
      {
        if !result.message.contains(&hint) {
          result.message = format!("{} · 内核日志: {hint}", result.message);
        }
      }
      let route_tag = format!("中转({}) → 落地({landing_target})", relay_spec.label);
      let mut out = apply_probe_route_info(result, &route_tag, None);
      out.relay_label = Some(relay_spec.label.clone());
      out.landing_label = Some(landing_target);
      return Ok((out, local_proxy, None));
    }

    let route_tag = format!("中转({}) → 落地({landing_target})", relay_spec.label);
    result.route_label = Some(route_tag.clone());
    result.relay_label = Some(relay_spec.label.clone());
    result.landing_label = Some(landing_target);
    result.message = format!("{route_tag} · {}", result.message);
    Ok((result, local_proxy, Some(guard)))
  }

  #[allow(dead_code)]
  pub async fn probe_chained_proxy_temp(
    app: &AppHandle,
    relay_spec: &RelayOutboundSpec,
    landing_url: &str,
    entry_url: &str,
    enable_ipv6: bool,
  ) -> Result<crate::platform::ProxyTestResult, String> {
    let (bypass_iface, bypass_dns, diag) =
      evaluate_bypass_diag(relay_spec.bypass_tun, enable_ipv6).await;
    let (mut out, local_proxy, guard) = probe_chained_proxy_temp_with_guard(
      app,
      relay_spec,
      landing_url,
      entry_url,
      enable_ipv6,
      bypass_iface.as_deref(),
      bypass_dns.as_deref(),
    )
    .await?;
    let exit_info = if out.ok {
      crate::platform::probe_proxy_exit_ip(&local_proxy).await
    } else {
      None
    };
    drop(guard);
    if let Some((ip, loc)) = exit_info {
      out.exit_ip = Some(ip);
      out.exit_location = loc;
    }
    out.network_diag = Some(diag);
    Ok(out)
  }

  pub async fn probe_subscription_node_temp_with_guard(
    app: &AppHandle,
    node: &SubscriptionNode,
    entry_url: &str,
    bypass_iface: Option<&str>,
    bypass_dns_server: Option<&str>,
    enable_ipv6: bool,
    route_tag: &str,
  ) -> Result<(crate::platform::ProxyTestResult, String, Option<ChildGuard>), String> {
    let bin = resolve_singbox_binary()?;
    let rt_dir = runtime_dir(app)?;
    if let Err(err) = check_nodes_subset_async(
      rt_dir.clone(),
      bin.clone(),
      vec![node.clone()],
      bypass_iface.map(ToString::to_string),
      enable_ipv6,
    )
    .await
    {
      return Err(format!("节点「{}」未通过 sing-box 校验：{err}", node.name));
    }

    let port = *allocate_free_ports(1)?
      .first()
      .ok_or_else(|| "分配本地测速端口失败".to_string())?;
    let use_bypass = bypass_iface.is_some();
    let cfg_json = build_singbox_config_ext(
      &[(port, node, use_bypass)],
      None,
      None,
      &[],
      bypass_iface.map(SingboxBypassTarget::Interface),
      enable_ipv6,
      None,
      bypass_dns_server,
    );
    let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
    let cfg_path = rt_dir.join(format!("sing-box-node-test-{seq}.json"));
    let cfg_bytes =
      serde_json::to_vec_pretty(&cfg_json).map_err(|e| format!("序列化节点测速配置失败: {e}"))?;
    std::fs::write(&cfg_path, cfg_bytes)
      .map_err(|e| format!("写入节点测速配置失败: {e}"))?;

    let child = match spawn_singbox_process(&bin, &cfg_path) {
      Ok(c) => c,
      Err(err) => {
        let _ = std::fs::remove_file(&cfg_path);
        return Err(err);
      }
    };
    let mut guard = ChildGuard::new(child, cfg_path);
    if let Some(c) = guard.child_mut() {
      if let Err(err) = wait_ports_ready(&[port], c).await {
        return Err(err);
      }
    }
    let drainer = guard.child_mut().and_then(|c| spawn_stderr_drainer(c, false));

    let local_proxy = format!("http://127.0.0.1:{port}");
    let mut result = crate::platform::test_account_proxy(entry_url, &local_proxy).await?;

    if !result.ok {
      drop(guard);
      let stderr_buf = if let Some((buf, handle)) = drainer {
        let _ = handle.join();
        buf
      } else {
        None
      };
      if let Some(hint) = stderr_buf
        .as_ref()
        .and_then(|b| b.lock().ok())
        .and_then(|lines| lines.last().cloned())
      {
        if !result.message.contains(&hint) {
          result.message = format!("{} · 内核日志: {hint}", result.message);
        }
      }
      let mut out = apply_probe_route_info(result, route_tag, None);
      out.landing_label = Some(node.name.clone());
      return Ok((out, local_proxy, None));
    }

    result.route_label = Some(route_tag.to_string());
    result.landing_label = Some(node.name.clone());
    result.message = format!("{route_tag} · {}", result.message);
    Ok((result, local_proxy, Some(guard)))
  }

  #[allow(dead_code)]
  pub async fn probe_subscription_node_temp(
    app: &AppHandle,
    node: &SubscriptionNode,
    entry_url: &str,
    bypass_tun: bool,
    enable_ipv6: bool,
    route_tag: &str,
  ) -> Result<crate::platform::ProxyTestResult, String> {
    let (bypass_iface, bypass_dns, diag) = evaluate_bypass_diag(bypass_tun, enable_ipv6).await;
    let (mut out, local_proxy, guard) = probe_subscription_node_temp_with_guard(
      app,
      node,
      entry_url,
      bypass_iface.as_deref(),
      bypass_dns.as_deref(),
      enable_ipv6,
      route_tag,
    )
    .await?;
    let exit_info = if out.ok {
      crate::platform::probe_proxy_exit_ip(&local_proxy).await
    } else {
      None
    };
    drop(guard);
    if let Some((ip, loc)) = exit_info {
      out.exit_ip = Some(ip);
      out.exit_location = loc;
    }
    out.network_diag = Some(diag);
    Ok(out)
  }

  fn emit_pool_test_item(
    app: &AppHandle,
    progress: Option<&PoolTestProgressCtx>,
    node_id: &str,
    label: &str,
    outcome: &Result<(u64, String), String>,
  ) {
    let Some(ctx) = progress else {
      return;
    };
    use tauri::Emitter;
    let done = ctx.completed.fetch_add(1, Ordering::SeqCst) + 1;
    let out_node_id = if node_id.starts_with("manual:") {
      None
    } else {
      Some(node_id)
    };
    let (ok, ms, msg) = match outcome {
      Ok((latency, m)) => (true, *latency, m.as_str()),
      Err(err) => (false, 0u64, err.as_str()),
    };
    let _ = app.emit_to(
      "manager",
      "proxy-pool-test-progress",
      json!({
        "runId": ctx.run_id,
        "phase": "item",
        "total": ctx.total,
        "completed": done.min(ctx.total),
        "nodeId": out_node_id,
        "proxy": label,
        "ok": ok,
        "latencyMs": ms,
        "message": msg,
      }),
    );
  }

  const DELAY_PROBE_URL_ENCODED: &str = "http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204";

  fn get_persistent_clash_api_info(
    bypass_iface: Option<&str>,
    enable_ipv6: bool,
  ) -> Option<(u16, HashMap<String, (String, String, bool)>)> {
    let lock = CHILD_STATE.get()?;
    let mut guard = lock.lock().ok()?;
    let managed = guard.as_mut()?;
    if !matches!(managed.child.try_wait(), Ok(None)) {
      return None;
    }
    if managed.clash_api_port == 0 {
      return None;
    }
    if managed.bypass_iface.as_deref() != bypass_iface || managed.enable_ipv6 != enable_ipv6 {
      return None;
    }
    let mut by_node_id = HashMap::with_capacity(managed.node_outbound_tags.len());
    for ((_pid, nid), meta) in &managed.node_outbound_tags {
      by_node_id.entry(nid.clone()).or_insert_with(|| meta.clone());
    }
    Some((managed.clash_api_port, by_node_id))
  }

  async fn probe_clash_api_delays(
    app: &AppHandle,
    clash_api_port: u16,
    items: Vec<(String, String, String)>,
    bypass_tag: &str,
    progress: Option<&PoolTestProgressCtx>,
  ) -> Result<Vec<(String, String, Result<(u64, String), String>)>, String> {
    let client = crate::platform::new_reqwest_client_builder_with_alpn(true)
      .http1_only()
      .no_proxy()
      .connect_timeout(Duration::from_millis(1500))
      .timeout(Duration::from_millis(6000))
      .build()
      .map_err(|e| format!("初始化测速客户端失败: {e}"))?;

    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
    let mut tasks = Vec::with_capacity(items.len());
    for (node_id, label, out_tag) in items {
      let cli = client.clone();
      let permit_sem = std::sync::Arc::clone(&sem);
      let suffix = bypass_tag.to_string();
      let app_item = app.clone();
      let progress_item = progress.cloned();
      tasks.push(tokio::spawn(async move {
        let _permit = permit_sem.acquire_owned().await;
        let api_url = format!(
          "http://127.0.0.1:{clash_api_port}/proxies/{out_tag}/delay?url={DELAY_PROBE_URL_ENCODED}&timeout=4500"
        );
        let final_res: Result<(u64, String), String> = match cli.get(&api_url).send().await {
          Ok(resp) => {
            let status = resp.status();
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            if status.is_success() {
              if let Some(delay) = body.get("delay").and_then(|v| v.as_u64()).filter(|d| *d > 0) {
                Ok((delay, format!("节点连通 · 延迟 {delay}ms{suffix}")))
              } else {
                Err("测速未返回有效延迟".to_string())
              }
            } else {
              let msg = body.get("message").and_then(|v| v.as_str()).unwrap_or("");
              if status.as_u16() == 504 || msg.eq_ignore_ascii_case("Timeout") {
                Err("节点连接超时".to_string())
              } else if !msg.is_empty() {
                Err(format!("节点不可用: {msg}"))
              } else {
                Err(format!("节点不可用 (HTTP {})", status.as_u16()))
              }
            }
          }
          Err(err) => {
            if err.is_timeout() {
              Err("节点连接超时".to_string())
            } else if err.is_connect() {
              Err("本地测速进程连接失败".to_string())
            } else {
              Err(format!("测速请求失败: {}", err.without_url()))
            }
          }
        };
        emit_pool_test_item(&app_item, progress_item.as_ref(), &node_id, &label, &final_res);
        (node_id, label, final_res)
      }));
    }

    let mut results = Vec::with_capacity(tasks.len());
    for t in tasks {
      if let Ok(item) = t.await {
        results.push(item);
      }
    }
    Ok(results)
  }

  async fn run_singbox_test_batch(
    app: &AppHandle,
    bin: &PathBuf,
    active: &[&SubscriptionNode],
    bypass_iface: Option<&str>,
    bypass_dns_server: Option<&str>,
    enable_ipv6: bool,
    progress: Option<&PoolTestProgressCtx>,
  ) -> Result<Vec<(String, String, Result<(u64, String), String>)>, String> {
    let rt_dir = runtime_dir(app)?;
    let mut invalid_results: Vec<(String, String, Result<(u64, String), String>)> = Vec::new();
    let active_owned: Vec<SubscriptionNode> = active.iter().map(|n| (*n).clone()).collect();
    let valid_nodes: Vec<SubscriptionNode> = if check_nodes_subset_async(
      rt_dir.clone(),
      bin.clone(),
      active_owned.clone(),
      bypass_iface.map(ToString::to_string),
      enable_ipv6,
    )
    .await
    .is_ok()
    {
      active_owned
    } else {
      let (valid_idx, invalid_idx) = partition_valid_nodes_desktop_async(
        rt_dir.clone(),
        bin.clone(),
        active_owned.clone(),
        bypass_iface.map(ToString::to_string),
        enable_ipv6,
      )
      .await?;
      for (i, reason) in invalid_idx {
        let node = &active_owned[i];
        let label = format!("[{}] {}", node.protocol.to_ascii_uppercase(), node.name);
        let outcome = Err(format!("节点配置无效: {reason}"));
        emit_pool_test_item(app, progress, &node.id, &label, &outcome);
        invalid_results.push((node.id.clone(), label, outcome));
      }
      valid_idx.into_iter().map(|i| active_owned[i].clone()).collect()
    };

    if valid_nodes.is_empty() {
      return Ok(invalid_results);
    }

    let clash_api_port = *allocate_free_ports(1)?
      .first()
      .ok_or_else(|| "分配本地测速端口失败".to_string())?;
    let valid_refs: Vec<&SubscriptionNode> = valid_nodes.iter().collect();
    let cfg_json = build_singbox_test_config_with_dns(
      &valid_refs,
      clash_api_port,
      bypass_iface,
      enable_ipv6,
      bypass_dns_server,
    );
    let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
    let cfg_path = rt_dir.join(format!("sing-box-test-{seq}.json"));
    let cfg_bytes =
      serde_json::to_vec_pretty(&cfg_json).map_err(|e| format!("序列化测速配置失败: {e}"))?;
    std::fs::write(&cfg_path, cfg_bytes)
      .map_err(|e| format!("写入测速配置失败: {e}"))?;

    let child = match spawn_singbox_process(bin, &cfg_path) {
      Ok(c) => c,
      Err(err) => {
        let _ = std::fs::remove_file(&cfg_path);
        return Err(err);
      }
    };
    let mut guard = ChildGuard::new(child, cfg_path);
    if let Some(c) = guard.child_mut() {
      if let Err(err) = wait_ports_ready(&[clash_api_port], c).await {
        return Err(err);
      }
    }
    let _batch_drainer = guard.child_mut().and_then(|c| spawn_stderr_drainer(c, false));

    let bypass_tag = if bypass_iface.is_some() {
      "（已绕过 TUN）"
    } else {
      ""
    };
    let items: Vec<(String, String, String)> = valid_nodes
      .iter()
      .enumerate()
      .map(|(idx, node)| {
        (
          node.id.clone(),
          format!("[{}] {}", node.protocol.to_ascii_uppercase(), node.name),
          format!("out_{idx}"),
        )
      })
      .collect();
    let mut results =
      probe_clash_api_delays(app, clash_api_port, items, bypass_tag, progress).await?;
    results.extend(invalid_results);
    drop(guard);
    Ok(results)
  }

  async fn run_singbox_target_test_batch(
    app: &AppHandle,
    bin: &PathBuf,
    active: &[&SubscriptionNode],
    bypass_iface: Option<&str>,
    bypass_dns_server: Option<&str>,
    enable_ipv6: bool,
    target_url: &str,
    progress: Option<&PoolTestProgressCtx>,
  ) -> Result<Vec<(String, String, Result<(u64, String), String>)>, String> {
    let rt_dir = runtime_dir(app)?;
    let mut invalid_results: Vec<(String, String, Result<(u64, String), String>)> = Vec::new();
    let active_owned: Vec<SubscriptionNode> = active.iter().map(|n| (*n).clone()).collect();
    let valid_nodes: Vec<SubscriptionNode> = if check_nodes_subset_async(
      rt_dir.clone(),
      bin.clone(),
      active_owned.clone(),
      bypass_iface.map(ToString::to_string),
      enable_ipv6,
    )
    .await
    .is_ok()
    {
      active_owned
    } else {
      let (valid_idx, invalid_idx) = partition_valid_nodes_desktop_async(
        rt_dir.clone(),
        bin.clone(),
        active_owned.clone(),
        bypass_iface.map(ToString::to_string),
        enable_ipv6,
      )
      .await?;
      for (i, reason) in invalid_idx {
        let node = &active_owned[i];
        let label = format!("[{}] {}", node.protocol.to_ascii_uppercase(), node.name);
        let outcome = Err(format!("节点配置无效: {reason}"));
        emit_pool_test_item(app, progress, &node.id, &label, &outcome);
        invalid_results.push((node.id.clone(), label, outcome));
      }
      valid_idx.into_iter().map(|i| active_owned[i].clone()).collect()
    };

    if valid_nodes.is_empty() {
      return Ok(invalid_results);
    }

    let bypass_tag = if bypass_iface.is_some() {
      "（已绕过 TUN）"
    } else {
      ""
    };
    let mut results = Vec::with_capacity(valid_nodes.len() + invalid_results.len());
    results.extend(invalid_results);

    for batch in valid_nodes.chunks(24) {
      let ports = allocate_free_ports(batch.len())?;
      let entries: Vec<(u16, &SubscriptionNode, bool)> = batch
        .iter()
        .zip(ports.iter().copied())
        .map(|(node, port)| (port, node, bypass_iface.is_some()))
        .collect();
      let cfg_json = build_singbox_config_ext(
        &entries,
        None,
        None,
        &[],
        bypass_iface.map(SingboxBypassTarget::Interface),
        enable_ipv6,
        None,
        bypass_dns_server,
      );
      let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
      let cfg_path = rt_dir.join(format!("sing-box-target-test-{seq}.json"));
      let cfg_bytes =
        serde_json::to_vec_pretty(&cfg_json).map_err(|e| format!("序列化目标站测速配置失败: {e}"))?;
      std::fs::write(&cfg_path, cfg_bytes)
        .map_err(|e| format!("写入目标站测速配置失败: {e}"))?;

      let child = match spawn_singbox_process(bin, &cfg_path) {
        Ok(c) => c,
        Err(err) => {
          let _ = std::fs::remove_file(&cfg_path);
          return Err(err);
        }
      };
      let mut guard = ChildGuard::new(child, cfg_path);
      if let Some(c) = guard.child_mut() {
        if let Err(err) = wait_ports_ready(&ports, c).await {
          return Err(err);
        }
      }
      let _drainer = guard.child_mut().and_then(|c| spawn_stderr_drainer(c, false));

      let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
      let mut tasks = Vec::with_capacity(batch.len());
      for (node, port) in batch.iter().zip(ports.iter().copied()) {
        let node_id = node.id.clone();
        let label = format!("[{}] {}", node.protocol.to_ascii_uppercase(), node.name);
        let url_owned = target_url.to_string();
        let permit_sem = std::sync::Arc::clone(&sem);
        let suffix = bypass_tag.to_string();
        let app_item = app.clone();
        let progress_item = progress.cloned();
        tasks.push(tokio::spawn(async move {
          let _permit = permit_sem.acquire_owned().await;
          let local_proxy = format!("http://127.0.0.1:{port}");
          let outcome = crate::platform::test_proxy_node_for_target_with_options(
            &local_proxy,
            Some(&url_owned),
            true,
          )
          .await
          .and_then(|res| {
            if res.ok {
              Ok((res.latency_ms, format!("{}{}", res.message, suffix)))
            } else {
              Err(res.message)
            }
          });
          emit_pool_test_item(&app_item, progress_item.as_ref(), &node_id, &label, &outcome);
          (node_id, label, outcome)
        }));
      }
      for t in tasks {
        if let Ok(item) = t.await {
          results.push(item);
        }
      }
      drop(guard);
    }

    Ok(results)
  }

  pub async fn test_subscription_nodes_temp_with_diag(
    app: &AppHandle,
    nodes: &[SubscriptionNode],
    bypass_iface: Option<&str>,
    bypass_dns_server: Option<&str>,
    enable_ipv6: bool,
    target_url: Option<&str>,
    progress: Option<&PoolTestProgressCtx>,
  ) -> Result<Vec<(String, String, Result<(u64, String), String>)>, String> {
    let active: Vec<&SubscriptionNode> = nodes.iter().filter(|n| n.enabled).collect();
    if active.is_empty() {
      return Ok(Vec::new());
    }

    let clean_target = target_url.map(str::trim).filter(|s| !s.is_empty());
    if let Some(url) = clean_target {
      let bin = resolve_singbox_binary()?;
      return run_singbox_target_test_batch(
        app,
        &bin,
        &active,
        bypass_iface,
        bypass_dns_server,
        enable_ipv6,
        url,
        progress,
      )
      .await;
    }

    let bypass_tag = if bypass_iface.is_some() {
      "（已绕过 TUN）"
    } else {
      ""
    };
    let mut results = Vec::with_capacity(active.len());
    let mut remaining: Vec<&SubscriptionNode> = Vec::new();
    let want_bypass = bypass_iface.is_some();
    if let Some((api_port, tag_map)) = get_persistent_clash_api_info(bypass_iface, enable_ipv6) {
      let mut reused = Vec::new();
      let mut reused_nodes: HashMap<String, &SubscriptionNode> = HashMap::new();
      for node in &active {
        let mut ob_hasher = Sha256::new();
        ob_hasher.update(node.outbound.to_string().as_bytes());
        if !node.dns_servers.is_empty() {
          ob_hasher.update(b"|dns:");
          ob_hasher.update(node.dns_servers.join(",").as_bytes());
        }
        let ob_hash = format!("{:x}", ob_hasher.finalize());
        if let Some((tag, saved_hash, saved_bypass)) = tag_map.get(&node.id) {
          if *saved_hash == ob_hash && *saved_bypass == want_bypass {
            reused.push((
              node.id.clone(),
              format!("[{}] {}", node.protocol.to_ascii_uppercase(), node.name),
              tag.clone(),
            ));
            reused_nodes.insert(node.id.clone(), *node);
            continue;
          }
        }
        remaining.push(*node);
      }
      if !reused.is_empty() {
        let reused_res =
          probe_clash_api_delays(app, api_port, reused, bypass_tag, None).await?;
        for (nid, label, outcome) in reused_res {
          let is_conn_err = outcome
            .as_ref()
            .err()
            .is_some_and(|e| e.contains("本地测速进程连接失败"));
          if is_conn_err {
            if let Some(node) = reused_nodes.get(&nid) {
              remaining.push(*node);
              continue;
            }
          }
          emit_pool_test_item(app, progress, &nid, &label, &outcome);
          results.push((nid, label, outcome));
        }
      }
    } else {
      remaining = active;
    }

    if !remaining.is_empty() {
      let bin = resolve_singbox_binary()?;
      let temp_res = run_singbox_test_batch(
        app,
        &bin,
        &remaining,
        bypass_iface,
        bypass_dns_server,
        enable_ipv6,
        progress,
      )
      .await?;
      results.extend(temp_res);
    }
    Ok(results)
  }

  #[allow(dead_code)]
  pub async fn test_subscription_nodes_temp_with_progress(
    app: &AppHandle,
    nodes: &[SubscriptionNode],
    bypass_tun: bool,
    enable_ipv6: bool,
    target_url: Option<&str>,
    progress: Option<&PoolTestProgressCtx>,
  ) -> Result<Vec<(String, String, Result<(u64, String), String>)>, String> {
    let (bypass_iface, bypass_dns, _diag) = evaluate_bypass_diag(bypass_tun, enable_ipv6).await;
    test_subscription_nodes_temp_with_diag(
      app,
      nodes,
      bypass_iface.as_deref(),
      bypass_dns.as_deref(),
      enable_ipv6,
      target_url,
      progress,
    )
    .await
  }

  #[allow(dead_code)]
  pub async fn test_subscription_nodes_temp(
    app: &AppHandle,
    nodes: &[SubscriptionNode],
    bypass_tun: bool,
    enable_ipv6: bool,
    target_url: Option<&str>,
  ) -> Result<Vec<(String, String, Result<(u64, String), String>)>, String> {
    test_subscription_nodes_temp_with_progress(app, nodes, bypass_tun, enable_ipv6, target_url, None)
      .await
  }

  async fn run_chained_proxy_test_batch(
    app: &AppHandle,
    bin: &PathBuf,
    relay_spec: &RelayOutboundSpec,
    batch: &[(String, String)],
    bypass_iface: Option<&str>,
    bypass_dns_server: Option<&str>,
    enable_ipv6: bool,
    target_url: Option<&str>,
    progress: Option<&PoolTestProgressCtx>,
  ) -> Result<Vec<(String, Result<(u64, String), String>)>, String> {
    let rt_dir = runtime_dir(app)?;
    let ports = allocate_free_ports(batch.len())?;
    let chain_specs: Vec<ChainedAccountSpec> = batch
      .iter()
      .enumerate()
      .map(|(idx, (_, resolved))| ChainedAccountSpec {
        account_uuid: format!("pool-probe-{idx}"),
        landing_url: resolved.clone(),
        relay_override: None,
      })
      .collect();
    let chained_entries: Vec<(u16, &ChainedAccountSpec)> = ports
      .iter()
      .copied()
      .zip(chain_specs.iter())
      .collect();
    let cfg_json = build_singbox_config_ext(
      &[],
      Some(relay_spec),
      None,
      &chained_entries,
      bypass_iface.map(SingboxBypassTarget::Interface),
      enable_ipv6,
      None,
      bypass_dns_server,
    );
    let seq = CONFIG_SEQ.fetch_add(1, Ordering::Relaxed);
    let cfg_path = rt_dir.join(format!("sing-box-chain-test-{seq}.json"));
    let cfg_bytes = serde_json::to_vec_pretty(&cfg_json)
      .map_err(|e| format!("序列化链式测速配置失败: {e}"))?;
    std::fs::write(&cfg_path, cfg_bytes)
      .map_err(|e| format!("写入链式测速配置失败: {e}"))?;

    let child = match spawn_singbox_process(bin, &cfg_path) {
      Ok(c) => c,
      Err(err) => {
        let _ = std::fs::remove_file(&cfg_path);
        return Err(err);
      }
    };
    let mut guard = ChildGuard::new(child, cfg_path);
    if let Some(c) = guard.child_mut() {
      if let Err(err) = wait_ports_ready(&ports, c).await {
        return Err(err);
      }
    }
    let _drainer = guard.child_mut().and_then(|c| spawn_stderr_drainer(c, false));

    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
    let mut tasks = Vec::with_capacity(batch.len());
    let bypass_tag = if bypass_iface.is_some() {
      "（已绕过 TUN）"
    } else {
      ""
    };
    for ((raw, _), port) in batch.iter().zip(ports.iter().copied()) {
      let raw_owned = raw.clone();
      let target_owned = target_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
      let relay_label = relay_spec.label.clone();
      let suffix = bypass_tag.to_string();
      let permit_sem = std::sync::Arc::clone(&sem);
      let app_item = app.clone();
      let progress_item = progress.cloned();
      tasks.push(tokio::spawn(async move {
        let _permit = permit_sem.acquire_owned().await;
        let local_proxy = format!("http://127.0.0.1:{port}");
        let outcome = crate::platform::test_proxy_node_for_target_with_options(
          &local_proxy,
          target_owned.as_deref(),
          true,
        )
        .await
        .and_then(|res| {
          if res.ok {
            Ok((
              res.latency_ms,
              format!("{} · 经前置({relay_label}){suffix}", res.message),
            ))
          } else {
            Err(format!("{} · 经前置({relay_label})", res.message))
          }
        });
        emit_pool_test_item(
          &app_item,
          progress_item.as_ref(),
          "manual:",
          &raw_owned,
          &outcome,
        );
        (raw_owned, outcome)
      }));
    }
    let mut results = Vec::with_capacity(tasks.len());
    for t in tasks {
      if let Ok(item) = t.await {
        results.push(item);
      }
    }
    drop(guard);
    Ok(results)
  }

  pub async fn test_chained_proxies_temp_with_diag(
    app: &AppHandle,
    relay_spec: &RelayOutboundSpec,
    proxies: &[(String, String)],
    bypass_iface: Option<&str>,
    bypass_dns_server: Option<&str>,
    enable_ipv6: bool,
    target_url: Option<&str>,
    progress: Option<&PoolTestProgressCtx>,
  ) -> Result<Vec<(String, Result<(u64, String), String>)>, String> {
    if proxies.is_empty() {
      return Ok(Vec::new());
    }
    let mut chainable: Vec<(String, String)> = Vec::new();
    let mut direct_items: Vec<(String, String)> = Vec::new();
    for (raw, resolved) in proxies {
      let is_local = Url::parse(resolved)
        .ok()
        .and_then(|u| u.host_str().map(crate::proxy_bridge::is_loopback_or_private_host))
        .unwrap_or(false);
      let is_self_relay = super::proxy_matches_relay_endpoint(resolved, relay_spec);
      if !is_local
        && !is_self_relay
        && build_manual_proxy_outbound(resolved, "check", Some("out_relay"), None).is_ok()
      {
        chainable.push((raw.clone(), resolved.clone()));
      } else {
        direct_items.push((raw.clone(), resolved.clone()));
      }
    }

    let mut results: Vec<(String, Result<(u64, String), String>)> =
      Vec::with_capacity(proxies.len());
    for (raw, resolved) in direct_items {
      let outcome =
        crate::platform::test_proxy_node_for_target_with_options(&resolved, target_url, false)
          .await
          .and_then(|res| {
            if res.ok {
              Ok((res.latency_ms, res.message))
            } else {
              Err(res.message)
            }
          });
      emit_pool_test_item(app, progress, "manual:", &raw, &outcome);
      results.push((raw, outcome));
    }

    if chainable.is_empty() {
      return Ok(results);
    }
    let bin = resolve_singbox_binary()?;
    for batch in chainable.chunks(24) {
      let batch_res = match run_chained_proxy_test_batch(
        app,
        &bin,
        relay_spec,
        batch,
        bypass_iface,
        bypass_dns_server,
        enable_ipv6,
        target_url,
        progress,
      )
      .await
      {
        Ok(res) => res,
        Err(_) => {
          let mut direct_batch_res = Vec::with_capacity(batch.len());
          for (raw, resolved) in batch {
            let outcome =
              crate::platform::test_proxy_node_for_target_with_options(resolved, target_url, false)
                .await
                .and_then(|res| {
                  if res.ok {
                    Ok((res.latency_ms, res.message))
                  } else {
                    Err(res.message)
                  }
                });
            emit_pool_test_item(app, progress, "manual:", raw, &outcome);
            direct_batch_res.push((raw.clone(), outcome));
          }
          results.extend(direct_batch_res);
          continue;
        }
      };
      results.extend(batch_res);
    }
    Ok(results)
  }

  #[allow(dead_code)]
  pub async fn test_chained_proxies_temp_with_progress(
    app: &AppHandle,
    relay_spec: &RelayOutboundSpec,
    proxies: &[(String, String)],
    enable_ipv6: bool,
    target_url: Option<&str>,
    progress: Option<&PoolTestProgressCtx>,
  ) -> Result<Vec<(String, Result<(u64, String), String>)>, String> {
    let (bypass_iface, bypass_dns, _diag) =
      evaluate_bypass_diag(relay_spec.bypass_tun, enable_ipv6).await;
    test_chained_proxies_temp_with_diag(
      app,
      relay_spec,
      proxies,
      bypass_iface.as_deref(),
      bypass_dns.as_deref(),
      enable_ipv6,
      target_url,
      progress,
    )
    .await
  }
}

#[cfg(desktop)]
#[allow(unused_imports)]
pub use desktop_runtime::{
  detect_tun_and_physical_async, evaluate_bypass_diag, get_chained_account_proxy,
  get_pool_local_nodes, get_pool_local_proxies, get_relay_local_proxy,
  get_skipped_pool_node_reason, has_bypass_route_changed, is_managed_local_port, is_runtime_alive,
  probe_chained_proxy_temp, probe_chained_proxy_temp_with_guard, probe_subscription_node_temp,
  probe_subscription_node_temp_with_guard, recent_runtime_stderr_hint, shutdown_all, sync_pools,
  sync_runtime, test_chained_proxies_temp_with_diag, test_chained_proxies_temp_with_progress,
  test_subscription_nodes_temp, test_subscription_nodes_temp_with_diag,
  test_subscription_nodes_temp_with_progress, ChildGuard,
};

#[cfg(not(any(desktop, mobile)))]
pub fn is_runtime_alive() -> bool {
  true
}

#[cfg(not(any(desktop, mobile)))]
pub fn is_managed_local_port(_port: u16) -> bool {
  false
}

#[cfg(not(desktop))]
pub fn recent_runtime_stderr_hint() -> Option<String> {
  None
}

#[cfg(desktop)]
#[allow(dead_code)]
pub fn last_sync_error() -> Option<String> {
  None
}

#[cfg(mobile)]
#[path = "singbox_mobile.rs"]
mod mobile_runtime;

#[cfg(mobile)]
#[allow(unused_imports)]
pub use mobile_runtime::{
  evaluate_bypass_diag, get_chained_account_proxy, get_pool_local_nodes, get_pool_local_proxies,
  get_relay_local_proxy, get_skipped_pool_node_reason, is_managed_local_port, is_runtime_alive,
  last_sync_error, probe_chained_proxy_temp, probe_chained_proxy_temp_with_guard,
  probe_subscription_node_temp, probe_subscription_node_temp_with_guard, shutdown_all,
  sync_runtime, sync_runtime_with_options, test_chained_proxies_temp_with_diag,
  test_chained_proxies_temp_with_progress, test_subscription_nodes_temp,
  test_subscription_nodes_temp_with_diag, test_subscription_nodes_temp_with_progress,
  update_android_bypass_network, validate_subscription_nodes, ChildGuard,
};

#[cfg(not(any(desktop, mobile)))]
pub fn get_chained_account_proxy(_account_uuid: &str) -> Option<Url> {
  None
}

#[cfg(not(any(desktop, mobile)))]
#[allow(dead_code)]
pub fn get_relay_local_proxy() -> Option<Url> {
  None
}

#[cfg(not(any(desktop, mobile)))]
pub async fn probe_chained_proxy_temp(
  _app: &tauri::AppHandle,
  _relay_spec: &RelayOutboundSpec,
  _landing_url: &str,
  _entry_url: &str,
  _enable_ipv6: bool,
) -> Result<crate::platform::ProxyTestResult, String> {
  Err("当前平台不支持内置 sing-box 二级链式代理测试".to_string())
}

#[cfg(not(any(desktop, mobile)))]
pub async fn test_chained_proxies_temp_with_progress(
  _app: &tauri::AppHandle,
  _relay_spec: &RelayOutboundSpec,
  _proxies: &[(String, String)],
  _enable_ipv6: bool,
  _target_url: Option<&str>,
  _progress: Option<&PoolTestProgressCtx>,
) -> Result<Vec<(String, Result<(u64, String), String>)>, String> {
  Err("当前平台不支持内置 sing-box 二级链式代理测试".to_string())
}

#[cfg(not(any(desktop, mobile)))]
pub fn get_skipped_pool_node_reason(_pool_id: &str, _node_id: &str) -> Option<String> {
  None
}

#[cfg(not(any(desktop, mobile)))]
pub async fn probe_subscription_node_temp(
  _app: &tauri::AppHandle,
  _node: &SubscriptionNode,
  _entry_url: &str,
  _bypass_tun: bool,
  _enable_ipv6: bool,
  _route_tag: &str,
) -> Result<crate::platform::ProxyTestResult, String> {
  Err("当前平台不支持内置 sing-box 节点测速".to_string())
}

#[cfg(all(test, desktop))]
mod tests {
  use super::*;

  #[test]
  fn parse_clash_yaml_supports_all_major_protocols() {
    let yaml = r#"
proxies:
  - name: "美国-VLESS"
    type: vless
    server: us.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: sni.example.com
    client-fingerprint: chrome
    reality-opts:
      public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: abcd
  - name: "日本-VMess"
    type: vmess
    server: jp.example.com
    port: 8443
    uuid: 22222222-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    tls: true
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: jp.example.com
  - name: "香港-SS"
    type: ss
    server: hk.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
  - name: "新加坡-Trojan"
    type: trojan
    server: sg.example.com
    port: 443
    password: tpass
    sni: sg.example.com
  - name: "美西-HY2"
    type: hysteria2
    server: hy.example.com
    port: 443
    password: hpass
    sni: hy.example.com
  - name: "韩国-TUIC"
    type: tuic
    server: kr.example.com
    port: 443
    uuid: 33333333-2222-3333-4444-555555555555
    password: kpass
    sni: kr.example.com
  - name: "台湾-AnyTLS"
    type: anytls
    server: tw.example.com
    port: 443
    password: apass
    sni: tw.example.com
    skip-cert-verify: true
    client-fingerprint: chrome
"#;
    let nodes = parse_subscription_content(yaml).unwrap();
    assert_eq!(nodes.len(), 7);
    assert_eq!(nodes[0].protocol, "vless");
    assert_eq!(nodes[1].protocol, "vmess");
    assert_eq!(nodes[2].protocol, "ss");
    assert_eq!(nodes[3].protocol, "trojan");
    assert_eq!(nodes[4].protocol, "hysteria2");
    assert_eq!(nodes[5].protocol, "tuic");
    assert_eq!(nodes[6].protocol, "anytls");

    let cfg = build_singbox_config(
      &nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (18000 + i as u16, n, true))
        .collect::<Vec<_>>(),
      None,
    );
    assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 7);
    assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 8);
    assert_eq!(cfg["route"]["rules"].as_array().unwrap().len(), 7);

    if let Ok(bin) = desktop_runtime::resolve_singbox_binary() {
      let tmp = std::env::temp_dir().join(format!("singbox-test-{}.json", uuid::Uuid::new_v4()));
      std::fs::write(&tmp, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
      let status = std::process::Command::new(&bin)
        .arg("check")
        .arg("-c")
        .arg(&tmp)
        .status()
        .unwrap();
      let _ = std::fs::remove_file(&tmp);
      assert!(status.success(), "sing-box check failed for generated config");
    }
  }

  #[test]
  fn parse_base64_uri_list_supports_ss_vless_vmess_hy2() {
    let vmess_json = json!({
      "v": "2",
      "ps": "日本WS",
      "add": "jp.vmess.com",
      "port": "443",
      "id": "11111111-1111-1111-1111-111111111111",
      "aid": "0",
      "net": "ws",
      "host": "jp.vmess.com",
      "path": "/chat",
      "tls": "tls"
    })
    .to_string();
    let vmess_b64 = base64::engine::general_purpose::STANDARD.encode(vmess_json.as_bytes());
    let ss_creds = base64::engine::general_purpose::STANDARD.encode(b"aes-128-gcm:pass123");
    let raw_uris = format!(
      "vmess://{vmess_b64}\nss://{ss_creds}@hk.ss.com:8388#%E9%A6%99%E6%B8%AFSS\nvless://11111111-2222-3333-4444-555555555555@us.vless.com:443?security=reality&pbk=pk1&sid=s1&sni=example.com&fp=chrome#US-Reality\nhy2://mypass@sg.hy2.com:443?sni=sg.hy2.com#SG-HY2\nanytls://apass@hk.anytls.com:443?sni=hk.anytls.com&insecure=1&fp=chrome#HK-AnyTLS"
    );
    let encoded_sub = base64::engine::general_purpose::STANDARD.encode(raw_uris.as_bytes());
    let nodes = parse_subscription_content(&encoded_sub).unwrap();
    assert_eq!(nodes.len(), 5);
    assert_eq!(nodes[0].name, "日本WS");
    assert_eq!(nodes[1].name, "香港SS");
    assert_eq!(nodes[2].name, "US-Reality");
    assert_eq!(nodes[3].protocol, "hysteria2");
    assert_eq!(nodes[4].protocol, "anytls");
    assert_eq!(nodes[4].name, "HK-AnyTLS");
  }

  #[test]
  fn parse_macos_bypass_interface_detects_physical_after_tun() {
    let with_tun = "\
Routing tables
Internet:
Destination        Gateway            Flags               Netif Expire
default            link#27            UCSg                utun7
default            link#22            UCSIg               utun4
default            10.92.9.1          UGScIg                en7
";
    assert_eq!(
      parse_macos_bypass_interface(with_tun),
      Some("en7".to_string())
    );

    let without_tun = "\
Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScIg                en0
";
    assert_eq!(parse_macos_bypass_interface(without_tun), None);

    let with_ipv6_zone = "\
Internet6:
Destination                             Gateway                         Flags         Netif Expire
default                                 fe80::1%utun4                   UGcIg         utun4
default                                 fe80::1%en0                     UGcIg           en0
";
    assert_eq!(
      parse_macos_bypass_interface(with_ipv6_zone),
      Some("en0".to_string())
    );

    let with_fakeip_route = "\
Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScIg                en0
198.18/15          link#24            UCS                 utun6
";
    assert_eq!(
      parse_macos_bypass_interface(with_fakeip_route),
      Some("en0".to_string())
    );
  }

  #[test]
  fn parse_windows_bypass_interface_detects_physical_after_wintun() {
    let with_wintun = r#"[
      {"Name":"Shadowrocket","Desc":"Wintun Userspace Tunnel","Virtual":true,"Gw":"0.0.0.0"},
      {"Name":"Ethernet","Desc":"Realtek PCIe GbE","Virtual":false,"Gw":"192.168.1.1"}
    ]"#;
    assert_eq!(
      parse_windows_bypass_interface(with_wintun),
      Some("Ethernet".to_string())
    );

    let clash_verge_split = r#"[
      {"Name":"WLAN","Desc":"Intel Wi-Fi 6E","Virtual":false,"Gw":"192.168.1.1","Prefix":"0.0.0.0/0"},
      {"Name":"Meta","Desc":"Meta Virtual Adapter","Virtual":false,"Gw":"0.0.0.0","Prefix":"0.0.0.0/1"},
      {"Name":"Meta","Desc":"Meta Virtual Adapter","Virtual":false,"Gw":"0.0.0.0","Prefix":"128.0.0.0/1"}
    ]"#;
    assert_eq!(
      parse_windows_bypass_interface(clash_verge_split),
      Some("WLAN".to_string())
    );

    let direct_only = r#"{"Name":"WLAN","Desc":"Intel Wi-Fi","Virtual":false,"Gw":"192.168.1.1"}"#;
    assert_eq!(parse_windows_bypass_interface(direct_only), None);
  }

  #[test]
  fn build_singbox_config_with_protect_path_applies_only_to_bypass_outbounds() {
    let mut nodes = parse_subscription_content(
      "ss://YWVzLTEyOC1nY206cGFzcw@hk.example.com:8388#HK",
    )
    .unwrap();
    nodes[0]
      .outbound
      .as_object_mut()
      .unwrap()
      .insert("protect_path".to_string(), json!("/untrusted.sock"));
    let entries = vec![(19881u16, &nodes[0], true), (19882u16, &nodes[0], false)];
    let cfg = build_singbox_config_with_bypass(
      &entries,
      None,
      None,
      &[],
      Some(SingboxBypassTarget::ProtectPath("/tmp/p.sock")),
      false,
    );
    assert_eq!(cfg["outbounds"][0]["protect_path"], json!("/tmp/p.sock"));
    assert!(cfg["outbounds"][1].get("protect_path").is_none());
    assert_eq!(cfg["outbounds"][3]["tag"], json!("direct_bypass"));
    assert_eq!(cfg["outbounds"][3]["protect_path"], json!("/tmp/p.sock"));
    assert_eq!(cfg["outbounds"][0]["domain_resolver"]["server"], json!("bypass_dns_ali"));
    assert_eq!(cfg["outbounds"][1]["domain_resolver"]["server"], json!("direct_dns"));
    assert_eq!(cfg["dns"]["final"], json!("direct_dns"));
    let servers = cfg["dns"]["servers"].as_array().unwrap();
    assert!(servers.iter().any(|s| s["tag"] == "direct_dns" && s["detour"] == "direct"));
    assert!(servers.iter().any(|s| s["tag"] == "bypass_dns_ali" && s["server"] == "223.5.5.5" && s["detour"] == "direct_bypass"));
    assert!(servers.iter().any(|s| s["tag"] == "bypass_dns_dnspod" && s["server"] == "119.29.29.29" && s["detour"] == "direct_bypass"));
    assert!(servers.iter().any(|s| s["tag"] == "bypass_dns_google" && s["server"] == "8.8.8.8" && s["detour"] == "direct_bypass"));
  }

  #[test]
  fn build_singbox_test_config_injects_bypass_interface_dns_and_clash_api() {
    let nodes = parse_subscription_content("ss://YWVzLTEyOC1nY206cGFzcw@hk.example.com:8388#HK").unwrap();
    let refs: Vec<&SubscriptionNode> = nodes.iter().collect();
    let cfg = build_singbox_test_config(&refs, 19879, Some("en7"), false);
    assert_eq!(cfg["route"]["default_interface"], json!("en7"));
    assert_eq!(cfg["dns"]["final"], json!("direct_dns"));
    assert_eq!(cfg["dns"]["strategy"], json!("ipv4_only"));
    assert_eq!(cfg["outbounds"][0]["bind_interface"], json!("en7"));
    assert_eq!(cfg["outbounds"][0]["domain_resolver"]["strategy"], json!("ipv4_only"));
    assert_eq!(cfg["outbounds"][2]["tag"], json!("direct_bypass"));
    assert_eq!(
      cfg["experimental"]["clash_api"]["external_controller"],
      json!("127.0.0.1:19879")
    );
    if let Ok(bin) = desktop_runtime::resolve_singbox_binary() {
      let tmp = std::env::temp_dir().join(format!("singbox-bypass-{}.json", uuid::Uuid::new_v4()));
      std::fs::write(&tmp, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
      let status = std::process::Command::new(&bin)
        .arg("check")
        .arg("-c")
        .arg(&tmp)
        .status()
        .unwrap();
      let _ = std::fs::remove_file(&tmp);
      assert!(status.success(), "sing-box check failed for test bypass config");
    }

    let cfg_v6 = build_singbox_test_config(&refs, 19880, Some("en7"), true);
    let expected_v6_strategy = if has_ipv4_route() { "prefer_ipv4" } else { "ipv6_only" };
    assert_eq!(cfg_v6["dns"]["strategy"], json!(expected_v6_strategy));
    assert_eq!(cfg_v6["outbounds"][0]["domain_resolver"]["strategy"], json!(expected_v6_strategy));

    let dns_v6_only = build_direct_dns_block(false, false);
    assert_eq!(dns_v6_only["final"], json!("direct_dns_v6"));
    assert_eq!(dns_v6_only["strategy"], json!("ipv6_only"));
    assert_eq!(dns_v6_only["servers"][0]["type"], json!("local"));
    assert_eq!(dns_v6_only["servers"][0]["detour"], json!("direct"));

    let android_direct_v6 = build_dns_block_with_mode("direct", false, false, false);
    assert_eq!(android_direct_v6["final"], json!("direct_dns_v6"));
    assert_eq!(android_direct_v6["strategy"], json!("ipv6_only"));
    assert_eq!(android_direct_v6["servers"][0]["type"], json!("udp"));
    assert_eq!(android_direct_v6["servers"][0]["server"], json!("2400:3200::1"));

    let mobile_direct_v4 = build_dns_block_with_mode("direct", false, true, false);
    assert_eq!(mobile_direct_v4["final"], json!("direct_dns"));
    assert_eq!(mobile_direct_v4["servers"][0]["type"], json!("udp"));
    assert_eq!(mobile_direct_v4["servers"][0]["server"], json!("223.5.5.5"));
    assert_eq!(mobile_direct_v4["servers"][0]["detour"], json!("direct"));

    let cfg_direct_v6 = build_singbox_test_config(&refs, 19881, None, true);
    assert_eq!(cfg_direct_v6["dns"]["strategy"], json!(expected_v6_strategy));
    assert_eq!(cfg_direct_v6["dns"]["servers"][0]["detour"], json!("direct"));
    if let Ok(bin) = desktop_runtime::resolve_singbox_binary() {
      let tmp = std::env::temp_dir().join(format!("singbox-direct-v6-{}.json", uuid::Uuid::new_v4()));
      std::fs::write(&tmp, serde_json::to_vec_pretty(&cfg_direct_v6).unwrap()).unwrap();
      let status = std::process::Command::new(&bin)
        .arg("check")
        .arg("-c")
        .arg(&tmp)
        .status()
        .unwrap();
      let _ = std::fs::remove_file(&tmp);
      assert!(status.success(), "sing-box check failed for direct ipv6 config");
    }

    let cfg_direct_v4 = build_singbox_test_config(&refs, 19882, None, false);
    assert!(cfg_direct_v4.get("dns").is_some(), "direct test config should include dns");
    if let Ok(bin) = desktop_runtime::resolve_singbox_binary() {
      let tmp = std::env::temp_dir().join(format!("singbox-direct-v4-{}.json", uuid::Uuid::new_v4()));
      std::fs::write(&tmp, serde_json::to_vec_pretty(&cfg_direct_v4).unwrap()).unwrap();
      let status = std::process::Command::new(&bin)
        .arg("check")
        .arg("-c")
        .arg(&tmp)
        .status()
        .unwrap();
      let _ = std::fs::remove_file(&tmp);
      assert!(status.success(), "sing-box check failed for direct ipv4 config");
    }
  }

  #[test]
  fn build_singbox_config_supports_two_hop_detour_chain() {
    let nodes = parse_subscription_content(
      "vless://11111111-2222-3333-4444-555555555555@relay.example.com:443?security=tls&sni=relay.example.com#Relay",
    )
    .unwrap();
    let pool = ProxyPool {
      id: "pool_relay".to_string(),
      name: "机场".to_string(),
      proxies: Vec::new(),
      timezone: None,
      subscription_url: None,
      node_filter: None,
      subscription_nodes: nodes.clone(),
      subscription_updated_at_ms: None,
      bypass_tun: true,
      dynamic_rotating: false,
      updated_at_ms: 0,
    };
    let relay_cfg = crate::storage::RelayProxyConfig {
      enabled: true,
      pool_id: Some("pool_relay".to_string()),
      node_id: Some(nodes[0].id.clone()),
      manual_url: None,
      bypass_tun: true,
      enable_ipv6: false,
    };
    let relay_spec = resolve_relay_outbound(&relay_cfg, &[pool]).expect("relay spec");
    let chain = ChainedAccountSpec {
      account_uuid: "11111111-1111-4111-8111-111111111111".to_string(),
      landing_url: "socks5://user1:pass1@1.2.3.4:1080".to_string(),
      relay_override: None,
    };
    let cfg = build_singbox_config_full(
      &[],
      Some(&relay_spec),
      Some(28100),
      &[(28101, &chain)],
      Some("en0"),
      false,
    );
    assert_eq!(cfg["outbounds"][0]["tag"], json!("out_relay"));
    assert_eq!(cfg["outbounds"][0]["bind_interface"], json!("en0"));
    assert_eq!(cfg["outbounds"][1]["tag"], json!("out_chain_0"));
    assert_eq!(cfg["outbounds"][1]["detour"], json!("out_relay"));
    assert!(cfg["outbounds"][1].get("bind_interface").is_none());
    assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 2);

    if let Ok(bin) = desktop_runtime::resolve_singbox_binary() {
      let tmp = std::env::temp_dir().join(format!("singbox-chain-{}.json", uuid::Uuid::new_v4()));
      std::fs::write(&tmp, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
      let status = std::process::Command::new(&bin)
        .arg("check")
        .arg("-c")
        .arg(&tmp)
        .status()
        .unwrap();
      let _ = std::fs::remove_file(&tmp);
      assert!(status.success(), "sing-box check failed for 2-hop chain config");
    }
  }

  #[test]
  fn windows_tun_virtual_iface_filter_and_dual_bind_and_antifakeip_dns() {
    for virt in [
      "vEthernet (Default Switch)",
      "vEthernet (WSL)",
      "VMware Network Adapter VMnet8",
      "VirtualBox Host-Only Ethernet Adapter",
      "Npcap Loopback Adapter",
      "Bluetooth Network Connection",
    ] {
      assert!(is_non_physical_iface(virt), "should exclude virtual adapter: {virt}");
    }
    assert!(!is_non_physical_iface("Ethernet"));
    assert!(!is_non_physical_iface("WLAN"));

    let mut ob = serde_json::Map::new();
    apply_singbox_bypass_fields(&mut ob, "WLAN", Some("192.168.1.23"));
    assert_eq!(ob.get("bind_interface"), Some(&json!("WLAN")));
    assert_eq!(ob.get("inet4_bind_address"), Some(&json!("192.168.1.23")));

    let dns = build_dns_config_for_tun(false, None, false, true, false, true, Some("1.1.1.1"));
    let servers = dns["servers"].as_array().unwrap();
    assert!(servers.iter().all(|s| s["type"] != "local"));
    assert_eq!(servers[0]["type"], "https");
    assert_eq!(servers[0]["server"], "1.1.1.1");

    let dns_fallback = build_dns_config_for_tun(false, None, false, true, false, true, None);
    let fallback_servers = dns_fallback["servers"].as_array().unwrap();
    assert_eq!(fallback_servers[0]["type"], "local");

    set_cached_active_bypass(Some(("WLAN".to_string(), Some("192.168.1.23".to_string()))));
    assert_eq!(get_last_bypass_iface().as_deref(), Some("WLAN"));
    assert_eq!(
      lookup_cached_physical_ipv4("WLAN").as_deref(),
      Some("192.168.1.23")
    );
    set_cached_active_bypass(None);
    assert!(get_last_bypass_iface().is_none());
    assert!(lookup_cached_physical_ipv4("WLAN").is_none());
  }

  #[test]
  fn collect_active_pool_nodes_for_accounts_prioritizes_pinned_beyond_limit() {
    let nodes: Vec<SubscriptionNode> = (0..50)
      .map(|i| SubscriptionNode {
        id: format!("node_{i}"),
        name: format!("Node {i}"),
        protocol: "anytls".to_string(),
        server: format!("1.2.3.{}", i + 1),
        port: 443,
        outbound: json!({"type":"anytls","server":"1.2.3.4","server_port":443,"password":"p"}),
        enabled: true,
        dns_servers: Vec::new(),
      })
      .collect();
    let pool = ProxyPool {
      id: "pool_1".to_string(),
      name: "P1".to_string(),
      proxies: Vec::new(),
      subscription_url: None,
      node_filter: None,
      subscription_nodes: nodes,
      subscription_updated_at_ms: None,
      timezone: None,
      bypass_tun: false,
      dynamic_rotating: false,
      updated_at_ms: 0,
    };
    let acc = crate::storage::AccountRecord {
      provider_id: crate::providers::ProviderId::muse(),
      uuid: "u_45".to_string(),
      alias: "A45".to_string(),
      account_email: None,
      remote_user_id: None,
      totp_secret: None,
      group_name: None,
      created_at_ms: 0,
      auto_alias: false,
      proxy_url: None,
      proxy_via_relay: false,
      proxy_relay_url: None,
      proxy_skip_system_proxy: false,
      proxy_pool_id: Some("pool_1".to_string()),
      proxy_pool_node_id: Some("node_45".to_string()),
      proxy_session_nonce: None,
      timezone: None,
      avatar_url: None,
      quota_text: None,
      quota_percent: None,
      quota_detail: None,
      auth_state: crate::storage::AuthState::Unknown,
      auth_updated_at_ms: 0,
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: false,
      cue_agents: Vec::new(),
      active_cue_agent_uid: None,
      video_quota_cooldown_until_ms: None,
      video_quota_cooldown_kind: None,
      video_quota_cooldown_reason: None,
      video_quota_streak: 0,
      video_completed_timestamps_ms: Vec::new(),
      video_observed_daily_cap: None,
      telegram_fingerprint: None,
    };
    let picked = super::collect_active_pool_nodes_for_accounts(&pool, &[acc]);
    assert_eq!(picked.len(), 50);
    assert!(picked.iter().any(|n| n.id == "node_45"));
    assert_eq!(picked[0].id, "node_45");
  }

  #[test]
  fn parse_manual_singbox_node_uses_manual_id_prefix() {
    let uri = "vless://11111111-1111-4111-8111-111111111111@1.2.3.4:443?encryption=none&security=tls#US-Test";
    let node = super::parse_manual_singbox_node(uri).expect("should parse vless uri");
    assert_eq!(node.id, format!("manual:{uri}"));
    assert!(node.enabled);
    assert_eq!(node.protocol, "vless");
    assert!(super::parse_manual_singbox_node("http://127.0.0.1:7890").is_none());
    assert!(super::parse_manual_singbox_node("socks5://127.0.0.1:1080").is_none());
  }

  #[test]
  fn parse_macos_scutil_nwi_and_linux_cap_net_raw() {
    let scutil_sample = "\
Network information

IPv4 network interface information
   utun7 : flags      : 0x7 (IPv4,IPv6,DNS)
           address    : 198.18.0.1
           VPN server : 127.0.0.1
           reach      : 0x00000003 (Reachable,Transient Connection)
     en7 : flags      : 0x5 (IPv4,DNS)
           address    : 10.92.9.18
           reach      : 0x00000002 (Reachable)
";
    let det = parse_macos_scutil_nwi(scutil_sample, Some("utun7"));
    assert_eq!(det.detected_tun_iface.as_deref(), Some("utun7"));
    assert_eq!(det.physical_iface.as_deref(), Some("en7"));

    let no_tun_scutil = "\
Network information

IPv4 network interface information
     en0 : flags      : 0x5 (IPv4,DNS)
           address    : 192.168.1.10
           reach      : 0x00000002 (Reachable)
  bridge0 : flags     : 0x5 (IPv4)
           address    : 10.0.0.1
           reach      : 0x00000002 (Reachable)
";
    let det_none = parse_macos_scutil_nwi(no_tun_scutil, Some("en0"));
    assert_eq!(det_none.detected_tun_iface, None);
    assert_eq!(det_none.physical_iface, None);

    let route_out = "\
default dev tun0 scope link metric 50
default via 192.168.1.1 dev enp3s0 proto dhcp metric 100
192.168.1.0/24 dev enp3s0 proto kernel scope link src 192.168.1.25 metric 100
default via 192.168.1.1 dev wlan0 proto dhcp metric 600
";
    assert_eq!(
      super::parse_linux_bypass_interface(route_out).as_deref(),
      Some("enp3s0")
    );
    let no_cap = super::parse_linux_tun_detection(route_out, false);
    assert_eq!(no_cap.detected_tun_iface.as_deref(), Some("tun0"));
    assert_eq!(no_cap.physical_iface, None);
    assert!(no_cap.capability_warning.is_some());

    let no_tun_linux = "default via 192.168.1.1 dev eth0 proto dhcp metric 100\n";
    assert_eq!(super::parse_linux_tun_detection(no_tun_linux, true), TunDetection::default());
    assert_eq!(
      super::parse_linux_bypass_interface("default dev wg0 scope link\n10.0.0.0/24 dev docker0\n"),
      None
    );
  }
}
