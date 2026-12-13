// client.rs — HiveC2 CLI client. HTTPS REST (JSON) + JWT + OTP + WebSocket.
// Request/response formats match the original Go client (connector.go / tc_*.go).
// FOR AUTHORIZED TESTING ONLY.

use anyhow::{anyhow, bail, Context, Result};
use futures::{SinkExt, StreamExt};
use std::collections::HashMap;
use reqwest::Client;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

/// Certificate verifier that accepts anything (only for --insecure testing).
#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn tls_config(insecure: bool) -> Result<rustls::ClientConfig> {
    if insecure {
        return Ok(rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth());
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs()
        .context("loading system CA certificates")?
    {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        bail!("no system CA certificates available for TLS");
    }
    Ok(rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth())
}

pub struct HiveC2Client {
    pub http: Client,
    pub base: String,   // e.g. https://127.0.0.1:4321/endpoint
    pub ws_base: String,// e.g. wss://127.0.0.1:4321/endpoint
    pub access: String,
    pub refresh: String,
    pub user: String,
    pub insecure: bool,
}

impl HiveC2Client {
    pub fn new(host: &str, port: u16, endpoint: &str, insecure: bool) -> Result<Self> {
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("hivec2-rust-client/1.2");
        if insecure {
            builder = builder.danger_accept_invalid_certs(true);
        }
        let http = builder.build()?;
        let ep = endpoint.trim_matches('/');
        let base = if ep.is_empty() {
            format!("https://{}:{}", host, port)
        } else {
            format!("https://{}:{}/{}", host, port, ep)
        };
        let ws_base = base.replacen("https://", "wss://", 1).replacen("http://", "ws://", 1);
        Ok(Self { http, base, ws_base, access: String::new(), refresh: String::new(), user: String::new(), insecure })
    }

    /// WebSocket connect with rustls (system roots, or no verification for --insecure).
    async fn ws_connect(&self, url: &str) -> Result<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>> {
        use std::sync::Arc;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let req = url.into_client_request()?;
        let config = tls_config(self.insecure)?;
        let connector = tokio_tungstenite::Connector::Rustls(Arc::new(config));
        let (ws, _) = tokio_tungstenite::connect_async_tls_with_config(req, None, false, Some(connector)).await?;
        Ok(ws)
    }

    /// Login. Original protocol: client sends PLAINTEXT password, server SHA256s it.
    /// (We also accept a pre-hashed hex password server-side for compatibility.)
    pub async fn login(&mut self, user: &str, password: &str) -> Result<()> {
        let body = json!({"username": user, "password": password, "version": "1.2"});
        let resp = self.http.post(format!("{}/login", self.base)).json(&body).send().await?;
        let v: Value = resp.json().await?;
        self.access = v.get("access_token").and_then(|t| t.as_str()).unwrap_or("").to_string();
        self.refresh = v.get("refresh_token").and_then(|t| t.as_str()).unwrap_or("").to_string();
        if self.access.is_empty() {
            return Err(anyhow!("login failed: {}", v.get("message").and_then(|m| m.as_str()).unwrap_or("no token")));
        }
        self.user = user.to_string();
        Ok(())
    }

    async fn refresh_tokens(&mut self) -> Result<()> {
        let resp = self.http.post(format!("{}/refresh", self.base))
            .header("Authorization", format!("Bearer {}", self.refresh))
            .send().await?;
        let v: Value = resp.json().await?;
        self.access = v.get("access_token").and_then(|t| t.as_str()).unwrap_or("").to_string();
        if self.access.is_empty() { return Err(anyhow!("refresh failed")); }
        Ok(())
    }

    /// Authenticated API call. Retries once on 401 after token refresh.
    pub async fn api(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        self.api_inner(method, path, body.clone(), false).await
    }

    async fn api_inner(&self, method: &str, path: &str, body: Option<Value>, retried: bool) -> Result<Value> {
        let url = format!("{}{}", self.base, path);
        let mut req = match method {
            "GET" => self.http.get(&url),
            "POST" => self.http.post(&url),
            _ => return Err(anyhow!("unsupported method")),
        };
        req = req.header("Authorization", format!("Bearer {}", self.access));
        if let Some(b) = body { req = req.json(&b); }
        let resp = req.send().await?;
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED && !retried {
            // need mutable self for refresh — handled by caller via api_auto
            return Err(anyhow!("__unauthorized__"));
        }
        let status = resp.status();
        let text = resp.text().await?;
        if text.is_empty() { return Ok(json!({"ok": true})); }
        match serde_json::from_str::<Value>(&text) {
            Ok(v) => Ok(v),
            Err(_) => {
                if status.is_success() { Ok(json!({"raw": text})) }
                else { Err(anyhow!("HTTP {}: {}", status, text)) }
            }
        }
    }

    /// API call with automatic token refresh on 401.
    pub async fn api_auto(&mut self, method: &str, path: &str, body: Option<Value>) -> Result<Value> {
        match self.api_inner(method, path, body.clone(), false).await {
            Err(e) if e.to_string() == "__unauthorized__" => {
                self.refresh_tokens().await?;
                self.api_inner(method, path, body, true).await
            }
            r => r,
        }
    }

    /// Raw authenticated GET returning bytes (e.g. screen image).
    pub async fn api_bytes(&self, path: &str) -> Result<(u16, Vec<u8>)> {
        let resp = self.http.get(format!("{}{}", self.base, path))
            .header("Authorization", format!("Bearer {}", self.access))
            .send().await?;
        let status = resp.status().as_u16();
        Ok((status, resp.bytes().await?.to_vec()))
    }

    // ===================== OTP =====================

    /// Generate an OTP. `data` is the type-specific payload (original format).
    /// Returns the OTP token (original puts it in the "message" field).
    pub async fn otp_generate(&mut self, otp_type: &str, data: Value) -> Result<String> {
        let body = json!({"type": otp_type, "data": data});
        let v = self.api_auto("POST", "/otp/generate", Some(body)).await?;
        if v.get("ok").and_then(|x| x.as_bool()) == Some(false) {
            return Err(anyhow!("otp generate failed: {}", v.get("message").and_then(|m| m.as_str()).unwrap_or("?")));
        }
        v.get("message").and_then(|m| m.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow!("no otp in response: {}", v))
    }

    /// Validate an OTP without consuming it.
    pub async fn otp_validate(&self, otp: &str) -> Result<Value> {
        self.api("GET", &format!("/otp/validate?otp={}", otp), None).await
    }

    // ===================== LISTENERS =====================

    pub async fn listener_list(&mut self) -> Result<Value> { self.api_auto("GET", "/listener/list", None).await }
    pub async fn listener_create(&mut self, name: &str, kind: &str, config: &str) -> Result<Value> {
        self.api_auto("POST", "/listener/create", Some(json!({"name":name,"type":kind,"config":config}))).await
    }
    pub async fn listener_edit(&mut self, name: &str, kind: &str, config: &str) -> Result<Value> {
        self.api_auto("POST", "/listener/edit", Some(json!({"name":name,"type":kind,"config":config}))).await
    }
    pub async fn listener_stop(&mut self, name: &str, kind: &str) -> Result<Value> {
        self.api_auto("POST", "/listener/stop", Some(json!({"name":name,"type":kind,"config":""}))).await
    }
    pub async fn listener_pause(&mut self, name: &str, kind: &str) -> Result<Value> {
        self.api_auto("POST", "/listener/pause", Some(json!({"name":name,"type":kind,"config":""}))).await
    }
    pub async fn listener_resume(&mut self, name: &str, kind: &str) -> Result<Value> {
        self.api_auto("POST", "/listener/resume", Some(json!({"name":name,"type":kind,"config":""}))).await
    }

    // ===================== AGENTS =====================

    pub async fn agent_list(&mut self) -> Result<Value> { self.api_auto("GET", "/agent/list", None).await }

    /// Generate agent. Original body: {"listener_name":[...],"agent":name,"config":...}
    /// Returns base64("filename:content") in "message".
    pub async fn agent_generate(&mut self, agent: &str, listeners: &[String], config: &str) -> Result<Value> {
        self.api_auto("POST", "/agent/generate", Some(json!({
            "agent": agent, "listener_name": listeners, "config": config
        }))).await
    }

    pub async fn agent_remove(&mut self, ids: &[String]) -> Result<Value> {
        self.api_auto("POST", "/agent/remove", Some(json!({"agent_id_array": ids}))).await
    }
    pub async fn agent_console_remove(&mut self, ids: &[String]) -> Result<Value> {
        self.api_auto("POST", "/agent/console/remove", Some(json!({"agent_id_array": ids}))).await
    }

    /// Execute a command on an agent. Original CommandData format.
    pub async fn agent_command(&mut self, agent_id: &str, cmdline: &str, data: &str, ui: bool, wait: bool) -> Result<Value> {
        self.api_auto("POST", "/agent/command/execute", Some(json!({
            "id": agent_id, "ui": ui, "cmdline": cmdline, "data": data,
            "ax_hook_id": "", "ax_handler_id": "", "wait_answer": wait
        }))).await
    }

    /// Execute a command from an uploaded command file (object_id).
    pub async fn agent_command_file(&mut self, object_id: &str) -> Result<Value> {
        self.api_auto("POST", "/agent/command/file", Some(json!({"object_id": object_id}))).await
    }

    /// Raw command line (AxScript parse server-side).
    pub async fn agent_command_raw(&mut self, agent_id: &str, cmdline: &str) -> Result<Value> {
        self.api_auto("POST", "/agent/command/raw", Some(json!({"id": agent_id, "cmdline": cmdline}))).await
    }

    pub async fn agent_set_tag(&mut self, ids: &[String], tag: &str) -> Result<Value> {
        self.api_auto("POST", "/agent/set/tag", Some(json!({"agent_id_array": ids, "tag": tag}))).await
    }
    pub async fn agent_set_mark(&mut self, ids: &[String], mark: &str) -> Result<Value> {
        self.api_auto("POST", "/agent/set/mark", Some(json!({"agent_id_array": ids, "mark": mark}))).await
    }
    pub async fn agent_set_color(&mut self, ids: &[String], bc: &str, fc: &str, reset: bool) -> Result<Value> {
        self.api_auto("POST", "/agent/set/color", Some(json!({"agent_id_array": ids, "bc": bc, "fc": fc, "reset": reset}))).await
    }

    /// Partial agent data update (original AgentUpdateData fields).
    pub async fn agent_update_data(&mut self, agent_id: &str, fields: Value) -> Result<Value> {
        let mut obj = json!({"agent_id": agent_id});
        if let (Some(dst), Some(src)) = (obj.as_object_mut(), fields.as_object()) {
            for (k, v) in src { dst.insert(k.clone(), v.clone()); }
        }
        self.api_auto("POST", "/agent/update/data", Some(obj)).await
    }

    // ===================== TASKS =====================

    pub async fn task_list(&mut self, agent_id: &str, limit: u64, offset: u64) -> Result<Value> {
        self.api_auto("GET", &format!("/agent/task/list?agent_id={}&limit={}&offset={}", agent_id, limit, offset), None).await
    }
    pub async fn task_cancel(&mut self, agent_id: &str, task_ids: &[String]) -> Result<Value> {
        self.api_auto("POST", "/agent/task/cancel", Some(json!({"agent_id": agent_id, "tasks_array": task_ids}))).await
    }
    pub async fn task_delete(&mut self, agent_id: &str, task_ids: &[String]) -> Result<Value> {
        self.api_auto("POST", "/agent/task/delete", Some(json!({"agent_id": agent_id, "tasks_array": task_ids}))).await
    }
    /// Post a task hook result (original AgentTaskHook format).
    pub async fn task_hook(&mut self, agent_id: &str, task_id: &str, hook_id: &str, job_index: i64,
                           msg_type: i64, message: &str, text: &str, completed: bool) -> Result<Value> {
        self.api_auto("POST", "/agent/task/hook", Some(json!({
            "a_id": agent_id, "a_task_id": task_id, "a_hook_id": hook_id,
            "a_job_index": job_index, "a_msg_type": msg_type,
            "a_message": message, "a_text": text, "a_completed": completed
        }))).await
    }
    /// Save a task record (original TaskSave format).
    pub async fn task_save(&mut self, agent_id: &str, command_line: &str, msg_type: i64, message: &str, clear_text: &str) -> Result<Value> {
        self.api_auto("POST", "/agent/task/save", Some(json!({
            "agent_id": agent_id, "command_line": command_line,
            "message_type": msg_type, "message": message, "clear_text": clear_text
        }))).await
    }

    // ===================== CHAT =====================

    pub async fn chat_send(&mut self, message: &str) -> Result<Value> {
        self.api_auto("POST", "/chat/send", Some(json!({"message": message}))).await
    }

    // ===================== DOWNLOADS =====================

    pub async fn download_list(&mut self) -> Result<Value> { self.api_auto("GET", "/download/list", None).await }

    /// Sync (download) a file. Returns {"ok","filename","content":base64}.
    pub async fn download_sync(&mut self, file_id: &str) -> Result<Value> {
        self.api_auto("POST", "/download/sync", Some(json!({"file_id": file_id}))).await
    }

    pub async fn download_delete(&mut self, file_ids: &[String]) -> Result<Value> {
        self.api_auto("POST", "/download/delete", Some(json!({"file_id_array": file_ids}))).await
    }

    // ===================== SCREENSHOTS =====================

    pub async fn screen_list(&mut self) -> Result<Value> { self.api_auto("GET", "/screen/list", None).await }

    /// Fetch screenshot image bytes (PNG).
    pub async fn screen_image(&self, screen_id: &str) -> Result<Vec<u8>> {
        let (status, bytes) = self.api_bytes(&format!("/screen/image?screen_id={}", screen_id)).await?;
        if status != 200 { return Err(anyhow!("screen image failed: HTTP {}", status)); }
        Ok(bytes)
    }

    pub async fn screen_setnote(&mut self, ids: &[String], note: &str) -> Result<Value> {
        self.api_auto("POST", "/screen/setnote", Some(json!({"screen_id_array": ids, "note": note}))).await
    }
    pub async fn screen_remove(&mut self, ids: &[String]) -> Result<Value> {
        self.api_auto("POST", "/screen/remove", Some(json!({"screen_id_array": ids}))).await
    }

    // ===================== CREDENTIALS =====================

    pub async fn creds_list(&mut self) -> Result<Value> { self.api_auto("GET", "/creds/list", None).await }

    /// Add credentials. Original body: {"creds":[{...}, ...]}
    pub async fn creds_add(&mut self, creds: Vec<Value>) -> Result<Value> {
        self.api_auto("POST", "/creds/add", Some(json!({"creds": creds}))).await
    }

    pub async fn creds_edit(&mut self, cred_id: &str, fields: Value) -> Result<Value> {
        let mut obj = json!({"cred_id": cred_id});
        if let (Some(dst), Some(src)) = (obj.as_object_mut(), fields.as_object()) {
            for (k, v) in src { dst.insert(k.clone(), v.clone()); }
        }
        self.api_auto("POST", "/creds/edit", Some(obj)).await
    }

    pub async fn creds_remove(&mut self, ids: &[String]) -> Result<Value> {
        self.api_auto("POST", "/creds/remove", Some(json!({"cred_id_array": ids}))).await
    }

    pub async fn creds_set_tag(&mut self, ids: &[String], tag: &str) -> Result<Value> {
        self.api_auto("POST", "/creds/set/tag", Some(json!({"id_array": ids, "tag": tag}))).await
    }

    // ===================== TARGETS =====================

    pub async fn targets_list(&mut self) -> Result<Value> { self.api_auto("GET", "/targets/list", None).await }

    /// Add targets. Original body: {"targets":[{...}, ...]}
    pub async fn targets_add(&mut self, targets: Vec<Value>) -> Result<Value> {
        self.api_auto("POST", "/targets/add", Some(json!({"targets": targets}))).await
    }

    pub async fn targets_edit(&mut self, target_id: &str, fields: Value) -> Result<Value> {
        // map generic fields to t_* names expected by the server
        let mut obj = json!({"t_target_id": target_id});
        if let Some(src) = fields.as_object() {
            let map = [
                ("computer","t_computer"),("domain","t_domain"),("address","t_address"),
                ("host","t_address"),("os","t_os"),("os_desk","t_os_desk"),("tag","t_tag"),
                ("info","t_info"),("alive","t_alive"),
            ];
            if let Some(dst) = obj.as_object_mut() {
                for (k, v) in src {
                    let key = map.iter().find(|(a,_)| a==&k).map(|(_,b)| *b).unwrap_or(k.as_str());
                    dst.insert(key.to_string(), v.clone());
                }
            }
        }
        self.api_auto("POST", "/targets/edit", Some(obj)).await
    }

    pub async fn targets_remove(&mut self, ids: &[String]) -> Result<Value> {
        self.api_auto("POST", "/targets/remove", Some(json!({"target_id_array": ids}))).await
    }

    pub async fn targets_set_tag(&mut self, ids: &[String], tag: &str) -> Result<Value> {
        self.api_auto("POST", "/targets/set/tag", Some(json!({"id_array": ids, "tag": tag}))).await
    }

    // ===================== TUNNELS =====================

    pub async fn tunnel_list(&mut self) -> Result<Value> { self.api_auto("GET", "/tunnel/list", None).await }

    /// Start a tunnel. kind: socks5|socks4|lportfwd|rportfwd.
    /// fields: agent_id, listen, desc, l_host, l_port, t_host, t_port, use_auth, username, password, port
    pub async fn tunnel_start(&mut self, kind: &str, fields: Value) -> Result<Value> {
        let path = format!("/tunnel/start/{}", kind);
        self.api_auto("POST", &path, Some(fields)).await
    }

    pub async fn tunnel_stop(&mut self, tunnel_id: &str) -> Result<Value> {
        self.api_auto("POST", "/tunnel/stop", Some(json!({"p_tunnel_id": tunnel_id}))).await
    }

    pub async fn tunnel_set_info(&mut self, tunnel_id: &str, info: &str) -> Result<Value> {
        self.api_auto("POST", "/tunnel/set/info", Some(json!({"p_tunnel_id": tunnel_id, "p_info": info}))).await
    }

    // ===================== SERVICES =====================

    pub async fn service_list(&mut self) -> Result<Value> { self.api_auto("GET", "/service/list", None).await }
    pub async fn service_call(&mut self, service: &str, command: &str, args: &str) -> Result<Value> {
        self.api_auto("POST", "/service/call", Some(json!({"service": service, "command": command, "args": args}))).await
    }

    // ===================== SYNC / SUBSCRIBE =====================

    pub async fn sync(&mut self) -> Result<Value> { self.api_auto("POST", "/sync", Some(json!({}))).await }

    /// Authenticated operator identity from /me.
    pub async fn me(&mut self) -> Result<Value> { self.api_auto("GET", "/me", None).await }
    pub async fn subscribe(&mut self, categories: &[String], console_team_mode: Option<bool>) -> Result<Value> {
        let mut body = json!({"categories": categories});
        if let Some(ctm) = console_team_mode { body["console_team_mode"] = json!(ctm); }
        self.api_auto("POST", "/subscribe", Some(body)).await
    }

    // ===================== FILES (OTP) =====================

    /// Upload a file to the server temp storage (for agent commands).
    /// Returns the object_id to use in /agent/command/file.
    pub async fn upload_temp(&mut self, file_path: &str) -> Result<String> {
        let bytes = std::fs::read(file_path)
            .with_context(|| format!("cannot read {}", file_path))?;
        let fname = std::path::Path::new(file_path)
            .file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "upload.bin".into());
        let object_id = uuid::Uuid::new_v4().to_string();
        let otp = self.otp_generate("tmp_upload", json!({"id": object_id})).await?;
        let url = format!("{}/otp/upload/temp?otp={}&filename={}", self.base, otp, urlencoding(&fname));
        let resp = self.http.post(&url)
            .header("Authorization", format!("Bearer {}", self.access))
            .header("Content-Type", "application/octet-stream")
            .body(bytes)
            .send().await?;
        let v: Value = resp.json().await.unwrap_or(json!({}));
        if v.get("ok").and_then(|x| x.as_bool()) == Some(false) {
            return Err(anyhow!("upload failed: {}", v));
        }
        Ok(object_id)
    }

    /// Download a file via OTP (original /otp/download/sync).
    pub async fn download_file_otp(&mut self, file_id: &str, out_path: &str) -> Result<String> {
        let otp = self.otp_generate("download", json!({"id": file_id})).await?;
        let url = format!("{}/otp/download/sync?otp={}", self.base, otp);
        let resp = self.http.get(&url)
            .header("Authorization", format!("Bearer {}", self.access))
            .send().await?;
        if !resp.status().is_success() {
            return Err(anyhow!("download failed: HTTP {}", resp.status()));
        }
        let bytes = resp.bytes().await?;
        std::fs::write(out_path, &bytes).with_context(|| format!("cannot write {}", out_path))?;
        Ok(out_path.to_string())
    }

    // ===================== WEBSOCKET =====================

    /// Connect to the operator event channel via OTP (original /connect?otp=).
    /// `subscriptions` — sync categories; `duration` — how long to listen (None = forever).
    /// Returns when the socket closes or duration elapses.
    pub async fn events_listen(&mut self, subscriptions: &[String], duration: Option<u64>, verbose: bool) -> Result<()> {
        let otp = self.otp_generate("connect", json!({
            "client_type": 3, "console_team_mode": false, "subscriptions": subscriptions
        })).await?;
        let url = format!("{}/connect?otp={}", self.ws_base, otp);
        let ws = self.ws_connect(&url).await.context("websocket connect failed")?;
        let (mut sink, mut stream) = ws.split();
        let deadline = duration.map(|d| std::time::Instant::now() + Duration::from_secs(d));
        let mut sync_count = 0usize;
        loop {
            if let Some(dl) = deadline {
                if std::time::Instant::now() >= dl { break; }
            }
            let msg = match tokio::time::timeout(Duration::from_secs(1), stream.next()).await {
                Ok(Some(Ok(m))) => m,
                Ok(Some(Err(e))) => return Err(anyhow!("ws error: {}", e)),
                Ok(None) => break,
                Err(_) => continue, // timeout tick — check deadline
            };
            match msg {
                tokio_tungstenite::tungstenite::Message::Text(t) => {
                    if let Ok(v) = serde_json::from_str::<Value>(&t) {
                        for line in render_packet(&v, verbose, &mut sync_count) {
                            println!("{}", line);
                        }
                    } else if verbose {
                        println!("{}", t);
                    }
                }
                // The Go teamserver sends sync packets as JSON inside
                // Binary frames (serializePacket in mgr_broker.go);
                // our Rust server sends the same shapes as Text.
                tokio_tungstenite::tungstenite::Message::Binary(b) => {
                    let rendered = std::str::from_utf8(&b)
                        .ok()
                        .and_then(|s| serde_json::from_str::<Value>(s.trim()).ok());
                    match rendered {
                        Some(v) => {
                            for line in render_packet(&v, verbose, &mut sync_count) {
                                println!("{}", line);
                            }
                        }
                        None => {
                            if verbose {
                                println!("[binary] {} bytes (non-JSON frame; legacy gob encoding is not decoded)", b.len());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let _ = sink.close().await;
        Ok(())
    }

    /// Open a channel WebSocket (tunnel/terminal/agent_build) via OTP.
    /// Interactive: stdin lines are sent as WS text frames; incoming frames printed.
    pub async fn channel_listen(&mut self, channel_type: &str, channel_data: Value) -> Result<()> {
        let otp_type = format!("channel_{}", channel_type);
        let otp = self.otp_generate(&otp_type, channel_data).await?;
        let url = format!("{}/channel?otp={}", self.ws_base, otp);
        let ws = self.ws_connect(&url).await.context("channel websocket connect failed")?;
        let (mut sink, mut stream) = ws.split();
        println!("[channel] {} open — type lines to send, Ctrl+C to exit", otp_type);
        let stdin = tokio::io::stdin();
        use tokio::io::AsyncBufReadExt;
        let mut lines = tokio::io::BufReader::new(stdin).lines();
        loop {
            tokio::select! {
                line = lines.next_line() => {
                    match line {
                        Ok(Some(l)) => {
                            if sink.send(tokio_tungstenite::tungstenite::Message::Text(l)).await.is_err() { break; }
                        }
                        _ => break,
                    }
                }
                msg = stream.next() => {
                    match msg {
                        Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) => println!("<< {}", t),
                        Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_))) | None => break,
                        Some(Err(_)) => break,
                        _ => {}
                    }
                }
            }
        }
        let _ = sink.close().await;
        Ok(())
    }

    /// Interactive agent console: each stdin line is sent as an agent
    /// command, and task output is rendered inline. Output arrives by
    /// polling the task history (the same source the GUI console syncs
    /// from): existing results are shown at start, new/updated results
    /// are printed as they appear (checked after every command and
    /// once per second while idle).
    pub async fn agent_console(&mut self, agent_id: &str) -> Result<()> {
        println!("[console] agent {} — type commands, empty line to exit; task output renders here as tasks complete", agent_id);
        let mut seen: HashMap<String, String> = HashMap::new();
        if let Err(e) = self.render_console_tasks(agent_id, &mut seen).await {
            eprintln!("[console] initial task render failed: {}", e);
        }
        let prompt = format!("{}> ", agent_id);
        print!("{}", prompt);
        std::io::Write::flush(&mut std::io::stdout())?;

        let stdin = tokio::io::stdin();
        use tokio::io::AsyncBufReadExt;
        let mut lines = tokio::io::BufReader::new(stdin).lines();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.tick().await; // consume the immediate first tick
        loop {
            tokio::select! {
                line = lines.next_line() => {
                    match line {
                        Ok(Some(l)) => {
                            let l = l.trim().to_string();
                            if l.is_empty() { break; }
                            match self.agent_command(agent_id, &l, "{}", true, false).await {
                                Ok(v) => {
                                    println!("{}", serde_json::to_string(&v).unwrap_or_default());
                                    if let Err(e) = self.render_console_tasks(agent_id, &mut seen).await {
                                        eprintln!("[console] task render failed: {}", e);
                                    }
                                }
                                Err(e) => eprintln!("error: {}", e),
                            }
                        }
                        _ => break,
                    }
                    print!("{}", prompt);
                    std::io::Write::flush(&mut std::io::stdout())?;
                }
                _ = tick.tick() => {
                    if let Err(e) = self.render_console_tasks(agent_id, &mut seen).await {
                        eprintln!("[console] task render failed: {}", e);
                    }
                    print!("{}", prompt);
                    std::io::Write::flush(&mut std::io::stdout())?;
                }
            }
        }
        Ok(())
    }

    /// Fetch the agent's task history and print results that are new
    /// or changed since the last render (tracked in `seen`).
    async fn render_console_tasks(
        &mut self,
        agent_id: &str,
        seen: &mut HashMap<String, String>,
    ) -> Result<()> {
        let v = self.task_list(agent_id, 200, 0).await?;
        let tasks = extract_task_list(&v);
        for line in new_task_outputs(&tasks, seen) {
            println!("{}", line);
        }
        Ok(())
    }
}

fn urlencoding(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.~".contains(c) { c.to_string() } else { format!("%{:02X}", c as u32) }).collect()
}

/// Compact one-line rendering of a live event packet.
fn compact_event(v: &Value) -> String {
    let ty = v.get("type").and_then(|x| x.as_str()).unwrap_or("event");
    match ty {
        "chat" => format!("[chat] {}: {}", v.get("from").and_then(|x|x.as_str()).unwrap_or("?"), v.get("message").and_then(|x|x.as_str()).unwrap_or("")),
        "task" => format!("[task] {} {}", v.get("action").and_then(|x|x.as_str()).unwrap_or(""), v.get("id").and_then(|x|x.as_str()).unwrap_or("")),
        "client" => format!("[client] {} {}", v.get("action").and_then(|x|x.as_str()).unwrap_or(""), v.get("username").and_then(|x|x.as_str()).unwrap_or("")),
        "otp" => format!("[otp] generated for {}", v.get("username").and_then(|x|x.as_str()).unwrap_or("?")),
        "channel_data" => format!("[channel:{}] {}", v.get("channel").and_then(|x|x.as_str()).unwrap_or("?"), v.get("data").and_then(|x|x.as_str()).unwrap_or("")),
        _ => {
            // generic: type + short json
            let s = serde_json::to_string(v).unwrap_or_default();
            let short: String = s.chars().take(200).collect();
            format!("[{}] {}", ty, short)
        }
    }
}

/// Render one sync/event packet to display lines.
///
/// Two wire shapes are supported:
/// - our Rust server: Text frames with a string `type`
///   (`sync_start`/`sync_category`/`sync_finish`/live events);
/// - the Go teamserver: Binary frames with a numeric `type`
///   (SpType codes from ts_syncpacket.go, fields per the json tags in
///   utils.go), including batch (0x14) and category-batch (0x15)
///   wrappers whose children are rendered recursively. Only
///   console/task/chat leaves produce output lines (plus everything
///   in verbose mode), so initial history sync does not flood the
///   terminal with agent/listener records.
fn render_packet(v: &Value, verbose: bool, sync_count: &mut usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(ty) = v.get("type").and_then(|x| x.as_str()) {
        match ty {
            "sync_start" => {
                *sync_count = v.get("total").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                if verbose {
                    out.push(format!("[sync] start ({} packets)", sync_count));
                }
            }
            "sync_category" => {
                let cat = v.get("category").and_then(|x| x.as_str()).unwrap_or("?");
                let n = v.get("packets").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0);
                if verbose {
                    out.push(format!("[sync] category={} packets={}", cat, n));
                } else if n > 0 {
                    out.push(format!("[sync] {}: {} items", cat, n));
                }
            }
            "sync_finish" => {
                if verbose {
                    out.push("[sync] finish".to_string());
                } else {
                    out.push(format!("[sync] done ({} packets)", sync_count));
                }
            }
            _ => out.push(compact_event(v)),
        }
        return out;
    }

    if let Some(code) = v.get("type").and_then(|x| x.as_u64()) {
        match code {
            0x11 => {
                // SyncPackerStart {type, count, interfaces}
                *sync_count = v.get("count").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
                if verbose {
                    out.push(format!("[sync] start ({} packets)", sync_count));
                }
            }
            0x12 => {
                if verbose {
                    out.push("[sync] finish".to_string());
                } else {
                    out.push(format!("[sync] done ({} packets)", sync_count));
                }
            }
            0x14 => {
                // SyncPackerBatch {type, packets}
                let packets = v.get("packets").and_then(|x| x.as_array()).cloned().unwrap_or_default();
                if verbose {
                    out.push(format!("[sync] batch: {} packets", packets.len()));
                }
                for p in &packets {
                    out.extend(render_packet(p, verbose, sync_count));
                }
            }
            0x15 => {
                // SyncPackerCategoryBatch {type, category, packets}
                let cat = v.get("category").and_then(|x| x.as_str()).unwrap_or("?");
                let packets = v.get("packets").and_then(|x| x.as_array()).cloned().unwrap_or_default();
                if verbose {
                    out.push(format!("[sync] category={} packets={}", cat, packets.len()));
                } else if !packets.is_empty() {
                    out.push(format!("[sync] {}: {} items", cat, packets.len()));
                }
                for p in &packets {
                    out.extend(render_packet(p, verbose, sync_count));
                }
            }
            _ => out.extend(render_go_leaf(v, verbose)),
        }
        return out;
    }

    out.push(compact_event(v));
    out
}

fn go_str(v: &Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn go_text(v: &Value) -> String {
    let t = go_str(v, "a_text");
    if t.is_empty() {
        go_str(v, "a_message")
    } else {
        t
    }
}

/// Render one Go leaf packet (numeric SpType, json-tagged fields).
fn render_go_leaf(v: &Value, verbose: bool) -> Vec<String> {
    let code = v.get("type").and_then(|x| x.as_u64()).unwrap_or(0);
    let text = go_text(v);
    match code {
        // SyncPackerAgentConsoleOutput {time, type, a_id, a_msg_type, a_message, a_text}
        0x69 | 0x67 => {
            if text.is_empty() {
                Vec::new()
            } else {
                vec![format!("[console {}] {}", go_str(v, "a_id"), text)]
            }
        }
        0x68 => {
            if text.is_empty() {
                Vec::new()
            } else {
                vec![format!("[console {}] ERROR: {}", go_str(v, "a_id"), text)]
            }
        }
        // SyncPackerAgentTaskSync / SyncPackerAgentConsoleTaskSync
        0x49 | 0x6A => {
            let mut lines = vec![format!("[task {}] {}", go_str(v, "a_task_id"), go_str(v, "a_cmdline"))];
            if !text.is_empty() {
                lines.push(text);
            }
            lines
        }
        // SyncPackerAgentTaskUpdate / SyncPackerAgentConsoleTaskUpd
        0x4A | 0x6B => {
            let done = v.get("a_completed").and_then(|x| x.as_bool()).unwrap_or(false);
            let suffix = if done { " (completed)" } else { "" };
            let mut lines = vec![format!("[task {}]{}", go_str(v, "a_task_id"), suffix)];
            if !text.is_empty() {
                lines.push(text);
            }
            lines
        }
        // SyncPackerChatMessage
        0x18 => {
            let msg = {
                let m = go_str(v, "message");
                if !m.is_empty() { m } else { text }
            };
            let user = ["a_user", "user", "from", "a_client"]
                .iter()
                .map(|k| go_str(v, k))
                .find(|s| !s.is_empty())
                .unwrap_or_else(|| "?".to_string());
            if msg.is_empty() {
                Vec::new()
            } else {
                vec![format!("[chat] {}: {}", user, msg)]
            }
        }
        _ => {
            if verbose {
                let s = serde_json::to_string(v).unwrap_or_default();
                let short: String = s.chars().take(200).collect();
                vec![format!("[go 0x{:02x}] {}", code, short)]
            } else {
                Vec::new()
            }
        }
    }
}

// ---------------- console task-output rendering ----------------

/// Extract the task array from a task-list response. Our server
/// returns a bare array; tolerate {"tasks":[...]}/{"data":[...]}/
/// {"message":[...]} wrappers too.
fn extract_task_list(v: &Value) -> Vec<&Value> {
    if let Some(arr) = v.as_array() {
        return arr.iter().collect();
    }
    if let Some(obj) = v.as_object() {
        for key in ["tasks", "data", "message"] {
            if let Some(arr) = obj.get(key).and_then(|x| x.as_array()) {
                return arr.iter().collect();
            }
        }
    }
    Vec::new()
}

fn task_field_str(t: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = t.get(*k).and_then(|x| x.as_str()) {
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    String::new()
}

/// Lines for task results that are new or changed relative to `seen`
/// (task id -> last rendered result text). Tasks without output text
/// produce no lines and do not mark the id as seen, so a later update
/// carrying text still renders.
fn new_task_outputs(tasks: &[&Value], seen: &mut HashMap<String, String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in tasks {
        let text = task_field_str(t, &["result", "a_text", "clear_text", "text", "a_message", "message"]);
        if text.is_empty() {
            continue;
        }
        let id = task_field_str(t, &["id", "task_id", "a_task_id"]);
        let key = if id.is_empty() {
            format!("{}|{}", task_field_str(t, &["command", "command_line", "a_cmdline"]), text)
        } else {
            id.clone()
        };
        if seen.get(&key) == Some(&text) {
            continue;
        }
        let cmd = task_field_str(t, &["command", "command_line", "a_cmdline"]);
        if id.is_empty() {
            out.push(format!("[task] {}", cmd));
        } else {
            out.push(format!("[task {}] {}", id, cmd));
        }
        out.push(text.clone());
        seen.insert(key, text);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_sync_start_finish_render() {
        let mut n = 0usize;
        let start = json!({"type": 17, "count": 3, "interfaces": ["127.0.0.1"]});
        assert_eq!(render_packet(&start, true, &mut n), vec!["[sync] start (3 packets)"]);
        assert_eq!(n, 3);
        let finish = json!({"type": 18});
        assert_eq!(render_packet(&finish, false, &mut n), vec!["[sync] done (3 packets)"]);
        assert_eq!(render_packet(&finish, true, &mut n), vec!["[sync] finish"]);
    }

    #[test]
    fn go_console_and_task_packets_render() {
        let mut n = 0usize;
        // CategoryBatch(console_history) wrapping a console-output packet
        let batch = json!({"type": 21, "category": "console_history", "packets": [
            {"time": 1700000000, "type": 105, "a_id": "agent42", "a_msg_type": 1, "a_message": "", "a_text": "GO-CONSOLE-OUT"}
        ]});
        let lines = render_packet(&batch, false, &mut n);
        assert!(lines.iter().any(|l| l == "[sync] console_history: 1 items"), "{:?}", lines);
        assert!(lines.iter().any(|l| l == "[console agent42] GO-CONSOLE-OUT"), "{:?}", lines);

        // Batch wrapping task sync + update packets
        let batch = json!({"type": 20, "packets": [
            {"type": 73, "a_task_type": 1, "a_task_id": "task99", "a_id": "agent42", "a_client": "op1",
             "a_user": "op1", "a_computer": "WS", "a_cmdline": "shell whoami",
             "a_start_time": 1, "a_finish_time": 2, "a_msg_type": 1, "a_message": "", "a_text": "GO-TASK-OUT", "a_completed": true},
            {"type": 74, "a_id": "agent42", "a_task_id": "task99", "a_handler_id": "h1", "a_task_type": 1,
             "a_finish_time": 3, "a_msg_type": 1, "a_message": "", "a_text": "GO-TASK-UPD", "a_completed": true}
        ]});
        let lines = render_packet(&batch, false, &mut n);
        assert!(lines.iter().any(|l| l == "[task task99] shell whoami"), "{:?}", lines);
        assert!(lines.iter().any(|l| l == "GO-TASK-OUT"), "{:?}", lines);
        assert!(lines.iter().any(|l| l == "GO-TASK-UPD"), "{:?}", lines);

        // Unknown Go packet: silent unless verbose
        let unknown = json!({"type": 0x41, "a_id": "x"});
        assert!(render_packet(&unknown, false, &mut n).is_empty());
        assert!(render_packet(&unknown, true, &mut n)[0].starts_with("[go 0x41]"));
    }

    #[test]
    fn rust_text_packets_still_render() {
        let mut n = 0usize;
        let v = json!({"type": "task", "action": "create", "id": "t1"});
        assert_eq!(render_packet(&v, false, &mut n), vec!["[task] create t1"]);
        let v = json!({"type": "sync_start", "total": 5});
        assert_eq!(n, 0);
        assert_eq!(render_packet(&v, true, &mut n), vec!["[sync] start (5 packets)"]);
        assert_eq!(n, 5);
    }

    #[test]
    fn console_task_output_dedup() {
        let mut seen: HashMap<String, String> = HashMap::new();
        let list = json!([
            {"id": "t1", "command": "whoami", "result": "nt authority\\system"},
            {"id": "t2", "command": "hostname", "result": ""},
            {"id": "t3", "a_cmdline": "id", "a_text": "uid=0(root)"}
        ]);
        let tasks = extract_task_list(&list);
        let lines = new_task_outputs(&tasks, &mut seen);
        assert_eq!(lines, vec![
            "[task t1] whoami", "nt authority\\system",
            "[task t3] id", "uid=0(root)"
        ]);
        // same list again: nothing new
        assert!(new_task_outputs(&extract_task_list(&list), &mut seen).is_empty());
        // t2 gains output; t1 result changes (updated)
        let list2 = json!([
            {"id": "t1", "command": "whoami", "result": "WORKGROUP\\ws$"},
            {"id": "t2", "command": "hostname", "result": "WS01"}
        ]);
        let lines = new_task_outputs(&extract_task_list(&list2), &mut seen);
        assert_eq!(lines, vec![
            "[task t1] whoami", "WORKGROUP\\ws$",
            "[task t2] hostname", "WS01"
        ]);
        // wrapped shape {"tasks":[...]} is understood too
        let wrapped = json!({"tasks": [{"id": "t9", "result": "wrapped-out"}]});
        let lines = new_task_outputs(&extract_task_list(&wrapped), &mut seen);
        assert_eq!(lines, vec!["[task t9] ", "wrapped-out"]);
    }
}
