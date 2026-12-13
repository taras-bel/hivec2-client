#![allow(dead_code)]
// model.rs — data structures of the HiveC2 operator protocol.
// Mirrors the JSON shapes used by the Go server (tc_*.go handlers).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    pub version: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TokenPair {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubscribeRequest {
    pub categories: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub console_team_mode: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OtpRequest {
    #[serde(rename = "type")]
    pub otp_type: String,
    #[serde(flatten)]
    pub data: HashMap<String, serde_json::Value>,
}

// ---- Listeners ----
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Listener {
    #[serde(default)] pub id: String,
    #[serde(default)] pub name: String,
    #[serde(default)] pub listener_type: String,
    #[serde(default)] pub protocol: String,
    #[serde(default)] pub host: String,
    #[serde(default)] pub port: u16,
    #[serde(default)] pub status: String,
    #[serde(default)] pub agents: u32,
    #[serde(flatten)] pub extra: HashMap<String, serde_json::Value>,
}

// ---- Agents ----
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Agent {
    #[serde(default)] pub id: String,
    #[serde(default)] pub name: String,
    #[serde(default)] pub agent_type: String,
    #[serde(default)] pub username: String,
    #[serde(default)] pub computer: String,
    #[serde(default)] pub os: String,
    #[serde(default)] pub arch: String,
    #[serde(default)] pub status: String,
    #[serde(default)] pub ip: String,
    #[serde(default)] pub listener: String,
    #[serde(default)] pub last_seen: String,
    #[serde(flatten)] pub extra: HashMap<String, serde_json::Value>,
}

// ---- Tasks ----
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Task {
    #[serde(default)] pub id: String,
    #[serde(default)] pub agent_id: String,
    #[serde(default)] pub command: String,
    #[serde(default)] pub status: String,
    #[serde(default)] pub result: String,
    #[serde(flatten)] pub extra: HashMap<String, serde_json::Value>,
}

// ---- Credentials ----
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Credential {
    #[serde(default)] pub id: String,
    #[serde(default)] pub username: String,
    #[serde(default)] pub password: String,
    #[serde(default)] pub realm: String,
    #[serde(default)] pub cred_type: String,
    #[serde(default)] pub tag: String,
    #[serde(default)] pub host: String,
    #[serde(flatten)] pub extra: HashMap<String, serde_json::Value>,
}

// ---- Targets ----
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Target {
    #[serde(default)] pub id: String,
    #[serde(default)] pub host: String,
    #[serde(default)] pub port: u16,
    #[serde(default)] pub tag: String,
    #[serde(default)] pub description: String,
    #[serde(flatten)] pub extra: HashMap<String, serde_json::Value>,
}

// ---- Tunnels ----
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Tunnel {
    #[serde(default)] pub id: String,
    #[serde(default)] pub tunnel_type: String,
    #[serde(default)] pub agent_id: String,
    #[serde(default)] pub host: String,
    #[serde(default)] pub port: u16,
    #[serde(default)] pub status: String,
    #[serde(flatten)] pub extra: HashMap<String, serde_json::Value>,
}

// ---- Screenshots / downloads / services / chat ----
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Screenshot {
    #[serde(default)] pub id: String,
    #[serde(default)] pub agent_id: String,
    #[serde(default)] pub note: String,
    #[serde(default)] pub path: String,
    #[serde(flatten)] pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Download {
    #[serde(default)] pub id: String,
    #[serde(default)] pub name: String,
    #[serde(default)] pub size: u64,
    #[serde(default)] pub path: String,
    #[serde(flatten)] pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct Service {
    #[serde(default)] pub name: String,
    #[serde(default)] pub description: String,
    #[serde(flatten)] pub extra: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ChatMessage {
    #[serde(default)] pub from: String,
    #[serde(default)] pub message: String,
    #[serde(default)] pub time: String,
    #[serde(flatten)] pub extra: HashMap<String, serde_json::Value>,
}

// ---- Generic API response (server often wraps data in "data" or returns raw arrays) ----
#[derive(Debug, Clone, Deserialize)]
pub struct ApiResponse<T> {
    #[serde(default)] pub ok: Option<bool>,
    #[serde(default)] pub message: Option<String>,
    #[serde(default)] pub data: Option<T>,
}
