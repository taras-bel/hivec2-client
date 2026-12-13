// main.rs — hivec2-client CLI. Full HiveC2 operator client without GUI.
// Protocol: HTTPS REST (JSON) + JWT + OTP + WebSocket — same as the Go original.
// FOR AUTHORIZED TESTING ONLY.

mod client;
mod model;

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use client::HiveC2Client;
use serde_json::{json, Value};


#[derive(Parser, Debug)]
#[command(name = "hivec2-client", version = "1.2", about = "HiveC2 CLI client (no GUI) — authorized testing only")]
struct Args {
    #[arg(long, default_value = "127.0.0.1")] host: String,
    #[arg(long, default_value_t = 4321)] port: u16,
    #[arg(long, default_value = "/endpoint")] endpoint: String,
    #[arg(long, default_value = "operator1")] user: String,
    #[arg(long, default_value = "pass1")] password: String,
    #[arg(long)] insecure: bool,
    #[arg(long)] profile: Option<String>,
    /// JSON payload for commands that need it
    #[arg(long, global = true)] json: Option<String>,
    /// Read JSON payload from a file (avoids shell quoting issues on Windows)
    #[arg(long, global = true)] json_file: Option<String>,
    /// OTP token (for manual OTP operations)
    #[arg(long, global = true)] otp: Option<String>,
    #[command(subcommand)] cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Trigger server-side sync for the connected WS client
    Sync,
    /// Show the authenticated operator and endpoint
    Whoami,
    /// Subscribe to sync categories: subscribe <cat1,cat2,...> [--team-mode]
    Subscribe { categories: String, #[arg(long)] team_mode: bool },
    /// Listen to live events via OTP WebSocket (auto-generates connect OTP)
    Events {
        /// listen duration in seconds (default: forever)
        #[arg(long)] duration: Option<u64>,
        /// print raw sync packets too
        #[arg(long)] verbose: bool,
        /// comma-separated extra sync categories
        #[arg(long)] subscribe: Option<String>,
    },
    /// Generate an OTP: otp <type> [json-data]
    /// types: connect, channel_tunnel, channel_terminal, channel_agent_build, download, tmp_upload
    Otp { otp_type: String, data: Option<String> },
    /// Validate an OTP without consuming it
    OtpValidate { otp: String },
    /// Open a channel WebSocket: channel <tunnel|terminal|build> <json-data>
    Channel { channel_type: String, data: Option<String> },
    /// Upload a file to server temp storage (for agent commands)
    Upload { file: String },
    /// Download a file via OTP: download-sync <file_id> [--output path]
    DownloadSync { file_id: String, #[arg(long)] output: Option<String> },

    /// Listener management
    #[command(subcommand)]
    Listeners(ListenersCmd),
    /// Agent management
    #[command(subcommand)]
    Agents(AgentsCmd),
    /// Credential management
    #[command(subcommand)]
    Creds(CredsCmd),
    /// Target management
    #[command(subcommand)]
    Targets(TargetsCmd),
    /// Tunnel management
    #[command(subcommand)]
    Tunnels(TunnelsCmd),
    /// Screenshot management
    #[command(subcommand)]
    Screens(ScreensCmd),
    /// Download management
    #[command(subcommand)]
    Downloads(DownloadsCmd),
    /// Service (BOF/AxScript) management
    #[command(subcommand)]
    Services(ServicesCmd),
    /// Send a chat message: chat send <message>
    #[command(subcommand)]
    Chat(ChatCmd),
}

#[derive(Subcommand, Debug)]
enum ListenersCmd {
    List,
    Create { name: String, #[arg(long, default_value="http")] kind: String, #[arg(long, default_value="{}")] config: String },
    Edit { name: String, #[arg(long, default_value="http")] kind: String, #[arg(long, default_value="{}")] config: String },
    Stop { name: String, #[arg(long, default_value="http")] kind: String },
    Pause { name: String, #[arg(long, default_value="http")] kind: String },
    Resume { name: String, #[arg(long, default_value="http")] kind: String },
}

#[derive(Subcommand, Debug)]
enum AgentsCmd {
    List,
    /// Generate a real agent executable from the teamserver (--output <dir> saves it)
    Generate { agent: String, #[arg(long)] listeners: String, #[arg(long, default_value="{}")] config: String, #[arg(long)] output: Option<String> },
    /// Remove agents: remove <id1> [id2 ...]
    Remove { ids: Vec<String> },
    /// Clear agent console history
    ConsoleRemove { ids: Vec<String> },
    /// Execute a command on an agent
    Command { agent_id: String, cmdline: String, #[arg(long)] data: Option<String>, #[arg(long)] ui: bool, #[arg(long)] wait: bool },
    /// Execute a command from an uploaded command file
    CommandFile { agent_id: String, object_id: String },
    /// Raw command line (AxScript)
    CommandRaw { agent_id: String, cmdline: String },
    /// Interactive console for an agent (sends each line as a command; renders task output as it completes)
    Console { agent_id: String },
    SetTag { ids: Vec<String>, tag: String },
    SetMark { ids: Vec<String>, mark: String },
    SetColor { ids: Vec<String>, #[arg(long)] bc: String, #[arg(long)] fc: String, #[arg(long)] reset: bool },
    /// Update agent fields: update <id> --json '{"computer":"X","mark":"Y"}'
    Update { agent_id: String, #[arg(long)] json: Option<String> },
    /// List completed tasks: task-list <agent_id> [--limit N] [--offset N]
    TaskList { agent_id: String, #[arg(long, default_value_t=200)] limit: u64, #[arg(long, default_value_t=0)] offset: u64 },
    TaskCancel { agent_id: String, task_ids: Vec<String> },
    TaskDelete { agent_id: String, task_ids: Vec<String> },
    /// Post a task hook result
    TaskHook { agent_id: String, task_id: String, #[arg(long, default_value="")] hook_id: String, #[arg(long, default_value_t=0)] job_index: i64, #[arg(long, default_value_t=0)] msg_type: i64, #[arg(long, default_value="")] message: String, #[arg(long, default_value="")] text: String, #[arg(long)] completed: bool },
    /// Save a task record
    TaskSave { agent_id: String, command_line: String, #[arg(long, default_value_t=0)] message_type: i64, #[arg(long, default_value="")] message: String, #[arg(long, default_value="")] clear_text: String },
}

#[derive(Subcommand, Debug)]
enum CredsCmd {
    List,
    /// Add credentials from JSON: add --json '[{"username":"u","password":"p"}]'
    Add { #[arg(long)] json: Option<String> },
    /// Edit a credential: edit <cred_id> --json '{"password":"new"}'
    Edit { cred_id: String, #[arg(long)] json: Option<String> },
    Remove { ids: Vec<String> },
    SetTag { ids: Vec<String>, tag: String },
}

#[derive(Subcommand, Debug)]
enum TargetsCmd {
    List,
    /// Add targets from JSON: add --json '[{"host":"1.2.3.4","port":445}]'
    Add { #[arg(long)] json: Option<String> },
    /// Edit a target: edit <target_id> --json '{"tag":"prod"}'
    Edit { target_id: String, #[arg(long)] json: Option<String> },
    Remove { ids: Vec<String> },
    SetTag { ids: Vec<String>, tag: String },
}

#[derive(Subcommand, Debug)]
enum TunnelsCmd {
    List,
    /// Start SOCKS5: socks5 <agent_id> --l-host 127.0.0.1 --l-port 1080 [--use-auth --username u --password p]
    Socks5 { agent_id: String, #[arg(long, default_value="127.0.0.1")] l_host: String, #[arg(long, default_value_t=1080)] l_port: u16, #[arg(long)] listen: bool, #[arg(long, default_value="")] desc: String, #[arg(long)] use_auth: bool, #[arg(long, default_value="")] username: String, #[arg(long, default_value="")] password: String },
    /// Start SOCKS4
    Socks4 { agent_id: String, #[arg(long, default_value="127.0.0.1")] l_host: String, #[arg(long, default_value_t=1080)] l_port: u16, #[arg(long)] listen: bool, #[arg(long, default_value="")] desc: String },
    /// Local port forward: lportfwd <agent_id> --l-host H --l-port P --t-host TH --t-port TP
    Lportfwd { agent_id: String, #[arg(long, default_value="127.0.0.1")] l_host: String, #[arg(long, default_value_t=8080)] l_port: u16, #[arg(long)] t_host: String, #[arg(long, default_value_t=80)] t_port: u16, #[arg(long)] listen: bool, #[arg(long, default_value="")] desc: String },
    /// Remote port forward: rportfwd <agent_id> --port P --t-host TH --t-port TP
    Rportfwd { agent_id: String, #[arg(long, default_value_t=8080)] port: u16, #[arg(long)] t_host: String, #[arg(long, default_value_t=80)] t_port: u16, #[arg(long)] listen: bool, #[arg(long, default_value="")] desc: String },
    Stop { tunnel_id: String },
    SetInfo { tunnel_id: String, info: String },
}

#[derive(Subcommand, Debug)]
enum ScreensCmd {
    List,
    /// Fetch screenshot image: image <screen_id> [--output file.png]
    Image { screen_id: String, #[arg(long)] output: Option<String> },
    SetNote { ids: Vec<String>, note: String },
    Remove { ids: Vec<String> },
}

#[derive(Subcommand, Debug)]
enum DownloadsCmd {
    List,
    /// Sync (download) a file: sync <file_id> [--output file]
    Sync { file_id: String, #[arg(long)] output: Option<String> },
    Remove { ids: Vec<String> },
}

#[derive(Subcommand, Debug)]
enum ServicesCmd {
    List,
    /// Call a service: call <service> [command] [args]
    Call { service: String, #[arg(default_value="")] command: String, #[arg(default_value="")] args: String },
}

#[derive(Subcommand, Debug)]
enum ChatCmd {
    /// Send a message: chat send <message>
    Send { message: String },
}

fn parse_json(s: &str) -> Result<Value> {
    serde_json::from_str(s).map_err(|e| anyhow!("invalid JSON: {}", e))
}

fn print_value(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn print_list(v: &Value) {
    if let Some(arr) = v.as_array() {
        if arr.is_empty() { println!("(empty)"); return; }
        for item in arr {
            // compact one-line per item
            let s = serde_json::to_string(item).unwrap_or_default();
            println!("{}", s);
        }
    } else {
        print_value(v);
    }
}

fn read_profile(path: &str) -> (String, u16, String, String, String) {
    // returns (host, port, endpoint, user, password) — client section of profile.yaml
    let mut host = "127.0.0.1".to_string();
    let mut port = 4321u16;
    let mut endpoint = "/endpoint".to_string();
    let mut user = "operator1".to_string();
    let mut password = "pass1".to_string();
    if let Ok(txt) = std::fs::read_to_string(path) {
        let mut in_client = false;
        for line in txt.lines() {
            let t = line.trim();
            if t.starts_with("Client:") { in_client = true; continue; }
            if t.ends_with(':') && !t.starts_with('-') && !t.starts_with('#') && t != "Client:" { in_client = false; }
            if in_client {
                if let Some(v) = t.strip_prefix("host:") { host = v.trim().trim_matches('"').into(); }
                if let Some(v) = t.strip_prefix("port:") { port = v.trim().parse().unwrap_or(port); }
                if let Some(v) = t.strip_prefix("endpoint:") { endpoint = v.trim().trim_matches('"').into(); }
                if let Some(v) = t.strip_prefix("username:") { user = v.trim().trim_matches('"').into(); }
                if let Some(v) = t.strip_prefix("password:") { password = v.trim().trim_matches('"').into(); }
            }
        }
    }
    (host, port, endpoint, user, password)
}

fn main() -> Result<()> {
    // clap's derive generates very large parse functions in debug builds;
    // run everything on a thread with a big stack so debug builds don't overflow.
    let handle = std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            rt.block_on(run())
        })
        .expect("spawn worker thread");
    handle.join().map_err(|_| anyhow!("worker thread panicked"))?
}

async fn run() -> Result<()> {
    let mut args = Args::parse();
    if let Some(ref p) = args.profile {
        let (h, po, ep, u, pw) = read_profile(p);
        args.host = h; args.port = po; args.endpoint = ep; args.user = u; args.password = pw;
    }
    let mut client = HiveC2Client::new(&args.host, args.port, &args.endpoint, args.insecure)?;
    client.login(&args.user, &args.password).await?;
    eprintln!("[+] Logged in as {}", args.user);

    // JSON payload resolver: --json wins, else --json-file, else empty object/array.
    let json_file_content = match &args.json_file {
        Some(p) => Some(std::fs::read_to_string(p).map_err(|e| anyhow!("cannot read {}: {}", p, e))?),
        None => None,
    };
    let jf = |cli: Option<String>| -> Result<Value> {
        if let Some(s) = cli { return parse_json(&s); }
        if let Some(ref c) = json_file_content { return parse_json(c); }
        Ok(json!({}))
    };

    let cmd = match args.cmd { Some(c) => c, None => { print_help(); return Ok(()); } };

    match cmd {
        Cmd::Sync => print_value(&client.sync().await?),
        Cmd::Whoami => print_value(&client.me().await?),
        Cmd::Subscribe { categories, team_mode } => {
            let cats: Vec<String> = categories.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            print_value(&client.subscribe(&cats, if team_mode { Some(true) } else { None }).await?)
        }
        Cmd::Events { duration, verbose, subscribe } => {
            let mut cats = vec![
                "extenders".to_string(), "scripts".to_string(), "listeners".to_string(),
                "agents".to_string(), "pivots".to_string(), "tasks_history".to_string(),
                "console_history".to_string(), "chat_history".to_string(),
                "downloads_history".to_string(), "screenshot_history".to_string(),
                "credentials_history".to_string(), "targets_history".to_string(),
                "tunnels".to_string(), "notifications".to_string(),
            ];
            if let Some(extra) = subscribe {
                for c in extra.split(',') { let c = c.trim().to_string(); if !c.is_empty() && !cats.contains(&c) { cats.push(c); } }
            }
            client.events_listen(&cats, duration, verbose).await?
        }
        Cmd::Otp { otp_type, data } => {
            let d = jf(data)?;
            let otp = client.otp_generate(&otp_type, d).await?;
            println!("{}", otp);
        }
        Cmd::OtpValidate { otp } => print_value(&client.otp_validate(&otp).await?),
        Cmd::Channel { channel_type, data } => {
            let d = jf(data)?;
            client.channel_listen(&channel_type, d).await?
        }
        Cmd::Upload { file } => {
            let id = client.upload_temp(&file).await?;
            println!("{}", id);
        }
        Cmd::DownloadSync { file_id, output } => {
            let out = output.unwrap_or_else(|| format!("download_{}", file_id));
            let path = client.download_file_otp(&file_id, &out).await?;
            println!("saved: {}", path);
        }

        Cmd::Listeners(sub) => match sub {
            ListenersCmd::List => print_list(&client.listener_list().await?),
            ListenersCmd::Create { name, kind, config } => print_value(&client.listener_create(&name, &kind, &config).await?),
            ListenersCmd::Edit { name, kind, config } => print_value(&client.listener_edit(&name, &kind, &config).await?),
            ListenersCmd::Stop { name, kind } => print_value(&client.listener_stop(&name, &kind).await?),
            ListenersCmd::Pause { name, kind } => print_value(&client.listener_pause(&name, &kind).await?),
            ListenersCmd::Resume { name, kind } => print_value(&client.listener_resume(&name, &kind).await?),
        },

        Cmd::Agents(sub) => match sub {
            AgentsCmd::List => print_list(&client.agent_list().await?),
            AgentsCmd::Generate { agent, listeners, config, output } => {
                let l: Vec<String> = listeners.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                let v = client.agent_generate(&agent, &l, &config).await?;
                if let Some(out) = output {
                    // decode base64 "filename:content" and save
                    if let Some(msg) = v.get("message").and_then(|m| m.as_str()) {
                        if let Some((fname_b64, content_b64)) = msg.split_once(':') {
                            use base64::Engine;
                            let fname = String::from_utf8_lossy(&base64::engine::general_purpose::STANDARD.decode(fname_b64)?).to_string();
                            let content = base64::engine::general_purpose::STANDARD.decode(content_b64)?;
                            let path = format!("{}/{}", out, fname);
                            std::fs::create_dir_all(&out)?;
                            std::fs::write(&path, &content)?;
                            println!("saved: {}", path);
                        }
                    }
                } else {
                    print_value(&v);
                }
            }
            AgentsCmd::Remove { ids } => print_value(&client.agent_remove(&ids).await?),
            AgentsCmd::ConsoleRemove { ids } => print_value(&client.agent_console_remove(&ids).await?),
            AgentsCmd::Command { agent_id, cmdline, data, ui, wait } => {
                let d = data.unwrap_or_else(|| "{}".to_string());
                print_value(&client.agent_command(&agent_id, &cmdline, &d, ui, wait).await?)
            }
            AgentsCmd::CommandFile { agent_id: _, object_id } => {
                print_value(&client.agent_command_file(&object_id).await?)
            }
            AgentsCmd::CommandRaw { agent_id, cmdline } => {
                print_value(&client.agent_command_raw(&agent_id, &cmdline).await?)
            }
            AgentsCmd::Console { agent_id } => {
                client.agent_console(&agent_id).await?
            }
            AgentsCmd::SetTag { ids, tag } => print_value(&client.agent_set_tag(&ids, &tag).await?),
            AgentsCmd::SetMark { ids, mark } => print_value(&client.agent_set_mark(&ids, &mark).await?),
            AgentsCmd::SetColor { ids, bc, fc, reset } => print_value(&client.agent_set_color(&ids, &bc, &fc, reset).await?),
            AgentsCmd::Update { agent_id, json: j } => {
                let fields = jf(j)?;
                print_value(&client.agent_update_data(&agent_id, fields).await?)
            }
            AgentsCmd::TaskList { agent_id, limit, offset } => print_list(&client.task_list(&agent_id, limit, offset).await?),
            AgentsCmd::TaskCancel { agent_id, task_ids } => print_value(&client.task_cancel(&agent_id, &task_ids).await?),
            AgentsCmd::TaskDelete { agent_id, task_ids } => print_value(&client.task_delete(&agent_id, &task_ids).await?),
            AgentsCmd::TaskHook { agent_id, task_id, hook_id, job_index, msg_type, message, text, completed } => {
                print_value(&client.task_hook(&agent_id, &task_id, &hook_id, job_index, msg_type, &message, &text, completed).await?)
            }
            AgentsCmd::TaskSave { agent_id, command_line, message_type, message, clear_text } => {
                print_value(&client.task_save(&agent_id, &command_line, message_type, &message, &clear_text).await?)
            }
        },

        Cmd::Creds(sub) => match sub {
            CredsCmd::List => print_list(&client.creds_list().await?),
            CredsCmd::Add { json: j } => {
                let arr = jf(j)?;
                let creds = arr.as_array().cloned().unwrap_or_default();
                print_value(&client.creds_add(creds).await?)
            }
            CredsCmd::Edit { cred_id, json: j } => {
                let fields = jf(j)?;
                print_value(&client.creds_edit(&cred_id, fields).await?)
            }
            CredsCmd::Remove { ids } => print_value(&client.creds_remove(&ids).await?),
            CredsCmd::SetTag { ids, tag } => print_value(&client.creds_set_tag(&ids, &tag).await?),
        },

        Cmd::Targets(sub) => match sub {
            TargetsCmd::List => print_list(&client.targets_list().await?),
            TargetsCmd::Add { json: j } => {
                let arr = jf(j)?;
                let targets = arr.as_array().cloned().unwrap_or_default();
                print_value(&client.targets_add(targets).await?)
            }
            TargetsCmd::Edit { target_id, json: j } => {
                let fields = jf(j)?;
                print_value(&client.targets_edit(&target_id, fields).await?)
            }
            TargetsCmd::Remove { ids } => print_value(&client.targets_remove(&ids).await?),
            TargetsCmd::SetTag { ids, tag } => print_value(&client.targets_set_tag(&ids, &tag).await?),
        },

        Cmd::Tunnels(sub) => match sub {
            TunnelsCmd::List => print_list(&client.tunnel_list().await?),
            TunnelsCmd::Socks5 { agent_id, l_host, l_port, listen, desc, use_auth, username, password } => {
                print_value(&client.tunnel_start("socks5", json!({
                    "agent_id": agent_id, "listen": listen, "desc": desc,
                    "l_host": l_host, "l_port": l_port,
                    "use_auth": use_auth, "username": username, "password": password
                })).await?)
            }
            TunnelsCmd::Socks4 { agent_id, l_host, l_port, listen, desc } => {
                print_value(&client.tunnel_start("socks4", json!({
                    "agent_id": agent_id, "listen": listen, "desc": desc,
                    "l_host": l_host, "l_port": l_port
                })).await?)
            }
            TunnelsCmd::Lportfwd { agent_id, l_host, l_port, t_host, t_port, listen, desc } => {
                print_value(&client.tunnel_start("lportfwd", json!({
                    "agent_id": agent_id, "listen": listen, "desc": desc,
                    "l_host": l_host, "l_port": l_port, "t_host": t_host, "t_port": t_port
                })).await?)
            }
            TunnelsCmd::Rportfwd { agent_id, port, t_host, t_port, listen, desc } => {
                print_value(&client.tunnel_start("rportfwd", json!({
                    "agent_id": agent_id, "listen": listen, "desc": desc,
                    "port": port, "t_host": t_host, "t_port": t_port
                })).await?)
            }
            TunnelsCmd::Stop { tunnel_id } => print_value(&client.tunnel_stop(&tunnel_id).await?),
            TunnelsCmd::SetInfo { tunnel_id, info } => print_value(&client.tunnel_set_info(&tunnel_id, &info).await?),
        },

        Cmd::Screens(sub) => match sub {
            ScreensCmd::List => print_list(&client.screen_list().await?),
            ScreensCmd::Image { screen_id, output } => {
                let bytes = client.screen_image(&screen_id).await?;
                let out = output.unwrap_or_else(|| format!("screen_{}.png", screen_id));
                std::fs::write(&out, &bytes)?;
                println!("saved: {} ({} bytes)", out, bytes.len());
            }
            ScreensCmd::SetNote { ids, note } => print_value(&client.screen_setnote(&ids, &note).await?),
            ScreensCmd::Remove { ids } => print_value(&client.screen_remove(&ids).await?),
        },

        Cmd::Downloads(sub) => match sub {
            DownloadsCmd::List => print_list(&client.download_list().await?),
            DownloadsCmd::Sync { file_id, output } => {
                let v = client.download_sync(&file_id).await?;
                if v.get("ok").and_then(|x| x.as_bool()) == Some(true) {
                    let fname = v.get("filename").and_then(|x| x.as_str()).unwrap_or("download.bin");
                    let content = v.get("content").and_then(|x| x.as_str()).unwrap_or("");
                    use base64::Engine;
                    let bytes = base64::engine::general_purpose::STANDARD.decode(content)?;
                    let out = output.unwrap_or_else(|| fname.to_string());
                    std::fs::write(&out, &bytes)?;
                    println!("saved: {} ({} bytes)", out, bytes.len());
                } else {
                    print_value(&v);
                }
            }
            DownloadsCmd::Remove { ids } => print_value(&client.download_delete(&ids).await?),
        },

        Cmd::Services(sub) => match sub {
            ServicesCmd::List => print_value(&client.service_list().await?),
            ServicesCmd::Call { service, command, args } => print_value(&client.service_call(&service, &command, &args).await?),
        },

        Cmd::Chat(sub) => match sub {
            ChatCmd::Send { message } => print_value(&client.chat_send(&message).await?),
        },
    }
    Ok(())
}

fn print_help() {
    println!(r#"
hivec2-client — HiveC2 CLI client (authorized testing only)

USAGE:
  hivec2-client [OPTIONS] <COMMAND>

OPTIONS:
  --host <HOST>          Teamserver host (default: 127.0.0.1)
  --port <PORT>          Teamserver port (default: 4321)
  --endpoint <PATH>      API endpoint prefix (default: /endpoint)
  --user <USER>          Operator username (default: operator1)
  --password <PASS>      Operator password (default: pass1)
  --insecure             Skip TLS verification
  --profile <FILE>       profile.yaml (Client section)
  --json <JSON>          JSON payload for complex commands
  --otp <OTP>            OTP token for manual OTP operations

COMMANDS:
  sync                              Trigger server sync
  subscribe <cats> [--team-mode]    Subscribe to sync categories
  events [--duration N] [--verbose] [--subscribe cats]
                                    Listen to live events (auto OTP)
  otp <type> [json]                 Generate OTP (connect/channel_*/download/tmp_upload)
  otp-validate <otp>                Validate OTP
  channel <type> [json]             Open channel WS (tunnel/terminal/build)
  upload <file>                     Upload file to temp storage → object_id
  download-sync <file_id> [--output] Download file via OTP

  listeners list|create|edit|stop|pause|resume
  agents list|generate|remove|console-remove|command|command-file|command-raw|console|set-tag|set-mark|set-color|update|task-list|task-cancel|task-delete|task-hook|task-save
  creds list|add|edit|remove|set-tag
  targets list|add|edit|remove|set-tag
  tunnels list|socks5|socks4|lportfwd|rportfwd|stop|set-info
  screens list|image|setnote|remove
  downloads list|sync|remove
  services list|call
  chat send <message>
"#);
}
