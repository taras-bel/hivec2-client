//! HiveC2 mobile shell: launches the operator CLI and streams its output.

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobConfig {
    pub host: String,
    pub port: u16,
    pub endpoint: String,
    pub user: String,
    pub password: String,
    pub insecure: bool,
    pub action: String,
    pub arg1: String,
    pub arg2: String,
    pub json: String,
}

#[derive(Clone, Serialize)]
pub struct LineEvent {
    pub line: String,
    pub kind: String,
}

#[derive(Default)]
pub struct JobState {
    child: Arc<Mutex<Option<Child>>>,
    running: Arc<AtomicBool>,
}

fn engine_path(app: &AppHandle) -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("HIVEC2_CLIENT_BIN") {
        return Some(std::path::PathBuf::from(p));
    }
    let exe_name = if cfg!(windows) { "hivec2-client.exe" } else { "hivec2-client" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for cand in [dir.join(exe_name), dir.join("resources").join(exe_name)] {
                if cand.exists() {
                    return Some(cand);
                }
            }
        }
    }
    if let Ok(res) = app.path().resource_dir() {
        let cand = res.join(exe_name);
        if cand.exists() {
            return Some(cand);
        }
    }
    None
}

fn build_args(cfg: &JobConfig) -> Vec<String> {
    let mut a = vec![
        "--host".into(), cfg.host.clone(),
        "--port".into(), cfg.port.max(1).to_string(),
        "--endpoint".into(), cfg.endpoint.clone(),
        "--user".into(), cfg.user.clone(),
        "--password".into(), cfg.password.clone(),
    ];
    if cfg.insecure {
        a.push("--insecure".into());
    }
    match cfg.action.as_str() {
        "whoami" => a.push("whoami".into()),
        "sync" => a.push("sync".into()),
        "listeners" => {
            a.push("listeners".into());
            a.push("list".into());
        }
        "listener_create" => {
            a.push("listeners".into());
            a.push("create".into());
            a.push(cfg.arg1.clone());
            a.push("--config".into());
            a.push(if cfg.json.is_empty() { "{}".into() } else { cfg.json.clone() });
        }
        "agents" => {
            a.push("agents".into());
            a.push("list".into());
        }
        "agent_generate" => {
            a.push("agents".into());
            a.push("generate".into());
            a.push(cfg.arg1.clone());
            a.push("--listeners".into());
            a.push(if cfg.arg2.is_empty() { "http".into() } else { cfg.arg2.clone() });
        }
        "agent_command" => {
            a.push("agents".into());
            a.push("command".into());
            a.push(cfg.arg1.clone());
            a.push(cfg.arg2.clone());
        }
        "events" => {
            a.push("events".into());
            a.push("--duration".into());
            a.push("30".into());
        }
        other => {
            a.push("whoami".into());
            let _ = other;
        }
    }
    a
}

fn spawn_engine(app: &AppHandle, cfg: &JobConfig) -> Result<Child, String> {
    let bin = engine_path(app)
        .ok_or_else(|| "HiveC2 client binary not found (set HIVEC2_CLIENT_BIN or bundle it)".to_string())?;
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Command::new(&bin)
        .args(build_args(cfg))
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", bin.display()))
}

fn spawn_reader<R: std::io::Read + Send + 'static>(app: AppHandle, stream: R, kind: &'static str) {
    std::thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines().map_while(Result::ok) {
            let _ = app.emit("job-line", LineEvent { line, kind: kind.to_string() });
        }
    });
}

#[tauri::command]
async fn start_job(app: AppHandle, state: State<'_, JobState>, cfg: JobConfig) -> Result<(), String> {
    if state.running.swap(true, Ordering::SeqCst) {
        return Err("a job is already running".to_string());
    }
    let mut child = match spawn_engine(&app, &cfg) {
        Ok(c) => c,
        Err(e) => {
            state.running.store(false, Ordering::SeqCst);
            return Err(e);
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let child_slot = state.child.clone();
    if let Ok(mut slot) = child_slot.lock() {
        *slot = Some(child);
    }
    if let Some(out) = stdout {
        spawn_reader(app.clone(), out, "out");
    }
    if let Some(err) = stderr {
        spawn_reader(app.clone(), err, "err");
    }

    let running = state.running.clone();
    let waiter_slot = state.child.clone();
    let app2 = app.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut guard = match waiter_slot.lock() {
            Ok(g) => g,
            Err(_) => break,
        };
        match guard.as_mut() {
            Some(c) => match c.try_wait() {
                Ok(Some(status)) => {
                    *guard = None;
                    running.store(false, Ordering::SeqCst);
                    let msg = if status.success() {
                        String::new()
                    } else {
                        format!("exit code {:?}", status.code())
                    };
                    let _ = app2.emit("job-finished", msg);
                    break;
                }
                Ok(None) => {}
                Err(_) => {
                    *guard = None;
                    running.store(false, Ordering::SeqCst);
                    break;
                }
            },
            None => break,
        }
    });
    Ok(())
}

#[tauri::command]
fn stop_job(state: State<'_, JobState>) -> Result<(), String> {
    if let Ok(mut guard) = state.child.lock() {
        if let Some(child) = guard.as_mut() {
            let _ = child.kill();
        }
    }
    Ok(())
}

#[tauri::command]
fn export_log(app: AppHandle, text: String) -> Result<String, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("hivec2-log-{}.txt", ts));
    std::fs::write(&path, text).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .manage(JobState::default())
        .invoke_handler(tauri::generate_handler![start_job, stop_job, export_log])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("hivec2-mobile: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> JobConfig {
        JobConfig {
            host: "10.0.0.5".into(),
            port: 4321,
            endpoint: "/endpoint".into(),
            user: "op1".into(),
            password: "StrongPass".into(),
            insecure: true,
            action: "whoami".into(),
            arg1: String::new(),
            arg2: String::new(),
            json: String::new(),
        }
    }

    #[test]
    fn whoami_args() {
        assert_eq!(
            build_args(&base()).join(" "),
            "--host 10.0.0.5 --port 4321 --endpoint /endpoint --user op1 --password StrongPass --insecure whoami"
        );
    }

    #[test]
    fn listener_and_command_args() {
        let mut cfg = base();
        cfg.action = "listener_create".into();
        cfg.arg1 = "http1".into();
        cfg.json = "{\"HttpPort\": 8080}".into();
        let a = build_args(&cfg).join(" ");
        assert!(a.ends_with("listeners create http1 --config {\"HttpPort\": 8080}"));

        cfg.action = "agent_command".into();
        cfg.arg1 = "agent42".into();
        cfg.arg2 = "shell whoami".into();
        assert!(build_args(&cfg).join(" ").ends_with("agents command agent42 shell whoami"));
    }
}
