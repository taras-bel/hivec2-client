# HiveC2 Client

Command-line operator console for [HiveC2 Server](https://github.com/taras-bel/hivec2-server):
REST over HTTPS, JWT login/refresh, OTP flows, WebSocket events, agent tasking,
listeners, tunnels, credentials, targets, downloads and services.

> **Authorized testing only.** Use it only with infrastructure and targets you
> own or are contracted to assess.

## Features

- **Sessions**: automatic login + refresh, `/me` identity check, plaintext or
  SHA-256 compatible credentials, `--profile` support.
- **Listeners**: list, create, edit, stop, pause, resume.
- **Agents**: list/remove, generate payloads, tags/marks/colors, file and
  execute tasks, raw commands, task list/cancel/delete/hook/save.
- **Console**: task history is rendered inline (initial render + polling) so
  command output appears without a GUI.
- **Live events**: OTP-authenticated WebSocket (`events`), sync categories,
  batch rendering, and `--verbose` raw packets for debugging.
- **Channels**: tunnel, terminal and agent-build WebSocket channels.
- **Data**: credentials, targets, downloads (OTP sync), screenshots, chat,
  services (BOF/AxScript).
- **Transfers**: `upload` to server temp storage, `download-sync` to disk.
- **TLS**: rustls with system roots; `--insecure` disables verification for
  lab self-signed certificates (works on Android/iOS builds too).

## Usage

```
hivec2-client [--host 127.0.0.1] [--port 4321] [--endpoint /endpoint]
             [--user USER] [--password PASS] [--insecure] [--json JSON | --json-file FILE]
             <command>

  sync                                   Trigger server sync
  whoami                                 Show the authenticated operator
  subscribe <cats> [--team-mode]         Subscribe to sync categories
  events [--duration N] [--verbose]      Live OTP WebSocket events
  otp <type> [json]                      Generate an OTP
  otp-validate <otp>                     Validate without consuming
  channel <tunnel|terminal|build> [json] Open a channel WebSocket
  upload <file>                          Upload to server temp storage
  download-sync <file_id> [--output]     Download a file
  listeners list|create|edit|stop|pause|resume
  agents list|generate|remove|command|task-save|task-list|...
  creds|targets|tunnels|screens|downloads|services ...
  chat send <message>
```

Examples:

```powershell
# Identity and listener inventory
.\hivec2-client.exe --host 10.0.0.5 --user op1 --password 'StrongPass' --insecure whoami
.\hivec2-client.exe --host 10.0.0.5 --user op1 --password 'StrongPass' --insecure listeners list

# Generate an agent and task it
.\hivec2-client.exe ... agents generate lab1 --listener http1 --output agent.exe
.\hivec2-client.exe ... agents command <agent-id> 'shell whoami'

# Live event stream for 60 seconds
.\hivec2-client.exe ... events --duration 60 --subscribe agents,tasks
```

## Mobile shell

`mobile/` contains a Tauri v2 + SolidJS operator console for Android and iOS:
host/port/TLS, credentials, identity check, listener list/create, agent list
and tasking, live output and log export. The console launches the
`hivec2-client` engine (`HIVEC2_CLIENT_BIN` or next to the app), so the engine
binary is not embedded in the APK.

## Build

```powershell
.\build.ps1              # Windows
cargo build --release    # Linux / macOS
```

## Tests

```powershell
.\verify.ps1
```

Starts a real HiveC2 server, then checks login/sync, `whoami`, listener
create/list, agent generation, task save/console rendering, OTP downloads,
events over OTP WebSocket (including original-shaped Go frames via a local mock
server), and channel/tunnel commands. The server binary is expected in
`../adaptixserver/hivec2-server.exe` (the source directory keeps its historical
name).

## Limitations

- CLI only; no graphical desktop client.
- The engine speaks the HiveC2 REST/WS API; original binary agent frames are
  only partially decoded (documented in verbose mode).
- `--insecure` must be used with the server's default self-signed certificate.

## License

GPL-3.0-or-later.
