import { createSignal, For, Show, onMount, onCleanup } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type Line = { line: string; kind: string };

const ACTIONS = [
  { id: "whoami", label: "whoami" },
  { id: "sync", label: "sync" },
  { id: "listeners", label: "listeners list" },
  { id: "listener_create", label: "listener create" },
  { id: "agents", label: "agents list" },
  { id: "agent_command", label: "agent command" },
  { id: "agent_generate", label: "agent generate" },
  { id: "events", label: "events (30s)" },
];

export default function App() {
  const [host, setHost] = createSignal("127.0.0.1");
  const [port, setPort] = createSignal("4321");
  const [endpoint, setEndpoint] = createSignal("/endpoint");
  const [user, setUser] = createSignal("");
  const [password, setPassword] = createSignal("");
  const [insecure, setInsecure] = createSignal(true);
  const [action, setAction] = createSignal("whoami");
  const [arg1, setArg1] = createSignal("");
  const [arg2, setArg2] = createSignal("");
  const [json, setJson] = createSignal("");

  const [running, setRunning] = createSignal(false);
  const [status, setStatus] = createSignal("idle");
  const [lines, setLines] = createSignal<Line[]>([]);
  const [exportPath, setExportPath] = createSignal("");

  let unlisten: (() => void) | undefined;
  onMount(async () => {
    const u1 = await listen<Line>("job-line", (e) => setLines((l) => [...l, e.payload]));
    const u2 = await listen<string>("job-status", (e) => setStatus(e.payload));
    const u3 = await listen<string>("job-finished", (e) => {
      setRunning(false);
      setStatus(e.payload ? "error: " + e.payload : "finished");
    });
    unlisten = () => { u1(); u2(); u3(); };
  });
  onCleanup(() => unlisten?.());

  async function start() {
    setLines([]);
    setExportPath("");
    setRunning(true);
    setStatus("starting...");
    try {
      await invoke("start_job", {
        cfg: {
          host: host(),
          port: Number(port()) || 4321,
          endpoint: endpoint(),
          user: user(),
          password: password(),
          insecure: insecure(),
          action: action(),
          arg1: arg1(),
          arg2: arg2(),
          json: json(),
        },
      });
    } catch (e) {
      setRunning(false);
      setStatus("error: " + String(e));
    }
  }

  async function stop() {
    await invoke("stop_job");
    setStatus("stopping...");
  }

  async function exportLog() {
    const text = lines().map((l) => l.line).join("\n");
    const path = await invoke<string>("export_log", { text });
    setExportPath(path);
  }

  return (
    <main>
      <header>
        <h1>HiveC2</h1>
        <p class="sub">Operator console</p>
      </header>

      <section class="card">
        <div class="row">
          <label>Host
            <input value={host()} onInput={(e) => setHost(e.currentTarget.value)}
              autocapitalize="off" spellcheck={false} />
          </label>
          <label>Port
            <input type="number" min="1" max="65535" value={port()}
              onInput={(e) => setPort(e.currentTarget.value)} />
          </label>
        </div>
        <label>Endpoint
          <input value={endpoint()} onInput={(e) => setEndpoint(e.currentTarget.value)}
            autocapitalize="off" spellcheck={false} />
        </label>
        <div class="row">
          <label>User
            <input value={user()} onInput={(e) => setUser(e.currentTarget.value)}
              autocapitalize="off" spellcheck={false} />
          </label>
          <label>Password
            <input type="password" value={password()} onInput={(e) => setPassword(e.currentTarget.value)} />
          </label>
        </div>
        <div class="row checks">
          <label><input type="checkbox" checked={insecure()} onChange={(e) => setInsecure(e.currentTarget.checked)} /> insecure TLS</label>
        </div>
      </section>

      <section class="card">
        <h2>Command</h2>
        <div class="chips">
          <For each={ACTIONS}>
            {(a) => (
              <button class={action() === a.id ? "chip on" : "chip"} onClick={() => setAction(a.id)}>{a.label}</button>
            )}
          </For>
        </div>
        <Show when={action() === "listener_create" || action() === "agent_generate" || action() === "agent_command"}>
          <div class="row">
            <label>{action() === "agent_command" ? "Agent id" : action() === "agent_generate" ? "Agent name" : "Listener name"}
              <input value={arg1()} onInput={(e) => setArg1(e.currentTarget.value)}
                autocapitalize="off" spellcheck={false} />
            </label>
            <label>{action() === "agent_command" ? "Command" : "Listener / config"}
              <input value={arg2()} onInput={(e) => setArg2(e.currentTarget.value)}
                placeholder={action() === "agent_command" ? "shell whoami" : ""}
                autocapitalize="off" spellcheck={false} />
            </label>
          </div>
        </Show>
        <Show when={action() === "listener_create" || action() === "agent_generate"}>
          <label>JSON payload (optional)
            <input value={json()} onInput={(e) => setJson(e.currentTarget.value)}
              placeholder='{"type":"http","config":"HttpPort: 8080"}' autocapitalize="off" spellcheck={false} />
          </label>
        </Show>
        <div class="row">
          <button class="primary" disabled={running() || !host() || !user()} onClick={start}>Run</button>
          <button disabled={!running()} onClick={stop}>Stop</button>
        </div>
        <p class="status">status: {status()}</p>
      </section>

      <section class="card">
        <div class="row between">
          <h2>Output ({lines().length})</h2>
          <button disabled={lines().length === 0} onClick={exportLog}>Export</button>
        </div>
        <Show when={exportPath()}><p class="path">{exportPath()}</p></Show>
        <Show when={lines().length > 0} fallback={<p class="empty">Nothing yet.</p>}>
          <pre class="log">
            <For each={lines()}>{(l) => <span class={l.kind === "err" ? "err" : ""}>{l.line}{"\n"}</span>}</For>
          </pre>
        </Show>
      </section>

      <footer>Authorized testing only.</footer>
    </main>
  );
}
