import { useCallback, useEffect, useRef, useState } from "react";
import { FitAddon } from "@xterm/addon-fit";
import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { api, connectTerminal } from "./api";
import type { Socket } from "socket.io-client";

type TerminalState = "disconnected" | "connecting" | "connected" | "terminated";

export default function TerminalPage() {
  const hostRef = useRef<HTMLDivElement>(null);
  const terminalRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const socketRef = useRef<Socket | null>(null);
  const sessionRef = useRef<string | null>(null);
  const stateRef = useRef<TerminalState>("disconnected");
  const [state, setState] = useState<TerminalState>("disconnected");
  const [sessionId, setSessionId] = useState("");
  const [expiresIn, setExpiresIn] = useState<number | null>(null);
  const [networkMode, setNetworkMode] = useState<"unknown" | "disabled" | "restricted">("unknown");
  const [networkStatus, setNetworkStatus] = useState("Not checked");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const setTerminalState = useCallback((next: TerminalState) => {
    stateRef.current = next;
    setState(next);
  }, []);

  useEffect(() => {
    if (!hostRef.current) return;
    const terminal = new Terminal({
      cursorBlink: true,
      convertEol: false,
      fontFamily: "'JetBrains Mono', 'Cascadia Code', monospace",
      fontSize: 14,
      scrollback: 2000,
      theme: {
        background: "#07101b",
        foreground: "#d6e2ee",
        cursor: "#2dd4a3",
        selectionBackground: "#234255",
        black: "#07101b",
        brightBlack: "#54677d",
        green: "#2dd4a3",
        brightGreen: "#62e6be",
      },
    });
    const fit = new FitAddon();
    terminal.loadAddon(fit);
    terminal.open(hostRef.current);
    terminalRef.current = terminal;
    fitRef.current = fit;
    const resizeObserver = new ResizeObserver(() => {
      fit.fit();
      const socket = socketRef.current;
      const session = sessionRef.current;
      if (socket?.connected && session && stateRef.current === "connected") {
        socket.emit("terminal_resize", {
          session_id: session,
          columns: terminal.cols,
          rows: terminal.rows,
        });
      }
    });
    resizeObserver.observe(hostRef.current);
    const input = terminal.onData(data => {
      const socket = socketRef.current;
      const session = sessionRef.current;
      if (socket?.connected && session && stateRef.current === "connected") {
        socket.emit("terminal_input", { session_id: session, data });
      }
    });
    return () => {
      resizeObserver.disconnect();
      input.dispose();
      socketRef.current?.disconnect();
      socketRef.current = null;
      sessionRef.current = null;
      terminal.dispose();
      terminalRef.current = null;
      fitRef.current = null;
    };
  }, []);

  const startSession = useCallback(async () => {
    setBusy(true);
    setError("");
    socketRef.current?.disconnect();
    socketRef.current = null;
    sessionRef.current = null;
    setSessionId("");
    setExpiresIn(null);
    setNetworkMode("unknown");
    setNetworkStatus("Checking backend policy…");
    setTerminalState("connecting");
    terminalRef.current?.clear();
    try {
      const created = await api.createTerminalSession();
      sessionRef.current = created.session_id;
      setSessionId(created.session_id);
      setExpiresIn(created.expires_in_seconds);
      setNetworkMode(created.network_mode);
      setNetworkStatus(
        created.network_mode === "restricted"
          ? `Restricted · ${created.allowed_target_count} approved IPv4 target${created.allowed_target_count === 1 ? "" : "s"}`
          : "Disabled · no approved targets",
      );
      const socket = connectTerminal();
      socketRef.current = socket;
      socket.on("connect", () => {
        const session = sessionRef.current;
        if (!session) return;
        socket.emit("terminal_connect", { session_id: session });
      });
      socket.on("terminal_status", (event: { session_id?: string; status?: string }) => {
        if (event.session_id !== sessionRef.current) return;
        if (event.status === "connected") {
          setTerminalState("connected");
          setError("");
          window.setTimeout(() => {
            fitRef.current?.fit();
            socket.emit("terminal_resize", {
              session_id: event.session_id,
              columns: terminalRef.current?.cols || 80,
              rows: terminalRef.current?.rows || 24,
            });
            terminalRef.current?.focus();
          }, 0);
        } else if (event.status === "terminated") {
          setTerminalState("terminated");
        }
      });
      socket.on("terminal_output", (event: { session_id?: string; type?: string; data?: string; message?: string }) => {
        if (event.session_id !== sessionRef.current) return;
        if (event.type === "output" && event.data) terminalRef.current?.write(event.data);
        if (event.type === "error") {
          setError(event.message || "Terminal session ended.");
          setTerminalState("terminated");
        }
      });
      socket.on("terminal_error", (event: { error?: string }) => {
        setError(event.error || "Terminal operation failed.");
        setTerminalState("terminated");
      });
      socket.on("disconnect", () => {
        if (stateRef.current !== "terminated") setTerminalState("disconnected");
      });
      socket.on("connect_error", () => {
        setError("The authenticated terminal WebSocket could not connect.");
        setTerminalState("disconnected");
      });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not create a terminal session.");
      setTerminalState("disconnected");
    } finally {
      setBusy(false);
    }
  }, [setTerminalState]);

  const terminate = useCallback(async () => {
    const session = sessionRef.current;
    if (!session) return;
    setBusy(true);
    setError("");
    try {
      await api.terminateTerminalSession(session);
      setTerminalState("terminated");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not terminate the terminal session.");
    } finally {
      socketRef.current?.disconnect();
      socketRef.current = null;
      sessionRef.current = null;
      setBusy(false);
    }
  }, [setTerminalState]);

  const statusLabel = {
    disconnected: "Disconnected",
    connecting: "Connecting",
    connected: "Connected",
    terminated: "Session terminated",
  }[state];

  return <section className="terminal-page">
    <div className="page-heading">
      <div><div className="eyebrow">ISOLATED EXECUTION ENVIRONMENT</div><div className="page-title">Secure Terminal</div><div className="page-subtitle">An authenticated Kali Linux shell with outbound access limited to administrator-approved IPv4 targets.</div></div>
      <div className="heading-actions">
        <button className="button button-primary" onClick={() => void startSession()} disabled={busy || state === "connected"}>{state === "disconnected" || state === "terminated" ? "New Session" : "Starting..."}</button>
        <button className="button button-secondary" onClick={() => void startSession()} disabled={busy || state === "connected" || state === "connecting"}>Reconnect</button>
        <button className="button button-secondary" onClick={() => void terminate()} disabled={busy || !sessionId}>Terminate</button>
      </div>
    </div>
    <div className="terminal-security-strip">
      <div><span>CONTAINER</span><strong>Docker · read-only root</strong></div>
      <div><span>NETWORK</span><strong>{networkStatus}</strong></div>
      <div><span>RESOURCES</span><strong>0.5 CPU · 256 MB RAM</strong></div>
      <div><span>SESSION</span><strong className={`terminal-state terminal-state-${state}`}><i />{statusLabel}</strong></div>
    </div>
    {error && <div className="terminal-error" role="alert">{error}</div>}
    <div className="terminal-network-guidance" role="status">
      {networkMode === "unknown" ? <>
        <strong>Network policy not checked</strong>
        <span>Start a session to read the backend's current target policy. No terminal session is active.</span>
      </> : networkMode === "disabled" ? <>
        <strong>Network intentionally disabled</strong>
        <span>{sessionId ? "This session has no network route. Nmap may report “failed to determine route”; that is expected until an administrator configures an exact target IP on the backend and you start a new session." : "New sessions remain offline until an administrator configures exact approved IPv4 target addresses on the backend."}</span>
      </> : <>
        <strong>Target-restricted network active</strong>
        <span>Only exact administrator-approved IPv4 destinations are reachable. DNS and IPv6 are disabled; redirects and alternate address encodings cannot expand the firewall allowlist.</span>
      </>}
    </div>
    <div className="terminal-window">
      <div className="terminal-window-bar"><div className="terminal-dots"><i/><i/><i/></div><span>{sessionId ? `workspace/${sessionId}` : "No active session"}</span><button onClick={() => terminalRef.current?.clear()} disabled={!sessionId}>Clear</button></div>
      <div className="terminal-host" ref={hostRef} aria-label="Secure terminal output"/>
      {!sessionId && <div className="terminal-empty">{state === "terminated" ? "Session terminated. Start a new isolated session to continue." : "No active session. Create a session to connect to an isolated shell."}</div>}
    </div>
    <div className="terminal-guidance">
      <strong>Kali tools</strong>
      <span>nmap, ping, DNS utilities, Nikto, SQLmap, Gobuster, Git, Python/pip, curl, and wget are built into the managed image. Use <code>nmap -sT -Pn &lt;approved-ip&gt;</code>; raw SYN scans are unavailable to the unprivileged shell.</span>
      <span>Do not use <code>sudo</code> or install packages in a session: the shell is intentionally unprivileged and the root filesystem is read-only. Ask an administrator to add missing tools to the image and rebuild it.</span>
    </div>
    <div className="terminal-footer">
      <span>{sessionId ? `Session ${sessionId}` : "No session allocated"}{expiresIn ? ` · Maximum lifetime ${Math.floor(expiresIn / 60)} minutes` : ""}</span>
      <span>Commands execute only inside this isolated container.</span>
    </div>
  </section>;
}
