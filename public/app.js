// ============================================================================
// livemd.page, Full-Screen Browser Livebook with Single-VM Multi-Tab Sharing
// Architecture:
//   - Web Locks API elects ONE Host Tab to own the Linux VM + OPFS disks
//   - Peer Tabs share the same Livebook server, /home/user drive, and terminal
//     zero-hop through sw.js (HTTP + WebSocket + RPC MessagePorts)
//   - Automatic failover: if the Host Tab closes, a Peer Tab promotes to Host
// ============================================================================
import { checkSupport, createKernel, decodeSnapshot, encodeSnapshot, resetDataDisk } from "/unkernel/dist/web.mjs";
import { decompress as decompressZstd } from "/vendor/fzstd.mjs";
import { RUNTIME_CONFIG } from "/config.js";
import {
  createLivebookHostBridge,
  ensureServiceWorkerReady,
  queryBridgeHost,
} from "/bridge/livebook_bridge.js";
import { createP2pHost } from "/collab/p2p_host.js";
import { createP2pGuest } from "/collab/p2p_guest.js";
import {
  buildFallbackManifest,
  clearVmSession,
  consumeFreshBootOnce,
  evictPrebootCache,
  fetchAppVersion,
  fetchImageManifest,
  fetchPrebootSnapshotBytes,
  formatRelativeAge,
  getOrCreateNetMac,
  getPinnedManifest,
  loadUiState,
  loadVmSession,
  randomizeNetMac,
  saveUiState,
  saveVmSession,
  setFreshBootOnce,
  setPinnedManifest,
} from "/session.js";

const $ = (id) => document.getElementById(id);

const ICONS = {
  open: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="12" y1="18" x2="12" y2="12"/><line x1="9" y1="15" x2="15" y2="15"/></svg>`,
  badge: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>`,
  home: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg>`,
  folder: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>`,
  file: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>`,
  terminal: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
  settings: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`,
  sun: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32 1.41-1.41"/></svg>`,
  moon: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`,
  copy: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`,
  download: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>`,
  trash: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>`,
  play: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="5 3 19 12 5 21 5 3"/></svg>`,
  share: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
};

const LOCK_NAME = "livemd_page_vm_host";
const CLUSTER_CHANNEL = "livemd_page_cluster_v1";
const PERSONAL_DRIVE_ROOT = "/home/user";
const WORKSPACE_ROOT = "/workspace";
const WELCOME_PATH = "/home/user/welcome.livemd";

const WELCOME_LIVEMD = `# Welcome to livemd.page

Everything here runs **100% locally in your browser** on WebAssembly aarch64 Linux (OTP 29, Elixir 1.20, Livebook 0.19, Kino, and Pythonx with Python 3.13).

> Livebook is created and maintained by Dashbit. \`livemd.page\` is an independent community project running official Livebook inside your browser.

## 1. Check Elixir, CPUs, and Your 8 GiB Local Drive

Your files in \`/home/user\` are stored on an **8 GiB sparse OPFS drive** inside your browser, and multiple tabs automatically share this same VM and drive.

\`\`\`elixir
{:ok, _} = Application.ensure_all_started(:kino)

info = [
  %{item: "Elixir", value: System.version()},
  %{item: "Erlang/OTP", value: System.otp_release()},
  %{item: "Schedulers (vCPUs)", value: System.schedulers_online()},
  %{item: "Personal Drive", value: "/home/user (8 GiB local OPFS)"}
]

Kino.DataTable.new(info, name: "Browser Linux Runtime")
\`\`\`

## 2. Run Embedded Python 3.13 via Pythonx

\`Pythonx\` and Python 3.13 are preloaded offline. You can mix Elixir and Python directly in the same notebook:

\`\`\`elixir
{:ok, _} = Application.ensure_all_started(:pythonx)

unless Process.get(:pythonx_ready) do
  :ok =
    Pythonx.init(
      System.fetch_env!("PYTHONX_DL_PATH"),
      System.fetch_env!("PYTHONX_HOME"),
      System.fetch_env!("PYTHONX_EXECUTABLE")
    )

  Process.put(:pythonx_ready, true)
end

{result, _globals} =
  Pythonx.eval(
    """
    import sys, math
    squares = [{"n": n, "sqrt": round(math.sqrt(n), 4)} for n in range(1, limit + 1)]
    {"python": sys.version.split()[0], "rows": squares}
    """,
    %{"limit" => 6}
  )

data = Pythonx.decode(result)
Kino.DataTable.new(data["rows"], name: "Computed in Python \#{data["python"]}")
\`\`\`

## 3. Install Extra Hex Packages

\`Mix.install\` works over the Wisp network proxy, and downloaded packages stay cached in your persistent 4 GiB \`/data\` OPFS partition across reloads. You can also click **Open .livemd** in the top bar to load any public GitHub or Gist notebook!
`;

const PERL_LIST_DIR_SCRIPT =
  'my $d = $ARGV[0]; opendir(my $dh, $d) or exit 2; ' +
  'while (defined(my $n = readdir($dh))) { ' +
  'next if $n eq "." || $n eq ".."; ' +
  'next if $d eq "/home/user" && $n eq "lost+found"; ' +
  'my $p = $d eq "/" ? "/$n" : "$d/$n"; ' +
  'my @ls = lstat($p); next unless @ls; ' +
  'my @st = (-l $p) ? stat($p) : @ls; @st = @ls unless @st; ' +
  'my $t = (-d $p) ? "d" : "f"; ' +
  'my $sz = $st[7] || 0; my $mt = $st[9] || 0; ' +
  '(my $s = $n) =~ s/[\\t\\r\\n]/ /g; ' +
  'print "$t\\t$sz\\t$mt\\t$s\\n"; } closedir($dh);';

// ---------- Global State ----------
const tabId = `tab_${Math.random().toString(36).slice(2, 10)}`;
const cluster = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel(CLUSTER_CHANNEL) : null;

let tabRole = "electing"; // "electing" | "host" | "peer"
let releaseHostLock = null;
let failoverQueued = false;

let vm = null;
let vmReady = false;
let livebookReady = false;
let hostBridge = null;
let p2pHost = null;
let p2pGuest = null;
let p2pHostState = null;
let activeP2pSid = "";
let guestHomeRoute = "/";
let selectedShareMode = "full"; // "app" | "full"
let vmSuspended = false;
let suspendInProgress = false;

let configuredCpus =
  RUNTIME_CONFIG.cpusOverride ??
  Math.max(1, Math.min(16, Number(localStorage.getItem("livemd_cpus")) || 8));
let configuredDriveGiB = Math.max(8, Math.min(32, Number(localStorage.getItem("livemd_drive_gib")) || 8));
let configuredWispUrl =
  RUNTIME_CONFIG.wispOverride !== null
    ? RUNTIME_CONFIG.wispOverride
    : localStorage.getItem("livemd_wisp_url") ?? RUNTIME_CONFIG.defaultWispUrl;
let configuredMac = getOrCreateNetMac();
let livebookTransport = localStorage.getItem("livemd_transport") || "websocket";
let currentTheme = localStorage.getItem("livemd_theme") || "light";
let browserStorageSummary = "Checking browser storage...";

let activeManifest = buildFallbackManifest(RUNTIME_CONFIG);
let runningAppVersion = RUNTIME_CONFIG.imageVersion;
let appVersionLoaded = false;
let peerHostVersion = "";
let notifiedHostVersionMismatch = "";
let dismissedUpdateKey = null;
let lastUpdateCheckAt = 0;
let periodicSaveTimer = null;
let periodicUpdateTimer = null;
let statsPollTimer = null;
let shmSeq = 0;

let filesCurrentDir = PERSONAL_DRIVE_ROOT;
let livebookIframe = null;
let bootLogs = [];

let metrics = {
  cpus: configuredCpus,
  storageState: "Checking...",
  personalPersistent: false,
  personalTotalBytes: 0,
  personalUsedBytes: 0,
  personalAvailBytes: 0,
  personalStorageState: "Checking...",
  readBytes: 0,
  reads: 0,
  netTx: 0,
  netRx: 0,
};

// Multi-tab Terminal drawer state (supports local VM PTY in Host mode AND MessagePort PTY in Peer mode)
const termTabs = []; // [{ id, title, kind, xterm, fitAddon, paneEl, localPty, remotePtyPort }]
let activeTermTabId = null;
let termTabSeq = 0;
let peerPtyProcs = new Set();

function getXtermTheme(theme) {
  if (theme === "dark") {
    return {
      background: "#111827",
      foreground: "#e2e8f0",
      cursor: "#818cf8",
      cursorAccent: "#111827",
      selectionBackground: "rgba(129, 140, 248, 0.34)",
      selectionInactiveBackground: "rgba(129, 140, 248, 0.18)",
      black: "#1e293b",
      red: "#f87171",
      green: "#4ade80",
      yellow: "#facc15",
      blue: "#60a5fa",
      magenta: "#c084fc",
      cyan: "#22d3ee",
      white: "#cbd5e1",
      brightBlack: "#64748b",
      brightRed: "#fca5a5",
      brightGreen: "#86efac",
      brightYellow: "#fde047",
      brightBlue: "#93c5fd",
      brightMagenta: "#d8b4fe",
      brightCyan: "#67e8f9",
      brightWhite: "#f8fafc",
    };
  }
  return {
    background: "#ffffff",
    foreground: "#1e293b",
    cursor: "#4f46e5",
    cursorAccent: "#ffffff",
    selectionBackground: "rgba(79, 70, 229, 0.20)",
    selectionInactiveBackground: "rgba(79, 70, 229, 0.11)",
    black: "#0f172a",
    red: "#dc2626",
    green: "#15803d",
    yellow: "#a16207",
    blue: "#2563eb",
    magenta: "#7c3aed",
    cyan: "#0e7490",
    white: "#64748b",
    brightBlack: "#475569",
    brightRed: "#ef4444",
    brightGreen: "#16a34a",
    brightYellow: "#ca8a04",
    brightBlue: "#3b82f6",
    brightMagenta: "#9333ea",
    brightCyan: "#0891b2",
    brightWhite: "#94a3b8",
  };
}

// ---------- Helpers ----------
function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function normalizeGuestPath(p) {
  if (!p) return PERSONAL_DRIVE_ROOT;
  let clean = String(p).replace(/\/+/g, "/");
  if (clean.length > 1 && clean.endsWith("/")) clean = clean.slice(0, -1);
  if (clean === "/workspace/my-files" || clean === "/my-files") return PERSONAL_DRIVE_ROOT;
  if (clean.startsWith("/workspace/my-files/")) return PERSONAL_DRIVE_ROOT + clean.slice("/workspace/my-files".length);
  return clean.startsWith("/") ? clean : `${PERSONAL_DRIVE_ROOT}/${clean}`;
}

function parentGuestPath(p) {
  const norm = normalizeGuestPath(p);
  if (norm === "/" || norm === PERSONAL_DRIVE_ROOT || norm === WORKSPACE_ROOT) return norm;
  const idx = norm.lastIndexOf("/");
  return idx <= 0 ? "/" : norm.slice(0, idx);
}

function joinGuestPath(dir, name) {
  const base = normalizeGuestPath(dir);
  return base === "/" ? `/${name}` : `${base}/${name}`;
}

function setTopStatus(kind, text) {
  $("status-dot").className = `dot ${kind}`;
  $("status-text").textContent = text;
}

function logBoot(msg) {
  bootLogs.push(msg);
  if (bootLogs.length > 40) bootLogs.shift();
  const el = $("boot-log");
  if (el) {
    el.textContent = bootLogs.join("\n");
    el.scrollTop = el.scrollHeight;
  }
}

function setBootHeadline(text) {
  const el = $("boot-status");
  if (el) el.textContent = text;
}

function showToast(title, desc, { accent = false, durationMs = 4500, actions = [] } = {}) {
  const stack = $("toast-stack");
  const card = document.createElement("div");
  card.className = "toast-card" + (accent ? " accent" : "");
  card.innerHTML =
    `<div class="toast-title"><span>${escapeHtml(title)}</span></div>` +
    (desc ? `<div class="toast-desc">${escapeHtml(desc)}</div>` : "");
  if (actions.length) {
    const row = document.createElement("div");
    row.className = "toast-actions";
    for (const a of actions) {
      const b = document.createElement("button");
      b.className = `btn sm ${a.primary ? "primary" : "subtle"}`;
      b.textContent = a.label;
      b.addEventListener("click", () => {
        a.onClick?.(card, b);
      });
      row.appendChild(b);
    }
    card.appendChild(row);
  }
  stack.appendChild(card);
  if (durationMs > 0) setTimeout(() => card.remove(), durationMs);
  return card;
}

function applyTheme(theme) {
  currentTheme = theme === "dark" ? "dark" : "light";
  document.documentElement.dataset.theme = currentTheme;
  localStorage.setItem("livemd_theme", currentTheme);
  $("btn-theme").innerHTML = currentTheme === "dark" ? ICONS.sun : ICONS.moon;
  const xTheme = getXtermTheme(currentTheme);
  for (const t of termTabs) {
    if (t.xterm) t.xterm.options.theme = xTheme;
  }
}

// ---------- Portable Backup Crypto (Web Crypto AES-256-GCM + PBKDF2-SHA256) ----------
const BACKUP_MAGIC = new Uint8Array([0x4c, 0x4d, 0x44, 0x45, 0x4e, 0x43, 0x31, 0x00]); // "LMDENC1\0"
const PBKDF2_ITERS = 300000;

function isEncryptedBackup(bytes) {
  if (!bytes || bytes.length < BACKUP_MAGIC.length + 16 + 12 + 16) return false;
  for (let i = 0; i < BACKUP_MAGIC.length; i++) {
    if (bytes[i] !== BACKUP_MAGIC[i]) return false;
  }
  return true;
}

async function deriveAesKey(passphrase, salt, usages) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERS, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    usages
  );
}

async function encryptBackupBytes(plainBytes, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(passphrase, salt, ["encrypt"]);
  const cipherBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plainBytes);
  const cipher = new Uint8Array(cipherBuf);
  const out = new Uint8Array(BACKUP_MAGIC.length + salt.length + iv.length + cipher.length);
  out.set(BACKUP_MAGIC, 0);
  out.set(salt, BACKUP_MAGIC.length);
  out.set(iv, BACKUP_MAGIC.length + salt.length);
  out.set(cipher, BACKUP_MAGIC.length + salt.length + iv.length);
  return out;
}

async function decryptBackupBytes(encBytes, passphrase) {
  const saltOff = BACKUP_MAGIC.length;
  const ivOff = saltOff + 16;
  const dataOff = ivOff + 12;
  const salt = encBytes.subarray(saltOff, ivOff);
  const iv = encBytes.subarray(ivOff, dataOff);
  const cipher = encBytes.subarray(dataOff);
  const key = await deriveAesKey(passphrase, salt, ["decrypt"]);
  try {
    const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipher);
    return new Uint8Array(plainBuf);
  } catch {
    throw new Error("Incorrect passphrase or corrupted encrypted backup.");
  }
}

async function requestBrowserPersistence() {
  if (!navigator.storage) {
    browserStorageSummary = "Browser storage API unavailable.";
    return;
  }
  let persisted = false;
  try {
    persisted = (await navigator.storage.persisted?.()) || false;
    if (!persisted && typeof navigator.storage.persist === "function") {
      persisted = await navigator.storage.persist();
    }
  } catch {}
  let quotaText = "";
  try {
    const est = await navigator.storage.estimate?.();
    if (est?.quota) {
      quotaText = `, ${formatBytes(est.usage || 0)} used of ${formatBytes(est.quota)} browser quota`;
    }
  } catch {}
  browserStorageSummary = `${persisted ? "Persistent storage granted" : "Standard browser storage"}${quotaText}.`;
  const el = $("st-persist-desc");
  if (el) el.textContent = browserStorageSummary;
}

// ---------- URL Normalization for GitHub, Gist, and Raw .livemd ----------
async function resolveNotebookUrl(rawInput) {
  const trimmed = String(rawInput || "").trim();
  if (!trimmed) throw new Error("Please enter a .livemd URL.");

  let u;
  try {
    u = new URL(trimmed);
  } catch {
    throw new Error("Invalid URL format.");
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error("Only http:// and https:// URLs are supported.");
  }

  // github.com/owner/repo/blob/branch/path/file.livemd -> raw.githubusercontent.com/...
  if (u.hostname === "github.com") {
    const parts = u.pathname.split("/").filter(Boolean);
    if (parts.length >= 5 && (parts[2] === "blob" || parts[2] === "raw")) {
      const [owner, repo, _mode, ...rest] = parts;
      const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${rest.join("/")}`;
      const fileName = decodeURIComponent(rest[rest.length - 1] || "notebook.livemd");
      return { fetchUrl: rawUrl, fileName };
    }
  }

  // gist.github.com/user/<id> -> query GitHub Gist API for the .livemd file
  if (u.hostname === "gist.github.com") {
    const parts = u.pathname.split("/").filter(Boolean);
    const gistId = parts[parts.length - 1];
    if (gistId && /^[a-f0-9]+$/i.test(gistId)) {
      const apiRes = await fetch(`https://api.github.com/gists/${gistId}`);
      if (apiRes.ok) {
        const data = await apiRes.json();
        const files = Object.values(data.files || {});
        const pick =
          files.find((f) => f.filename?.toLowerCase().endsWith(".livemd")) ||
          files.find((f) => f.filename?.toLowerCase().endsWith(".md")) ||
          files[0];
        if (pick?.raw_url) {
          return { fetchUrl: pick.raw_url, fileName: pick.filename || `${gistId}.livemd` };
        }
      }
    }
  }

  const lastSeg = decodeURIComponent(u.pathname.split("/").filter(Boolean).pop() || "notebook.livemd");
  const fileName = lastSeg.toLowerCase().endsWith(".livemd") ? lastSeg : `${lastSeg}.livemd`;
  return { fetchUrl: u.href, fileName };
}

// ---------- Cross-Tab RPC (Transparent in BOTH Host and Peer Mode!) ----------
async function callHostRpc(op, args = {}, transfer = []) {
  if (tabRole === "host") {
    return executeHostOperation(op, args);
  }
  if (!("serviceWorker" in navigator) || !navigator.serviceWorker.controller) {
    throw new Error("Service Worker is not active yet.");
  }
  return new Promise((resolve, reject) => {
    const mc = new MessageChannel();
    const timer = setTimeout(() => {
      mc.port1.close();
      reject(new Error(`Shared VM request timed out (${op})`));
    }, 30000);
    mc.port1.onmessage = (ev) => {
      clearTimeout(timer);
      mc.port1.close();
      const resp = ev.data;
      if (resp?.ok) resolve(resp.result);
      else reject(new Error(resp?.error || `RPC failed (${op})`));
    };
    navigator.serviceWorker.controller.postMessage(
      { type: "livemd-rpc", op, args, payload: args?.bytes || null },
      [mc.port2, ...transfer]
    );
  });
}

// ---------- Host-Side Guest Operations ----------
function parsePersonalDf(line) {
  const m = String(line || "").match(/PERSONAL_OK\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%/);
  if (!m) return false;
  metrics.personalPersistent = true;
  metrics.personalTotalBytes = Number(m[1]) || 0;
  metrics.personalUsedBytes = Number(m[2]) || 0;
  metrics.personalAvailBytes = Number(m[3]) || 0;
  metrics.personalStorageState = `${formatBytes(metrics.personalUsedBytes)} / ${formatBytes(metrics.personalTotalBytes)} (OPFS)`;
  return true;
}

async function hostRefreshDriveStats() {
  if (!vm || !vmReady) return;
  try {
    const res = await vm.exec(
      "sh",
      [
        "-c",
        'if mountpoint -q /home/user; then echo "PERSONAL_OK $(df -B1 /home/user | awk \'NR==2{print $2,$3,$4,$5}\')"; else echo "PERSONAL_TMPFS"; fi',
      ],
      { user: "root" }
    );
    if (!parsePersonalDf(res.stdout)) {
      metrics.personalPersistent = false;
      metrics.personalStorageState = "Memory (/home/user)";
    }
    const s = vm.stats();
    if (s?.block) {
      metrics.readBytes = s.block.bytesRead || 0;
      metrics.reads = s.block.reads || 0;
    }
    if (s?.net) {
      metrics.netTx = s.net.txBytes || 0;
      metrics.netRx = s.net.rxBytes || 0;
    }
  } catch {}
}

async function hostWriteFileBytes(destPath, bytes) {
  if (!vm || !vmReady) throw new Error("VM is not ready.");
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const shmName = `lm_up_${Date.now()}_${++shmSeq}.bin`;
  const shmFile = await vm.shm.create(shmName, u8.length);
  try {
    const chunk = 2 * 1024 * 1024;
    for (let off = 0; off < u8.length; off += chunk) {
      await shmFile.write(off, u8.subarray(off, Math.min(u8.length, off + chunk)));
    }
  } finally {
    if (typeof shmFile.close === "function") {
      try { await shmFile.close(); } catch {}
    }
  }
  try {
    const dir = parentGuestPath(destPath);
    if (dir && dir !== "/") {
      await vm.exec("mkdir", ["-p", "--", dir], { user: "root" });
    }
    const mv = await vm.exec("mv", ["-f", "--", `/dev/shm/${shmName}`, destPath], { user: "root" });
    if ((mv.exitCode ?? mv.code) !== 0) {
      throw new Error((mv.stderr || "Could not write file").trim());
    }
    await vm.exec("sync", [], { user: "root" }).catch(() => {});
  } finally {
    vm.exec("rm", ["-f", "--", `/dev/shm/${shmName}`], { user: "root" }).catch(() => {});
  }
}

async function hostReadFileBytes(fullPath) {
  if (!vm || !vmReady) throw new Error("VM is not ready.");
  const shmName = `lm_rd_${Date.now()}_${++shmSeq}.bin`;
  const cp = await vm.exec("cp", ["--", fullPath, `/dev/shm/${shmName}`], { user: "root" });
  if ((cp.exitCode ?? cp.code) !== 0) {
    throw new Error((cp.stderr || "Could not read file").trim());
  }
  try {
    const shmFile = await vm.shm.open(shmName);
    try {
      return new Uint8Array(await shmFile.read());
    } finally {
      if (typeof shmFile.close === "function") {
        try { await shmFile.close(); } catch {}
      }
    }
  } finally {
    vm.exec("rm", ["-f", "--", `/dev/shm/${shmName}`], { user: "root" }).catch(() => {});
  }
}

async function hostImportNotebookUrl(rawUrl) {
  const { fetchUrl, fileName } = await resolveNotebookUrl(rawUrl);
  const safeName = fileName.replace(/[\/\0]/g, "_").trim() || "imported.livemd";
  const destPath = `/home/user/imported/${safeName}`;

  // Try direct browser fetch first (zero Wisp bandwidth!)
  let bytes = null;
  try {
    const res = await fetch(fetchUrl, { mode: "cors" });
    if (res.ok) {
      bytes = new Uint8Array(await res.arrayBuffer());
    }
  } catch {}

  if (bytes) {
    await hostWriteFileBytes(destPath, bytes);
    return { path: destPath, fileName: safeName, via: "browser" };
  }

  // Fallback to guest curl over Wisp proxy (handles servers without CORS headers)
  await vm.exec("mkdir", ["-p", "/home/user/imported"], { user: "root" });
  const curl = await vm.exec("curl", ["-fsSL", "--max-time", "30", fetchUrl, "-o", destPath], { user: "root" });
  if ((curl.exitCode ?? curl.code) !== 0) {
    throw new Error((curl.stderr || `Failed to fetch ${fetchUrl}`).trim());
  }
  await vm.exec("sync", [], { user: "root" }).catch(() => {});
  return { path: destPath, fileName: safeName, via: "wisp" };
}

async function executeHostOperation(op, args = {}) {
  if (op === "relinquishHost") {
    setTimeout(() => {
      relinquishHostToPeer().catch(() => {});
    }, 30);
    return { ok: true };
  }

  if (!vm || !vmReady) throw new Error("Linux VM is still starting.");

  if (op === "getStats") {
    await hostRefreshDriveStats();
    return { ...metrics, livebookReady, version: runningAppVersion };
  }

  if (op === "listDir") {
    const dir = normalizeGuestPath(args.dir || PERSONAL_DRIVE_ROOT);
    const res = await vm.exec("perl", ["-e", PERL_LIST_DIR_SCRIPT, "--", dir], { user: "root" });
    if ((res.exitCode ?? res.code) !== 0) {
      throw new Error((res.stderr || "Could not read directory").trim());
    }
    const entries = [];
    for (const line of (res.stdout || "").split("\n")) {
      if (!line) continue;
      const parts = line.split("\t");
      if (parts.length < 4) continue;
      const [type, sizeStr, mtimeStr, ...rest] = parts;
      entries.push({ type, size: Number(sizeStr) || 0, mtime: Number(mtimeStr) || 0, name: rest.join("\t") });
    }
    entries.sort((a, b) => (a.type !== b.type ? (a.type === "d" ? -1 : 1) : a.name.localeCompare(b.name)));
    return entries;
  }

  if (op === "mkdir") {
    const target = normalizeGuestPath(args.path);
    const res = await vm.exec("mkdir", ["-p", "--", target], { user: "root" });
    if ((res.exitCode ?? res.code) !== 0) throw new Error((res.stderr || "mkdir failed").trim());
    await vm.exec("sync", [], { user: "root" }).catch(() => {});
    return { ok: true };
  }

  if (op === "deletePath") {
    const target = normalizeGuestPath(args.path);
    if (target === "/" || target === PERSONAL_DRIVE_ROOT || target === WORKSPACE_ROOT) {
      throw new Error("Cannot delete root directory.");
    }
    const res = await vm.exec("rm", ["-rf", "--", target], { user: "root" });
    if ((res.exitCode ?? res.code) !== 0) throw new Error((res.stderr || "Delete failed").trim());
    await vm.exec("sync", [], { user: "root" }).catch(() => {});
    return { ok: true };
  }

  if (op === "writeFile") {
    const target = normalizeGuestPath(args.path);
    const data = args.bytes instanceof ArrayBuffer ? new Uint8Array(args.bytes) : new Uint8Array(args.bytes || []);
    await hostWriteFileBytes(target, data);
    return { path: target };
  }

  if (op === "readFile") {
    const target = normalizeGuestPath(args.path);
    const bytes = await hostReadFileBytes(target);
    return bytes;
  }

  if (op === "importUrl") {
    return hostImportNotebookUrl(args.url);
  }

  if (op === "clearCache") {
    const res = await vm.exec(
      "sh",
      ["-c", "rm -rf /data/mix/* /data/hex/* /data/cache/* && mkdir -p /data/mix /data/hex /data/cache/pythonx && sync"],
      { user: "root" }
    );
    if ((res.exitCode ?? res.code) !== 0) throw new Error((res.stderr || "Clear cache failed").trim());
    return { ok: true };
  }

  if (op === "exportDriveTar") {
    await vm.exec("sync", [], { user: "root" }).catch(() => {});
    const shmName = `lm_exp_${Date.now()}_${++shmSeq}.tar.gz`;
    const tar = await vm.exec(
      "tar",
      ["-czf", `/dev/shm/${shmName}`, "--exclude=lost+found", "-C", PERSONAL_DRIVE_ROOT, "."],
      { user: "root" }
    );
    if ((tar.exitCode ?? tar.code) !== 0) {
      vm.exec("rm", ["-f", `/dev/shm/${shmName}`], { user: "root" }).catch(() => {});
      throw new Error((tar.stderr || "Could not pack /home/user").trim());
    }
    try {
      const shmFile = await vm.shm.open(shmName);
      try {
        return new Uint8Array(await shmFile.read());
      } finally {
        if (typeof shmFile.close === "function") {
          try { await shmFile.close(); } catch {}
        }
      }
    } finally {
      vm.exec("rm", ["-f", `/dev/shm/${shmName}`], { user: "root" }).catch(() => {});
    }
  }

  if (op === "importDriveTar") {
    const data = args.bytes instanceof ArrayBuffer ? new Uint8Array(args.bytes) : new Uint8Array(args.bytes || []);
    const shmName = `lm_imp_${Date.now()}_${++shmSeq}.tar.gz`;
    const shmFile = await vm.shm.create(shmName, data.length);
    try {
      const chunk = 2 * 1024 * 1024;
      for (let off = 0; off < data.length; off += chunk) {
        await shmFile.write(off, data.subarray(off, Math.min(data.length, off + chunk)));
      }
    } finally {
      if (typeof shmFile.close === "function") {
        try { await shmFile.close(); } catch {}
      }
    }
    try {
      const ex = await vm.exec("tar", ["-xzf", `/dev/shm/${shmName}`, "-C", PERSONAL_DRIVE_ROOT], { user: "root" });
      if ((ex.exitCode ?? ex.code) !== 0) {
        throw new Error((ex.stderr || "Could not extract backup archive").trim());
      }
      await vm.exec("sync", [], { user: "root" }).catch(() => {});
      return { ok: true };
    } finally {
      vm.exec("rm", ["-f", `/dev/shm/${shmName}`], { user: "root" }).catch(() => {});
    }
  }

  throw new Error(`Unknown RPC operation: ${op}`);
}

async function handleIncomingRpcFromPeer(msg, replyPort) {
  if (msg.op === "openPty") {
    if (!vm || !vmReady) {
      replyPort.postMessage({ type: "error", message: "VM is not ready" });
      replyPort.close();
      return;
    }
    try {
      const proc = await spawnGuestShell(msg.args?.cols || 80, msg.args?.rows || 18, msg.args?.kind || "bash");
      peerPtyProcs.add(proc);
      const dec = new TextDecoder();
      replyPort.onmessage = (ev) => {
        const m = ev.data;
        if (!m) return;
        if (m.type === "input") proc.write(m.data);
        else if (m.type === "resize") proc.resize(m.cols, m.rows);
        else if (m.type === "close") {
          peerPtyProcs.delete(proc);
          try { proc.kill(); } catch {}
          try { replyPort.close(); } catch {}
        }
      };
      replyPort.start();
      replyPort.postMessage({ type: "ready" });
      proc.output
        .pipeTo(
          new WritableStream({
            write(chunk) {
              try {
                replyPort.postMessage({ type: "output", data: dec.decode(chunk, { stream: true }) });
              } catch {}
            },
          })
        )
        .finally(() => {
          peerPtyProcs.delete(proc);
          try { replyPort.postMessage({ type: "exit" }); replyPort.close(); } catch {}
        })
        .catch(() => {});
    } catch (err) {
      replyPort.postMessage({ type: "error", message: err?.message || String(err) });
      replyPort.close();
    }
    return;
  }

  try {
    const args = { ...(msg.args || {}) };
    if (msg.payload) args.bytes = msg.payload;
    const result = await executeHostOperation(msg.op, args);
    if (result instanceof Uint8Array) {
      const buf = result.buffer.slice(result.byteOffset, result.byteOffset + result.byteLength);
      replyPort.postMessage({ ok: true, result: buf }, [buf]);
    } else {
      replyPort.postMessage({ ok: true, result });
    }
  } catch (err) {
    replyPort.postMessage({ ok: false, error: err?.message || String(err) });
  } finally {
    try { replyPort.close(); } catch {}
  }
}

function spawnGuestShell(cols = 80, rows = 18, kind = "bash") {
  const cmd = kind === "iex" ? "/opt/livemd/bin/livemd-iex" : "bash";
  const argv = kind === "iex" ? [] : ["-l"];
  return vm.spawn(cmd, argv, {
    cols,
    rows,
    detachable: true,
    user: "root",
    cwd: PERSONAL_DRIVE_ROOT,
    env: {
      PATH: "/opt/livemd/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:/opt/livemd/python/bin:/run/kw/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
      TERM: "xterm-256color",
      ELIXIR_ERL_OPTIONS: "+fnu",
      ERL_LIBS: "/opt/livemd/apps",
      MIX_HOME: "/data/mix",
      HEX_HOME: "/data/hex",
      XDG_CACHE_HOME: "/data/cache",
      PYTHONX_CACHE_DIR: "/data/cache/pythonx",
      PYTHONX_DL_PATH: "/opt/livemd/python/lib/libpython3.13.so",
      PYTHONX_HOME: "/opt/livemd/python",
      PYTHONX_EXECUTABLE: "/opt/livemd/python/bin/python3.13",
      PS1: "\\[\\e[35m\\]livemd\\[\\e[0m\\]:\\[\\e[34m\\]\\w\\[\\e[0m\\]\\$ ",
    },
  });
}

// ---------- Livebook Iframe & Initial Route ----------
function stripInternalRouteParams(rawRoute) {
  try {
    const raw = String(rawRoute || "/");
    const norm = raw.startsWith("/") ? raw : `/${raw}`;
    const u = new URL(norm, location.origin);
    u.searchParams.delete("__p2p");
    const q = u.searchParams.toString();
    return (u.pathname || "/") + (q ? `?${q}` : "") + (u.hash || "");
  } catch {
    return "/";
  }
}

function mountLivebookRoute(route = "/") {
  const host = $("iframe-host");
  const boot = $("boot-screen");
  const norm = stripInternalRouteParams(route);
  let targetUrl = `/livebook${norm}`;
  if (tabRole === "p2p-guest" && activeP2pSid) {
    const sep = targetUrl.includes("?") ? "&" : "?";
    targetUrl += `${sep}__p2p=${encodeURIComponent(activeP2pSid)}`;
  }

  boot.style.display = "none";
  host.style.display = "block";

  if (!livebookIframe) {
    livebookIframe = document.createElement("iframe");
    livebookIframe.title = "Livebook";
    livebookIframe.allow = "clipboard-read; clipboard-write";
    host.innerHTML = "";
    host.appendChild(livebookIframe);
  }
  livebookIframe.src = targetUrl;
}

async function openInitialNotebookOrHome({ resumedPersonalSnapshot = false } = {}) {
  if (RUNTIME_CONFIG.initialNotebookUrl) {
    setBootHeadline("Fetching notebook from URL...");
    logBoot(`Importing ${RUNTIME_CONFIG.initialNotebookUrl}`);
    try {
      const res = await callHostRpc("importUrl", { url: RUNTIME_CONFIG.initialNotebookUrl });
      mountLivebookRoute(`/open?path=${encodeURIComponent(res.path)}`);
      showToast("Notebook loaded", `Saved to ${res.path}`, { durationMs: 3500 });
      return;
    } catch (err) {
      showToast("Could not load URL", err?.message || String(err), { durationMs: 6500 });
    }
  }

  if (RUNTIME_CONFIG.initialNotebookPath) {
    const p = normalizeGuestPath(RUNTIME_CONFIG.initialNotebookPath);
    mountLivebookRoute(`/open?path=${encodeURIComponent(p)}`);
    return;
  }

  // Open welcome.livemd on first fresh visit, or Livebook home on return visits
  const savedUi = loadUiState();
  const rawSavedRoute = String(savedUi?.lastRoute || "");
  const isPoisonedP2pRoute = /(?:^|[?&])__p2p=/.test(rawSavedRoute);
  let cleanSavedRoute = isPoisonedP2pRoute ? "" : stripInternalRouteParams(rawSavedRoute);
  if (isPoisonedP2pRoute) {
    saveUiState({ lastRoute: "/" });
  }
  // Ephemeral /sessions/<id> URLs only belong to the previous BEAM process; on a fresh
  // or preboot-restarted VM, fall back to Livebook Home instead of hitting a dead session ID.
  if (!resumedPersonalSnapshot && /^\/(?:apps\/[^/]+\/)?sessions\//.test(cleanSavedRoute)) {
    cleanSavedRoute = "/";
    saveUiState({ lastRoute: "/" });
  }
  if (tabRole === "host" && cleanSavedRoute && cleanSavedRoute !== "/") {
    mountLivebookRoute(cleanSavedRoute);
  } else if (tabRole === "host" && cleanSavedRoute === "/") {
    mountLivebookRoute("/");
  } else {
    mountLivebookRoute(`/open?path=${encodeURIComponent(WELCOME_PATH)}`);
  }
}

// ---------- Host VM Lifecycle (Boot, Resume, Suspend, Reboot) ----------
function buildKernelOptions({ manifest, cpus, restoreSnap = null }) {
  const netSpec = configuredWispUrl
    ? {
        kind: "net",
        mac: configuredMac,
        backend: {
          kind: "wisp",
          servers: [configuredWispUrl],
          ...(RUNTIME_CONFIG.fetchRoutes ? { routes: RUNTIME_CONFIG.fetchRoutes } : {}),
        },
      }
    : undefined;

  const deb = manifest.images.debian;
  const rt = manifest.images.runtime;
  const distroSpec = deb.sha256 ? { kind: "http", url: deb.url, readOnly: true, sha256: deb.sha256 } : deb.url;
  const runtimeDiskSpec = rt.sha256
    ? { kind: "http", url: rt.url, readOnly: true, sha256: rt.sha256 }
    : { kind: "http", url: rt.url, readOnly: true };

  return {
    distro: distroSpec,
    disks: [
      runtimeDiskSpec,
      {
        kind: "data",
        template: "bundled",
        backend: "opfs",
        name: "livemd_system",
        size: 4 * 1024 * 1024 * 1024, // 4 GiB sparse OPFS system & Mix/Hex/uv cache
        optional: true,
      },
      {
        kind: "data",
        template: "bundled",
        backend: "opfs",
        name: "livemd_drive",
        size: configuredDriveGiB * 1024 * 1024 * 1024, // Sparse OPFS personal drive (/home/user, expandable)
        optional: true,
      },
    ],
    memoryMiB: 2048,
    memoryFallbackMiB: [1024, 512],
    worker: restoreSnap ? { transferRestore: true } : true,
    cpus,
    shm: true,
    net: netSpec,
    ...(restoreSnap ? { restore: restoreSnap } : {}),
    onProgress: (p) => {
      if (p?.stage) {
        setBootHeadline(restoreSnap ? `Resuming session (${p.stage})...` : `Booting Linux (${p.stage})...`);
      }
    },
  };
}

const ENABLE_ZRAM_SWAP_CMD =
  'if [ -w /sys/block/zram0/disksize ] && [ "$(cat /sys/block/zram0/disksize 2>/dev/null)" = "0" ]; then\n' +
  '  echo zstd > /sys/block/zram0/comp_algorithm 2>/dev/null || echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null || true\n' +
  '  echo 1073741824 > /sys/block/zram0/disksize 2>/dev/null && mkswap /dev/zram0 >/dev/null 2>&1 && swapon /dev/zram0 2>/dev/null || true\n' +
  'fi\n';

const PROTECT_LIVEBOOK_OOM_CMD =
  'for pid in $(pgrep -x beam.smp 2>/dev/null); do\n' +
  '  echo -300 > "/proc/$pid/oom_score_adj" 2>/dev/null || true\n' +
  'done\n';

const LIVEBOOK_STOP_CMD =
  'if [ -f /tmp/livebook-sup.pid ]; then\n' +
  '  kill "$(cat /tmp/livebook-sup.pid)" 2>/dev/null || true\n' +
  '  rm -f /tmp/livebook-sup.pid\n' +
  'fi\n' +
  'pkill -x beam.smp 2>/dev/null || true\n' +
  'i=0\n' +
  'while pgrep -x beam.smp >/dev/null 2>&1; do\n' +
  '  i=$((i + 1))\n' +
  '  if [ "$i" -ge 30 ]; then\n' +
  '    pkill -9 -x beam.smp 2>/dev/null || true\n' +
  '    sleep 0.1\n' +
  '    break\n' +
  '  fi\n' +
  '  sleep 0.1\n' +
  'done\n';

const LIVEBOOK_START_CMD =
  'export HOME="/data/livebook_home"\n' +
  'export MIX_HOME="/data/mix"\n' +
  'export HEX_HOME="/data/hex"\n' +
  'export XDG_CACHE_HOME="/data/cache"\n' +
  'export PYTHONX_CACHE_DIR="/data/cache/pythonx"\n' +
  'export LIVEBOOK_HOME="/home/user"\n' +
  'export LIVEBOOK_DATA_PATH="/home/user/.livebook"\n' +
  'export LIVEBOOK_PORT="8080"\n' +
  'export LIVEBOOK_IFRAME_PORT="8081"\n' +
  'export LIVEBOOK_IP="127.0.0.1"\n' +
  'export LIVEBOOK_BASE_URL_PATH="/livebook"\n' +
  `export LIVEBOOK_IFRAME_URL="${location.origin}/livebook/iframe/v6.html"\n` +
  'export LIVEBOOK_TOKEN_ENABLED="false"\n' +
  'export LIVEBOOK_SHUTDOWN_ENABLED="false"\n' +
  'export LIVEBOOK_DEFAULT_RUNTIME="standalone"\n' +
  'export LIVEBOOK_UPDATE_INSTRUCTIONS_URL="https://livemd.page"\n' +
  'setsid sh -c \'echo $$ > /tmp/livebook-sup.pid; while true; do /opt/livemd/bin/livemd-server; sleep 1; done\' </dev/null >/tmp/livebook.log 2>&1 &\n';

function canUsePublicPreboot(manifest) {
  if (RUNTIME_CONFIG.noPreboot) return false;
  const pb = manifest?.preboot;
  if (!pb || !pb.url) return false;
  if (!manifest?.images?.debian?.sha256 || !manifest?.images?.runtime?.sha256) return false;
  if (!configuredWispUrl) return false;
  if (pb.cpus && pb.cpus !== configuredCpus) return false;
  if (pb.driveGiB && pb.driveGiB !== configuredDriveGiB) return false;
  if (pb.mac && pb.mac.toLowerCase() !== configuredMac.toLowerCase()) return false;
  return true;
}

async function mountOpfsDrivesAfterPreboot() {
  const mnt = await vm.exec(
    "sh",
    [
      "-c",
      'set -e\n' +
        'blockdev --flushbufs /dev/wdc /dev/wdd 2>/dev/null || true\n' +
        'mkdir -p /data /home/user\n' +
        'if [ -b /dev/wdc ] && ! mountpoint -q /data; then\n' +
        '  o=noatime,commit=1\n' +
        '  [ "$(cat /sys/class/block/wdc/queue/discard_max_bytes 2>/dev/null)" -gt 0 ] 2>/dev/null && o=$o,discard\n' +
        '  mount -t ext4 -o "$o" /dev/wdc /data 2>/dev/null || mount /dev/wdc /data 2>/dev/null || true\n' +
        'fi\n' +
        'if mountpoint -q /data; then\n' +
        '  [ -x /usr/bin/kwbox ] && /usr/bin/kwbox growfs /dev/wdc /data >/dev/null 2>&1 || true\n' +
        '  mkdir -p /data/workspace /data/mix /data/hex /data/cache/pythonx /data/livebook /data/livebook_home\n' +
        '  rm -rf /workspace && ln -sfn /data/workspace /workspace\n' +
        '  echo "OPFS_OK $(df -h /data | awk \'NR==2{print $2}\')"\n' +
        'else\n' +
        '  echo "TMPFS"\n' +
        'fi\n' +
        'if [ -b /dev/wdd ] && ! mountpoint -q /home/user; then\n' +
        '  o=noatime,commit=1\n' +
        '  [ "$(cat /sys/class/block/wdd/queue/discard_max_bytes 2>/dev/null)" -gt 0 ] 2>/dev/null && o=$o,discard\n' +
        '  mount -t ext4 -o "$o" /dev/wdd /home/user 2>/dev/null || mount /dev/wdd /home/user 2>/dev/null || true\n' +
        'fi\n' +
        'if mountpoint -q /home/user; then\n' +
        '  [ -x /usr/bin/kwbox ] && /usr/bin/kwbox growfs /dev/wdd /home/user >/dev/null 2>&1 || true\n' +
        '  echo "PERSONAL_OK $(df -B1 /home/user | awk \'NR==2{print $2,$3,$4,$5}\')"\n' +
        'else\n' +
        '  echo "PERSONAL_TMPFS"\n' +
        'fi\n' +
        'mkdir -p /home/user/imported /home/user/.livebook\n' +
        'if [ -L /workspace/my-files ] || [ ! -e /workspace/my-files ]; then ln -sfn /home/user /workspace/my-files; fi\n' +
        'ln -sfn /home/user /my-files\n' +
        ENABLE_ZRAM_SWAP_CMD +
        PROTECT_LIVEBOOK_OOM_CMD,
    ],
    { user: "root" }
  );
  if ((mnt.exitCode ?? mnt.code) !== 0) {
    throw new Error(`Post-restore drive mount failed: ${mnt.stderr || mnt.stdout}`);
  }
  const opfsMatch = (mnt.stdout || "").match(/OPFS_OK\s+(\S+)/);
  metrics.storageState = opfsMatch ? `OPFS (${opfsMatch[1]})` : "Memory (/data)";
  if (!parsePersonalDf(mnt.stdout)) {
    metrics.personalPersistent = false;
    metrics.personalStorageState = "Memory (/home/user)";
  }
}

let livebookRecoveryPromise = null;
async function ensureLivebookRunning() {
  if (tabRole !== "host" || !vm || !vmReady || vmSuspended || suspendInProgress) {
    throw new Error("VM is not active");
  }
  if (livebookRecoveryPromise) return livebookRecoveryPromise;
  livebookRecoveryPromise = (async () => {
    try {
      const r = await vm.fetch("http://127.0.0.1:8080/public/health");
      if (r.status === 200) return true;
    } catch {}

    setTopStatus("busy", "Restarting Livebook...");
    const res = await vm.exec("sh", ["-c", LIVEBOOK_STOP_CMD + LIVEBOOK_START_CMD], { user: "root" });
    if ((res.exitCode ?? res.code) !== 0) {
      throw new Error(`Livebook restart failed: ${res.stderr || res.stdout}`);
    }
    await waitForLivebookHealth(45000);
    await vm.exec("sh", ["-c", PROTECT_LIVEBOOK_OOM_CMD], { user: "root" }).catch(() => {});
    livebookReady = true;
    setTopStatus("ready", `Host, ${metrics.cpus} vCPUs`);
    showToast("Livebook recovered", "Livebook server restarted automatically.", { durationMs: 3500 });
    return true;
  })().finally(() => {
    livebookRecoveryPromise = null;
  });
  return livebookRecoveryPromise;
}

async function tryPublicPrebootRestore(manifest) {
  if (!canUsePublicPreboot(manifest)) return false;
  const pb = manifest.preboot;
  const tStart = performance.now();
  setBootHeadline("Loading pre-warmed Livebook snapshot...");
  try {
    const { bytes: zstBytes, cached } = await fetchPrebootSnapshotBytes(pb, ({ cached: isHit, loaded, total }) => {
      if (isHit) {
        setBootHeadline("Loading cached Livebook snapshot...");
      } else if (total > 0) {
        setBootHeadline(
          `Downloading instant snapshot (${(loaded / 1048576).toFixed(1)} / ${(total / 1048576).toFixed(1)} MB)...`
        );
      } else {
        setBootHeadline(`Downloading instant snapshot (${(loaded / 1048576).toFixed(1)} MB)...`);
      }
    });
    const tFetch = Math.round(performance.now() - tStart);
    logBoot(
      `${cached ? "Loaded cached" : "Downloaded"} instant snapshot (${(zstBytes.byteLength / 1048576).toFixed(
        1
      )} MB) in ${tFetch} ms`
    );

    setBootHeadline("Decompressing snapshot...");
    const tDec = performance.now();
    const rawBytes = decompressZstd(zstBytes);
    const decoded = decodeSnapshot(rawBytes);
    logBoot(`Decompressed snapshot in ${Math.round(performance.now() - tDec)} ms`);

    setBootHeadline("Restoring Livebook runtime...");
    const tVm = performance.now();
    vm = await createKernel(
      buildKernelOptions({
        manifest,
        cpus: pb.cpus || configuredCpus,
        restoreSnap: decoded,
      })
    );
    const vmMs = Math.round(performance.now() - tVm);

    await mountOpfsDrivesAfterPreboot();
    vmReady = true;
    metrics.cpus = vm.stats()?.cpus || configuredCpus;

    const hasWelcome = await vm.exec("test", ["-f", WELCOME_PATH], { user: "root" });
    if ((hasWelcome.exitCode ?? hasWelcome.code) !== 0) {
      await hostWriteFileBytes(WELCOME_PATH, new TextEncoder().encode(WELCOME_LIVEMD));
    }

    hostBridge = createLivebookHostBridge({
      vm,
      port: 8080,
      iframePort: 8081,
      transport: livebookTransport,
      onRpc: handleIncomingRpcFromPeer,
      onServerDown: ensureLivebookRunning,
    });
    await hostBridge.registerAsHost();
    await waitForLivebookHealth(12000);
    livebookReady = true;

    const totalMs = Math.round(performance.now() - tStart);
    logBoot(
      `Instant boot ready in ${totalMs} ms (VM restore ${vmMs} ms, /home/user ${metrics.personalStorageState})`
    );
    setTopStatus("ready", `Host, ${metrics.cpus} vCPUs`);
    updateDriveIndicators();
    broadcastHostState();
    await openInitialNotebookOrHome();
    startMaintenanceTimers();
    setTimeout(() => checkForUpdatesNow(false), 3000);
    return true;
  } catch (err) {
    console.warn("[preboot restore failed, falling back to cold boot]", err);
    try { vm?.stop?.(); } catch {}
    vm = null;
    vmReady = false;
    hostBridge?.destroy?.();
    hostBridge = null;
    await evictPrebootCache(pb.url);
    logBoot(`Instant snapshot skipped (${err?.message || err}), booting fresh...`);
    return false;
  }
}

async function waitForLivebookHealth(timeoutMs = 60000) {
  const start = performance.now();
  while (performance.now() - start < timeoutMs) {
    if (!vm) throw new Error("VM stopped");
    try {
      const r = await vm.fetch("http://127.0.0.1:8080/public/health");
      if (r.status === 200) return true;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  const logOut = await vm.exec("tail", ["-n", "30", "/tmp/livebook.log"], { user: "root" }).catch(() => ({ stdout: "" }));
  throw new Error(`Livebook did not become ready in time.\n${logOut.stdout || ""}`);
}

async function startAsHost({ fresh = false } = {}) {
  tabRole = "host";
  vmSuspended = false;
  livebookReady = false;
  setTopStatus("busy", "Booting VM...");
  updateRoleLabels();

  const [support, appVer] = await Promise.all([checkSupport(), fetchAppVersion()]);
  if (appVer?.appVersion) {
    runningAppVersion = appVer.appVersion;
    appVersionLoaded = true;
  }
  if (!support.ok) {
    setTopStatus("error", "Unsupported browser");
    setBootHeadline("This browser does not support WebAssembly JSPI.");
    logBoot(support.problems.join("\n"));
    return;
  }

  const freshRequested = fresh || consumeFreshBootOnce();

  // 1. Try resuming a single saved VM snapshot if compatible
  if (!freshRequested) {
    const saved = await loadVmSession();
    const canResume =
      saved?.meta?.version === 1 &&
      saved?.meta?.manifest?.images?.debian?.url &&
      saved?.meta?.manifest?.images?.runtime?.url &&
      saved?.bytes?.byteLength > 0 &&
      saved.meta.netEnabled === Boolean(configuredWispUrl) &&
      saved.meta.mac === configuredMac;

    if (canResume) {
      activeManifest = saved.meta.manifest;
      setBootHeadline("Resuming saved Livebook session...");
      logBoot("Found local VM snapshot, restoring...");
      try {
        const t0 = performance.now();
        const decoded = decodeSnapshot(saved.bytes);
        vm = await createKernel(
          buildKernelOptions({
            manifest: activeManifest,
            cpus: saved.meta.cpus || configuredCpus,
            restoreSnap: decoded,
          })
        );
        await clearVmSession();
        vmReady = true;
        metrics.cpus = vm.stats()?.cpus || configuredCpus;
        metrics.storageState = "OPFS (resumed)";
        logBoot(`Resumed VM in ${Math.round(performance.now() - t0)} ms`);

        await vm.exec("sh", ["-c", ENABLE_ZRAM_SWAP_CMD + PROTECT_LIVEBOOK_OOM_CMD], { user: "root" }).catch(() => {});
        await hostRefreshDriveStats();
        hostBridge = createLivebookHostBridge({
          vm,
          port: 8080,
          iframePort: 8081,
          transport: livebookTransport,
          onRpc: handleIncomingRpcFromPeer,
          onServerDown: ensureLivebookRunning,
        });
        await hostBridge.registerAsHost();
        try {
          await waitForLivebookHealth(10000);
        } catch {
          await ensureLivebookRunning();
        }
        livebookReady = true;

        setTopStatus("ready", `Host, ${metrics.cpus} vCPUs`);
        broadcastHostState();
        await openInitialNotebookOrHome({ resumedPersonalSnapshot: true });
        showToast("Session resumed", `Restored snapshot from ${formatRelativeAge(saved.meta.savedAt)}.`);
        startMaintenanceTimers();
        return;
      } catch (err) {
        console.warn("[resume failed, booting fresh]", err);
        await clearVmSession();
        logBoot(`Snapshot resume skipped (${err.message}), booting fresh...`);
      }
    } else if (saved?.meta) {
      await clearVmSession();
    }
  }

  // 2. Fetch manifest and try public pre-warmed snapshot (~100 ms restore!)
  const fetchedManifest = await fetchImageManifest(RUNTIME_CONFIG.manifestUrl);
  const pinned = getPinnedManifest();
  activeManifest = fetchedManifest || pinned || buildFallbackManifest(RUNTIME_CONFIG);
  setPinnedManifest(activeManifest);

  if (await tryPublicPrebootRestore(activeManifest)) {
    return;
  }

  // 3. Cold boot fallback
  setBootHeadline("Booting aarch64 Linux kernel...");
  const tBoot = performance.now();
  try {
    vm = await createKernel(
      buildKernelOptions({ manifest: activeManifest, cpus: configuredCpus, restoreSnap: null })
    );
  } catch (err) {
    setTopStatus("error", "Boot failed");
    setBootHeadline(`Kernel boot failed: ${err.message}`);
    logBoot(String(err.stack || err));
    return;
  }

  metrics.cpus = vm.stats()?.cpus || configuredCpus;
  logBoot(`Booted aarch64 Linux (${metrics.cpus} vCPUs) in ${Math.round(performance.now() - tBoot)} ms`);

  // Mount /opt/livemd (EROFS /dev/wdb), /data (4 GiB OPFS /dev/wdc), and /home/user (8 GiB OPFS /dev/wdd)
  setBootHeadline("Mounting Elixir, Livebook, Pythonx, and OPFS drives...");
  const tMnt = performance.now();
  const mnt = await vm.exec(
    "sh",
    [
      "-c",
      'set -e\n' +
        'mkdir -p /opt/livemd /data /home/user\n' +
        'mountpoint -q /opt/livemd || mount -t erofs -o ro /dev/wdb /opt/livemd\n' +
        'if [ -b /dev/wdc ]; then\n' +
        '  if ! mountpoint -q /data; then\n' +
        '    o=noatime,commit=1\n' +
        '    [ "$(cat /sys/class/block/wdc/queue/discard_max_bytes 2>/dev/null)" -gt 0 ] 2>/dev/null && o=$o,discard\n' +
        '    mount -t ext4 -o "$o" /dev/wdc /data 2>/dev/null || mount /dev/wdc /data 2>/dev/null || true\n' +
        '  fi\n' +
        '  if mountpoint -q /data; then\n' +
        '    [ -x /usr/bin/kwbox ] && /usr/bin/kwbox growfs /dev/wdc /data >/dev/null 2>&1 || true\n' +
        '    mkdir -p /data/workspace /data/mix /data/hex /data/cache/pythonx /data/livebook /data/livebook_home\n' +
        '    rm -rf /workspace && ln -sfn /data/workspace /workspace\n' +
        '    echo "OPFS_OK $(df -h /data | awk \'NR==2{print $2}\')"\n' +
        '  else\n' +
        '    mkdir -p /workspace /data/mix /data/hex /data/cache/pythonx /data/livebook /data/livebook_home\n' +
        '    echo "TMPFS"\n' +
        '  fi\n' +
        'else\n' +
        '  mkdir -p /workspace /data/mix /data/hex /data/cache/pythonx /data/livebook /data/livebook_home\n' +
        '  echo "TMPFS"\n' +
        'fi\n' +
        'if [ -b /dev/wdd ]; then\n' +
        '  if ! mountpoint -q /home/user; then\n' +
        '    o=noatime,commit=1\n' +
        '    [ "$(cat /sys/class/block/wdd/queue/discard_max_bytes 2>/dev/null)" -gt 0 ] 2>/dev/null && o=$o,discard\n' +
        '    mount -t ext4 -o "$o" /dev/wdd /home/user 2>/dev/null || mount /dev/wdd /home/user 2>/dev/null || true\n' +
        '  fi\n' +
        '  if mountpoint -q /home/user; then\n' +
        '    [ -x /usr/bin/kwbox ] && /usr/bin/kwbox growfs /dev/wdd /home/user >/dev/null 2>&1 || true\n' +
        '    echo "PERSONAL_OK $(df -B1 /home/user | awk \'NR==2{print $2,$3,$4,$5}\')"\n' +
        '  else\n' +
        '    echo "PERSONAL_TMPFS"\n' +
        '  fi\n' +
        'else\n' +
        '  echo "PERSONAL_TMPFS"\n' +
        'fi\n' +
        'mkdir -p /home/user/imported /home/user/.livebook\n' +
        'if [ -L /workspace/my-files ] || [ ! -e /workspace/my-files ]; then ln -sfn /home/user /workspace/my-files; fi\n' +
        'ln -sfn /home/user /my-files\n' +
        'cat > /etc/profile.d/livemd.sh <<\'EOF\'\n' +
        'export PATH="/opt/livemd/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:/opt/livemd/python/bin:/run/kw/bin:$PATH"\n' +
        'export ELIXIR_ERL_OPTIONS="+fnu"\n' +
        'export ERL_LIBS="/opt/livemd/apps"\n' +
        'export MIX_HOME="/data/mix"\n' +
        'export HEX_HOME="/data/hex"\n' +
        'export XDG_CACHE_HOME="/data/cache"\n' +
        'export PYTHONX_CACHE_DIR="/data/cache/pythonx"\n' +
        'export PYTHONX_DL_PATH="/opt/livemd/python/lib/libpython3.13.so"\n' +
        'export PYTHONX_HOME="/opt/livemd/python"\n' +
        'export PYTHONX_EXECUTABLE="/opt/livemd/python/bin/python3.13"\n' +
        'EOF\n' +
        ENABLE_ZRAM_SWAP_CMD,
    ],
    { user: "root" }
  );

  if ((mnt.exitCode ?? mnt.code) !== 0) {
    setTopStatus("error", "Mount failed");
    setBootHeadline(`Mount failed: ${mnt.stderr || mnt.stdout}`);
    logBoot(mnt.stderr || mnt.stdout);
    return;
  }

  vmReady = true;
  const opfsMatch = (mnt.stdout || "").match(/OPFS_OK\s+(\S+)/);
  metrics.storageState = opfsMatch ? `OPFS (${opfsMatch[1]})` : "Memory (/data)";
  if (!parsePersonalDf(mnt.stdout)) {
    metrics.personalPersistent = false;
    metrics.personalStorageState = "Memory (/home/user)";
  }
  logBoot(
    `Mounted /opt/livemd, /data (${metrics.storageState}), /home/user (${metrics.personalStorageState}) in ${Math.round(
      performance.now() - tMnt
    )} ms`
  );

  // Seed welcome.livemd ONCE if not present on the user's personal drive
  const hasWelcome = await vm.exec("test", ["-f", WELCOME_PATH], { user: "root" });
  if ((hasWelcome.exitCode ?? hasWelcome.code) !== 0) {
    await hostWriteFileBytes(WELCOME_PATH, new TextEncoder().encode(WELCOME_LIVEMD));
  }

  // Register multi-tab Service Worker bridge
  hostBridge = createLivebookHostBridge({
    vm,
    port: 8080,
    iframePort: 8081,
    transport: livebookTransport,
    onRpc: handleIncomingRpcFromPeer,
    onServerDown: ensureLivebookRunning,
  });
  await hostBridge.registerAsHost();

  // Start Livebook daemonized via setsid so it survives snapshot suspend/resume cleanly
  setBootHeadline("Starting Livebook v0.19.12 (OTP 29, Elixir 1.20)...");
  const tLb = performance.now();
  await vm.exec("sh", ["-c", LIVEBOOK_START_CMD], { user: "root" });

  try {
    await waitForLivebookHealth(60000);
  } catch (err) {
    setTopStatus("error", "Livebook failed");
    setBootHeadline("Livebook failed to start.");
    logBoot(err.message);
    return;
  }

  await vm.exec("sh", ["-c", PROTECT_LIVEBOOK_OOM_CMD], { user: "root" }).catch(() => {});
  livebookReady = true;
  logBoot(`Livebook ready in ${((performance.now() - tLb) / 1000).toFixed(2)}s`);
  setTopStatus("ready", `Host, ${metrics.cpus} vCPUs`);
  updateDriveIndicators();
  broadcastHostState();

  await openInitialNotebookOrHome();
  startMaintenanceTimers();
  setTimeout(() => checkForUpdatesNow(false), 3000);
}

// ---------- Shared Peer Tab Mode & Automatic Failover ----------
function broadcastHostState() {
  if (!cluster || tabRole !== "host") return;
  cluster.postMessage({
    type: "HOST_STATE",
    tabId,
    vmReady,
    livebookReady,
    version: runningAppVersion,
    metrics,
  });
}

function checkPeerHostVersionMismatch(hostVer) {
  if (tabRole !== "peer" || !hostVer) return;
  peerHostVersion = String(hostVer);
  if (!runningAppVersion || peerHostVersion === runningAppVersion) return;
  if (notifiedHostVersionMismatch === peerHostVersion) return;
  notifiedHostVersionMismatch = peerHostVersion;
  showToast(
    "Another tab is hosting an older version",
    `Another open livemd.page tab (v${peerHostVersion}) is currently running the shared VM. Close that tab or take over here to use v${runningAppVersion}.`,
    {
      accent: true,
      durationMs: 0,
      actions: [
        { label: "Later", onClick: (card) => card.remove() },
        {
          label: "Take Over Here",
          primary: true,
          onClick: (card) => {
            card.remove();
            requestTakeOverFromPeer();
          },
        },
      ],
    }
  );
}

async function relinquishHostToPeer() {
  if (tabRole !== "host") return;
  stopLiveSharing(true);
  closeAllTerminalTabs();
  for (const p of peerPtyProcs) {
    try { p.kill(); } catch {}
  }
  peerPtyProcs.clear();
  try {
    if (vm && vmReady) await vm.exec("sync", [], { user: "root" }).catch(() => {});
  } catch {}
  hostBridge?.destroy?.();
  hostBridge = null;
  try { vm?.stop?.(); } catch {}
  vm = null;
  vmReady = false;
  livebookReady = false;
  tabRole = "peer";
  if (releaseHostLock) {
    try { releaseHostLock(); } catch {}
    releaseHostLock = null;
  }
  $("boot-screen").style.display = "flex";
  $("iframe-host").style.display = "none";
  livebookIframe = null;
  bootLogs = [];
  showToast("VM moved to another tab", "This tab is now connected as a Shared Peer Tab.", { durationMs: 4000 });
  await new Promise((r) => setTimeout(r, 350));
  queueStandbyHostFailover();
  await startAsPeer();
}

async function requestTakeOverFromPeer() {
  if (tabRole !== "peer") return;
  const btn = $("btn-takeover");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Requesting...";
  }
  try {
    await callHostRpc("relinquishHost");
    showToast("Taking over VM", "Switching the shared Linux VM to this tab...", { accent: true, durationMs: 3500 });
  } catch {
    showToast(
      "Close the other livemd.page tab",
      "Another open livemd.page tab (in another window or tab group) is running an older version or is not responding. Close that tab and this tab will take over automatically.",
      { accent: true, durationMs: 9000 }
    );
  } finally {
    if (btn && tabRole === "peer") {
      btn.disabled = false;
      btn.textContent = "Take Over Here";
    }
  }
}

async function startAsPeer() {
  if (tabRole === "host") return;
  tabRole = "peer";
  peerHostVersion = "";
  fetchAppVersion().then((v) => {
    if (v?.appVersion) {
      runningAppVersion = v.appVersion;
      appVersionLoaded = true;
      checkPeerHostVersionMismatch(peerHostVersion);
    }
  });
  setTopStatus("busy", "Connecting to Host tab...");
  setBootHeadline("Connecting to the shared Livebook VM in another open tab...");
  logBoot("Another livemd.page tab already owns the Linux VM and OPFS drive.");
  logBoot("Sharing the same Livebook server and /home/user drive with zero extra VM memory.");
  updateRoleLabels();

  // Wait until Host Tab reports Livebook is ready
  const waitReady = async () => {
    const start = performance.now();
    let warnedSlow = false;
    while (tabRole === "peer" && performance.now() - start < 65000) {
      const q = await queryBridgeHost();
      if (q.hasHost) {
        try {
          const st = await callHostRpc("getStats");
          Object.assign(metrics, st);
          if (st.version) checkPeerHostVersionMismatch(st.version);
          if (st.livebookReady) {
            livebookReady = true;
            return true;
          }
        } catch {}
      }
      if (!warnedSlow && performance.now() - start > 10000) {
        warnedSlow = true;
        setBootHeadline("Another livemd.page tab owns the VM, but its Livebook server is not responding.");
        logBoot("Check your other windows or tab groups and close the older livemd.page tab if it is stuck.");
      }
      cluster?.postMessage({ type: "PEER_HELLO", tabId });
      await new Promise((r) => setTimeout(r, 350));
    }
    return false;
  };

  const ok = await waitReady();
  if (tabRole !== "peer") return; // Already promoted to Host during wait

  if (ok) {
    setTopStatus("ready", "Shared Tab");
    updateDriveIndicators();
    await openInitialNotebookOrHome();
    if (!statsPollTimer) {
      statsPollTimer = setInterval(async () => {
        if (tabRole !== "peer") return;
        try {
          const st = await callHostRpc("getStats");
          Object.assign(metrics, st);
          if (st.version) checkPeerHostVersionMismatch(st.version);
          updateDriveIndicators();
        } catch {}
      }, 5000);
    }
  } else {
    setBootHeadline("The other livemd.page Host tab did not respond. Close that tab and reload to start a fresh VM here.");
    setTopStatus("error", "Host unresponsive");
  }
}

function queueStandbyHostFailover() {
  if (failoverQueued || !navigator.locks) return;
  failoverQueued = true;
  navigator.locks.request(LOCK_NAME, async () => {
    // Only fires when the previous Host Tab closes or releases the lock!
    if (tabRole === "host") return;
    failoverQueued = false;
    await new Promise((resolve) => {
      releaseHostLock = resolve;
      showToast("Taking over shared VM", "Previous Host tab closed, resuming on your shared OPFS drive.", {
        accent: true,
        durationMs: 4500,
      });
      $("boot-screen").style.display = "flex";
      $("iframe-host").style.display = "none";
      livebookIframe = null;
      bootLogs = [];
      startAsHost({ fresh: false });
    });
  });
}

if (cluster) {
  cluster.onmessage = (ev) => {
    const msg = ev.data;
    if (!msg || msg.tabId === tabId) return;
    if (msg.type === "PEER_HELLO" && tabRole === "host") {
      broadcastHostState();
    } else if (msg.type === "HOST_STATE" && tabRole === "peer") {
      if (msg.metrics) Object.assign(metrics, msg.metrics);
      if (msg.version) checkPeerHostVersionMismatch(msg.version);
      updateDriveIndicators();
    } else if (msg.type === "HOST_SUSPENDED" && tabRole === "peer") {
      setTopStatus("busy", "Host suspended");
      showToast("Host tab suspended the VM", "Resume the session in the Host tab or reload this tab.", {
        durationMs: 6000,
      });
    }
  };
}

async function electTabRoleAndBoot() {
  try {
    await ensureServiceWorkerReady("/sw.js");
  } catch (err) {
    setTopStatus("error", "Needs HTTPS");
    setBootHeadline(err.message);
    return;
  }

  if (!navigator.locks) {
    // Fallback if browser lacks Web Locks API
    await startAsHost({ fresh: false });
    return;
  }

  const tryAcquireHostLock = () =>
    new Promise((resolveDecision) => {
      navigator.locks.request(LOCK_NAME, { ifAvailable: true }, async (lock) => {
        if (!lock) {
          resolveDecision(false);
          return;
        }
        resolveDecision(true);
        await new Promise((release) => {
          releaseHostLock = release;
          startAsHost({ fresh: false });
        });
      });
    });

  let isHost = await tryAcquireHostLock();
  // On Safari/WebKit reloads, the previous page's Web Lock can take a moment to release.
  // If no live Host tab answers the Service Worker bridge, retry briefly before entering Peer mode.
  for (let attempt = 0; !isHost && attempt < 3; attempt++) {
    const q = await queryBridgeHost();
    if (q.hasHost) break;
    await new Promise((r) => setTimeout(r, 300));
    isHost = await tryAcquireHostLock();
  }

  if (!isHost) {
    queueStandbyHostFailover();
    await startAsPeer();
  }
}

window.addEventListener("pagehide", () => {
  if (tabRole === "host" && releaseHostLock) {
    try { releaseHostLock(); } catch {}
    releaseHostLock = null;
  }
});

// ---------- Suspend, Reboot & Non-Intrusive Update Checks ----------
function getCurrentLivebookRoute() {
  try {
    const loc = livebookIframe?.contentWindow?.location;
    if (loc?.pathname?.startsWith("/livebook")) {
      const raw = (loc.pathname.slice("/livebook".length) || "/") + (loc.search || "");
      return stripInternalRouteParams(raw);
    }
  } catch {}
  return "/";
}

function persistUiState() {
  if (tabRole !== "host") return;
  saveUiState({ lastRoute: getCurrentLivebookRoute() });
}

async function suspendSession() {
  if (tabRole !== "host" || !vm || !vmReady || suspendInProgress) {
    if (tabRole === "peer") {
      showToast("Host tab action", "Switch to the Host tab to suspend the shared Linux VM.");
    }
    return;
  }
  suspendInProgress = true;
  setTopStatus("busy", "Saving snapshot...");
  persistUiState();

  try {
    stopLiveSharing(true);
    await vm.exec("sync", [], { user: "root" }).catch(() => {});
    let savedMeta = null;
    await vm.snapshot({
      commit: async (snap, signal) => {
        const encoded = encodeSnapshot(snap);
        const meta = {
          version: 1,
          cpus: metrics.cpus,
          mac: configuredMac,
          netEnabled: Boolean(configuredWispUrl),
          manifest: activeManifest,
          appVersion: runningAppVersion,
        };
        savedMeta = await saveVmSession(meta, encoded, signal);
      },
    });

    for (const p of peerPtyProcs) {
      try { p.kill(); } catch {}
    }
    peerPtyProcs.clear();
    closeAllTerminalTabs();
    hostBridge?.destroy?.();
    hostBridge = null;
    vm = null;
    vmReady = false;
    livebookReady = false;
    vmSuspended = true;
    cluster?.postMessage({ type: "HOST_SUSPENDED", tabId });

    setTopStatus("ready", "Suspended");
    const mb = savedMeta?.bytes ? ` (${(savedMeta.bytes / (1024 * 1024)).toFixed(1)} MB)` : "";
    showToast(
      "Session suspended",
      `VM snapshot saved locally${mb}. You can close this tab and return later, or resume now.`,
      {
        accent: true,
        durationMs: 0,
        actions: [
          {
            label: "Fresh Boot",
            onClick: async (card) => {
              card.remove();
              await clearVmSession();
              $("boot-screen").style.display = "flex";
              $("iframe-host").style.display = "none";
              livebookIframe = null;
              bootLogs = [];
              startAsHost({ fresh: true });
            },
          },
          {
            label: "Resume",
            primary: true,
            onClick: (card) => {
              card.remove();
              $("boot-screen").style.display = "flex";
              $("iframe-host").style.display = "none";
              livebookIframe = null;
              bootLogs = [];
              startAsHost({ fresh: false });
            },
          },
        ],
      }
    );
  } catch (err) {
    setTopStatus("ready", `Host, ${metrics.cpus} vCPUs`);
    showToast("Could not suspend session", err?.message || String(err), { durationMs: 5500 });
  } finally {
    suspendInProgress = false;
  }
}

async function rebootVm() {
  if (tabRole !== "host") {
    showToast("Host tab action", "Switch to the Host tab to reboot the shared Linux VM.");
    return;
  }
  stopLiveSharing(true);
  closeAllTerminalTabs();
  await clearVmSession();
  hostBridge?.destroy?.();
  hostBridge = null;
  try { vm?.stop?.(); } catch {}
  vm = null;
  vmReady = false;
  livebookReady = false;
  $("boot-screen").style.display = "flex";
  $("iframe-host").style.display = "none";
  livebookIframe = null;
  bootLogs = [];
  await startAsHost({ fresh: true });
}

function manifestChanged(latest, current) {
  if (!latest || !current) return false;
  if (latest.version !== current.version) return true;
  for (const k of ["debian", "runtime"]) {
    const a = latest.images?.[k];
    const b = current.images?.[k];
    if (!a || !b) continue;
    if (a.sha256 && b.sha256 && a.sha256 !== b.sha256) return true;
    if (a.url && b.url && a.url !== b.url) return true;
  }
  if ((latest.preboot?.sha256 || "") !== (current.preboot?.sha256 || "")) return true;
  return false;
}

async function checkForUpdatesNow(manual = false) {
  if (tabRole === "p2p-guest" && !manual) return;
  if (!manual && !appVersionLoaded) return;
  const now = Date.now();
  if (!manual && now - lastUpdateCheckAt < 120_000) return;
  lastUpdateCheckAt = now;

  const [latestManifest, latestApp] = await Promise.all([
    tabRole === "host" ? fetchImageManifest(RUNTIME_CONFIG.manifestUrl) : Promise.resolve(null),
    fetchAppVersion(),
  ]);

  const imgChanged = Boolean(
    tabRole === "host" &&
      latestManifest &&
      !activeManifest?.fallback &&
      manifestChanged(latestManifest, activeManifest)
  );
  const appChanged = Boolean(
    appVersionLoaded &&
      latestApp?.appVersion &&
      runningAppVersion &&
      latestApp.appVersion !== runningAppVersion
  );

  if (imgChanged || appChanged) {
    const ver = (imgChanged ? latestManifest.version : latestApp.appVersion) || "new";
    if (!manual && dismissedUpdateKey === ver) return;
    dismissedUpdateKey = null;
    showToast(
      `Update available (v${ver})`,
      "A newer version of livemd.page is available. Your /home/user files stay intact.",
      {
        accent: true,
        durationMs: 0,
        actions: [
          {
            label: "Later",
            onClick: (card) => {
              dismissedUpdateKey = ver;
              card.remove();
            },
          },
          {
            label: "Update & Reload",
            primary: true,
            onClick: async () => {
              persistUiState();
              if (tabRole === "host" && vm && vmReady) {
                await vm.exec("sync", [], { user: "root" }).catch(() => {});
              }
              await clearVmSession();
              if (latestManifest) setPinnedManifest(latestManifest);
              setFreshBootOnce();
              location.reload();
            },
          },
        ],
      }
    );
  } else if (manual) {
    showToast("Up to date", `Running livemd.page v${runningAppVersion}.`);
  }
}

function startMaintenanceTimers() {
  if (!periodicSaveTimer) {
    periodicSaveTimer = setInterval(() => {
      persistUiState();
      if (tabRole === "host" && vm && vmReady && !vmSuspended && !suspendInProgress) {
        vm.exec("sync", [], { user: "root" }).catch(() => {});
        hostRefreshDriveStats().then(() => {
          updateDriveIndicators();
          broadcastHostState();
        });
      }
    }, 30_000);
  }
  if (!periodicUpdateTimer) {
    periodicUpdateTimer = setInterval(() => checkForUpdatesNow(false), 15 * 60 * 1000);
  }
}

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "hidden") {
    persistUiState();
    if (tabRole === "host" && vm && vmReady && !vmSuspended && !suspendInProgress) {
      vm.exec("sync", [], { user: "root" }).catch(() => {});
    }
  } else if (document.visibilityState === "visible") {
    if (tabRole === "host") checkForUpdatesNow(false);
  }
});

// ---------- Drawers & Modals UI ----------
async function wipePersonalDriveCompletely() {
  if (tabRole !== "host") {
    showToast("Host tab action", "Switch to the Host tab to wipe and reset the OPFS drive.");
    return;
  }
  stopLiveSharing(true);
  closeAllTerminalTabs();
  setTopStatus("busy", "Wiping personal drive...");
  await clearVmSession();
  hostBridge?.destroy?.();
  hostBridge = null;
  try { vm?.stop?.(); } catch {}
  vm = null;
  vmReady = false;
  livebookReady = false;
  try {
    await resetDataDisk({ name: "livemd_drive", backend: "opfs" });
  } catch (err) {
    console.warn("[resetDataDisk livemd_drive]", err);
  }
  configuredDriveGiB = 8;
  localStorage.setItem("livemd_drive_gib", "8");
  $("boot-screen").style.display = "flex";
  $("iframe-host").style.display = "none";
  livebookIframe = null;
  bootLogs = [];
  showToast("Personal drive wiped", "OPFS personal drive was reset cleanly. Rebooting...", { durationMs: 4000 });
  await startAsHost({ fresh: true });
}

function openBackupModal(mode) {
  const modal = $("modal-backup");
  const body = $("modal-backup-body");
  modal.hidden = false;

  if (mode === "export") {
    $("modal-backup-title").textContent = "Export Personal Drive (/home/user)";
    body.innerHTML = `
      <p class="field-hint">
        Packages all notebooks, files, and Livebook Hubs/Secrets (<code>.livebook</code>) in <code>/home/user</code> into a portable backup file.
      </p>
      <label class="field-label" for="inp-exp-pass">Optional AES-256-GCM passphrase (leave blank for plain .tar.gz)</label>
      <input id="inp-exp-pass" type="password" autocomplete="new-password" placeholder="Optional passphrase to encrypt backup" />
      <div id="backup-modal-msg" class="modal-msg"></div>
      <div class="inline-actions" style="justify-content:flex-end;margin-top:6px;">
        <button id="btn-exp-go" class="btn primary" type="button">Download Backup</button>
      </div>
    `;
    const btn = body.querySelector("#btn-exp-go");
    btn.addEventListener("click", async () => {
      const pass = body.querySelector("#inp-exp-pass").value;
      const msg = body.querySelector("#backup-modal-msg");
      btn.disabled = true;
      btn.textContent = "Packing...";
      msg.textContent = "";
      try {
        const tarRaw = await callHostRpc("exportDriveTar");
        let outBytes = tarRaw instanceof Uint8Array ? tarRaw : new Uint8Array(tarRaw);
        const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, "");
        let filename = `livemd-drive-${stamp}.tar.gz`;
        if (pass) {
          btn.textContent = "Encrypting (AES-256)...";
          outBytes = await encryptBackupBytes(outBytes, pass);
          filename = `livemd-drive-${stamp}.livemd-backup.enc`;
        }
        const blob = new Blob([outBytes], { type: "application/octet-stream" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 5000);
        modal.hidden = true;
        showToast("Backup exported", `Downloaded ${filename} (${formatBytes(outBytes.length)}).`);
      } catch (err) {
        msg.textContent = err?.message || String(err);
      } finally {
        btn.disabled = false;
        btn.textContent = "Download Backup";
      }
    });
    return;
  }

  if (mode === "import") {
    $("modal-backup-title").textContent = "Import Personal Drive Backup";
    body.innerHTML = `
      <p class="field-hint">
        Restore a <code>.tar.gz</code> or AES-256 encrypted <code>.livemd-backup.enc</code> archive directly into <code>/home/user</code>.
      </p>
      <input id="inp-imp-file" type="file" accept=".gz,.tgz,.enc" />
      <div id="imp-pass-wrap" style="display:none;margin-top:8px;">
        <label class="field-label" for="inp-imp-pass">Backup passphrase (AES-256-GCM)</label>
        <input id="inp-imp-pass" type="password" autocomplete="current-password" placeholder="Enter passphrase to decrypt" />
      </div>
      <div id="backup-modal-msg" class="modal-msg"></div>
      <div class="inline-actions" style="justify-content:flex-end;margin-top:6px;">
        <button id="btn-imp-go" class="btn primary" type="button" disabled>Restore Backup</button>
      </div>
    `;
    let loadedBytes = null;
    let encrypted = false;
    const fileInp = body.querySelector("#inp-imp-file");
    const passWrap = body.querySelector("#imp-pass-wrap");
    const btn = body.querySelector("#btn-imp-go");
    const msg = body.querySelector("#backup-modal-msg");

    fileInp.addEventListener("change", async () => {
      const f = fileInp.files?.[0];
      if (!f) return;
      loadedBytes = new Uint8Array(await f.arrayBuffer());
      encrypted = isEncryptedBackup(loadedBytes);
      passWrap.style.display = encrypted ? "block" : "none";
      btn.disabled = false;
      msg.textContent = "";
    });

    btn.addEventListener("click", async () => {
      if (!loadedBytes) return;
      btn.disabled = true;
      btn.textContent = encrypted ? "Decrypting..." : "Restoring...";
      msg.textContent = "";
      try {
        let tarBytes = loadedBytes;
        if (encrypted) {
          const pass = body.querySelector("#inp-imp-pass").value;
          if (!pass) throw new Error("Please enter the backup passphrase.");
          tarBytes = await decryptBackupBytes(loadedBytes, pass);
        }
        btn.textContent = "Extracting to /home/user...";
        const buf = tarBytes.buffer.slice(tarBytes.byteOffset, tarBytes.byteOffset + tarBytes.byteLength);
        await callHostRpc("importDriveTar", { bytes: buf }, tabRole === "peer" ? [buf] : []);
        modal.hidden = true;
        showToast("Backup restored", "Restored files and .livebook settings into /home/user.");
        refreshFilesDrawer();
        if (livebookReady) mountLivebookRoute("/");
      } catch (err) {
        msg.textContent = err?.message || String(err);
      } finally {
        btn.disabled = false;
        btn.textContent = "Restore Backup";
      }
    });
    return;
  }

  if (mode === "wipe") {
    $("modal-backup-title").textContent = "Wipe Personal Drive";
    body.innerHTML = `
      <p class="field-hint">
        This permanently erases the OPFS personal drive (<code>/home/user</code>, including all saved notebooks, datasets, and Livebook Hubs/Secrets) from this browser and reboots with a clean drive.
      </p>
      <p class="field-hint">Export a backup first if you want to keep your files.</p>
      <div class="inline-actions" style="justify-content:flex-end;margin-top:8px;">
        <button id="btn-wipe-cancel" class="btn subtle" type="button">Cancel</button>
        <button id="btn-wipe-confirm" class="btn danger" type="button">Wipe & Reset Drive</button>
      </div>
    `;
    body.querySelector("#btn-wipe-cancel").addEventListener("click", () => (modal.hidden = true));
    body.querySelector("#btn-wipe-confirm").addEventListener("click", () => {
      modal.hidden = true;
      wipePersonalDriveCompletely();
    });
  }
}

function updateRoleLabels() {
  const isHost = tabRole === "host";
  const isPeer = tabRole === "peer";
  const peerLabel = peerHostVersion ? `Shared Peer Tab (Host v${peerHostVersion})` : "Shared Peer Tab";
  $("st-role").textContent = isHost ? "Host Tab (VM Owner)" : isPeer ? peerLabel : "Connecting...";
  const peerBlock = $("peer-host-block");
  if (peerBlock) {
    peerBlock.hidden = !isPeer;
    const desc = $("st-peer-desc");
    if (desc && isPeer) {
      if (peerHostVersion && peerHostVersion !== runningAppVersion) {
        desc.textContent = `Another open livemd.page tab (v${peerHostVersion}) is hosting the shared VM. Close that tab or take over here to run v${runningAppVersion}.`;
      } else {
        desc.textContent = "Another open livemd.page tab currently hosts the shared Linux VM. Close that tab or take over here to run the VM in this tab.";
      }
    }
  }
  $("btn-suspend").disabled = !isHost;
  $("btn-reboot").disabled = !isHost;
  $("btn-wisp-save").disabled = !isHost;
  $("sel-transport").disabled = !isHost;
  $("btn-drive-wipe").disabled = !isHost;
}

function updateDriveIndicators() {
  updateRoleLabels();
  $("st-cpus").textContent = `${metrics.cpus} vCPUs`;
  $("st-sysdisk").textContent = metrics.storageState;
  $("st-drive").textContent = metrics.personalStorageState;
  $("st-read").textContent = `${(metrics.readBytes / (1024 * 1024)).toFixed(1)} MB (${metrics.reads} ops)`;
  $("st-mac-val").textContent = configuredMac;
  $("st-ver-desc").textContent = `Running v${runningAppVersion}. Your /home/user drive persists across reloads and updates.`;
  $("st-persist-desc").textContent = browserStorageSummary;

  const currentDriveGiB =
    metrics.personalTotalBytes > 0 ? Math.round(metrics.personalTotalBytes / (1024 * 1024 * 1024)) : configuredDriveGiB;
  document.querySelectorAll("#seg-drive-gb [data-gb]").forEach((b) => {
    const gb = Number(b.dataset.gb);
    b.classList.toggle("active", gb === configuredDriveGiB);
    b.disabled = tabRole !== "host" || gb < currentDriveGiB;
    b.title = gb < currentDriveGiB ? "Grow-only. Export and wipe drive to shrink." : `Expand personal drive to ${gb} GiB`;
  });

  if (metrics.personalPersistent && metrics.personalTotalBytes > 0) {
    const pct = Math.max(
      metrics.personalUsedBytes > 0 ? 1 : 0,
      Math.min(100, (metrics.personalUsedBytes / metrics.personalTotalBytes) * 100)
    );
    $("files-pill-size").textContent = formatBytes(metrics.personalUsedBytes);
    $("files-meter-fill").style.width = `${pct.toFixed(1)}%`;
    $("files-meter-text").textContent = `${formatBytes(metrics.personalUsedBytes)} / ${formatBytes(metrics.personalTotalBytes)}`;
  } else {
    $("files-pill-size").textContent = "8 GiB";
    $("files-meter-fill").style.width = "0%";
    $("files-meter-text").textContent = metrics.personalStorageState;
  }
}

// ---------- Files Drawer (Works in BOTH Host and Peer Tabs!) ----------
function hideFilesInlineBar() {
  const bar = $("files-inline-bar");
  bar.className = "files-inline-bar";
  bar.innerHTML = "";
}

function renderFilesCrumbs() {
  const dir = normalizeGuestPath(filesCurrentDir);
  const inDrive = dir === PERSONAL_DRIVE_ROOT || dir.startsWith(PERSONAL_DRIVE_ROOT + "/");
  const inWs = dir === WORKSPACE_ROOT || dir.startsWith(WORKSPACE_ROOT + "/");
  $("btn-root-drive").classList.toggle("active", inDrive);
  $("btn-root-workspace").classList.toggle("active", inWs);
  $("btn-files-up").disabled = dir === PERSONAL_DRIVE_ROOT || dir === WORKSPACE_ROOT || dir === "/";
  $("files-drop-overlay").textContent = `Drop files to save into ${dir}`;

  const crumbs = $("files-crumbs");
  crumbs.innerHTML = "";
  const baseRoot = inDrive ? PERSONAL_DRIVE_ROOT : inWs ? WORKSPACE_ROOT : "/";
  const baseLbl = inDrive ? "My Drive" : inWs ? "Workspace" : "/";
  const rel = inDrive
    ? dir.slice(PERSONAL_DRIVE_ROOT.length).replace(/^\/+/, "")
    : inWs
    ? dir.slice(WORKSPACE_ROOT.length).replace(/^\/+/, "")
    : dir.slice(1);
  const segs = rel ? rel.split("/").filter(Boolean) : [];

  const mk = (lbl, target, cur) => {
    const b = document.createElement("button");
    b.className = "files-crumb" + (cur ? " current" : "");
    b.textContent = lbl;
    b.addEventListener("click", () => {
      filesCurrentDir = target;
      hideFilesInlineBar();
      refreshFilesDrawer();
    });
    return b;
  };
  crumbs.appendChild(mk(baseLbl, baseRoot, segs.length === 0));
  let acc = baseRoot;
  segs.forEach((seg, i) => {
    const sep = document.createElement("span");
    sep.textContent = "/";
    sep.style.opacity = "0.5";
    crumbs.appendChild(sep);
    acc = joinGuestPath(acc, seg);
    crumbs.appendChild(mk(seg, acc, i === segs.length - 1));
  });
}

async function refreshFilesDrawer() {
  if ($("files-drawer").hidden) return;
  renderFilesCrumbs();
  const stage = $("files-list-stage");
  try {
    const [entries, st] = await Promise.all([
      callHostRpc("listDir", { dir: filesCurrentDir }),
      callHostRpc("getStats"),
    ]);
    Object.assign(metrics, st);
    updateDriveIndicators();

    if (!entries.length) {
      stage.innerHTML = `<div class="files-empty"><h3>This folder is empty</h3><p>Drop files here or click Upload. Files in /home/user are shared across all livemd.page tabs and persist locally in your browser.</p></div>`;
      $("files-status").textContent = "0 items";
      return;
    }

    stage.innerHTML = "";
    for (const entry of entries) {
      const fullPath = joinGuestPath(filesCurrentDir, entry.name);
      const row = document.createElement("div");
      row.className = "files-row";

      const isLivemd = entry.type !== "d" && entry.name.toLowerCase().endsWith(".livemd");
      const main = document.createElement("div");
      main.className = "files-row-main";
      main.innerHTML =
        `<span class="ico" style="color:${entry.type === "d" ? "var(--accent)" : "var(--muted)"}">${
          entry.type === "d" ? ICONS.folder : ICONS.file
        }</span>` +
        `<span class="files-row-name" title="${escapeHtml(fullPath)}">${escapeHtml(entry.name)}</span>`;

      const right = document.createElement("div");
      right.className = "files-row-btns";
      const meta = document.createElement("span");
      meta.className = "files-row-meta";
      meta.style.marginRight = "4px";
      meta.textContent = entry.type === "d" ? "Folder" : formatBytes(entry.size);
      right.appendChild(meta);

      if (isLivemd) {
        const btnOpen = document.createElement("button");
        btnOpen.className = "row-ico-btn";
        btnOpen.title = "Open in Livebook";
        btnOpen.innerHTML = ICONS.play;
        btnOpen.addEventListener("click", (e) => {
          e.stopPropagation();
          mountLivebookRoute(`/open?path=${encodeURIComponent(fullPath)}`);
          closeSideDrawers();
        });
        right.appendChild(btnOpen);
      }

      const btnCopy = document.createElement("button");
      btnCopy.className = "row-ico-btn";
      btnCopy.title = `Copy path (${fullPath})`;
      btnCopy.innerHTML = ICONS.copy;
      btnCopy.addEventListener("click", async (e) => {
        e.stopPropagation();
        await navigator.clipboard.writeText(fullPath).catch(() => {});
        $("files-status").textContent = `Copied ${fullPath}`;
      });
      right.appendChild(btnCopy);

      if (entry.type !== "d") {
        const btnDl = document.createElement("button");
        btnDl.className = "row-ico-btn";
        btnDl.title = "Download";
        btnDl.innerHTML = ICONS.download;
        btnDl.addEventListener("click", async (e) => {
          e.stopPropagation();
          try {
            $("files-status").textContent = `Downloading ${entry.name}...`;
            const data = await callHostRpc("readFile", { path: fullPath });
            const blob = new Blob([data], { type: "application/octet-stream" });
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = entry.name;
            a.click();
            setTimeout(() => URL.revokeObjectURL(url), 4000);
            $("files-status").textContent = `Downloaded ${entry.name}`;
          } catch (err) {
            showToast("Download failed", err?.message || String(err));
          }
        });
        right.appendChild(btnDl);
      }

      const btnDel = document.createElement("button");
      btnDel.className = "row-ico-btn danger";
      btnDel.title = "Delete";
      btnDel.innerHTML = ICONS.trash;
      btnDel.addEventListener("click", (e) => {
        e.stopPropagation();
        showDeleteBar(entry, fullPath);
      });
      right.appendChild(btnDel);

      row.appendChild(main);
      row.appendChild(right);
      row.addEventListener("click", () => {
        if (entry.type === "d") {
          filesCurrentDir = fullPath;
          hideFilesInlineBar();
          refreshFilesDrawer();
        } else if (isLivemd) {
          mountLivebookRoute(`/open?path=${encodeURIComponent(fullPath)}`);
          closeSideDrawers();
        }
      });
      stage.appendChild(row);
    }
    $("files-status").textContent = `${entries.length} item${entries.length === 1 ? "" : "s"}`;
  } catch (err) {
    stage.innerHTML = `<div class="files-empty"><h3>Waiting for shared VM</h3><p>${escapeHtml(err?.message || String(err))}</p></div>`;
  }
}

function showMkdirBar() {
  const bar = $("files-inline-bar");
  bar.className = "files-inline-bar open";
  bar.innerHTML = "";
  const inp = document.createElement("input");
  inp.type = "text";
  inp.placeholder = "new-folder";
  const ok = document.createElement("button");
  ok.className = "btn primary sm";
  ok.textContent = "Create";
  const cancel = document.createElement("button");
  cancel.className = "btn subtle sm";
  cancel.textContent = "Cancel";
  const submit = async () => {
    const name = inp.value.trim();
    if (!name || name.includes("/") || name === "." || name === "..") return;
    hideFilesInlineBar();
    await callHostRpc("mkdir", { path: joinGuestPath(filesCurrentDir, name) });
    refreshFilesDrawer();
  };
  ok.addEventListener("click", submit);
  cancel.addEventListener("click", hideFilesInlineBar);
  inp.addEventListener("keydown", (e) => {
    if (e.key === "Enter") submit();
    else if (e.key === "Escape") hideFilesInlineBar();
  });
  bar.appendChild(inp);
  bar.appendChild(ok);
  bar.appendChild(cancel);
  inp.focus();
}

function showDeleteBar(entry, fullPath) {
  const bar = $("files-inline-bar");
  bar.className = "files-inline-bar open danger";
  bar.innerHTML = "";
  const txt = document.createElement("span");
  txt.style.cssText = "flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;";
  txt.textContent = `Delete "${entry.name}"?`;
  const del = document.createElement("button");
  del.className = "btn danger sm";
  del.textContent = "Delete";
  const cancel = document.createElement("button");
  cancel.className = "btn subtle sm";
  cancel.textContent = "Cancel";
  del.addEventListener("click", async () => {
    hideFilesInlineBar();
    await callHostRpc("deletePath", { path: fullPath });
    refreshFilesDrawer();
  });
  cancel.addEventListener("click", hideFilesInlineBar);
  bar.appendChild(txt);
  bar.appendChild(del);
  bar.appendChild(cancel);
}

async function uploadFilesIntoCurrentDir(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    const safeName = (f.name || "upload.bin").replace(/[\/\0]/g, "_").trim() || "upload.bin";
    const dest = joinGuestPath(filesCurrentDir, safeName);
    $("files-status").textContent = `Uploading ${safeName} (${i + 1}/${files.length})...`;
    const buf = await f.arrayBuffer();
    await callHostRpc("writeFile", { path: dest, bytes: buf }, tabRole === "peer" ? [buf] : []);
  }
  await refreshFilesDrawer();
  showToast("Files saved", `Saved ${files.length} file${files.length > 1 ? "s" : ""} to ${filesCurrentDir}.`, {
    durationMs: 3000,
  });
}

// ---------- Multi-Tab Terminal Drawer (Host direct PTY OR Local Peer MessagePort PTY) ----------
// Strictly disabled in p2p-guest mode (and p2p_host.js exposes zero shell/PTY channels).
function getActiveTermTab() {
  return termTabs.find((t) => t.id === activeTermTabId) || null;
}

function renderTerminalTabs() {
  const bar = $("term-tabs");
  bar.innerHTML = "";
  for (const tab of termTabs) {
    const isAct = tab.id === activeTermTabId;
    tab.paneEl.classList.toggle("active", isAct);

    const btn = document.createElement("div");
    btn.className = "term-tab" + (isAct ? " active" : "");
    btn.role = "tab";
    btn.setAttribute("aria-selected", String(isAct));

    const lbl = document.createElement("span");
    lbl.textContent = tab.title;
    btn.appendChild(lbl);

    const closeBtn = document.createElement("button");
    closeBtn.className = "term-tab-close";
    closeBtn.type = "button";
    closeBtn.title = `Close ${tab.title}`;
    closeBtn.textContent = "×";
    closeBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      closeTerminalTab(tab.id);
    });
    btn.appendChild(closeBtn);

    btn.addEventListener("click", () => {
      activateTerminalTab(tab.id);
    });
    bar.appendChild(btn);
  }
}

function activateTerminalTab(id) {
  activeTermTabId = id;
  renderTerminalTabs();
  requestAnimationFrame(() => {
    fitActiveTerminal();
    getActiveTermTab()?.xterm?.focus();
  });
}

function closeTerminalTab(id) {
  const idx = termTabs.findIndex((t) => t.id === id);
  if (idx === -1) return;
  const [tab] = termTabs.splice(idx, 1);
  try { tab.localPty?.kill?.(); } catch {}
  try {
    tab.remotePtyPort?.postMessage({ type: "close" });
    tab.remotePtyPort?.close();
  } catch {}
  try { tab.xterm?.dispose(); } catch {}
  tab.paneEl.remove();

  if (termTabs.length === 0) {
    activeTermTabId = null;
    renderTerminalTabs();
    $("term-drawer").hidden = true;
    $("btn-terminal").classList.remove("active");
    return;
  }
  if (activeTermTabId === id) {
    const next = termTabs[Math.min(idx, termTabs.length - 1)];
    activateTerminalTab(next.id);
  } else {
    renderTerminalTabs();
  }
}

function closeAllTerminalTabs() {
  while (termTabs.length > 0) {
    closeTerminalTab(termTabs[0].id);
  }
}

async function createTerminalTab(kind = "bash") {
  if (tabRole === "p2p-guest") return null;

  const id = ++termTabSeq;
  const countOfKind = termTabs.filter((t) => t.kind === kind).length + 1;
  const title = kind === "iex" ? `iex ${countOfKind}` : `bash ${countOfKind}`;

  const paneEl = document.createElement("div");
  paneEl.className = "term-pane";
  $("term-mount").appendChild(paneEl);

  const term = new window.Terminal({
    fontFamily: '"SF Mono", ui-monospace, Menlo, Consolas, monospace',
    fontSize: 12.5,
    lineHeight: 1.25,
    cursorBlink: true,
    allowTransparency: false,
    theme: getXtermTheme(currentTheme),
  });
  const fitAddon = new window.FitAddon.FitAddon();
  term.loadAddon(fitAddon);

  const tab = {
    id,
    title,
    kind,
    xterm: term,
    fitAddon,
    paneEl,
    localPty: null,
    remotePtyPort: null,
  };

  term.onData((d) => {
    if (tab.localPty) tab.localPty.write(d);
    else if (tab.remotePtyPort) tab.remotePtyPort.postMessage({ type: "input", data: d });
  });

  termTabs.push(tab);
  activeTermTabId = id;
  renderTerminalTabs();

  term.open(paneEl);
  try { fitAddon.fit(); } catch {}
  const cols = term.cols || 80;
  const rows = term.rows || 14;

  if (tabRole === "host") {
    if (!vm || !vmReady) {
      term.writeln("Waiting for Linux VM to finish booting...");
      return tab;
    }
    try {
      const pty = await spawnGuestShell(cols, rows, kind);
      tab.localPty = pty;
      const dec = new TextDecoder();
      pty.output
        .pipeTo(
          new WritableStream({
            write(chunk) {
              term.write(dec.decode(chunk, { stream: true }));
            },
          })
        )
        .finally(() => {
          tab.localPty = null;
        })
        .catch(() => {});
    } catch (err) {
      term.writeln(`Failed to spawn ${kind}: ${err?.message || err}`);
    }
  } else if (tabRole === "peer" && navigator.serviceWorker?.controller) {
    const mc = new MessageChannel();
    tab.remotePtyPort = mc.port1;
    tab.remotePtyPort.onmessage = (ev) => {
      const m = ev.data;
      if (m?.type === "output") term.write(m.data);
      else if (m?.type === "exit" || m?.type === "error") {
        tab.remotePtyPort = null;
        if (m.message) term.writeln(`\r\n[${m.message}]`);
      }
    };
    tab.remotePtyPort.start();
    navigator.serviceWorker.controller.postMessage(
      { type: "livemd-rpc", op: "openPty", args: { cols, rows, kind } },
      [mc.port2]
    );
  }

  requestAnimationFrame(() => {
    fitActiveTerminal();
    term.focus();
  });
  return tab;
}

function fitActiveTerminal() {
  const tab = getActiveTermTab();
  if (!tab || $("term-drawer").hidden) return;
  try {
    tab.fitAddon.fit();
    if (tab.localPty) tab.localPty.resize(tab.xterm.cols, tab.xterm.rows);
    else if (tab.remotePtyPort) {
      tab.remotePtyPort.postMessage({ type: "resize", cols: tab.xterm.cols, rows: tab.xterm.rows });
    }
  } catch {}
}

// ---------- P2P WebRTC Live Collaboration (Host & Guest) ----------
function extractAppSlugFromRoute(route) {
  const m = /^\/apps\/([^/?#]+)/.exec(String(route || ""));
  return m ? decodeURIComponent(m[1]) : "";
}

async function discoverDeployedApps() {
  const slugs = new Set();
  const curSlug = extractAppSlugFromRoute(getCurrentLivebookRoute());
  if (curSlug) slugs.add(curSlug);

  if (tabRole === "host" && vm && vmReady && livebookReady) {
    try {
      const r = await vm.fetch("http://127.0.0.1:8080/apps");
      if (r.status === 200) {
        const html = await r.text();
        const re = /href="\/livebook\/apps\/([a-zA-Z0-9._-]+)(?:\/|")/g;
        let m;
        while ((m = re.exec(html)) !== null) {
          if (m[1] && m[1] !== "new" && m[1] !== "authenticate") {
            slugs.add(decodeURIComponent(m[1]));
          }
        }
      }
    } catch {}
  }
  return Array.from(slugs);
}

function setShareModeUi(mode) {
  selectedShareMode = mode === "app" ? "app" : "full";
  document.querySelectorAll("#seg-share-mode [data-mode]").forEach((b) => {
    b.classList.toggle("active", b.dataset.mode === selectedShareMode);
  });
  $("share-app-options").hidden = selectedShareMode !== "app";
  $("share-full-hint").hidden = selectedShareMode === "app";
  // App-Only public sharing defaults to auto-approve; Full notebook sharing defaults to manual approval
  $("chk-auto-approve").checked = selectedShareMode === "app";
}

async function populateShareAppsSelector(preferredSlug = "") {
  const sel = $("sel-share-app");
  const slugs = await discoverDeployedApps();
  sel.innerHTML = "";
  for (const s of slugs) {
    const opt = document.createElement("option");
    opt.value = `app:${s}`;
    opt.textContent = `App: ${s} (/apps/${s})`;
    sel.appendChild(opt);
  }
  const allOpt = document.createElement("option");
  allOpt.value = "apps:*";
  allOpt.textContent = "All deployed apps (/apps)";
  sel.appendChild(allOpt);

  $("share-app-empty-hint").hidden = slugs.length > 0;

  if (preferredSlug && slugs.includes(preferredSlug)) {
    sel.value = `app:${preferredSlug}`;
  } else if (slugs.length > 0) {
    sel.value = `app:${slugs[0]}`;
  } else {
    sel.value = "apps:*";
  }
  return slugs;
}

function renderShareModalState() {
  const active = Boolean(p2pHost && p2pHostState?.active);
  $("share-setup-view").hidden = active;
  $("share-live-view").hidden = !active;

  const btnShare = $("btn-share");
  const pill = $("share-pill-count");
  btnShare.classList.toggle("sharing-live", active);
  if (active) {
    const n = p2pHostState.connected.length;
    pill.hidden = false;
    pill.textContent = n > 0 ? `${n} live` : "Live";
  } else {
    pill.hidden = true;
  }

  if (!active) return;

  const banner = $("share-scope-banner");
  if (p2pHostState.shareMode === "app" && p2pHostState.appSlug) {
    banner.textContent = `App-Only Mode: sharing "${p2pHostState.appSlug}" (/apps/${p2pHostState.appSlug}). Notebooks and settings are blocked.`;
  } else if (p2pHostState.shareMode === "apps") {
    banner.textContent = "App-Only Mode: sharing all deployed apps (/apps). Notebooks and settings are blocked.";
  } else {
    banner.textContent = "Full Livebook Collaboration Mode: guests can edit and run notebooks with you.";
  }

  $("out-share-link").value = p2pHostState.inviteUrl;
  $("chk-auto-approve-live").checked = Boolean(p2pHostState.autoApprove);
  $("share-peer-total").textContent = String(p2pHostState.connected.length);

  const pendingWrap = $("share-pending-wrap");
  const pendingList = $("share-pending-list");
  pendingList.innerHTML = "";
  if (p2pHostState.pending.length > 0) {
    pendingWrap.hidden = false;
    for (const p of p2pHostState.pending) {
      const row = document.createElement("div");
      row.className = "collab-row";
      row.innerHTML = `<div><strong>${escapeHtml(p.name)}</strong><div class="collab-row-meta">Waiting for approval</div></div>`;
      const acts = document.createElement("div");
      acts.className = "inline-actions";
      const dec = document.createElement("button");
      dec.className = "btn subtle sm";
      dec.textContent = "Decline";
      dec.addEventListener("click", () => p2pHost?.declinePeer(p.peerId));
      const app = document.createElement("button");
      app.className = "btn primary sm";
      app.textContent = "Approve";
      app.addEventListener("click", () => p2pHost?.approvePeer(p.peerId));
      acts.appendChild(dec);
      acts.appendChild(app);
      row.appendChild(acts);
      pendingList.appendChild(row);
    }
  } else {
    pendingWrap.hidden = true;
  }

  const peersList = $("share-peers-list");
  peersList.innerHTML = "";
  if (p2pHostState.connected.length === 0) {
    peersList.innerHTML = `<div class="collab-empty">No guests connected yet. Share the invite link above to collaborate in real time.</div>`;
  } else {
    for (const p of p2pHostState.connected) {
      const row = document.createElement("div");
      row.className = "collab-row";
      row.innerHTML = `<div><strong>${escapeHtml(p.name)}</strong><div class="collab-row-meta">Connected ${escapeHtml(
        formatRelativeAge(p.joinedAt)
      )}</div></div>`;
      const kick = document.createElement("button");
      kick.className = "btn danger sm";
      kick.textContent = "Kick";
      kick.addEventListener("click", () => p2pHost?.kickPeer(p.peerId));
      row.appendChild(kick);
      peersList.appendChild(row);
    }
  }
}

async function startLiveSharing() {
  if (tabRole !== "host" || !vm || !vmReady || !livebookReady) {
    $("share-modal-msg").textContent =
      tabRole === "peer"
        ? "Switch to the Host tab to share this Livebook session."
        : "Wait until Livebook finishes starting before sharing.";
    return;
  }
  const btn = $("btn-share-start");
  btn.disabled = true;
  btn.textContent = "Creating room...";
  $("share-modal-msg").textContent = "";

  const hostName = $("inp-host-name").value.trim() || "Host";
  localStorage.setItem("livemd_display_name", hostName);
  const autoApprove = $("chk-auto-approve").checked;
  const allowSource = $("chk-allow-source").checked;

  let shareMode = "full";
  let appSlug = "";
  if (selectedShareMode === "app") {
    const val = $("sel-share-app").value || "apps:*";
    if (val.startsWith("app:")) {
      shareMode = "app";
      appSlug = val.slice(4);
    } else {
      shareMode = "apps";
    }
  }

  try {
    p2pHost = createP2pHost({
      vm,
      signalingBaseUrl: RUNTIME_CONFIG.collabSignalingUrl,
      hostName,
      port: 8080,
      iframePort: 8081,
      autoApprove,
      shareMode,
      appSlug,
      allowSource,
      getCurrentRoute: getCurrentLivebookRoute,
      onServerDown: ensureLivebookRunning,
      onStateChange: (st) => {
        p2pHostState = st;
        renderShareModalState();
      },
      onJoinRequest: ({ name, approve, decline }) => {
        showToast(
          "Collaboration request",
          `${name} wants to join your Livebook session over P2P WebRTC.`,
          {
            accent: true,
            durationMs: 0,
            actions: [
              {
                label: "Decline",
                onClick: (card) => {
                  decline();
                  card.remove();
                },
              },
              {
                label: "Approve",
                primary: true,
                onClick: (card) => {
                  approve();
                  card.remove();
                },
              },
            ],
          }
        );
      },
      onError: (err) => {
        showToast("Sharing notice", err?.message || String(err), { durationMs: 6000 });
      },
    });

    p2pHostState = await p2pHost.start();
    renderShareModalState();
    showToast("Live sharing active", "Copy and send the invite link to collaborate peer-to-peer.", {
      accent: true,
      durationMs: 4000,
    });
  } catch (err) {
    p2pHost?.stop();
    p2pHost = null;
    p2pHostState = null;
    $("share-modal-msg").textContent = err?.message || String(err);
  } finally {
    btn.disabled = false;
    btn.textContent = "Start Live Sharing";
  }
}

function stopLiveSharing(silent = false) {
  if (!p2pHost) return;
  p2pHost.stop();
  p2pHost = null;
  p2pHostState = null;
  renderShareModalState();
  if (!silent) {
    showToast("Sharing stopped", "All P2P guest connections were closed.");
  }
}

function startAsP2pGuest() {
  tabRole = "p2p-guest";
  $("btn-open-url").hidden = true;
  $("btn-badge").hidden = true;
  $("btn-share").hidden = true;
  $("btn-files").hidden = true;
  $("btn-terminal").hidden = true;
  $("btn-settings").hidden = true;
  $("btn-leave-p2p").hidden = false;

  setTopStatus("busy", "P2P Guest");
  $("boot-spinner").style.display = "none";
  setBootHeadline("Ready to join shared Livebook session (P2P WebRTC)");
  $("guest-join-panel").hidden = false;
  $("boot-log").textContent =
    "Room ID: " +
    RUNTIME_CONFIG.joinRoomId +
    "\nEnd-to-end encrypted DTLS WebRTC DataChannel. Zero local VM or disk space used.";

  const savedName = localStorage.getItem("livemd_display_name") || `Guest-${Math.random().toString(36).slice(2, 6)}`;
  $("inp-guest-name").value = savedName;
  $("inp-guest-name").focus();

  if (!RUNTIME_CONFIG.joinKeyB64) {
    $("guest-join-msg").textContent = "Invite link is missing the #key= secret fragment. Ask the host for the full link.";
    $("btn-guest-join").disabled = true;
  }

  const doJoin = async () => {
    const guestName = $("inp-guest-name").value.trim() || "Guest";
    localStorage.setItem("livemd_display_name", guestName);
    $("btn-guest-join").disabled = true;
    $("btn-guest-join").textContent = "Connecting...";
    $("guest-join-msg").textContent = "";
    $("boot-spinner").style.display = "inline-block";

    p2pGuest?.disconnect();
    p2pGuest = createP2pGuest({
      roomId: RUNTIME_CONFIG.joinRoomId,
      roomKeyB64: RUNTIME_CONFIG.joinKeyB64,
      signalingBaseUrl: RUNTIME_CONFIG.collabSignalingUrl,
      guestName,
      onStatus: (msg) => {
        setBootHeadline(msg);
        logBoot(msg);
      },
      onApproved: ({ hostName, route, p2pSid, shareMode, appSlug }) => {
        activeP2pSid = p2pSid || "";
        guestHomeRoute = route || "/";
        livebookReady = true;
        if (shareMode === "app" && appSlug) {
          setTopStatus("ready", `App: ${appSlug} (P2P)`);
          $("btn-lb-home").hidden = true;
          showToast("Connected to App (P2P)", `Using ${hostName}'s "${appSlug}" Livebook app.`, {
            accent: true,
            durationMs: 4000,
          });
        } else if (shareMode === "apps") {
          setTopStatus("ready", `Apps (P2P, ${hostName})`);
          showToast("Connected to Apps (P2P)", `Viewing ${hostName}'s deployed Livebook apps.`, {
            accent: true,
            durationMs: 4000,
          });
        } else {
          setTopStatus("ready", `P2P, ${hostName}`);
          showToast("Connected via P2P", `Collaborating inside ${hostName}'s Livebook.`, {
            accent: true,
            durationMs: 4000,
          });
        }
        mountLivebookRoute(guestHomeRoute);
      },
      onDisconnected: (reason) => {
        activeP2pSid = "";
        livebookReady = false;
        p2pGuest = null;
        setTopStatus("error", "Disconnected");
        $("boot-screen").style.display = "flex";
        $("iframe-host").style.display = "none";
        livebookIframe = null;
        $("boot-spinner").style.display = "none";
        setBootHeadline(reason || "Disconnected from host.");
        $("guest-join-msg").textContent = reason || "Disconnected from host.";
        $("btn-guest-join").disabled = false;
        $("btn-guest-join").textContent = "Reconnect";
      },
    });

    try {
      await p2pGuest.connect();
    } catch (err) {
      $("boot-spinner").style.display = "none";
      $("guest-join-msg").textContent = err?.message || String(err);
      $("btn-guest-join").disabled = false;
      $("btn-guest-join").textContent = "Join Livebook";
    }
  };

  $("btn-guest-join").addEventListener("click", doJoin);
  $("inp-guest-name").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !$("btn-guest-join").disabled) doJoin();
  });
  $("btn-leave-p2p").addEventListener("click", () => {
    p2pGuest?.disconnect("You left the live collaboration session.");
  });
}

// ---------- Badge Generator ----------
function updateBadgeGenerator() {
  const raw = $("inp-badge-url").value.trim() || "https://github.com/owner/repo/blob/main/tutorial.livemd";
  const direct = `https://livemd.page/?url=${encodeURIComponent(raw)}`;
  const badgeImg = "https://img.shields.io/badge/Run_.livemd-in_Browser-4f46e5?style=for-the-badge";
  $("out-badge-url").value = direct;
  $("out-badge-md").value = `[![Run .livemd in Browser](${badgeImg})](${direct})`;
  $("badge-preview-link").href = direct;
}

// ---------- Wire All UI Events ----------
function closeSideDrawers() {
  $("files-drawer").hidden = true;
  $("settings-drawer").hidden = true;
  $("btn-files").classList.remove("active");
  $("btn-settings").classList.remove("active");
}

function initUI() {
  $("ico-open-url").innerHTML = ICONS.open;
  $("ico-badge").innerHTML = ICONS.badge;
  $("ico-home").innerHTML = ICONS.home;
  $("ico-share").innerHTML = ICONS.share;
  $("ico-files").innerHTML = ICONS.folder;
  $("ico-files-head").innerHTML = ICONS.folder;
  $("ico-terminal").innerHTML = ICONS.terminal;
  $("ico-settings").innerHTML = ICONS.settings;
  $("ico-settings-head").innerHTML = ICONS.settings;

  applyTheme(currentTheme);
  $("inp-wisp").value = configuredWispUrl;
  $("sel-transport").value = livebookTransport;
  document.querySelectorAll("#seg-cpus [data-cpus]").forEach((b) => {
    b.classList.toggle("active", Number(b.dataset.cpus) === configuredCpus);
    b.addEventListener("click", () => {
      configuredCpus = Number(b.dataset.cpus);
      localStorage.setItem("livemd_cpus", String(configuredCpus));
      document.querySelectorAll("#seg-cpus [data-cpus]").forEach((x) => {
        x.classList.toggle("active", Number(x.dataset.cpus) === configuredCpus);
      });
      $("st-cpu-desc").textContent = `Configured ${configuredCpus} vCPUs. Click Reboot VM to apply.`;
    });
  });

  document.querySelectorAll("#seg-drive-gb [data-gb]").forEach((b) => {
    b.classList.toggle("active", Number(b.dataset.gb) === configuredDriveGiB);
    b.addEventListener("click", () => {
      const gb = Number(b.dataset.gb);
      configuredDriveGiB = gb;
      localStorage.setItem("livemd_drive_gib", String(gb));
      updateDriveIndicators();
      $("st-drive-size-desc").textContent = `Set to ${gb} GiB. Click Reboot VM to expand your drive without losing files.`;
    });
  });

  $("btn-drive-export").addEventListener("click", () => openBackupModal("export"));
  $("btn-drive-import").addEventListener("click", () => openBackupModal("import"));
  $("btn-drive-wipe").addEventListener("click", () => openBackupModal("wipe"));
  $("btn-modal-backup-close").addEventListener("click", () => ($("modal-backup").hidden = true));
  $("modal-backup").addEventListener("click", (e) => {
    if (e.target === $("modal-backup")) $("modal-backup").hidden = true;
  });

  $("btn-theme").addEventListener("click", () => applyTheme(currentTheme === "dark" ? "light" : "dark"));
  $("btn-lb-home").addEventListener("click", () => {
    if (livebookReady) mountLivebookRoute(tabRole === "p2p-guest" ? guestHomeRoute : "/");
  });

  // Files drawer
  const toggleFiles = () => {
    const opening = $("files-drawer").hidden;
    closeSideDrawers();
    if (opening) {
      $("files-drawer").hidden = false;
      $("btn-files").classList.add("active");
      refreshFilesDrawer();
    }
  };
  $("btn-files").addEventListener("click", toggleFiles);
  $("btn-files-close").addEventListener("click", closeSideDrawers);
  $("btn-root-drive").addEventListener("click", () => {
    filesCurrentDir = PERSONAL_DRIVE_ROOT;
    hideFilesInlineBar();
    refreshFilesDrawer();
  });
  $("btn-root-workspace").addEventListener("click", () => {
    filesCurrentDir = WORKSPACE_ROOT;
    hideFilesInlineBar();
    refreshFilesDrawer();
  });
  $("btn-files-up").addEventListener("click", () => {
    filesCurrentDir = parentGuestPath(filesCurrentDir);
    hideFilesInlineBar();
    refreshFilesDrawer();
  });
  $("btn-files-refresh").addEventListener("click", refreshFilesDrawer);
  $("btn-files-mkdir").addEventListener("click", showMkdirBar);
  $("btn-files-upload").addEventListener("click", () => $("files-upload-input").click());
  $("files-upload-input").addEventListener("change", () => {
    if ($("files-upload-input").files?.length) {
      uploadFilesIntoCurrentDir($("files-upload-input").files);
      $("files-upload-input").value = "";
    }
  });

  // Files drawer drag-and-drop
  const filesDrawer = $("files-drawer");
  let fDrag = 0;
  filesDrawer.addEventListener("dragenter", (e) => {
    if (!e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
    fDrag++;
    filesDrawer.classList.add("drag-over");
  });
  filesDrawer.addEventListener("dragover", (e) => {
    if (!e.dataTransfer?.types?.includes("Files")) return;
    e.preventDefault();
  });
  filesDrawer.addEventListener("dragleave", () => {
    fDrag = Math.max(0, fDrag - 1);
    if (fDrag === 0) filesDrawer.classList.remove("drag-over");
  });
  filesDrawer.addEventListener("drop", (e) => {
    e.preventDefault();
    fDrag = 0;
    filesDrawer.classList.remove("drag-over");
    if (e.dataTransfer?.files?.length) uploadFilesIntoCurrentDir(e.dataTransfer.files);
  });

  // Settings drawer
  const toggleSettings = async () => {
    if (tabRole === "p2p-guest") return;
    const opening = $("settings-drawer").hidden;
    closeSideDrawers();
    if (opening) {
      $("settings-drawer").hidden = false;
      $("btn-settings").classList.add("active");
      try {
        const st = await callHostRpc("getStats");
        Object.assign(metrics, st);
      } catch {}
      updateDriveIndicators();
    }
  };
  $("btn-settings").addEventListener("click", toggleSettings);
  $("btn-status").addEventListener("click", toggleSettings);
  $("btn-settings-close").addEventListener("click", closeSideDrawers);
  $("btn-takeover")?.addEventListener("click", requestTakeOverFromPeer);

  window.addEventListener("message", (ev) => {
    if (ev.origin !== location.origin) return;
    if (ev.data?.type === "livemd-takeover-request") {
      requestTakeOverFromPeer();
    }
  });

  $("sel-transport").addEventListener("change", async () => {
    livebookTransport = $("sel-transport").value;
    localStorage.setItem("livemd_transport", livebookTransport);
    if (hostBridge) {
      await hostBridge.setTransport(livebookTransport);
      if (livebookReady) mountLivebookRoute(getCurrentLivebookRoute());
    }
  });

  $("btn-wisp-save").addEventListener("click", () => {
    configuredWispUrl = $("inp-wisp").value.trim();
    localStorage.setItem("livemd_wisp_url", configuredWispUrl);
    rebootVm();
  });

  $("btn-mac-rand").addEventListener("click", async () => {
    configuredMac = randomizeNetMac();
    await clearVmSession();
    $("st-mac-val").textContent = configuredMac;
    $("st-mac-desc").textContent = "MAC randomized. Click Reboot VM to apply.";
  });

  $("btn-clear-cache").addEventListener("click", async () => {
    try {
      await callHostRpc("clearCache");
      showToast("Caches cleared", "Mix, Hex, and Pythonx caches in /data were cleared. /home/user is untouched.");
      const st = await callHostRpc("getStats");
      Object.assign(metrics, st);
      updateDriveIndicators();
    } catch (err) {
      showToast("Could not clear caches", err?.message || String(err));
    }
  });

  $("btn-suspend").addEventListener("click", suspendSession);
  $("btn-check-upd").addEventListener("click", () => checkForUpdatesNow(true));
  $("btn-reboot").addEventListener("click", rebootVm);

  // Multi-Tab Terminal drawer + drag-to-resize handle
  window.addEventListener("resize", () => fitActiveTerminal());
  const toggleTerminal = async () => {
    if (tabRole === "p2p-guest") return;
    const opening = $("term-drawer").hidden;
    $("term-drawer").hidden = !opening;
    $("btn-terminal").classList.toggle("active", opening);
    if (opening) {
      if (termTabs.length === 0) {
        await createTerminalTab("bash");
      } else {
        requestAnimationFrame(() => {
          fitActiveTerminal();
          getActiveTermTab()?.xterm?.focus();
        });
      }
    }
  };
  $("btn-terminal").addEventListener("click", toggleTerminal);
  $("btn-term-new").addEventListener("click", () => createTerminalTab("bash"));
  $("btn-term-iex").addEventListener("click", () => createTerminalTab("iex"));
  $("btn-term-close").addEventListener("click", () => {
    $("term-drawer").hidden = true;
    $("btn-terminal").classList.remove("active");
  });

  const resizeHandle = $("term-resize-handle");
  resizeHandle.addEventListener("pointerdown", (e) => {
    e.preventDefault();
    const drawer = $("term-drawer");
    const startY = e.clientY;
    const startH = drawer.getBoundingClientRect().height;
    resizeHandle.classList.add("dragging");
    $("iframe-host").style.pointerEvents = "none";
    const onMove = (mv) => {
      const maxH = Math.floor(window.innerHeight * 0.75);
      const nextH = Math.max(150, Math.min(maxH, Math.round(startH + (startY - mv.clientY))));
      drawer.style.height = `${nextH}px`;
      fitActiveTerminal();
    };
    const onUp = () => {
      resizeHandle.classList.remove("dragging");
      $("iframe-host").style.pointerEvents = "";
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      fitActiveTerminal();
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  });

  // Open .livemd Modal
  const openUrlModal = () => {
    $("modal-open").hidden = false;
    $("modal-open-msg").textContent = "";
    $("inp-open-url").focus();
  };
  const closeUrlModal = () => {
    $("modal-open").hidden = true;
  };
  $("btn-open-url").addEventListener("click", openUrlModal);
  $("btn-modal-open-close").addEventListener("click", closeUrlModal);
  $("modal-open").addEventListener("click", (e) => {
    if (e.target === $("modal-open")) closeUrlModal();
  });

  const handleOpenUrlSubmit = async () => {
    const url = $("inp-open-url").value.trim();
    if (!url) return;
    const btn = $("btn-open-url-go");
    btn.disabled = true;
    btn.textContent = "Loading...";
    $("modal-open-msg").textContent = "";
    try {
      const res = await callHostRpc("importUrl", { url });
      closeUrlModal();
      mountLivebookRoute(`/open?path=${encodeURIComponent(res.path)}`);
      const next = new URL(location.href);
      next.searchParams.set("url", url);
      history.replaceState(null, "", next.toString());
      showToast("Notebook opened", `Saved to ${res.path}`, { durationMs: 3200 });
    } catch (err) {
      $("modal-open-msg").textContent = err?.message || String(err);
    } finally {
      btn.disabled = false;
      btn.textContent = "Open";
    }
  };
  $("btn-open-url-go").addEventListener("click", handleOpenUrlSubmit);
  $("inp-open-url").addEventListener("keydown", (e) => {
    if (e.key === "Enter") handleOpenUrlSubmit();
  });

  const handleLocalLivemdFile = async (file) => {
    if (!file) return;
    $("modal-open-msg").textContent = "";
    try {
      const safeName = (file.name || "local.livemd").replace(/[\/\0]/g, "_").trim() || "local.livemd";
      const dest = `/home/user/imported/${safeName}`;
      const buf = await file.arrayBuffer();
      await callHostRpc("writeFile", { path: dest, bytes: buf }, tabRole === "peer" ? [buf] : []);
      closeUrlModal();
      mountLivebookRoute(`/open?path=${encodeURIComponent(dest)}`);
      showToast("Local notebook opened", `Saved to ${dest}`, { durationMs: 3200 });
    } catch (err) {
      $("modal-open-msg").textContent = err?.message || String(err);
    }
  };
  $("btn-pick-local-livemd").addEventListener("click", () => $("inp-local-livemd").click());
  $("inp-local-livemd").addEventListener("change", () => {
    const f = $("inp-local-livemd").files?.[0];
    $("inp-local-livemd").value = "";
    if (f) handleLocalLivemdFile(f);
  });

  const dropZone = $("local-drop-zone");
  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("drag-over");
  });
  dropZone.addEventListener("dragleave", () => dropZone.classList.remove("drag-over"));
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("drag-over");
    const f = e.dataTransfer?.files?.[0];
    if (f) handleLocalLivemdFile(f);
  });

  // Badge Modal
  $("btn-badge").addEventListener("click", () => {
    $("modal-badge").hidden = false;
    if (RUNTIME_CONFIG.initialNotebookUrl && !$("inp-badge-url").value) {
      $("inp-badge-url").value = RUNTIME_CONFIG.initialNotebookUrl;
    }
    updateBadgeGenerator();
    $("inp-badge-url").focus();
  });
  $("btn-modal-badge-close").addEventListener("click", () => {
    $("modal-badge").hidden = true;
  });
  $("modal-badge").addEventListener("click", (e) => {
    if (e.target === $("modal-badge")) $("modal-badge").hidden = true;
  });
  $("inp-badge-url").addEventListener("input", updateBadgeGenerator);
  $("btn-copy-badge-url").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("out-badge-url").value).catch(() => {});
    $("btn-copy-badge-url").textContent = "Copied!";
    setTimeout(() => ($("btn-copy-badge-url").textContent = "Copy"), 1100);
  });
  $("btn-copy-badge-md").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("out-badge-md").value).catch(() => {});
    $("btn-copy-badge-md").textContent = "Copied!";
    setTimeout(() => ($("btn-copy-badge-md").textContent = "Copy Markdown"), 1100);
  });

  // Share Modal (P2P WebRTC)
  $("inp-host-name").value = localStorage.getItem("livemd_display_name") || "Host";
  document.querySelectorAll("#seg-share-mode [data-mode]").forEach((b) => {
    b.addEventListener("click", () => setShareModeUi(b.dataset.mode));
  });
  $("btn-refresh-apps").addEventListener("click", () => populateShareAppsSelector());
  $("btn-share").addEventListener("click", async () => {
    $("share-modal-msg").textContent = "";
    renderShareModalState();
    $("modal-share").hidden = false;
    if (!p2pHost || !p2pHostState?.active) {
      const curSlug = extractAppSlugFromRoute(getCurrentLivebookRoute());
      await populateShareAppsSelector(curSlug);
      setShareModeUi(curSlug ? "app" : selectedShareMode);
    }
  });
  $("btn-modal-share-close").addEventListener("click", () => ($("modal-share").hidden = true));
  $("modal-share").addEventListener("click", (e) => {
    if (e.target === $("modal-share")) $("modal-share").hidden = true;
  });
  $("btn-share-start").addEventListener("click", startLiveSharing);
  $("btn-share-stop").addEventListener("click", () => stopLiveSharing(false));
  $("chk-auto-approve-live").addEventListener("change", () => {
    p2pHost?.setAutoApprove($("chk-auto-approve-live").checked);
  });
  $("btn-copy-share-link").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("out-share-link").value).catch(() => {});
    $("btn-copy-share-link").textContent = "Copied!";
    setTimeout(() => ($("btn-copy-share-link").textContent = "Copy Link"), 1100);
  });

  window.addEventListener("beforeunload", () => {
    p2pHost?.stop();
    p2pGuest?.disconnect();
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      $("modal-open").hidden = true;
      $("modal-badge").hidden = true;
      $("modal-backup").hidden = true;
      $("modal-share").hidden = true;
      closeSideDrawers();
    }
  });
}

// ---------- Bootstrap ----------
initUI();
if (RUNTIME_CONFIG.joinRoomId) {
  startAsP2pGuest();
} else {
  requestBrowserPersistence();
  electTabRoleAndBoot();
}
