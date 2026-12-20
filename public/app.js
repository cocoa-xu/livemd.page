// ============================================================================
// livemd.page, Full-Screen Browser Livebook with Single-VM Multi-Tab Sharing
// Architecture
//   - Web Locks API elects ONE Host Tab to own the Linux VM and OPFS disks
//   - Peer Tabs share the same Livebook server, /home/user drive, and terminal
//     zero-hop through sw.js (HTTP + WebSocket + RPC MessagePorts)
//   - Automatic failover when the Host Tab closes or hands off OPFS cleanly
//   - 3-tier preboot snapshot pipeline (Warm OPFS -> Native Stream -> zstd Worker)
//   - Preboot entropy and Livebook secret_key_base rotation before mount
//   - Symlink-contained atomic POSIX sh file ops and external import gate
//   - Hardened P2P WebRTC sharing, BYOK AI Assistant, PG 17, and local mounts
// ============================================================================
import { checkSupport, createKernel, decodeSnapshot, encodeSnapshot, resetDataDisk } from "/unkernel/dist/web.mjs";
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
  decompressZstdOffMainThread,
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
  resolveNativePrebootUrl,
  saveUiState,
  saveVmSession,
  setFreshBootOnce,
  setPinnedManifest,
  sha256Hex,
  validateManifestOrigins,
} from "/session.js";
import {
  OPFS_SNAP_CACHE_DIR,
  getCachedSnapPath,
  hasKwsnMagic,
  isCorruptSnapshotRestoreError,
  isOpfsSnapCacheSupported,
  removeCachedSnap,
  writeCachedSnap,
  writeCachedSnapStream,
} from "/opfs_snap_cache.js";
import {
  buildGitArchiveProxyUrl,
  buildStoredZip,
  decodeNotebookFragment,
  encodeNotebookFragment,
  extractTarGzArchive,
  fetchGitArchive,
  hasNotebookFragment,
  isLikelyRepoImportInput,
  parseRepoSpec,
  triggerDownload,
  validateExternalNotebookUrl,
} from "/export_import.js";
import { createAiAssistant } from "/ai_assistant.js";
import { renderQrSvg } from "/qr_svg.js";
import { closeAllDropdowns, createDropdown } from "/ui_dropdown.js";
import { browserFs } from "/browser_fs.js";
import { attachPkgProxy } from "/pkg_proxy.js";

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
  link: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>`,
  download: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>`,
  trash: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>`,
  play: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="5 3 19 12 5 21 5 3"/></svg>`,
  ai: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z"/><path d="M19 3v4"/><path d="M17 5h4"/></svg>`,
  shareLock: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>`,
  shareBroadcast: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="2"/><path d="M16.24 7.76a6 6 0 0 1 0 8.49"/><path d="M7.76 16.24a6 6 0 0 1 0-8.49"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/><path d="M4.93 19.07a10 10 0 0 1 0-14.14"/></svg>`,
};

const LOCK_NAME = "livemd_page_vm_host";
const CLUSTER_CHANNEL = "livemd_page_cluster_v1";
const PERSONAL_DRIVE_ROOT = "/home/user";
const WORKSPACE_ROOT = "/workspace";
const LOCAL_MOUNT_ROOT = "/mnt/local";
const WELCOME_PATH = "/home/user/welcome.livemd";

const MAX_EXTERNAL_NOTEBOOK_BYTES = 16 * 1024 * 1024; // 16 MiB
const MAX_HOST_READ_BYTES = 64 * 1024 * 1024; // 64 MiB
const MAX_READ_TREE_BYTES = 64 * 1024 * 1024; // 64 MiB
const MAX_READ_TREE_FILES = 1000;
const MAX_EXPORT_TAR_BYTES = 256 * 1024 * 1024; // 256 MiB
const MAX_IMPORT_TAR_COMPRESSED_BYTES = 256 * 1024 * 1024; // 256 MiB
const MAX_IMPORT_TAR_DECOMPRESSED_BYTES = 512 * 1024 * 1024; // 512 MiB
const MAX_FRAGMENT_SHARE_BYTES = Math.floor(1.5 * 1024 * 1024); // 1.5 MiB
const MAX_EXEC_OUTPUT_CHARS = 64 * 1024; // 64 KiB
const EXEC_TIMEOUT_MS = 60_000;

const WELCOME_LIVEMD = `# Welcome to livemd.page

Everything here runs **100% locally in your browser** on WebAssembly aarch64 Linux (OTP 29, Elixir 1.20, Livebook 0.19, Kino, Pythonx 3.13, and opt-in PostgreSQL 17).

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

\`Pythonx\` and Python 3.13 are preloaded offline. You can mix Elixir and Python directly in the same notebook.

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
Kino.DataTable.new(data["rows"], name: "Computed in Python #{data["python"]}")
\`\`\`

## 3. Install Extra Hex Packages or Enable PostgreSQL 17

\`Mix.install\` works over the Wisp network proxy and Hex edge mirror, and downloaded packages stay cached in your persistent 4 GiB \`/data\` OPFS partition across reloads. Click **Open** in the top bar to load a GitHub/GitLab repository or raw \`.livemd\` link.
`;

const POSTGRES_KINODB_SNIPPET = `Mix.install([
  {:kino_db, "~> 0.3"},
  {:postgrex, "~> 0.19"}
])

{:ok, conn} =
  Postgrex.start_link(
    hostname: "127.0.0.1",
    port: 5432,
    username: "postgres",
    database: "livemd"
  )

Postgrex.query!(conn, "SELECT version()", []).rows`;

const PERL_LIST_DIR_SCRIPT =
  'my $d = $ARGV[0]; opendir(my $dh, $d) or exit 2; ' +
  'while (defined(my $n = readdir($dh))) { ' +
  'next if $n eq "." || $n eq ".."; ' +
  'next if $d eq "/home/user" && $n eq "lost+found"; ' +
  'my $p = $d eq "/" ? "/$n" : "$d/$n"; ' +
  'my @ls = lstat($p); next unless @ls; ' +
  'my $is_link = (-l $p) ? 1 : 0; ' +
  'my @st = $is_link ? stat($p) : @ls; @st = @ls unless @st; ' +
  'my $t = (-d $p) ? "d" : "f"; ' +
  'my $sz = $st[7] || 0; my $mt = $st[9] || 0; ' +
  '(my $s = $n) =~ s/[\\t\\r\\n]/ /g; ' +
  'print "$t\\t$sz\\t$mt\\t$s\\n"; } closedir($dh);';

// ---------- Global State ----------
const initialFullPageUrl = location.href;
const tabId = `tab_${Math.random().toString(36).slice(2, 10)}`;
const cluster = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel(CLUSTER_CHANNEL) : null;

let tabRole = "electing"; // "electing" | "host" | "peer" | "p2p-guest"
let releaseHostLock = null;
let failoverQueued = false;
let bootGen = 0;

let vm = null;
let vmReady = false;
let livebookReady = false;
let hostBridge = null;
let hostBridgeSeq = 0;
let hostBridgeId = "";
let lastSeenHostBridgeId = "";
let activeVmHasPostgresSlot = false;
let pkgProxyHandle = null;
let aiAssistant = null;
let guestPkgRelayReady = false;

let p2pHost = null;
let p2pGuest = null;
let p2pHostState = null;
let p2pStatsTimer = null;
const p2pPeerStats = new Map(); // peerId -> { mode, rttMs }
let lastRenderedQrUrl = "";
let activeP2pSid = "";
let guestHomeRoute = "/";
let selectedShareMode = "full"; // "app" | "full"

let vmSuspended = false;
let suspendInProgress = false;
let backupInProgress = false;
let uploadInProgress = false;
let handoffInProgress = false;
let tempBannerDismissed = false;

let activeLocalMount = null; // { mountHandle, dirHandle, name, readOnly }
let selectedMountMode = "ro"; // "ro" | "rw"

let pgRunning = false;
let pgAvailable = false;
let pgBusy = false;

let transportDropdown = null;
let shareAppDropdown = null;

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
let swOpfsListenerAttached = false;

let filesCurrentDir = PERSONAL_DRIVE_ROOT;
let livebookIframe = null;
let bootLogs = [];
let confirmImportResolver = null;
let xtermLoadPromise = null;
let termResizeObserver = null;
let termCtxTargetId = null;

const compiledKernelCache = new Map();
const pendingFileWrites = new Map();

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
const termTabs = []; // [{ id, title, kind, xterm, fitAddon, paneEl, localPty, remotePtyPort, exited, spawning }]
let activeTermTabId = null;
let termTabSeq = 0;
const peerPtyProcs = new Set();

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
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

async function copyTextToClipboard(text) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {}
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return Boolean(ok);
  } catch {
    return false;
  }
}

// ---------- Path Containment & Symlink Guard (P0-4) ----------
function normalizeGuestPath(p, { localMountActive = Boolean(activeLocalMount) } = {}) {
  if (p === undefined || p === null || p === "") return PERSONAL_DRIVE_ROOT;
  const raw = String(p);
  if (raw.includes("\0") || raw.includes("\r") || raw.includes("\n") || raw.includes("\\")) {
    throw new Error("Invalid guest path");
  }
  const rawSegs = raw.split("/");
  const cleanSegs = [];
  for (const seg of rawSegs) {
    if (seg === "..") {
      throw new Error("Path traversal is not allowed");
    }
    if (!seg || seg === ".") continue;
    cleanSegs.push(seg);
  }

  let clean = raw.startsWith("/")
    ? cleanSegs.length > 0
      ? `/${cleanSegs.join("/")}`
      : "/"
    : cleanSegs.length > 0
      ? `${PERSONAL_DRIVE_ROOT}/${cleanSegs.join("/")}`
      : PERSONAL_DRIVE_ROOT;

  if (clean === "/workspace/my-files" || clean === "/my-files") {
    clean = PERSONAL_DRIVE_ROOT;
  } else if (clean.startsWith("/workspace/my-files/")) {
    clean = PERSONAL_DRIVE_ROOT + clean.slice("/workspace/my-files".length);
  } else if (clean.startsWith("/my-files/")) {
    clean = PERSONAL_DRIVE_ROOT + clean.slice("/my-files".length);
  }

  if (localMountActive) {
    if (clean === "/home/user/local") {
      clean = LOCAL_MOUNT_ROOT;
    } else if (clean.startsWith("/home/user/local/")) {
      clean = LOCAL_MOUNT_ROOT + clean.slice("/home/user/local".length);
    }
  }

  const allowed =
    clean === PERSONAL_DRIVE_ROOT ||
    clean.startsWith(`${PERSONAL_DRIVE_ROOT}/`) ||
    clean === WORKSPACE_ROOT ||
    clean.startsWith(`${WORKSPACE_ROOT}/`) ||
    clean === LOCAL_MOUNT_ROOT ||
    clean.startsWith(`${LOCAL_MOUNT_ROOT}/`);

  if (!allowed) {
    throw new Error("Path escapes allowed workspace roots");
  }
  return clean;
}

function parentGuestPath(p) {
  const norm = normalizeGuestPath(p);
  if (norm === PERSONAL_DRIVE_ROOT || norm === WORKSPACE_ROOT || norm === LOCAL_MOUNT_ROOT) {
    return norm;
  }
  const idx = norm.lastIndexOf("/");
  if (idx <= 0) return PERSONAL_DRIVE_ROOT;
  const parent = norm.slice(0, idx);
  return normalizeGuestPath(parent);
}

function joinGuestPath(dir, name) {
  const cleanName = String(name ?? "");
  if (
    !cleanName ||
    cleanName === "." ||
    cleanName === ".." ||
    cleanName.includes("/") ||
    cleanName.includes("\\") ||
    cleanName.includes("\0") ||
    cleanName.includes("\r") ||
    cleanName.includes("\n")
  ) {
    throw new Error("Invalid file name");
  }
  const base = normalizeGuestPath(dir);
  return normalizeGuestPath(`${base}/${cleanName}`);
}

const UNSAFE_SHELL_CWD_RE = /[`$;|&<>\n\r\0]/;
const LIVEBOOK_DATA_SEGMENT_RE = /(?:^|\/)\.livebook(?:\/|$)/;

function isSensitiveLivebookGuestPath(p) {
  const raw = String(p || "").trim();
  if (!raw) return false;
  if (LIVEBOOK_DATA_SEGMENT_RE.test(raw)) return true;
  return raw === "/home/user/.livebook" || raw.startsWith("/home/user/.livebook/");
}

function buildGuestPathGuardSh(
  targetExpr = "$1",
  absPath = "",
  { allowRootItself = false, denyLivebookData = false } = {}
) {
  const pathStr = String(absPath || "");
  let rootCase = "";
  let targetCase = "";
  let skipTopSymlinkCheck = false;

  if (pathStr === LOCAL_MOUNT_ROOT || pathStr.startsWith(`${LOCAL_MOUNT_ROOT}/`)) {
    rootCase = `${LOCAL_MOUNT_ROOT}|${LOCAL_MOUNT_ROOT}/*`;
    targetCase = allowRootItself ? `${LOCAL_MOUNT_ROOT}|${LOCAL_MOUNT_ROOT}/*` : `${LOCAL_MOUNT_ROOT}/*`;
  } else if (pathStr === WORKSPACE_ROOT || pathStr.startsWith(`${WORKSPACE_ROOT}/`)) {
    // /workspace may be a symlink to /data/workspace when OPFS /data is mounted
    rootCase = `${WORKSPACE_ROOT}|${WORKSPACE_ROOT}/*|/data/workspace|/data/workspace/*`;
    targetCase = allowRootItself
      ? `${WORKSPACE_ROOT}|${WORKSPACE_ROOT}/*|/data/workspace|/data/workspace/*`
      : `${WORKSPACE_ROOT}/*|/data/workspace/*`;
    if (allowRootItself && pathStr === WORKSPACE_ROOT) {
      skipTopSymlinkCheck = true;
    }
  } else if (pathStr === PERSONAL_DRIVE_ROOT || pathStr.startsWith(`${PERSONAL_DRIVE_ROOT}/`)) {
    rootCase = `${PERSONAL_DRIVE_ROOT}|${PERSONAL_DRIVE_ROOT}/*`;
    targetCase = allowRootItself
      ? `${PERSONAL_DRIVE_ROOT}|${PERSONAL_DRIVE_ROOT}/*`
      : `${PERSONAL_DRIVE_ROOT}/*`;
  } else {
    rootCase = `${PERSONAL_DRIVE_ROOT}|${PERSONAL_DRIVE_ROOT}/*|${WORKSPACE_ROOT}|${WORKSPACE_ROOT}/*|/data/workspace|/data/workspace/*|${LOCAL_MOUNT_ROOT}|${LOCAL_MOUNT_ROOT}/*`;
    targetCase = allowRootItself
      ? rootCase
      : `${PERSONAL_DRIVE_ROOT}/*|${WORKSPACE_ROOT}/*|/data/workspace/*|${LOCAL_MOUNT_ROOT}/*`;
  }

  const isExactRoot =
    allowRootItself &&
    (pathStr === PERSONAL_DRIVE_ROOT || pathStr === WORKSPACE_ROOT || pathStr === LOCAL_MOUNT_ROOT);

  const parts = [];
  if (denyLivebookData) {
    parts.push(
      `case "${targetExpr}" in .livebook|.livebook/*|*/.livebook|*/.livebook/*) echo "Access to .livebook is restricted" >&2; exit 1 ;; esac`
    );
  }
  if (!skipTopSymlinkCheck) {
    parts.push(`if [ -L "${targetExpr}" ]; then echo "Symlink path blocked" >&2; exit 1; fi`);
  }
  if (!isExactRoot) {
    parts.push(
      `_gp_parent="$(realpath -m -- "$(dirname -- "${targetExpr}")")" || exit 1`,
      `case "$_gp_parent" in ${rootCase}) ;; *) echo "Parent path escapes allowed root" >&2; exit 1 ;; esac`
    );
  }
  parts.push(
    `_gp_target="$(realpath -m -- "${targetExpr}")" || exit 1`,
    `case "$_gp_target" in ${targetCase}) ;; *) echo "Path escapes allowed root" >&2; exit 1 ;; esac`
  );
  if (denyLivebookData) {
    if (!isExactRoot) {
      parts.push(
        `case "$_gp_parent" in /home/user/.livebook|/home/user/.livebook/*|*/.livebook|*/.livebook/*) echo "Access to .livebook is restricted" >&2; exit 1 ;; esac`
      );
    }
    parts.push(
      `case "$_gp_target" in /home/user/.livebook|/home/user/.livebook/*|*/.livebook|*/.livebook/*) echo "Access to .livebook is restricted" >&2; exit 1 ;; esac`
    );
  }
  return parts.join("; ") + "; ";
}

// ---------- Preboot Entropy & Livebook Secret Rotation (P0-3) ----------
function generateBrowserEntropyPayload() {
  if (typeof crypto === "undefined" || typeof crypto.getRandomValues !== "function") {
    return { entropyB64: "", secretKeyBase: "", freshCookie: "", seedWords: [1, 2, 3] };
  }
  const entropy = new Uint8Array(64);
  const secretBytes = new Uint8Array(64);
  const cookieBytes = new Uint8Array(32);
  const seedU32 = new Uint32Array(3);
  crypto.getRandomValues(entropy);
  crypto.getRandomValues(secretBytes);
  crypto.getRandomValues(cookieBytes);
  crypto.getRandomValues(seedU32);
  let bin = "";
  for (let i = 0; i < entropy.length; i++) bin += String.fromCharCode(entropy[i]);
  let secretHex = "";
  for (let i = 0; i < secretBytes.length; i++) {
    secretHex += secretBytes[i].toString(16).padStart(2, "0");
  }
  let cookieHex = "";
  for (let i = 0; i < cookieBytes.length; i++) {
    cookieHex += cookieBytes[i].toString(16).padStart(2, "0");
  }
  return {
    entropyB64: btoa(bin),
    secretKeyBase: secretHex,
    freshCookie: cookieHex,
    seedWords: [
      Math.max(1, seedU32[0] & 0x7fffffff),
      Math.max(1, seedU32[1] & 0x7fffffff),
      Math.max(1, seedU32[2] & 0x7fffffff),
    ],
  };
}

async function reseedSessionEntropy(targetVm, payload = null, { timeoutMs = 15000 } = {}) {
  if (!targetVm || typeof targetVm.exec !== "function") {
    return {
      ok: false,
      kernelMixed: false,
      beamReseeded: false,
      secretRotated: false,
      cookieRotated: false,
    };
  }
  const basePayload = payload || generateBrowserEntropyPayload();
  const { entropyB64, secretKeyBase, seedWords } = basePayload;
  const freshCookie =
    typeof basePayload.freshCookie === "string" && basePayload.freshCookie
      ? basePayload.freshCookie
      : generateBrowserEntropyPayload().freshCookie;

  let kernelMixed = false;
  let beamReseeded = false;
  let secretRotated = false;
  let cookieRotated = false;

  if (typeof entropyB64 === "string" && /^[A-Za-z0-9+/=]{16,256}$/.test(entropyB64)) {
    try {
      const mixRes = await targetVm.exec(
        "sh",
        [
          "-c",
          'if [ -w /dev/urandom ] && printf \'%s\' "$1" | base64 -d > /dev/urandom 2>/dev/null; then echo KERNEL_MIXED=1; fi',
          "--",
          entropyB64,
        ],
        { user: "root", timeout: 5000 }
      );
      kernelMixed =
        (mixRes?.exitCode ?? mixRes?.code) === 0 && String(mixRes?.stdout || "").includes("KERNEL_MIXED=1");
    } catch {}
  }

  const w =
    Array.isArray(seedWords) &&
    seedWords.length === 3 &&
    seedWords.every((n) => Number.isInteger(n) && n >= 1 && n <= 0x7fffffff)
      ? seedWords
      : [1, 2, 3];
  const validSecret =
    typeof secretKeyBase === "string" && /^[a-f0-9]{64,256}$/i.test(secretKeyBase) ? secretKeyBase : "";
  const validCookie =
    typeof freshCookie === "string" && /^[a-f0-9]{32,128}$/i.test(freshCookie) ? freshCookie : "";
  const secretExpr = validSecret ? `"${validSecret}"` : "nil";
  const cookieExpr = validCookie ? `"${validCookie}"` : "nil";

  const rawOrigin =
    typeof location !== "undefined" && typeof location.origin === "string"
      ? location.origin.trim()
      : "";
  const safeIframeOrigin =
    /^https:\/\/(?:[a-z0-9-]+(?:\.[a-z0-9-]+)*|\[[0-9a-f:]+\])(?::\d{1,5})?$/i.test(rawOrigin) ||
    /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?$/i.test(rawOrigin)
      ? rawOrigin
      : "";
  const iframeUrlExpr = safeIframeOrigin ? `"${safeIframeOrigin}/livebook/iframe/v6.html"` : "nil";

  const elixirSnippet =
    `<<k1::unsigned-32, k2::unsigned-32, k3::unsigned-32, _::binary>> = :crypto.strong_rand_bytes(64); ` +
    `:rand.seed(:exsss, {Bitwise.bxor(k1, ${w[0]}) + 1, Bitwise.bxor(k2, ${w[1]}) + 1, Bitwise.bxor(k3, ${w[2]}) + 1}); ` +
    `secret = ${secretExpr}; ` +
    `fresh_cookie = ${cookieExpr}; ` +
    `iframe_url = ${iframeUrlExpr}; ` +
    `if is_binary(iframe_url), do: Application.put_env(:livebook, :iframe_url, iframe_url); ` +
    `rotated = if is_binary(secret) and byte_size(secret) >= 64 do ` +
    `cfg = Application.get_env(:livebook, LivebookWeb.Endpoint, []); ` +
    `if is_list(cfg) do ` +
    `new_cfg = Keyword.put(cfg, :secret_key_base, secret); ` +
    `Application.put_env(:livebook, LivebookWeb.Endpoint, new_cfg); ` +
    `if Code.ensure_loaded?(LivebookWeb.Endpoint) and function_exported?(LivebookWeb.Endpoint, :config_change, 2) do ` +
    `:ok = LivebookWeb.Endpoint.config_change([{LivebookWeb.Endpoint, new_cfg}], []); ` +
    `LivebookWeb.Endpoint.config(:secret_key_base) == secret ` +
    `else false end else false end else false end; ` +
    `cookie_rotated = if is_binary(fresh_cookie) and byte_size(fresh_cookie) >= 32 do ` +
    `cookie_atom = String.to_atom(fresh_cookie); ` +
    `true = :erlang.set_cookie(node(), cookie_atom); ` +
    `:erlang.get_cookie() == cookie_atom ` +
    `else false end; ` +
    `if rotated and cookie_rotated, do: File.write("/tmp/.livemd_entropy_rotated", "1"); ` +
    `IO.puts("BEAM_RESEEDED=1 SECRET_ROTATED=" <> (if rotated, do: "1", else: "0") <> " COOKIE_ROTATED=" <> (if cookie_rotated, do: "1", else: "0"))`;

  const rpcCmd =
    '. /opt/livemd/bin/livemd-env.sh; ' +
    'export HOME="/data/livebook_home"; ' +
    'export RELEASE_TMP="/tmp/livebook_rel"; ' +
    'if [ -f /tmp/livebook-rpc.env ]; then . /tmp/livebook-rpc.env; fi; ' +
    'export LIVEBOOK_NODE="${LIVEBOOK_NODE:-livebook@127.0.0.1}"; ' +
    'export LIVEBOOK_COOKIE="${LIVEBOOK_COOKIE:-livemd_preboot_rpc}"; ' +
    'export RELEASE_NODE="$LIVEBOOK_NODE"; ' +
    'export RELEASE_COOKIE="$LIVEBOOK_COOKIE"; ' +
    '/opt/livemd/rel/bin/livebook rpc "$1"';

  const effectiveTimeout =
    Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) > 0 ? Number(timeoutMs) : 15000;

  try {
    const rpcRes = await targetVm.exec("sh", ["-c", rpcCmd, "--", elixirSnippet], {
      user: "root",
      timeout: effectiveTimeout,
    });
    const exitOk = (rpcRes?.exitCode ?? rpcRes?.code) === 0;
    const out = String(rpcRes?.stdout || "");
    beamReseeded = exitOk && out.includes("BEAM_RESEEDED=1");
    secretRotated = exitOk && out.includes("SECRET_ROTATED=1");
    cookieRotated = exitOk && out.includes("COOKIE_ROTATED=1");
    if (beamReseeded && secretRotated && cookieRotated) {
      await targetVm.exec("rm", ["-f", "/tmp/livebook-rpc.env"], { user: "root" }).catch(() => {});
    }
  } catch {}

  return {
    ok: kernelMixed && beamReseeded && secretRotated && cookieRotated,
    kernelMixed,
    beamReseeded,
    secretRotated,
    cookieRotated,
  };
}

async function runPrePaintEntropyReseed(targetVm, sessionEntropy) {
  if (!targetVm || !sessionEntropy) {
    throw new Error("Missing VM or session entropy payload");
  }

  const checkEntropyRotatedMarker = async () => {
    try {
      const m = await targetVm.exec(
        "sh",
        ["-c", 'if test -f /tmp/.livemd_entropy_rotated; then echo ENTROPY_ROTATED=1; else exit 1; fi'],
        { user: "root", timeout: 5000 }
      );
      if ((m?.exitCode ?? m?.code) === 0 && String(m?.stdout || "").includes("ENTROPY_ROTATED=1")) {
        await targetVm.exec("rm", ["-f", "/tmp/livebook-rpc.env"], { user: "root" }).catch(() => {});
        return true;
      }
    } catch {}
    return false;
  };

  const attemptReseed = async (timeoutMs = 15000) => {
    let timer = null;
    try {
      return await Promise.race([
        reseedSessionEntropy(targetVm, sessionEntropy, { timeoutMs }).catch(() => ({
          ok: false,
          kernelMixed: false,
          beamReseeded: false,
          secretRotated: false,
          cookieRotated: false,
        })),
        new Promise((resolve) => {
          timer = setTimeout(() => resolve({ ok: false, timedOut: true }), timeoutMs);
        }),
      ]);
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  };

  let res = await attemptReseed(15000);
  if (res?.ok) {
    return { ok: true, restarted: false };
  }
  if (await checkEntropyRotatedMarker()) {
    return { ok: true, restarted: false };
  }

  await new Promise((r) => setTimeout(r, 250));
  res = await attemptReseed(15000);
  if (res?.ok) {
    return { ok: true, restarted: false };
  }
  if (await checkEntropyRotatedMarker()) {
    return { ok: true, restarted: false };
  }

  // Fail closed: restart Livebook with brand-new LIVEBOOK_SECRET_KEY_BASE and fresh LIVEBOOK_COOKIE
  logBoot("Preboot secret rotation failed, restarting Livebook with fresh session secrets...");
  const restartRes = await targetVm.exec(
    "sh",
    ["-c", LIVEBOOK_STOP_CMD + buildLivebookStartCmd()],
    { user: "root" }
  );
  if ((restartRes?.exitCode ?? restartRes?.code) !== 0) {
    throw new Error(
      `Fail-closed Livebook restart failed (${String(restartRes?.stderr || restartRes?.stdout || "").trim()})`
    );
  }
  await waitForLivebookHealth(45000, targetVm);
  await targetVm.exec("sh", ["-c", PROTECT_LIVEBOOK_OOM_CMD], { user: "root" }).catch(() => {});
  return { ok: true, restarted: true };
}

// ---------- UI Status, Busy Overlay, Banner & Toasts ----------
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

function showWebViewWarningPanel(customMsg = "") {
  setTopStatus("error", "Open in browser");
  const spinner = $("boot-spinner");
  if (spinner) spinner.style.display = "none";
  setBootHeadline("Service Workers are disabled in this in-app browser.");
  const guestPanel = $("guest-join-panel");
  if (guestPanel) guestPanel.hidden = true;
  const panel = $("webview-warning-panel");
  if (panel) panel.hidden = false;
  if (customMsg && $("webview-warning-text")) {
    $("webview-warning-text").textContent = customMsg;
  }
}

let busyStepItems = [];
function showBusyOverlay(title, steps = [], activeIndex = 0) {
  const overlay = $("busy-overlay");
  const titleEl = $("busy-title");
  const listEl = $("busy-steps");
  if (!overlay || !titleEl || !listEl) return;
  titleEl.textContent = title;
  busyStepItems = steps.slice();
  listEl.innerHTML = "";
  steps.forEach((stepLabel, idx) => {
    const li = document.createElement("li");
    li.className = "busy-step";
    const mark = document.createElement("span");
    mark.className = "busy-step-mark";
    const txt = document.createElement("span");
    txt.textContent = stepLabel;
    li.append(mark, txt);
    listEl.appendChild(li);
    updateBusyStepNode(li, idx, activeIndex, -1);
  });
  overlay.hidden = false;
}

function updateBusyStepNode(li, idx, activeIndex, errorIndex) {
  li.classList.remove("active", "done", "error");
  const mark = li.querySelector(".busy-step-mark");
  if (idx === errorIndex) {
    li.classList.add("error");
    if (mark) mark.textContent = "!";
  } else if (idx < activeIndex) {
    li.classList.add("done");
    if (mark) mark.textContent = "✓";
  } else if (idx === activeIndex) {
    li.classList.add("active");
    if (mark) mark.textContent = ">";
  } else {
    if (mark) mark.textContent = "-";
  }
}

function updateBusyOverlayStep(activeIndex, errorIndex = -1, overrideLabel = null) {
  const listEl = $("busy-steps");
  if (!listEl) return;
  const items = Array.from(listEl.children);
  items.forEach((li, idx) => {
    updateBusyStepNode(li, idx, activeIndex, errorIndex);
    if (overrideLabel && idx === activeIndex) {
      const spans = li.querySelectorAll("span");
      if (spans[1]) spans[1].textContent = overrideLabel;
    }
  });
}

function hideBusyOverlay() {
  const overlay = $("busy-overlay");
  if (overlay) overlay.hidden = true;
  busyStepItems = [];
}

function showTempStorageBanner(reasonText) {
  if (tempBannerDismissed) return;
  const banner = $("temp-storage-banner");
  const reasonEl = $("temp-storage-reason");
  if (!banner) return;
  if (reasonEl && reasonText) reasonEl.textContent = reasonText;
  banner.hidden = false;
}

function hideTempStorageBanner() {
  const banner = $("temp-storage-banner");
  if (banner) banner.hidden = true;
}

function inspectAndSyncTempStorageBanner(targetVm) {
  if (tabRole !== "host") return;
  const disks = Array.isArray(targetVm?.disks) ? targetVm.disks : [];
  const personalDisk =
    disks.find((d) => d && (d.name === "livemd_drive" || d.index === 2)) || null;
  const diskReportsVolatile = Boolean(personalDisk && personalDisk.persistent === false);
  const isPersistent = Boolean(metrics.personalPersistent && !diskReportsVolatile);

  if (isPersistent) {
    hideTempStorageBanner();
    return;
  }

  const notice = String(personalDisk?.notice || "");
  let reason =
    "Persistent OPFS storage is unavailable in this browser session. Notebooks in /home/user will be lost on reload unless exported.";
  if (/in use|another tab|DiskInUse/i.test(notice)) {
    reason =
      "Another browser tab holds persistent OPFS storage. This session is running in temporary memory and changes in /home/user will be lost on reload unless exported.";
  } else if (notice) {
    reason = `${notice}. Notebooks in /home/user will be lost on reload unless exported.`;
  }
  showTempStorageBanner(reason);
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
  const aiRoot = $("ai-mount")?.querySelector(".lm-ai-root");
  if (aiRoot) aiRoot.setAttribute("data-theme", currentTheme);
}

// ---------- Untrusted External Import Confirmation Gate ----------
function resolveConfirmImport(accepted) {
  const modal = $("modal-confirm-import");
  if (modal) modal.hidden = true;
  const fn = confirmImportResolver;
  confirmImportResolver = null;
  if (fn) fn(Boolean(accepted));
}

function confirmExternalImport({ kind, target, summary }) {
  if (confirmImportResolver) {
    resolveConfirmImport(false);
  }
  return new Promise((resolve) => {
    confirmImportResolver = resolve;
    const modal = $("modal-confirm-import");
    const kindEl = $("confirm-import-kind");
    const targetEl = $("confirm-import-target");
    const summaryEl = $("confirm-import-summary");
    if (kindEl) kindEl.textContent = kind || "External Source";
    if (targetEl) targetEl.textContent = target || "";
    if (summaryEl && summary) summaryEl.textContent = summary;
    if (modal) modal.hidden = false;
    $("btn-confirm-import-yes")?.focus();
  });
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

// ---------- Bounded Streaming External Fetch ----------
async function readBoundedResponseBytes(res, maxBytes = MAX_EXTERNAL_NOTEBOOK_BYTES) {
  const rawCl = res.headers?.get?.("content-length");
  if (rawCl && /^\d+$/.test(rawCl.trim())) {
    const cl = Number(rawCl.trim());
    if (Number.isSafeInteger(cl) && cl > maxBytes) {
      try { await res.body?.cancel?.(); } catch {}
      throw new Error(`Notebook exceeds ${Math.round(maxBytes / (1024 * 1024))} MiB download limit`);
    }
  }
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          total += value.byteLength;
          if (total > maxBytes) {
            try { await reader.cancel(); } catch {}
            throw new Error(`Notebook exceeds ${Math.round(maxBytes / (1024 * 1024))} MiB download limit`);
          }
          chunks.push(value instanceof Uint8Array ? value : new Uint8Array(value));
        }
      }
    } finally {
      try { reader.releaseLock(); } catch {}
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.byteLength;
    }
    return out;
  }
  const all = new Uint8Array(await res.arrayBuffer());
  if (all.byteLength > maxBytes) {
    throw new Error(`Notebook exceeds ${Math.round(maxBytes / (1024 * 1024))} MiB download limit`);
  }
  return all;
}

async function resolveExternalNotebookSource(rawInput) {
  const validated = validateExternalNotebookUrl(rawInput, {
    allowLocalHttp: RUNTIME_CONFIG.isLocal,
  });

  // For gist.github.com page URLs, query the public GitHub Gist API to recover the exact .livemd filename
  try {
    const parsedOrig = new URL(String(rawInput || "").trim());
    if (parsedOrig.hostname.toLowerCase() === "gist.github.com") {
      const parts = parsedOrig.pathname.split("/").filter(Boolean);
      const gistId = parts.length >= 2 && /^[a-f0-9]+$/i.test(parts[1])
        ? parts[1]
        : parts.length === 1 && /^[a-f0-9]+$/i.test(parts[0])
          ? parts[0]
          : "";
      if (gistId) {
        const apiRes = await fetch(`https://api.github.com/gists/${gistId}`, { credentials: "omit" });
        if (apiRes.ok) {
          const data = await apiRes.json();
          const files = Object.values(data.files || {});
          const pick =
            files.find((f) => f.filename?.toLowerCase().endsWith(".livemd")) ||
            files.find((f) => f.filename?.toLowerCase().endsWith(".md")) ||
            files[0];
          if (pick?.raw_url) {
            const rechecked = validateExternalNotebookUrl(pick.raw_url, {
              allowLocalHttp: RUNTIME_CONFIG.isLocal,
            });
            return {
              fetchUrl: rechecked.fetchUrl,
              fileName: pick.filename || rechecked.fileName,
              displayHost: rechecked.displayHost,
            };
          }
        }
      }
    }
  } catch {}

  return validated;
}

// ---------- Cross-Tab RPC (Transparent in BOTH Host and Peer Mode) ----------
function getHostRpcTimeoutMs(op, args = {}) {
  if (op === "importDriveTar" || op === "exportDriveTar") {
    return 600_000;
  }
  if (op === "importUrl" || op === "exec" || op === "startPostgres" || op === "readTree") {
    return 90_000;
  }
  if (op === "writeFile") {
    return Math.max(45_000, Math.min(300_000, Math.ceil(((args?.bytes?.byteLength || 0) / 1048576) * 15_000)));
  }
  return 30_000;
}

async function callHostRpc(op, args = {}, transfer = []) {
  if (tabRole === "host") {
    return executeHostOperation(op, args);
  }
  if (!("serviceWorker" in navigator) || !navigator.serviceWorker.controller) {
    throw new Error("Service Worker is not active yet.");
  }

  const rpcTimeoutMs = getHostRpcTimeoutMs(op, args);

  let payload = null;
  const outTransfer = [...transfer];
  const cleanArgs = { ...args };

  if (args?.bytes instanceof ArrayBuffer) {
    payload = args.bytes;
    delete cleanArgs.bytes;
  } else if (args?.bytes instanceof Uint8Array) {
    const copyBuf = args.bytes.buffer.slice(
      args.bytes.byteOffset,
      args.bytes.byteOffset + args.bytes.byteLength
    );
    payload = copyBuf;
    delete cleanArgs.bytes;
    if (!outTransfer.includes(copyBuf)) outTransfer.push(copyBuf);
  }

  return new Promise((resolve, reject) => {
    const mc = new MessageChannel();
    const timer = setTimeout(() => {
      try { mc.port1.close(); } catch {}
      reject(new Error(`Shared VM request timed out (${op})`));
    }, rpcTimeoutMs);
    mc.port1.onmessage = (ev) => {
      clearTimeout(timer);
      try { mc.port1.close(); } catch {}
      const resp = ev.data;
      if (resp?.ok) resolve(resp.result);
      else reject(new Error(resp?.error || `RPC failed (${op})`));
    };
    navigator.serviceWorker.controller.postMessage(
      { type: "livemd-rpc", op, args: cleanArgs, payload },
      [mc.port2, ...outTransfer]
    );
  });
}

// ---------- Subprocess Stream Helpers (Zero /dev/shm) ----------
async function drainReadableBytes(stream, maxBytes = MAX_HOST_READ_BYTES, onOverflow = null) {
  if (!stream) return new Uint8Array(0);
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength) {
        total += value.byteLength;
        if (maxBytes && total > maxBytes) {
          try { await reader.cancel(); } catch {}
          if (typeof onOverflow === "function") onOverflow();
          throw new Error(`Read exceeds ${Math.round(maxBytes / (1024 * 1024))} MiB limit`);
        }
        const copy = value instanceof Uint8Array ? value.slice() : new Uint8Array(value);
        chunks.push(copy);
      }
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

async function drainReadableText(stream, maxChars = MAX_EXEC_OUTPUT_CHARS) {
  if (!stream) return "";
  const reader = stream.getReader();
  const dec = new TextDecoder();
  let text = "";
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength && text.length < maxChars) {
        text += dec.decode(value, { stream: true });
        if (text.length > maxChars) {
          text = text.slice(0, maxChars);
        }
      }
    }
    if (text.length < maxChars) {
      text += dec.decode();
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  return text.length > maxChars ? text.slice(0, maxChars) : text;
}

async function feedSubprocessStdin(proc, bytes) {
  if (!proc?.stdin) return;
  const writer = proc.stdin.getWriter();
  const CHUNK = 256 * 1024;
  try {
    if (bytes && bytes.byteLength > 0) {
      for (let off = 0; off < bytes.byteLength; off += CHUNK) {
        await writer.write(bytes.subarray(off, Math.min(bytes.byteLength, off + CHUNK)));
      }
    }
    await writer.close();
  } finally {
    try { writer.releaseLock(); } catch {}
  }
}

function bytesToBase64(bytes) {
  let bin = "";
  const CHUNK = 8192;
  for (let i = 0; i < bytes.byteLength; i += CHUNK) {
    const end = Math.min(i + CHUNK, bytes.byteLength);
    for (let j = i; j < end; j++) {
      bin += String.fromCharCode(bytes[j]);
    }
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const clean = String(b64 || "").replace(/\s+/g, "");
  if (!clean) return new Uint8Array(0);
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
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
    inspectAndSyncTempStorageBanner(vm);
  } catch {}
}

async function hostWriteFileBytes(destPath, bytes, { sync = true, denyLivebookData = false } = {}) {
  if (!vm || !vmReady) throw new Error("VM is not ready.");
  if (denyLivebookData && isSensitiveLivebookGuestPath(destPath)) {
    throw new Error("Writing inside /home/user/.livebook is restricted");
  }
  const abs = normalizeGuestPath(destPath);
  if (denyLivebookData && isSensitiveLivebookGuestPath(abs)) {
    throw new Error("Writing inside /home/user/.livebook is restricted");
  }
  if (abs === PERSONAL_DRIVE_ROOT || abs === WORKSPACE_ROOT || abs === LOCAL_MOUNT_ROOT) {
    throw new Error("Cannot overwrite a workspace root directory");
  }
  const u8 =
    bytes instanceof Uint8Array
      ? bytes
      : bytes instanceof ArrayBuffer
        ? new Uint8Array(bytes)
        : new Uint8Array(bytes || 0);

  const run = async () => {
    if (!vm || !vmReady) throw new Error("VM is not ready.");
    const guard = buildGuestPathGuardSh("$1", abs, { denyLivebookData });
    const parentRootCase = abs.startsWith(`${LOCAL_MOUNT_ROOT}/`)
      ? `${LOCAL_MOUNT_ROOT}|${LOCAL_MOUNT_ROOT}/*`
      : abs.startsWith(`${WORKSPACE_ROOT}/`)
        ? `${WORKSPACE_ROOT}|${WORKSPACE_ROOT}/*|/data/workspace|/data/workspace/*`
        : `${PERSONAL_DRIVE_ROOT}|${PERSONAL_DRIVE_ROOT}/*`;
    const denyLbParentSh = denyLivebookData
      ? 'case "$_gp_p2" in /home/user/.livebook|/home/user/.livebook/*|*/.livebook|*/.livebook/*) echo "Access to .livebook is restricted" >&2; exit 1 ;; esac; '
      : "";

    const atomicWriteSh =
      guard +
      'mkdir -p -- "$(dirname -- "$1")" || exit $?; ' +
      `_gp_p2="$(realpath -m -- "$(dirname -- "$1")")" || exit 1; ` +
      `case "$_gp_p2" in ${parentRootCase}) ;; *) echo "Parent path escapes allowed root" >&2; exit 1 ;; esac; ` +
      denyLbParentSh +
      '_tmp="$(mktemp "$(dirname -- "$1")/.livemd.tmp.XXXXXX")" || exit 1; ' +
      'cat > "$_tmp" && mv -f -- "$_tmp" "$1" || { _rc=$?; rm -f -- "$_tmp"; exit "$_rc"; }';

    let usedSpawn = false;
    if (typeof vm.spawn === "function") {
      let proc = null;
      try {
        proc = await vm.spawn("sh", ["-c", atomicWriteSh, "--", abs], {
          pty: false,
          user: "root",
        });
        if (proc && proc.stdin) {
          usedSpawn = true;
          const stdoutPromise = drainReadableText(proc.stdout).catch(() => "");
          const stderrPromise = drainReadableText(proc.stderr).catch(() => "");
          const feedPromise = feedSubprocessStdin(proc, u8);
          const waitPromise = Promise.resolve(proc.ended);
          const [feedRes, waitRes, , stderrRes] = await Promise.allSettled([
            feedPromise,
            waitPromise,
            stdoutPromise,
            stderrPromise,
          ]);
          const errText = stderrRes.status === "fulfilled" ? String(stderrRes.value || "") : "";
          const end = waitRes.status === "fulfilled" ? waitRes.value : null;
          const exitCode = end?.type === "exit" ? end.code : null;
          if (exitCode !== 0) {
            throw new Error(errText.trim() || `Could not write ${abs}`);
          }
          if (feedRes.status === "rejected") {
            throw feedRes.reason;
          }
          if (waitRes.status === "rejected") {
            throw waitRes.reason;
          }
        }
      } catch (spawnErr) {
        if (usedSpawn) throw spawnErr;
      } finally {
        if (proc) {
          try { await proc.close?.(); } catch {}
        }
      }
    }

    if (!usedSpawn) {
      // Guarded POSIX fallback via chunked base64 into mktemp same-filesystem file + atomic mv -f
      const prepSh =
        guard +
        'mkdir -p -- "$(dirname -- "$1")" || exit $?; ' +
        `_gp_p2="$(realpath -m -- "$(dirname -- "$1")")" || exit 1; ` +
        `case "$_gp_p2" in ${parentRootCase}) ;; *) echo "Parent path escapes allowed root" >&2; exit 1 ;; esac; ` +
        denyLbParentSh +
        'mktemp "$(dirname -- "$1")/.livemd.tmp.XXXXXX"';
      const prep = await vm.exec("sh", ["-c", prepSh, "--", abs], { user: "root" });
      if ((prep.exitCode ?? prep.code) !== 0) {
        throw new Error((prep.stderr || `Could not prepare ${abs}`).trim());
      }
      const tmpPath = String(prep.stdout || "").trim().split("\n").pop();
      if (!tmpPath) {
        throw new Error(`Could not allocate temp file for ${abs}`);
      }
      try {
        const CHUNK = 48 * 1024;
        for (let off = 0; off < u8.byteLength; off += CHUNK) {
          const b64 = bytesToBase64(u8.subarray(off, Math.min(u8.byteLength, off + CHUNK)));
          const app = await vm.exec(
            "sh",
            ["-c", 'printf \'%s\' "$1" | base64 -d >> "$2"', "--", b64, tmpPath],
            { user: "root" }
          );
          if ((app.exitCode ?? app.code) !== 0) {
            throw new Error((app.stderr || `Could not write ${abs}`).trim());
          }
        }
        const mv = await vm.exec(
          "sh",
          ["-c", `${guard} mv -f -- "$2" "$1"`, "--", abs, tmpPath],
          { user: "root" }
        );
        if ((mv.exitCode ?? mv.code) !== 0) {
          throw new Error((mv.stderr || `Could not commit ${abs}`).trim());
        }
      } catch (err) {
        await vm.exec("rm", ["-f", "--", tmpPath], { user: "root" }).catch(() => {});
        throw err;
      }
    }

    if (sync && !abs.startsWith(`${LOCAL_MOUNT_ROOT}/`)) {
      await vm.exec("sync", [], { user: "root" }).catch(() => {});
    }
  };

  const prev = pendingFileWrites.get(abs) || Promise.resolve();
  const next = prev.then(run, run);
  const settled = next
    .then(
      () => {},
      () => {}
    )
    .finally(() => {
      if (pendingFileWrites.get(abs) === settled) {
        pendingFileWrites.delete(abs);
      }
    });
  pendingFileWrites.set(abs, settled);
  return next;
}

async function hostReadFileBytes(
  fullPath,
  { maxBytes = MAX_HOST_READ_BYTES, denyLivebookData = false } = {}
) {
  if (!vm || !vmReady) throw new Error("VM is not ready.");
  if (denyLivebookData && isSensitiveLivebookGuestPath(fullPath)) {
    throw new Error("Reading /home/user/.livebook secrets is restricted");
  }
  const abs = normalizeGuestPath(fullPath);
  if (denyLivebookData && isSensitiveLivebookGuestPath(abs)) {
    throw new Error("Reading /home/user/.livebook secrets is restricted");
  }
  await pendingFileWrites.get(abs)?.catch(() => {});
  const guard = buildGuestPathGuardSh("$1", abs, { denyLivebookData });
  const readSh =
    guard +
    'if [ ! -f "$1" ]; then echo "File not found" >&2; exit 1; fi; ' +
    `_sz=$(wc -c < "$1") || exit 1; ` +
    `if [ "$_sz" -gt ${maxBytes} ]; then echo "File exceeds size limit" >&2; exit 1; fi; ` +
    'cat -- "$1"';

  if (typeof vm.spawn === "function") {
    let proc = null;
    let usedSpawn = false;
    try {
      proc = await vm.spawn("sh", ["-c", readSh, "--", abs], { pty: false, user: "root" });
      if (proc && proc.stdout) {
        usedSpawn = true;
        const closeStdin = (async () => {
          if (!proc.stdin) return;
          const w = proc.stdin.getWriter();
          try { await w.close(); } catch {} finally { try { w.releaseLock(); } catch {} }
        })();
        const [bytes, errText] = await Promise.all([
          drainReadableBytes(proc.stdout, maxBytes, () => {
            try { proc.kill?.(); } catch {}
          }),
          drainReadableText(proc.stderr),
          closeStdin,
        ]);
        const end = await proc.ended;
        const exitCode = end?.type === "exit" ? end.code : null;
        if (exitCode !== 0) {
          throw new Error(errText.trim() || `Could not read ${abs}`);
        }
        return bytes;
      }
    } catch (err) {
      if (usedSpawn) throw err;
    } finally {
      if (proc) {
        try { await proc.close?.(); } catch {}
      }
    }
  }

  // Fallback guarded base64 read via vm.exec
  const b64Res = await vm.exec(
    "sh",
    [
      "-c",
      `${guard} if [ ! -f "$1" ]; then echo "File not found" >&2; exit 1; fi; _sz=$(wc -c < "$1") || exit 1; if [ "$_sz" -gt ${maxBytes} ]; then echo "File exceeds size limit" >&2; exit 1; fi; base64 -w 0 -- "$1"`,
      "--",
      abs,
    ],
    { user: "root" }
  );
  if ((b64Res.exitCode ?? b64Res.code) !== 0) {
    throw new Error((b64Res.stderr || `Could not read ${abs}`).trim());
  }
  return base64ToBytes(b64Res.stdout || "");
}

async function hostReadTree(dirPath) {
  if (!vm || !vmReady) throw new Error("VM is not ready.");
  const absDir = normalizeGuestPath(dirPath || PERSONAL_DRIVE_ROOT);
  const guard = buildGuestPathGuardSh("$1", absDir, { allowRootItself: true });
  const listRes = await vm.exec(
    "sh",
    [
      "-c",
      `${guard} _dir="$(realpath -m -- "$1")" || exit 1; ` +
        'if [ ! -d "$_dir" ]; then echo "Directory not found" >&2; exit 1; fi; ' +
        'cd -- "$_dir" && find -P . \\( -name .git -o -name lost+found \\) -prune -o -type f ! -type l -print | sed \'s|^\\./||\' | LC_ALL=C sort',
      "--",
      absDir,
    ],
    { user: "root" }
  );
  if ((listRes.exitCode ?? listRes.code) !== 0) {
    throw new Error((listRes.stderr || "Could not walk folder").trim());
  }

  const relPaths = (listRes.stdout || "")
    .split("\n")
    .map((s) => s.trim())
    .filter((s) => s && s !== "." && !s.startsWith("/") && !s.split("/").includes(".."));

  if (relPaths.length > MAX_READ_TREE_FILES) {
    throw new Error(`Folder exceeds maximum of ${MAX_READ_TREE_FILES} files for ZIP download`);
  }

  const out = [];
  let totalBytes = 0;
  for (const rel of relPaths) {
    const fileAbs = normalizeGuestPath(`${absDir}/${rel}`);
    const remaining = MAX_READ_TREE_BYTES - totalBytes;
    if (remaining < 0) {
      throw new Error("Folder exceeds 64 MiB ZIP download limit");
    }
    const data = await hostReadFileBytes(fileAbs, { maxBytes: remaining });
    totalBytes += data.byteLength;
    if (totalBytes > MAX_READ_TREE_BYTES) {
      throw new Error("Folder exceeds 64 MiB ZIP download limit");
    }
    out.push({ name: rel, data });
  }
  return out;
}

async function hostExecShell({ command, cwd }) {
  if (!vm || !vmReady) throw new Error("VM is not ready.");
  const cmd = typeof command === "string" ? command.trim() : "";
  if (!cmd) throw new Error("Missing shell command");
  const rawCwd = cwd === undefined || cwd === null || cwd === "" ? PERSONAL_DRIVE_ROOT : String(cwd);
  if (UNSAFE_SHELL_CWD_RE.test(rawCwd)) {
    throw new Error("Shell working directory contains forbidden characters");
  }
  if (isSensitiveLivebookGuestPath(rawCwd)) {
    throw new Error("Shell working directory inside /home/user/.livebook is restricted");
  }
  const safeCwd = normalizeGuestPath(rawCwd);
  if (UNSAFE_SHELL_CWD_RE.test(safeCwd) || isSensitiveLivebookGuestPath(safeCwd)) {
    throw new Error("Shell working directory is restricted");
  }
  const guard = buildGuestPathGuardSh("$1", safeCwd, { allowRootItself: true, denyLivebookData: true });

  let timer = null;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("Shell command timed out after 60 seconds")), EXEC_TIMEOUT_MS);
  });

  try {
    const res = await Promise.race([
      vm.exec("sh", ["-c", `${guard} cd -- "$1" && sh -c "$2"`, "--", safeCwd, cmd], {
        user: "root",
        timeout: EXEC_TIMEOUT_MS,
      }),
      timeoutPromise,
    ]);
    const stdout = String(res?.stdout || "");
    const stderr = String(res?.stderr || "");
    return {
      exitCode: res?.exitCode ?? res?.code ?? 0,
      stdout: stdout.length > MAX_EXEC_OUTPUT_CHARS ? stdout.slice(0, MAX_EXEC_OUTPUT_CHARS) : stdout,
      stderr: stderr.length > MAX_EXEC_OUTPUT_CHARS ? stderr.slice(0, MAX_EXEC_OUTPUT_CHARS) : stderr,
    };
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

async function hostImportNotebookUrl(rawUrl) {
  const { fetchUrl, fileName } = await resolveExternalNotebookSource(rawUrl);
  const safeName = fileName.replace(/[\\/\0\r\n]/g, "_").trim() || "imported.livemd";
  const destPath = normalizeGuestPath(`/home/user/imported/${safeName}`);

  // Try direct browser fetch first (zero Wisp bandwidth, strict 16 MiB streaming cap)
  let bytes = null;
  let browserLimitErr = null;
  try {
    const res = await fetch(fetchUrl, { mode: "cors", credentials: "omit" });
    if (res.ok) {
      bytes = await readBoundedResponseBytes(res, MAX_EXTERNAL_NOTEBOOK_BYTES);
    }
  } catch (err) {
    if (String(err?.message || "").includes("download limit")) {
      browserLimitErr = err;
    }
  }
  if (browserLimitErr) throw browserLimitErr;

  if (bytes) {
    await hostWriteFileBytes(destPath, bytes);
    return { path: destPath, fileName: safeName, via: "browser" };
  }

  // Fallback to guest curl over Wisp proxy (enforces HTTPS unless local + 16 MiB size cap + atomic commit)
  const guard = buildGuestPathGuardSh("$1", destPath);
  const protoRule = RUNTIME_CONFIG.isLocal ? "=https,http" : "=https";
  const curlSh =
    guard +
    'mkdir -p -- "$(dirname -- "$1")" || exit $?; ' +
    '_gp_p2="$(realpath -m -- "$(dirname -- "$1")")" || exit 1; ' +
    `case "$_gp_p2" in ${PERSONAL_DRIVE_ROOT}|${PERSONAL_DRIVE_ROOT}/*) ;; *) echo "Parent path escapes allowed root" >&2; exit 1 ;; esac; ` +
    '_tmp="$(mktemp "$(dirname -- "$1")/.livemd.tmp.XXXXXX")" || exit 1; ' +
    `curl -fsSL -g --proto "${protoRule}" --proto-redir "${protoRule}" --max-filesize ${MAX_EXTERNAL_NOTEBOOK_BYTES} --max-time 30 -- "$2" -o "$_tmp" || { _rc=$?; rm -f -- "$_tmp"; exit "$_rc"; }; ` +
    `_sz=$(wc -c < "$_tmp") || { rm -f -- "$_tmp"; exit 1; }; ` +
    `if [ "$_sz" -gt ${MAX_EXTERNAL_NOTEBOOK_BYTES} ]; then rm -f -- "$_tmp"; echo "Notebook exceeds 16 MiB download limit" >&2; exit 1; fi; ` +
    'mv -f -- "$_tmp" "$1" && sync';

  const curl = await vm.exec("sh", ["-c", curlSh, "--", destPath, fetchUrl], { user: "root" });
  if ((curl.exitCode ?? curl.code) !== 0) {
    throw new Error((curl.stderr || `Failed to fetch ${fetchUrl}`).trim());
  }
  return { path: destPath, fileName: safeName, via: "wisp" };
}

async function hostExportDriveTar() {
  if (!vm || !vmReady) throw new Error("VM is not ready.");
  await vm.exec("sync", [], { user: "root" }).catch(() => {});

  if (typeof vm.spawn === "function") {
    let proc = null;
    let usedSpawn = false;
    try {
      proc = await vm.spawn(
        "tar",
        ["-czf", "-", "--exclude=lost+found", "-C", PERSONAL_DRIVE_ROOT, "."],
        { pty: false, user: "root" }
      );
      if (proc && proc.stdout) {
        usedSpawn = true;
        const closeStdin = (async () => {
          if (!proc.stdin) return;
          const w = proc.stdin.getWriter();
          try { await w.close(); } catch {} finally { try { w.releaseLock(); } catch {} }
        })();
        const [bytes, errText] = await Promise.all([
          drainReadableBytes(proc.stdout, MAX_EXPORT_TAR_BYTES, () => {
            try { proc.kill?.(); } catch {}
          }),
          drainReadableText(proc.stderr),
          closeStdin,
        ]);
        const end = await proc.ended;
        const exitCode = end?.type === "exit" ? end.code : null;
        if (exitCode !== 0) {
          throw new Error(errText.trim() || "Could not pack /home/user");
        }
        return bytes;
      }
    } catch (err) {
      if (usedSpawn) throw err;
    } finally {
      if (proc) {
        try { await proc.close?.(); } catch {}
      }
    }
  }

  const b64 = await vm.exec(
    "sh",
    ["-c", 'tar -czf - --exclude=lost+found -C /home/user . | base64 -w 0'],
    { user: "root" }
  );
  if ((b64.exitCode ?? b64.code) !== 0) {
    throw new Error((b64.stderr || "Could not pack /home/user").trim());
  }
  return base64ToBytes(b64.stdout || "");
}

async function hostImportDriveTar(rawBytes) {
  if (!vm || !vmReady) throw new Error("VM is not ready.");
  const data =
    rawBytes instanceof Uint8Array
      ? rawBytes
      : rawBytes instanceof ArrayBuffer
        ? new Uint8Array(rawBytes)
        : new Uint8Array(rawBytes || 0);
  if (data.byteLength === 0) throw new Error("Backup archive is empty");
  if (data.byteLength > MAX_IMPORT_TAR_COMPRESSED_BYTES) {
    throw new Error("Backup archive exceeds 256 MiB compressed limit");
  }

  const randBuf =
    typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function"
      ? Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, "0")).join("")
      : `${Date.now()}_${Math.floor(Math.random() * 1000000)}`;
  const tmpArchive = `/tmp/lm_imp_${randBuf}.tar.gz`;
  const validateAndExtractSh =
    'set -e\n' +
    'ARCHIVE="$1"\n' +
    'trap \'rm -f -- "$ARCHIVE"\' EXIT\n' +
    `_comp_sz=$(wc -c < "$ARCHIVE") || exit 1\n` +
    `if [ "$_comp_sz" -gt ${MAX_IMPORT_TAR_COMPRESSED_BYTES} ]; then\n` +
    '  echo "Backup archive exceeds 256 MiB compressed limit" >&2\n' +
    '  exit 1\n' +
    'fi\n' +
    'LIST_V="$(tar -tvzf "$ARCHIVE")"\n' +
    `printf '%s\\n' "$LIST_V" | awk -v max=${MAX_IMPORT_TAR_DECOMPRESSED_BYTES} '\n` +
    '  NF == 0 { next }\n' +
    '  $1 !~ /^[-d]/ { print "Backup archive contains unsupported link or special file" > "/dev/stderr"; exit 2 }\n' +
    '  {\n' +
    '    sz = ($2 ~ /\\//) ? $3 : $5\n' +
    '    if (sz !~ /^[0-9]+$/) { print "Backup archive contains unreadable entry size" > "/dev/stderr"; exit 3 }\n' +
    '    sum += sz\n' +
    '    if (sum > max) { print "Backup archive exceeds 512 MiB decompressed limit" > "/dev/stderr"; exit 4 }\n' +
    '  }\n' +
    '\' || exit 1\n' +
    'LIST_N="$(tar -tzf "$ARCHIVE")"\n' +
    'printf \'%s\\n\' "$LIST_N" | while IFS= read -r entry; do\n' +
    '  [ -z "$entry" ] && continue\n' +
    '  case "$entry" in\n' +
    '    /*|*\\\\*|..|../*|*/..|*/../*|*//*)\n' +
    '      echo "Backup archive contains unsafe path ($entry)" >&2\n' +
    '      exit 1\n' +
    '      ;;\n' +
    '  esac\n' +
    '  _clean="$entry"\n' +
    '  while [ "${_clean#./}" != "$_clean" ]; do\n' +
    '    _clean="${_clean#./}"\n' +
    '  done\n' +
    '  while [ "${_clean%/}" != "$_clean" ]; do\n' +
    '    _clean="${_clean%/}"\n' +
    '  done\n' +
    '  if [ -z "$_clean" ] || [ "$_clean" = "." ]; then\n' +
    '    continue\n' +
    '  fi\n' +
    '  case "$_clean" in\n' +
    '    local|local/*)\n' +
    '      echo "Backup archive cannot target mounted local folder ($entry)" >&2\n' +
    '      exit 1\n' +
    '      ;;\n' +
    '  esac\n' +
    '  _probe="/home/user"\n' +
    '  _rest="$_clean"\n' +
    '  while [ -n "$_rest" ]; do\n' +
    '    case "$_rest" in\n' +
    '      */*)\n' +
    '        _seg="${_rest%%/*}"\n' +
    '        _rest="${_rest#*/}"\n' +
    '        ;;\n' +
    '      *)\n' +
    '        _seg="$_rest"\n' +
    '        _rest=""\n' +
    '        ;;\n' +
    '    esac\n' +
    '    if [ -z "$_seg" ] || [ "$_seg" = "." ]; then\n' +
    '      continue\n' +
    '    fi\n' +
    '    if [ "$_seg" = ".." ]; then\n' +
    '      echo "Backup archive contains unsafe path ($entry)" >&2\n' +
    '      exit 1\n' +
    '    fi\n' +
    '    _probe="$_probe/$_seg"\n' +
    '    if [ -L "$_probe" ]; then\n' +
    '      echo "Backup archive cannot traverse existing symlink ($_probe)" >&2\n' +
    '      exit 1\n' +
    '    fi\n' +
    '  done\n' +
    'done || exit 1\n' +
    'tar -xzf "$ARCHIVE" --unlink-first --no-overwrite-dir --no-same-owner --no-same-permissions -C /home/user\n' +
    'sync\n';

  // Stream archive bytes to /tmp without /dev/shm
  let streamed = false;
  if (typeof vm.spawn === "function") {
    let proc = null;
    try {
      proc = await vm.spawn(
        "sh",
        ["-c", 'cat > "$1"', "--", tmpArchive],
        { pty: false, user: "root" }
      );
      if (proc && proc.stdin) {
        streamed = true;
        const stdoutPromise = drainReadableText(proc.stdout).catch(() => "");
        const stderrPromise = drainReadableText(proc.stderr).catch(() => "");
        const feedPromise = feedSubprocessStdin(proc, data);
        const waitPromise = Promise.resolve(proc.ended);
        const [feedRes, waitRes, , stderrRes] = await Promise.allSettled([
          feedPromise,
          waitPromise,
          stdoutPromise,
          stderrPromise,
        ]);
        const errText = stderrRes.status === "fulfilled" ? String(stderrRes.value || "") : "";
        const end = waitRes.status === "fulfilled" ? waitRes.value : null;
        const exitCode = end?.type === "exit" ? end.code : null;
        if (exitCode !== 0) {
          throw new Error(errText.trim() || "Could not stage backup archive");
        }
        if (feedRes.status === "rejected") {
          throw feedRes.reason;
        }
        if (waitRes.status === "rejected") {
          throw waitRes.reason;
        }
      }
    } catch (err) {
      await vm.exec("rm", ["-f", "--", tmpArchive], { user: "root" }).catch(() => {});
      if (streamed) throw err;
    } finally {
      if (proc) {
        try { await proc.close?.(); } catch {}
      }
    }
  }

  if (!streamed) {
    await vm.exec("sh", ["-c", ': > "$1"', "--", tmpArchive], { user: "root" });
    try {
      const CHUNK = 48 * 1024;
      for (let off = 0; off < data.byteLength; off += CHUNK) {
        const b64 = bytesToBase64(data.subarray(off, Math.min(data.byteLength, off + CHUNK)));
        const r = await vm.exec(
          "sh",
          ["-c", 'printf \'%s\' "$1" | base64 -d >> "$2"', "--", b64, tmpArchive],
          { user: "root" }
        );
        if ((r.exitCode ?? r.code) !== 0) {
          throw new Error((r.stderr || "Could not stage backup archive").trim());
        }
      }
    } catch (err) {
      await vm.exec("rm", ["-f", "--", tmpArchive], { user: "root" }).catch(() => {});
      throw err;
    }
  }

  const ex = await vm.exec("sh", ["-c", validateAndExtractSh, "--", tmpArchive], { user: "root" });
  if ((ex.exitCode ?? ex.code) !== 0) {
    await vm.exec("rm", ["-f", "--", tmpArchive], { user: "root" }).catch(() => {});
    throw new Error((ex.stderr || "Could not extract backup archive").trim());
  }
  return { ok: true };
}

// ---------- PostgreSQL 17 Opt-In Lazy EROFS Operations (P1-6) ----------
const DETECT_POSTGRES_DEV_SH =
  'PG_DEV=""\n' +
  'for _d in wde wdd wdc; do\n' +
  '  if [ -b "/dev/$_d" ] && [ "$(cat "/sys/block/$_d/ro" 2>/dev/null)" = "1" ]; then\n' +
  '    PG_DEV="/dev/$_d"\n' +
  '    break\n' +
  '  fi\n' +
  'done\n';

async function hostPostgresStatus() {
  if (!vm || !vmReady) return { available: false, running: false };
  try {
    const r = await vm.exec(
      "sh",
      [
        "-c",
        'AVAIL=0; RUN=0\n' +
          DETECT_POSTGRES_DEV_SH +
          'if [ -n "$PG_DEV" ] || [ -d /opt/postgres/bin ]; then AVAIL=1; fi\n' +
          'if [ -x /opt/postgres/bin/pg_isready ] && /opt/postgres/bin/pg_isready -h 127.0.0.1 -p 5432 -q 2>/dev/null; then RUN=1\n' +
          'elif pgrep -x postgres >/dev/null 2>&1; then RUN=1; fi\n' +
          'echo "PG_STATUS $AVAIL $RUN"',
      ],
      { user: "root" }
    );
    const m = String(r.stdout || "").match(/PG_STATUS\s+(\d)\s+(\d)/);
    if (m) {
      pgAvailable = m[1] === "1";
      pgRunning = m[2] === "1";
      return { available: pgAvailable, running: pgRunning };
    }
  } catch {}
  return { available: pgAvailable, running: pgRunning };
}

async function hostStartPostgres({ onStep = null } = {}) {
  if (!vm || !vmReady) throw new Error("VM is not ready.");
  const PGDATA = "/data/databases/postgres/17/main";

  // Step 0: Mount PostgreSQL 17 EROFS
  onStep?.(0);
  const mnt = await vm.exec(
    "sh",
    [
      "-c",
      'set -e\n' +
        'mkdir -p /opt/postgres /data/databases/postgres/17\n' +
        'if ! mountpoint -q /opt/postgres; then\n' +
        DETECT_POSTGRES_DEV_SH +
        '  if [ -n "$PG_DEV" ]; then\n' +
        '    mount -t erofs -o ro "$PG_DEV" /opt/postgres\n' +
        '  elif [ ! -d /opt/postgres/bin ]; then\n' +
        '    echo "PostgreSQL 17 image is not attached to this VM session. Reboot VM if a newer runtime manifest is available." >&2\n' +
        '    exit 1\n' +
        '  fi\n' +
        'fi\n',
    ],
    { user: "root" }
  );
  if ((mnt.exitCode ?? mnt.code) !== 0) {
    throw new Error((mnt.stderr || "Could not mount PostgreSQL 17 image").trim());
  }

  // Step 1: Initialize database cluster
  onStep?.(1);
  const initRes = await vm.exec(
    "sh",
    [
      "-c",
      'set -e\n' +
        `PGDATA="${PGDATA}"\n` +
        'export PATH="/opt/postgres/bin:$PATH"\n' +
        'export LD_LIBRARY_PATH="/opt/postgres/lib:${LD_LIBRARY_PATH:-}"\n' +
        'mkdir -p "$PGDATA" /tmp/pg_run\n' +
        'if ! id -u postgres >/dev/null 2>&1; then\n' +
        '  useradd -r -d /data/databases/postgres -s /bin/sh postgres 2>/dev/null || adduser --system --home /data/databases/postgres postgres 2>/dev/null || true\n' +
        'fi\n' +
        'chown -R postgres:postgres /data/databases/postgres /tmp/pg_run 2>/dev/null || chown -R postgres /data/databases/postgres /tmp/pg_run 2>/dev/null || true\n' +
        'chmod 700 "$PGDATA" 2>/dev/null || true\n' +
        'if [ ! -x /opt/postgres/bin/pg-start ] && [ ! -f "$PGDATA/PG_VERSION" ]; then\n' +
        '  su -s /bin/sh postgres -c "PATH=/opt/postgres/bin:$PATH LD_LIBRARY_PATH=/opt/postgres/lib initdb -D \'$PGDATA\' -U postgres --auth=trust --encoding=UTF8 --no-locale"\n' +
        'fi\n',
    ],
    { user: "root" }
  );
  if ((initRes.exitCode ?? initRes.code) !== 0) {
    throw new Error((initRes.stderr || "Could not initialize PostgreSQL 17 cluster").trim());
  }

  // Step 2: Start PostgreSQL on 127.0.0.1:5432
  onStep?.(2);
  const startRes = await vm.exec(
    "sh",
    [
      "-c",
      'set -e\n' +
        `PGDATA="${PGDATA}"\n` +
        'export PATH="/opt/postgres/bin:$PATH"\n' +
        'export LD_LIBRARY_PATH="/opt/postgres/lib:${LD_LIBRARY_PATH:-}"\n' +
        'if [ -x /opt/postgres/bin/pg-start ]; then\n' +
        '  /opt/postgres/bin/pg-start "$PGDATA"\n' +
        'else\n' +
        '  if ! /opt/postgres/bin/pg_isready -h 127.0.0.1 -p 5432 -q 2>/dev/null; then\n' +
        '    su -s /bin/sh postgres -c "PATH=/opt/postgres/bin:$PATH LD_LIBRARY_PATH=/opt/postgres/lib pg_ctl -D \'$PGDATA\' -l /tmp/postgres.log -o \\"-h 127.0.0.1 -p 5432 -k /tmp\\" start"\n' +
        '  fi\n' +
        'fi\n' +
        'i=0\n' +
        'while ! /opt/postgres/bin/pg_isready -h 127.0.0.1 -p 5432 -q 2>/dev/null; do\n' +
        '  i=$((i + 1))\n' +
        '  if [ "$i" -ge 40 ]; then\n' +
        '    tail -n 20 /tmp/postgres.log 2>/dev/null >&2 || true\n' +
        '    echo "PostgreSQL 17 did not become ready on 127.0.0.1:5432" >&2\n' +
        '    exit 1\n' +
        '  fi\n' +
        '  sleep 0.25\n' +
        'done\n',
    ],
    { user: "root" }
  );
  if ((startRes.exitCode ?? startRes.code) !== 0) {
    throw new Error((startRes.stderr || "Could not start PostgreSQL 17").trim());
  }

  // Step 3: Create livemd database
  onStep?.(3);
  const dbRes = await vm.exec(
    "sh",
    [
      "-c",
      'export PATH="/opt/postgres/bin:$PATH"\n' +
        'export LD_LIBRARY_PATH="/opt/postgres/lib:${LD_LIBRARY_PATH:-}"\n' +
        'if ! psql -h 127.0.0.1 -p 5432 -U postgres -tAc "SELECT 1 FROM pg_database WHERE datname=\'livemd\'" 2>/dev/null | grep -q 1; then\n' +
        '  createdb -h 127.0.0.1 -p 5432 -U postgres livemd\n' +
        'fi\n' +
        'sync\n',
    ],
    { user: "root" }
  );
  if ((dbRes.exitCode ?? dbRes.code) !== 0) {
    throw new Error((dbRes.stderr || "Could not create livemd database").trim());
  }

  pgAvailable = true;
  pgRunning = true;
  return { available: true, running: true };
}

async function hostStopPostgres() {
  if (!vm || !vmReady) throw new Error("VM is not ready.");
  const PGDATA = "/data/databases/postgres/17/main";
  const res = await vm.exec(
    "sh",
    [
      "-c",
      `PGDATA="${PGDATA}"\n` +
        'export PATH="/opt/postgres/bin:$PATH"\n' +
        'export LD_LIBRARY_PATH="/opt/postgres/lib:${LD_LIBRARY_PATH:-}"\n' +
        'if [ -x /opt/postgres/bin/pg-stop ]; then\n' +
        '  /opt/postgres/bin/pg-stop "$PGDATA" || true\n' +
        'elif [ -x /opt/postgres/bin/pg_ctl ] && [ -d "$PGDATA" ]; then\n' +
        '  su -s /bin/sh postgres -c "PATH=/opt/postgres/bin:$PATH LD_LIBRARY_PATH=/opt/postgres/lib pg_ctl -D \'$PGDATA\' -m fast stop" 2>/dev/null || true\n' +
        'else\n' +
        '  pkill -TERM -x postgres 2>/dev/null || true\n' +
        'fi\n' +
        DETECT_POSTGRES_DEV_SH +
        'AVAIL=0; if [ -n "$PG_DEV" ] || [ -d /opt/postgres/bin ]; then AVAIL=1; fi\n' +
        'echo "PG_AVAIL $AVAIL"\n' +
        'sync\n',
    ],
    { user: "root" }
  );
  if ((res.exitCode ?? res.code) !== 0) {
    throw new Error((res.stderr || "Could not stop PostgreSQL 17").trim());
  }
  const availMatch = String(res.stdout || "").match(/PG_AVAIL\s+(\d)/);
  if (availMatch) pgAvailable = availMatch[1] === "1";
  pgRunning = false;
  return { available: pgAvailable, running: false };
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
    return {
      ...metrics,
      livebookReady,
      hostBridgeId,
      version: runningAppVersion,
      pgAvailable,
      pgRunning,
      localMountActive: Boolean(activeLocalMount),
    };
  }

  if (op === "listDir") {
    const denyLivebookData = args?.denyLivebookData === true;
    const rawDir = args.dir || PERSONAL_DRIVE_ROOT;
    if (denyLivebookData && isSensitiveLivebookGuestPath(rawDir)) {
      throw new Error("Access to /home/user/.livebook is restricted");
    }
    const dir = normalizeGuestPath(rawDir);
    if (denyLivebookData && isSensitiveLivebookGuestPath(dir)) {
      throw new Error("Access to /home/user/.livebook is restricted");
    }
    const guard = buildGuestPathGuardSh("$1", dir, { allowRootItself: true, denyLivebookData });
    const res = await vm.exec(
      "sh",
      ["-c", `${guard} exec perl -e "$2" -- "$1"`, "--", dir, PERL_LIST_DIR_SCRIPT],
      { user: "root" }
    );
    if ((res.exitCode ?? res.code) !== 0) {
      throw new Error((res.stderr || "Could not read directory").trim());
    }
    const entries = [];
    for (const line of (res.stdout || "").split("\n")) {
      if (!line) continue;
      const parts = line.split("\t");
      if (parts.length < 4) continue;
      const [type, sizeStr, mtimeStr, ...rest] = parts;
      const name = rest.join("\t");
      if (denyLivebookData && name === ".livebook") continue;
      entries.push({ type, size: Number(sizeStr) || 0, mtime: Number(mtimeStr) || 0, name });
    }
    entries.sort((a, b) => (a.type !== b.type ? (a.type === "d" ? -1 : 1) : a.name.localeCompare(b.name)));
    return entries;
  }

  if (op === "mkdir") {
    const target = normalizeGuestPath(args.path);
    const guard = buildGuestPathGuardSh("$1", target);
    const res = await vm.exec(
      "sh",
      ["-c", `${guard} mkdir -p -- "$1" && sync`, "--", target],
      { user: "root" }
    );
    if ((res.exitCode ?? res.code) !== 0) throw new Error((res.stderr || "Could not create folder").trim());
    return { ok: true };
  }

  if (op === "deletePath") {
    const target = normalizeGuestPath(args.path);
    if (
      target === "/" ||
      target === PERSONAL_DRIVE_ROOT ||
      target === WORKSPACE_ROOT ||
      target === LOCAL_MOUNT_ROOT
    ) {
      throw new Error("Cannot delete root directory.");
    }
    const guard = buildGuestPathGuardSh("$1", target);
    const res = await vm.exec(
      "sh",
      ["-c", `${guard} rm -rf -- "$1" && sync`, "--", target],
      { user: "root" }
    );
    if ((res.exitCode ?? res.code) !== 0) throw new Error((res.stderr || "Delete failed").trim());
    return { ok: true };
  }

  if (op === "writeFile") {
    const denyLivebookData = args?.denyLivebookData === true;
    if (denyLivebookData && isSensitiveLivebookGuestPath(args.path)) {
      throw new Error("Writing inside /home/user/.livebook is restricted");
    }
    const target = normalizeGuestPath(args.path);
    if (denyLivebookData && isSensitiveLivebookGuestPath(target)) {
      throw new Error("Writing inside /home/user/.livebook is restricted");
    }
    const data =
      args.bytes instanceof ArrayBuffer
        ? new Uint8Array(args.bytes)
        : args.bytes instanceof Uint8Array
          ? args.bytes
          : new Uint8Array(args.bytes || []);
    await hostWriteFileBytes(target, data, { sync: args.sync !== false, denyLivebookData });
    return { path: target };
  }

  if (op === "readFile") {
    const denyLivebookData = args?.denyLivebookData === true;
    if (denyLivebookData && isSensitiveLivebookGuestPath(args.path)) {
      throw new Error("Reading /home/user/.livebook secrets is restricted");
    }
    const target = normalizeGuestPath(args.path);
    if (denyLivebookData && isSensitiveLivebookGuestPath(target)) {
      throw new Error("Reading /home/user/.livebook secrets is restricted");
    }
    return hostReadFileBytes(target, { denyLivebookData });
  }

  if (op === "readTree") {
    return hostReadTree(args.dir || args.path || PERSONAL_DRIVE_ROOT);
  }

  if (op === "exec") {
    return hostExecShell({ command: args.command, cwd: args.cwd });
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
    return hostExportDriveTar();
  }

  if (op === "importDriveTar") {
    return hostImportDriveTar(args.bytes);
  }

  if (op === "postgresStatus") {
    return hostPostgresStatus();
  }

  if (op === "startPostgres") {
    return hostStartPostgres();
  }

  if (op === "stopPostgres") {
    return hostStopPostgres();
  }

  throw new Error(`Unknown RPC operation (${op})`);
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
      const PEER_PTY_IDLE_MS = 120_000;
      let cleanedUp = false;
      let idleTimer = null;
      const cleanupPty = () => {
        if (cleanedUp) return;
        cleanedUp = true;
        if (idleTimer !== null) {
          clearTimeout(idleTimer);
          idleTimer = null;
        }
        peerPtyProcs.delete(proc);
        try { proc.kill(); } catch {}
        try { replyPort.close(); } catch {}
      };
      const resetIdleTimer = () => {
        if (cleanedUp) return;
        if (idleTimer !== null) clearTimeout(idleTimer);
        idleTimer = setTimeout(() => {
          try {
            replyPort.postMessage({ type: "error", message: "Terminal disconnected due to inactivity" });
          } catch {}
          cleanupPty();
        }, PEER_PTY_IDLE_MS);
      };
      resetIdleTimer();
      if ("onclose" in replyPort) {
        replyPort.onclose = () => cleanupPty();
      }
      replyPort.onmessage = (ev) => {
        const m = ev.data;
        if (!m || cleanedUp) return;
        resetIdleTimer();
        if (m.type === "input") proc.write(m.data);
        else if (m.type === "resize") proc.resize(m.cols, m.rows);
        else if (m.type === "ping") {
          try { replyPort.postMessage({ type: "pong" }); } catch { cleanupPty(); }
        } else if (m.type === "close") {
          cleanupPty();
        }
      };
      replyPort.start();
      replyPort.postMessage({ type: "ready" });
      proc.output
        .pipeTo(
          new WritableStream({
            write(chunk) {
              if (cleanedUp) return;
              resetIdleTimer();
              try {
                replyPort.postMessage({ type: "output", data: dec.decode(chunk, { stream: true }) });
              } catch {
                cleanupPty();
              }
            },
          })
        )
        .finally(() => {
          if (!cleanedUp) {
            try {
              replyPort.postMessage({ type: "exit" });
            } catch {}
          }
          cleanupPty();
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

// ---------- Package Mirror Proxy (AF_VSOCK 4098) & Guest Relay Detection ----------
function attachHostPkgProxy(targetVm) {
  detachHostPkgProxy();
  if (!targetVm?.vsock?.listen || !RUNTIME_CONFIG.pkgMirrorBase) return;
  try {
    pkgProxyHandle = attachPkgProxy(targetVm, {
      mirrorBase: RUNTIME_CONFIG.pkgMirrorBase,
      onLog: (evt) => {
        if (evt?.error) console.debug("[pkg-proxy]", evt);
      },
    });
  } catch {
    pkgProxyHandle = null;
  }
}

function detachHostPkgProxy() {
  if (!pkgProxyHandle) return;
  try {
    pkgProxyHandle.close?.();
  } catch {}
  pkgProxyHandle = null;
}

async function checkGuestPkgRelayAvailable(targetVm) {
  guestPkgRelayReady = false;
  if (!targetVm || typeof targetVm.exec !== "function") return false;
  try {
    const res = await targetVm.exec(
      "sh",
      [
        "-c",
        'if [ -x /usr/local/bin/llm-vsock-relay ] && (ss -tln 2>/dev/null | grep -q ":4098 " || grep -qi ":1002 " /proc/net/tcp 2>/dev/null); then echo PKG_RELAY=1; fi',
      ],
      { user: "root" }
    );
    guestPkgRelayReady = String(res?.stdout || "").includes("PKG_RELAY=1");
  } catch {
    guestPkgRelayReady = false;
  }
  return guestPkgRelayReady;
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
      PATH: "/opt/livemd/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:/opt/livemd/python/bin:/opt/postgres/bin:/run/kw/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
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
      ...(guestPkgRelayReady ? { HEX_MIRROR: "http://127.0.0.1:4098/hex" } : {}),
      PS1: "\\[\\e[35m\\]livemd\\[\\e[0m\\]:\\[\\e[34m\\]\\w\\[\\e[0m\\]\\$ ",
    },
  });
}

// ---------- Multi-File Repository & Notebook Fragment Import (P1-2) ----------
async function importRepoIntoWorkspace(spec, { onStatus = null } = {}) {
  const destRoot = normalizeGuestPath(`/home/user/imported/${spec.projectSlug}`);
  const steps = [
    `Downloading ${spec.displayLabel}`,
    "Extracting archive safely",
    `Writing files to ${destRoot}`,
    "Opening imported workspace",
  ];
  uploadInProgress = true;
  showBusyOverlay(`Importing ${spec.displayLabel}`, steps, 0);
  try {
    onStatus?.(`Downloading ${spec.displayLabel}...`);
    const archiveUrl = buildGitArchiveProxyUrl(spec, RUNTIME_CONFIG.gitMirrorBase);
    const gzBytes = await fetchGitArchive(archiveUrl);

    updateBusyOverlayStep(1);
    onStatus?.("Extracting repository archive...");
    const extracted = await extractTarGzArchive(gzBytes, { subdir: spec.subdir });

    updateBusyOverlayStep(2, -1, `Writing 0/${extracted.files.length} files to ${destRoot}`);
    for (let i = 0; i < extracted.files.length; i++) {
      const f = extracted.files[i];
      const fileDest = normalizeGuestPath(`${destRoot}/${f.relPath}`);
      const isLast = i === extracted.files.length - 1;
      if (i % 10 === 0 || isLast) {
        updateBusyOverlayStep(2, -1, `Writing ${i + 1}/${extracted.files.length} files to ${destRoot}`);
        onStatus?.(`Writing ${i + 1}/${extracted.files.length} files...`);
      }
      const buf = f.bytes.buffer.slice(f.bytes.byteOffset, f.bytes.byteOffset + f.bytes.byteLength);
      await callHostRpc(
        "writeFile",
        { path: fileDest, bytes: buf, sync: isLast },
        tabRole === "peer" ? [buf] : []
      );
    }

    updateBusyOverlayStep(3);
    const suggested = extracted.suggestedOpenFile;
    const hasLivemd = Boolean(suggested && /\.livemd$/i.test(suggested));
    const openPath = hasLivemd ? normalizeGuestPath(`${destRoot}/${suggested}`) : null;

    hideBusyOverlay();
    if (openPath) {
      mountLivebookRoute(`/open?path=${encodeURIComponent(openPath)}`);
      showToast(
        "Repository imported",
        `Saved ${extracted.files.length} files to ${destRoot} and opened ${suggested}.`,
        { accent: true, durationMs: 4500 }
      );
    } else {
      mountLivebookRoute("/");
      filesCurrentDir = destRoot;
      closeSideDrawers();
      $("files-drawer").hidden = false;
      $("btn-files").classList.add("active");
      refreshFilesDrawer();
      showToast(
        "Repository imported",
        `Saved ${extracted.files.length} files to ${destRoot}.`,
        { accent: true, durationMs: 4500 }
      );
    }
    return { destRoot, openPath, fileCount: extracted.files.length };
  } catch (err) {
    hideBusyOverlay();
    throw err;
  } finally {
    uploadInProgress = false;
  }
}

// ---------- Livebook Iframe & Initial Route ----------
let mountRouteSeq = 0;

function stripInternalRouteParams(rawRoute) {
  try {
    const raw = String(rawRoute || "/");
    const norm = raw.startsWith("/") ? raw : `/${raw}`;
    const u = new URL(norm, location.origin);
    u.searchParams.delete("__p2p");
    u.searchParams.delete("__lm_nav");
    const q = u.searchParams.toString();
    return (u.pathname || "/") + (q ? `?${q}` : "") + (u.hash || "");
  } catch {
    return "/";
  }
}

async function requestSwHostNavNonce() {
  try {
    const ctrl = navigator.serviceWorker?.controller;
    if (!ctrl) return "";
    return await new Promise((resolve) => {
      const mc = new MessageChannel();
      const timer = setTimeout(() => {
        try { mc.port1.close(); } catch {}
        resolve("");
      }, 2000);
      mc.port1.onmessage = (ev) => {
        clearTimeout(timer);
        try { mc.port1.close(); } catch {}
        resolve(ev.data?.ok && typeof ev.data.nonce === "string" ? ev.data.nonce : "");
      };
      ctrl.postMessage({ type: "livemd-mint-nav-nonce" }, [mc.port2]);
    });
  } catch {
    return "";
  }
}

function isSandboxedLivebookSubpath(rawRoute) {
  const rawStr = String(rawRoute || "/");
  if (/[\x00-\x1f\x7f]/.test(rawStr) || /^\s/.test(rawStr)) return true;
  const pathOnly = rawStr.split("?")[0].split("#")[0];
  if (pathOnly.startsWith("//") || pathOnly.includes("\\")) return true;
  const checkSegs = (candidate) => {
    const cleaned = String(candidate || "").replace(/\\/g, "/");
    const resolved = [];
    for (const rawSeg of cleaned.split("/")) {
      if (!rawSeg) continue;
      const seg = rawSeg.split(";")[0].toLowerCase();
      if (!seg || seg === ".") continue;
      if (seg === "..") return true;
      resolved.push(seg);
    }
    return (
      resolved[0] === "public" ||
      resolved[0] === "iframe" ||
      resolved[0] === "__bridge__"
    );
  };
  let cur = pathOnly;
  let converged = false;
  for (let i = 0; i < 4; i++) {
    if (checkSegs(cur)) return true;
    let next;
    try {
      next = decodeURIComponent(cur);
    } catch {
      return true;
    }
    if (next.includes("\\") || checkSegs(next)) return true;
    if (next === cur) {
      converged = true;
      break;
    }
    cur = next;
  }
  if (!converged) {
    try {
      if (decodeURIComponent(cur) !== cur) return true;
    } catch {
      return true;
    }
  }
  return false;
}

function mountLivebookRoute(route = "/") {
  const host = $("iframe-host");
  const boot = $("boot-screen");
  const norm = stripInternalRouteParams(route);
  const targetObj = new URL(`/livebook${norm}`, location.origin);
  const isP2pGuest = tabRole === "p2p-guest" && Boolean(activeP2pSid);
  const skipHostNonce = isP2pGuest || isSandboxedLivebookSubpath(norm);
  if (isP2pGuest) {
    targetObj.searchParams.set("__p2p", activeP2pSid);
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

  const seq = ++mountRouteSeq;
  const iframeRef = livebookIframe;

  return new Promise((resolve) => {
    let done = false;
    let fallbackTimer = null;
    const finish = () => {
      if (done) return;
      done = true;
      if (fallbackTimer) clearTimeout(fallbackTimer);
      iframeRef?.removeEventListener("load", finish);
      resolve();
    };
    const navigateNow = (finalUrl) => {
      if (seq !== mountRouteSeq) {
        finish();
        return;
      }
      iframeRef.addEventListener("load", finish, { once: true });
      fallbackTimer = setTimeout(finish, 4000);
      iframeRef.src = finalUrl;
    };

    if (skipHostNonce) {
      navigateNow(targetObj.pathname + targetObj.search + targetObj.hash);
      return;
    }

    requestSwHostNavNonce()
      .then((nonce) => {
        if (nonce) targetObj.searchParams.set("__lm_nav", nonce);
        navigateNow(targetObj.pathname + targetObj.search + targetObj.hash);
      })
      .catch(() => {
        navigateNow(targetObj.pathname + targetObj.search + targetObj.hash);
      });
  });
}

function mountDefaultHomeOrWelcome({ resumedPersonalSnapshot = false } = {}) {
  const savedUi = loadUiState();
  const rawSavedRoute = String(savedUi?.lastRoute || "");
  const isPoisonedP2pRoute = /(?:^|[?&])__p2p=/.test(rawSavedRoute);
  let cleanSavedRoute = isPoisonedP2pRoute ? "" : stripInternalRouteParams(rawSavedRoute);
  if (isPoisonedP2pRoute) {
    saveUiState({ lastRoute: "/" });
  }
  if (!resumedPersonalSnapshot && /^\/(?:apps\/[^/]+\/)?sessions\//.test(cleanSavedRoute)) {
    cleanSavedRoute = "/";
    saveUiState({ lastRoute: "/" });
  }
  if (tabRole === "host" && cleanSavedRoute && cleanSavedRoute !== "/") {
    return mountLivebookRoute(cleanSavedRoute);
  }
  if (tabRole === "host" && cleanSavedRoute === "/") {
    return mountLivebookRoute("/");
  }
  return mountLivebookRoute(`/open?path=${encodeURIComponent(WELCOME_PATH)}`);
}

async function openInitialNotebookOrHome({ resumedPersonalSnapshot = false } = {}) {
  // 1. Untrusted ?repo= import gate
  if (RUNTIME_CONFIG.initialRepoSpec) {
    const paintPromise = mountDefaultHomeOrWelcome({ resumedPersonalSnapshot });
    try {
      const spec = parseRepoSpec(RUNTIME_CONFIG.initialRepoSpec, {
        ref: RUNTIME_CONFIG.initialRepoRef,
        subdir: RUNTIME_CONFIG.initialRepoSubdir,
      });
      const providerTitle = spec.provider === "gitlab" ? "GitLab Repository" : "GitHub Repository";
      const accepted = await confirmExternalImport({
        kind: providerTitle,
        target: `${spec.displayLabel} (${spec.canonicalUrl})`,
        summary: `Import files from this public repository into /home/user/imported/${spec.projectSlug}?`,
      });
      if (accepted) {
        await importRepoIntoWorkspace(spec);
      }
    } catch (err) {
      showToast("Could not import repository", err?.message || String(err), { durationMs: 6500 });
    }
    return paintPromise;
  }

  // 2. Untrusted ?url= import gate
  if (RUNTIME_CONFIG.initialNotebookUrl) {
    const paintPromise = mountDefaultHomeOrWelcome({ resumedPersonalSnapshot });
    try {
      const validated = validateExternalNotebookUrl(RUNTIME_CONFIG.initialNotebookUrl, {
        allowLocalHttp: RUNTIME_CONFIG.isLocal,
      });
      const accepted = await confirmExternalImport({
        kind: "External Notebook URL",
        target: validated.fetchUrl,
        summary: `Download ${validated.fileName} from ${validated.displayHost} and save into /home/user/imported/?`,
      });
      if (accepted) {
        const res = await callHostRpc("importUrl", { url: RUNTIME_CONFIG.initialNotebookUrl });
        mountLivebookRoute(`/open?path=${encodeURIComponent(res.path)}`);
        showToast("Notebook loaded", `Saved to ${res.path}`, { durationMs: 3500 });
      }
    } catch (err) {
      showToast("Could not load URL", err?.message || String(err), { durationMs: 6500 });
    }
    return paintPromise;
  }

  // 3. Untrusted #notebook= / #repro= zero-server fragment import gate
  if (hasNotebookFragment(RUNTIME_CONFIG.initialHashRaw)) {
    const paintPromise = mountDefaultHomeOrWelcome({ resumedPersonalSnapshot });
    try {
      const decoded = await decodeNotebookFragment(RUNTIME_CONFIG.initialHashRaw);
      const byteLen = new TextEncoder().encode(decoded.text).byteLength;
      const accepted = await confirmExternalImport({
        kind: decoded.kind === "repro" ? "Shared Repro Notebook Link" : "Shared Notebook Link",
        target: `${decoded.filename} (${formatBytes(byteLen)})`,
        summary: "Save this embedded URL notebook into /home/user/imported/ and open it in Livebook?",
      });
      if (accepted) {
        const safeName = decoded.filename.replace(/[\\/\0\r\n]/g, "_").trim() || "notebook.livemd";
        const dest = normalizeGuestPath(`/home/user/imported/${safeName}`);
        const bytes = new TextEncoder().encode(decoded.text);
        const buf = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
        await callHostRpc("writeFile", { path: dest, bytes: buf }, tabRole === "peer" ? [buf] : []);
        mountLivebookRoute(`/open?path=${encodeURIComponent(dest)}`);
        showToast("Shared notebook opened", `Saved to ${dest}`, { durationMs: 3500 });
      }
      // Clear fragment from URL bar after handling
      try {
        history.replaceState(null, "", location.pathname + location.search);
      } catch {}
    } catch (err) {
      showToast("Could not decode shared link", err?.message || String(err), { durationMs: 6500 });
    }
    return paintPromise;
  }

  // 4. Explicit local ?path= inside workspace
  if (RUNTIME_CONFIG.initialNotebookPath) {
    try {
      const p = normalizeGuestPath(RUNTIME_CONFIG.initialNotebookPath);
      return mountLivebookRoute(`/open?path=${encodeURIComponent(p)}`);
    } catch (err) {
      showToast("Invalid notebook path", err?.message || String(err), { durationMs: 5000 });
    }
  }

  return mountDefaultHomeOrWelcome({ resumedPersonalSnapshot });
}

// ---------- Pre-Patched Wasm & 3-Tier Snapshot Pipeline (P0-5) ----------
function getAllowedManifestOrigins() {
  return RUNTIME_CONFIG.isLocal
    ? Array.from(new Set([location.origin, RUNTIME_CONFIG.imagesOrigin].filter(Boolean)))
    : [RUNTIME_CONFIG.imagesOrigin].filter(Boolean);
}

function getCompiledKernelModule(manifest) {
  const kInfo = manifest?.kernels?.smp || (configuredCpus === 1 ? manifest?.kernels?.up : null);
  const url = kInfo?.url;
  if (!url || typeof WebAssembly === "undefined") return Promise.resolve(null);

  const expectedSha =
    typeof kInfo.sha256 === "string" && kInfo.sha256.trim() ? kInfo.sha256.trim().toLowerCase() : "";
  const cacheKey = `${url}|${expectedSha || manifest?.version || ""}`;
  if (compiledKernelCache.has(cacheKey)) return compiledKernelCache.get(cacheKey);

  const promise = (async () => {
    try {
      const resp = await fetch(url, { mode: "cors", cache: "force-cache" });
      if (!resp.ok) {
        compiledKernelCache.delete(cacheKey);
        return null;
      }
      const bytes = new Uint8Array(await resp.arrayBuffer());
      if (expectedSha) {
        if (!/^[a-f0-9]{64}$/.test(expectedSha)) {
          compiledKernelCache.delete(cacheKey);
          return null;
        }
        const actualSha = await sha256Hex(bytes);
        if (actualSha !== expectedSha) {
          compiledKernelCache.delete(cacheKey);
          return null;
        }
      }
      return await WebAssembly.compile(bytes);
    } catch {
      compiledKernelCache.delete(cacheKey);
      return null;
    }
  })();

  compiledKernelCache.set(cacheKey, promise);
  return promise;
}

function collectActiveManifestSnapShas(manifest) {
  const shas = new Set();
  const pb = manifest?.preboot;
  if (pb?.rawSha256) shas.add(pb.rawSha256);
  if (pb?.sha256) shas.add(pb.sha256);
  return shas;
}

function scheduleBackgroundOpfsCacheFromUrl(presetKey, sha256, versionedUrl, expectedBytes, paintPromise) {
  if (!versionedUrl || !sha256 || !isOpfsSnapCacheSupported()) return;
  const activeShas = collectActiveManifestSnapShas(activeManifest);
  const myGen = bootGen;

  const runWarmCache = async () => {
    if (myGen !== bootGen) return;
    let res = null;
    try {
      const resolvedUrl = new URL(versionedUrl, location.href);
      const isSameOrigin = resolvedUrl.origin === location.origin;
      res = await fetch(
        versionedUrl,
        isSameOrigin
          ? { cache: "only-if-cached", mode: "same-origin" }
          : { cache: "force-cache", mode: "cors", credentials: "omit" }
      );
      if (myGen !== bootGen || !res.ok || !res.body) {
        res?.body?.cancel?.().catch(() => {});
        return;
      }
      const ok = await writeCachedSnapStream(presetKey, sha256, res.body, {
        expectedBytes,
        activeShas,
        onLog: logBoot,
      });
      if (ok && myGen === bootGen) {
        logBoot(`[opfs-cache] Warmed OPFS snapshot cache for instant repeat boots`);
      }
    } catch {
      if (res?.body && !res.body.locked) {
        res.body.cancel().catch(() => {});
      }
    }
  };

  Promise.resolve(paintPromise)
    .then(() => {
      if (myGen !== bootGen) return;
      if (typeof requestIdleCallback === "function") {
        requestIdleCallback(() => void runWarmCache(), { timeout: 3000 });
      } else {
        setTimeout(() => void runWarmCache(), 250);
      }
    })
    .catch(() => {});
}

async function readOpfsCachedSnapBytesLegacy(opfsPath) {
  const parts = String(opfsPath || "").split("/").filter(Boolean);
  if (parts.length !== 2 || parts[0] !== OPFS_SNAP_CACHE_DIR) {
    throw new Error("Invalid OPFS snapshot cache path");
  }
  const root = await navigator.storage.getDirectory();
  const dir = await root.getDirectoryHandle(parts[0], { create: false });
  const fh = await dir.getFileHandle(parts[1], { create: false });
  const file = await fh.getFile();
  return new Uint8Array(await file.arrayBuffer());
}

// ---------- Host VM Lifecycle (Boot, Resume, Suspend, Reboot) ----------
function buildKernelOptions({
  manifest,
  cpus,
  restoreSnap = null,
  compiledKernel = null,
  includePostgres = undefined,
}) {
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
  const pg = manifest.images?.postgres;

  const isAlignedBlockBytes = (b) =>
    typeof b === "number" && Number.isSafeInteger(b) && b > 0 && b % 512 === 0;

  const debIdentity = deb.identity || manifest?.preboot?.debianIdentity || "";
  const debCanLazyOpen = isAlignedBlockBytes(deb.bytes) && Boolean(debIdentity);
  const distroSpec = {
    kind: "http",
    url: deb.url,
    readOnly: true,
    prefetch: false,
    ...(deb.sha256 ? { sha256: deb.sha256 } : {}),
    ...(debCanLazyOpen ? { size: deb.bytes, identity: debIdentity, lazyOpen: true } : {}),
  };

  const rtCanLazyOpen = isAlignedBlockBytes(rt.bytes) && Boolean(rt.sha256);
  const runtimeDiskSpec = {
    kind: "http",
    url: rt.url,
    readOnly: true,
    ...(rt.sha256 ? { sha256: rt.sha256 } : {}),
    ...(rtCanLazyOpen ? { size: rt.bytes, lazyOpen: true } : {}),
  };

  const disks = [
    runtimeDiskSpec,
    {
      kind: "data",
      template: "bundled",
      backend: "opfs",
      name: "livemd_system",
      size: 4 * 1024 * 1024 * 1024, // 4 GiB sparse OPFS system and Mix/Hex/uv cache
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
  ];

  // Opt-in lazy PostgreSQL 17 EROFS (/dev/wde) when available and compatible with snapshot disk slots
  const includePostgresSlot = Boolean(
    pg?.url &&
      (typeof includePostgres === "boolean"
        ? includePostgres
        : !restoreSnap || manifest?.preboot?.hasPostgresSlot === true)
  );
  if (includePostgresSlot) {
    const pgCanLazyOpen = isAlignedBlockBytes(pg.bytes) && Boolean(pg.sha256);
    disks.push({
      kind: "http",
      url: pg.url,
      readOnly: true,
      ...(pg.sha256 ? { sha256: pg.sha256 } : {}),
      ...(pgCanLazyOpen ? { size: pg.bytes, lazyOpen: true } : {}),
    });
  }
  activeVmHasPostgresSlot = includePostgresSlot;

  return {
    ...(compiledKernel ? { kernel: compiledKernel } : {}),
    distro: distroSpec,
    disks,
    memoryMiB: 2048,
    memoryFallbackMiB: [1024, 512],
    worker: true,
    ...(restoreSnap ? { transferRestore: true, restore: restoreSnap } : {}),
    cpus,
    shm: true,
    net: netSpec,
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

function buildLivebookStartCmd() {
  const { secretKeyBase, freshCookie } = generateBrowserEntropyPayload();
  const safeSecret =
    secretKeyBase && /^[a-f0-9]{64,256}$/i.test(secretKeyBase)
      ? secretKeyBase
      : Array.from(crypto.getRandomValues(new Uint8Array(64)), (b) => b.toString(16).padStart(2, "0")).join("");
  const safeCookie =
    freshCookie && /^[a-f0-9]{32,128}$/i.test(freshCookie)
      ? freshCookie
      : Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");
  return (
    'rm -f /tmp/livebook-rpc.env /tmp/.livemd_entropy_rotated\n' +
    'export HOME="/data/livebook_home"\n' +
    'export MIX_HOME="/data/mix"\n' +
    'export HEX_HOME="/data/hex"\n' +
    'export XDG_CACHE_HOME="/data/cache"\n' +
    'export PYTHONX_CACHE_DIR="/data/cache/pythonx"\n' +
    (guestPkgRelayReady ? 'export HEX_MIRROR="http://127.0.0.1:4098/hex"\n' : "") +
    'export LIVEBOOK_HOME="/home/user"\n' +
    'export LIVEBOOK_DATA_PATH="/home/user/.livebook"\n' +
    `export LIVEBOOK_SECRET_KEY_BASE="${safeSecret}"\n` +
    `export LIVEBOOK_COOKIE="${safeCookie}"\n` +
    `export RELEASE_COOKIE="${safeCookie}"\n` +
    'export LIVEBOOK_PORT="8080"\n' +
    'export LIVEBOOK_IFRAME_PORT="8081"\n' +
    'export LIVEBOOK_IP="127.0.0.1"\n' +
    'export LIVEBOOK_BASE_URL_PATH="/livebook"\n' +
    `export LIVEBOOK_IFRAME_URL="${location.origin}/livebook/iframe/v6.html"\n` +
    'export LIVEBOOK_TOKEN_ENABLED="false"\n' +
    'export LIVEBOOK_SHUTDOWN_ENABLED="false"\n' +
    'export LIVEBOOK_DEFAULT_RUNTIME="standalone"\n' +
    'export LIVEBOOK_UPDATE_INSTRUCTIONS_URL="https://livemd.page"\n' +
    'setsid sh -c \'echo $$ > /tmp/livebook-sup.pid; while true; do /opt/livemd/bin/livemd-server; sleep 1; done\' </dev/null >/tmp/livebook.log 2>&1 &\n'
  );
}

function canUsePublicPreboot(manifest) {
  if (RUNTIME_CONFIG.noPreboot) return false;
  const pb = manifest?.preboot;
  if (!pb || (!pb.url && !pb.rawUrl) || (!pb.sha256 && !pb.rawSha256)) return false;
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
        'for _d in wdc wdd; do\n' +
        '  if [ -b "/dev/$_d" ] && [ "$(cat "/sys/block/$_d/ro" 2>/dev/null)" = "0" ]; then\n' +
        '    blockdev --flushbufs "/dev/$_d" 2>/dev/null || true\n' +
        '  fi\n' +
        'done\n' +
        'mkdir -p /data /home/user /mnt/local\n' +
        'if [ -b /dev/wdc ] && [ "$(cat /sys/block/wdc/ro 2>/dev/null)" = "0" ] && ! mountpoint -q /data; then\n' +
        '  o=noatime,commit=1\n' +
        '  [ "$(cat /sys/class/block/wdc/queue/discard_max_bytes 2>/dev/null)" -gt 0 ] 2>/dev/null && o=$o,discard\n' +
        '  mount -t ext4 -o "$o" /dev/wdc /data 2>/dev/null || mount -t ext4 /dev/wdc /data 2>/dev/null || true\n' +
        'fi\n' +
        'if mountpoint -q /data; then\n' +
        '  [ -x /usr/bin/kwbox ] && /usr/bin/kwbox growfs /dev/wdc /data >/dev/null 2>&1 || true\n' +
        '  mkdir -p /data/workspace /data/mix /data/hex /data/cache/pythonx /data/livebook /data/livebook_home\n' +
        '  rm -rf /workspace && ln -sfn /data/workspace /workspace\n' +
        '  echo "OPFS_OK $(df -h /data | awk \'NR==2{print $2}\')"\n' +
        'else\n' +
        '  mkdir -p /workspace /data/mix /data/hex /data/cache/pythonx /data/livebook /data/livebook_home\n' +
        '  echo "TMPFS"\n' +
        'fi\n' +
        'if [ -b /dev/wdd ] && [ "$(cat /sys/block/wdd/ro 2>/dev/null)" = "0" ] && ! mountpoint -q /home/user; then\n' +
        '  o=noatime,commit=1\n' +
        '  [ "$(cat /sys/class/block/wdd/queue/discard_max_bytes 2>/dev/null)" -gt 0 ] 2>/dev/null && o=$o,discard\n' +
        '  mount -t ext4 -o "$o" /dev/wdd /home/user 2>/dev/null || mount -t ext4 /dev/wdd /home/user 2>/dev/null || true\n' +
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
    throw new Error(`Post-restore drive mount failed (${mnt.stderr || mnt.stdout})`);
  }
  const opfsMatch = (mnt.stdout || "").match(/OPFS_OK\s+(\S+)/);
  metrics.storageState = opfsMatch ? `OPFS (${opfsMatch[1]})` : "Memory (/data)";
  if (!parsePersonalDf(mnt.stdout)) {
    metrics.personalPersistent = false;
    metrics.personalStorageState = "Memory (/home/user)";
  }
}

async function registerHostBridge(targetVm) {
  hostBridge?.destroy?.();
  hostBridgeId = `${tabId}:${++hostBridgeSeq}`;
  hostBridge = createLivebookHostBridge({
    vm: targetVm,
    port: 8080,
    iframePort: 8081,
    transport: livebookTransport,
    getIframeWindow: () => livebookIframe?.contentWindow || null,
    onRpc: handleIncomingRpcFromPeer,
    onServerDown: ensureLivebookRunning,
  });
  await hostBridge.registerAsHost();
  claimSwOpfsOwner();
  if (livebookReady) broadcastHostState();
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
    const res = await vm.exec("sh", ["-c", LIVEBOOK_STOP_CMD + buildLivebookStartCmd()], { user: "root" });
    if ((res.exitCode ?? res.code) !== 0) {
      throw new Error(`Livebook restart failed (${res.stderr || res.stdout})`);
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

async function restartLivebookManual() {
  if (tabRole !== "host" || !vm || !vmReady || vmSuspended || suspendInProgress) {
    showToast("Host tab action", "Switch to the Host tab to restart Livebook.");
    return;
  }
  const steps = [
    "Stopping Livebook process",
    "Rotating session secret",
    "Starting Livebook server",
    "Waiting for Livebook health",
  ];
  showBusyOverlay("Restarting Livebook", steps, 0);
  setTopStatus("busy", "Restarting Livebook...");
  try {
    await vm.exec("sh", ["-c", LIVEBOOK_STOP_CMD], { user: "root" });
    updateBusyOverlayStep(1);
    const startCmd = buildLivebookStartCmd();
    updateBusyOverlayStep(2);
    const res = await vm.exec("sh", ["-c", startCmd], { user: "root" });
    if ((res.exitCode ?? res.code) !== 0) {
      throw new Error((res.stderr || res.stdout || "Livebook start command failed").trim());
    }
    updateBusyOverlayStep(3);
    await waitForLivebookHealth(45000);
    await vm.exec("sh", ["-c", PROTECT_LIVEBOOK_OOM_CMD], { user: "root" }).catch(() => {});
    livebookReady = true;
    setTopStatus("ready", `Host, ${metrics.cpus} vCPUs`);
    hideBusyOverlay();
    mountLivebookRoute("/");
    showToast("Livebook restarted", "Livebook is running with a fresh session secret.", { durationMs: 3500 });
  } catch (err) {
    hideBusyOverlay();
    setTopStatus("error", "Livebook error");
    showToast("Could not restart Livebook", err?.message || String(err), { durationMs: 6000 });
  }
}

async function waitForVmStopBounded(targetVm, timeoutMs = 15000) {
  if (!targetVm || typeof targetVm.stop !== "function") return true;
  let timer = null;
  let timedOut = false;
  try {
    await Promise.race([
      Promise.resolve().then(() => targetVm.stop()),
      new Promise((resolve) => {
        timer = setTimeout(() => {
          timedOut = true;
          resolve();
        }, Math.max(250, Number(timeoutMs) || 15000));
      }),
    ]);
    return !timedOut;
  } catch {
    return !timedOut;
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

function hasOpfsDiskLockContention(targetVm) {
  if (typeof navigator === "undefined" || !navigator.storage) return false;
  const disks = Array.isArray(targetVm?.disks) ? targetVm.disks : [];
  for (const d of disks) {
    if (!d || (d.name !== "livemd_system" && d.name !== "livemd_drive")) continue;
    const notice = String(d.notice || "");
    if (/NoModificationAllowedError|in use|another tab|DiskInUse|lock/i.test(notice)) {
      return true;
    }
    if (d.persistent === false && !/unsupported|unavailable|private|incognito/i.test(notice)) {
      return true;
    }
  }
  return false;
}

async function createKernelWithOpfsRetry(buildOptionsFn, maxRetries = 2) {
  for (let attempt = 0; ; attempt++) {
    let candidateVm;
    try {
      candidateVm = await createKernel(await buildOptionsFn());
    } catch (err) {
      const isLockErr =
        err?.name === "NoModificationAllowedError" ||
        /NoModificationAllowedError|DiskInUse|in use|another tab/i.test(String(err?.message || ""));
      if (isLockErr && attempt < maxRetries) {
        logBoot(`OPFS lock contention during boot, retrying (${attempt + 1}/${maxRetries})...`);
        await new Promise((r) => setTimeout(r, 400));
        continue;
      }
      throw err;
    }
    if (attempt < maxRetries && hasOpfsDiskLockContention(candidateVm)) {
      logBoot(`OPFS drive temporarily locked, retrying (${attempt + 1}/${maxRetries})...`);
      const stopped = await waitForVmStopBounded(candidateVm, 5000);
      if (!stopped) return candidateVm;
      await new Promise((r) => setTimeout(r, 400));
      continue;
    }
    return candidateVm;
  }
}

async function tryPublicPrebootRestore(manifest) {
  if (!canUsePublicPreboot(manifest)) return false;
  const pb = manifest.preboot;
  const tStart = performance.now();
  const targetCpus = pb.cpus || configuredCpus;
  const sessionEntropy = generateBrowserEntropyPayload();
  const kernelModPromise = getCompiledKernelModule(manifest);
  setBootHeadline("Loading pre-warmed Livebook snapshot...");

  let snapTier = "";
  let vmMs = 0;
  let warmUrlForPostPaint = null;
  let rawBytesForPostPaint = null;

  try {
    const compiledKernel = await kernelModPromise;

    // Tier 1 (Warm OPFS): 0 network, 0 zstd, 0 main-thread RAM copy when worker OPFS restore is supported
    if (pb.rawSha256 && isOpfsSnapCacheSupported()) {
      const hit = await getCachedSnapPath("livebook", pb.rawSha256, pb.rawBytes || null);
      if (hit) {
        setBootHeadline("Restoring Livebook from local OPFS cache...");
        const tVm = performance.now();
        try {
          vm = await createKernelWithOpfsRetry(
            () =>
              buildKernelOptions({
                manifest,
                cpus: targetCpus,
                restoreSnap: { kind: "opfs", path: hit.path, sha256: pb.rawSha256 },
                compiledKernel,
              }),
            2
          );
          vmMs = Math.round(performance.now() - tVm);
          snapTier = "opfs-direct";
        } catch (opfsErr) {
          const isUnsupportedSpec =
            opfsErr instanceof TypeError ||
            /memory|unsupported restore/i.test(String(opfsErr?.message || ""));
          if (isUnsupportedSpec) {
            try {
              const cachedBytes = await readOpfsCachedSnapBytesLegacy(hit.path);
              const actualSha = await sha256Hex(cachedBytes);
              if (!hasKwsnMagic(cachedBytes) || actualSha !== pb.rawSha256.toLowerCase()) {
                throw new Error("Corrupt cached OPFS snapshot SHA-256 mismatch");
              }
              const decoded = decodeSnapshot(cachedBytes);
              vm = await createKernel(
                buildKernelOptions({
                  manifest,
                  cpus: targetCpus,
                  restoreSnap: decoded,
                  compiledKernel,
                })
              );
              vmMs = Math.round(performance.now() - tVm);
              snapTier = "opfs-cached";
            } catch (legacyErr) {
              if (isCorruptSnapshotRestoreError(legacyErr)) {
                await removeCachedSnap("livebook", pb.rawSha256, { expectedBytes: pb.rawBytes || null });
              }
              logBoot(`OPFS cache skipped (${legacyErr?.message || legacyErr}), falling back to network...`);
            }
          } else {
            if (isCorruptSnapshotRestoreError(opfsErr)) {
              await removeCachedSnap("livebook", pb.rawSha256, { expectedBytes: pb.rawBytes || null });
            }
            logBoot(`OPFS restore skipped (${opfsErr?.message || opfsErr}), falling back to network...`);
          }
        }
      }
    }

    // Tier 2 (Cold Native Stream): Browser C++ Content-Encoding zstd/br streaming into unkernel worker
    if (!vm && pb.rawSha256) {
      const nativeUrl = resolveNativePrebootUrl(pb, RUNTIME_CONFIG.manifestUrl);
      if (nativeUrl) {
        setBootHeadline("Streaming pre-warmed Livebook snapshot...");
        const tVm = performance.now();
        try {
          vm = await createKernelWithOpfsRetry(
            () =>
              buildKernelOptions({
                manifest,
                cpus: targetCpus,
                restoreSnap: { kind: "url", url: nativeUrl, sha256: pb.rawSha256 },
                compiledKernel,
              }),
            2
          );
          vmMs = Math.round(performance.now() - tVm);
          snapTier = "http-native-stream";
          if (isOpfsSnapCacheSupported()) {
            warmUrlForPostPaint = nativeUrl;
          }
        } catch (urlErr) {
          logBoot(`Direct stream skipped (${urlErr?.message || urlErr}), using zstd worker...`);
        }
      }
    }

    // Tier 3 (Off-Main-Thread zstd_worker.js Fallback): SHA-256 verified fetch + worker decompress
    if (!vm) {
      if (!pb.url || !pb.sha256) {
        throw new Error("Missing fallback zstd preboot snapshot metadata");
      }
      const { bytes: zstBytes, cached } = await fetchPrebootSnapshotBytes(
        pb,
        ({ cached: isHit, loaded, total }) => {
          if (isHit) {
            setBootHeadline("Loading cached Livebook snapshot...");
          } else if (total > 0) {
            setBootHeadline(
              `Downloading instant snapshot (${(loaded / 1048576).toFixed(1)} / ${(total / 1048576).toFixed(1)} MB)...`
            );
          } else {
            setBootHeadline(`Downloading instant snapshot (${(loaded / 1048576).toFixed(1)} MB)...`);
          }
        }
      );
      const tFetch = Math.round(performance.now() - tStart);
      logBoot(
        `${cached ? "Loaded cached" : "Downloaded"} instant snapshot (${(zstBytes.byteLength / 1048576).toFixed(
          1
        )} MB) in ${tFetch} ms`
      );

      setBootHeadline("Decompressing snapshot off main thread...");
      const tDec = performance.now();
      const { bytes: rawBytes } = await decompressZstdOffMainThread(zstBytes, {
        expectedCompressedSha256: pb.sha256,
        expectedRawSha256: pb.rawSha256 || null,
      });
      const decoded = decodeSnapshot(rawBytes);
      logBoot(`Decompressed snapshot in ${Math.round(performance.now() - tDec)} ms`);

      setBootHeadline("Restoring Livebook runtime...");
      const tVm = performance.now();
      vm = await createKernel(
        buildKernelOptions({
          manifest,
          cpus: targetCpus,
          restoreSnap: decoded,
          compiledKernel,
        })
      );
      vmMs = Math.round(performance.now() - tVm);
      snapTier = "zstd-worker";
      if (pb.rawSha256 && isOpfsSnapCacheSupported()) {
        rawBytesForPostPaint = rawBytes;
      }
    }

    await mountOpfsDrivesAfterPreboot();
    vmReady = true;
    metrics.cpus = vm.stats()?.cpus || configuredCpus;
    inspectAndSyncTempStorageBanner(vm);

    attachHostPkgProxy(vm);
    void checkGuestPkgRelayAvailable(vm);
    aiAssistant?.syncVmBridge?.();

    const hasWelcome = await vm.exec("test", ["-f", WELCOME_PATH], { user: "root" });
    if ((hasWelcome.exitCode ?? hasWelcome.code) !== 0) {
      await hostWriteFileBytes(WELCOME_PATH, new TextEncoder().encode(WELCOME_LIVEMD));
    }

    // P0-3: Reseed kernel /dev/urandom + BEAM :rand + LivebookWeb.Endpoint secret_key_base BEFORE iframe mount
    await runPrePaintEntropyReseed(vm, sessionEntropy);

    await registerHostBridge(vm);
    await waitForLivebookHealth(12000);
    livebookReady = true;
    void refreshPostgresUiState();

    const totalMs = Math.round(performance.now() - tStart);
    logBoot(
      `Instant boot ready in ${totalMs} ms (${snapTier}, VM restore ${vmMs} ms, /home/user ${metrics.personalStorageState})`
    );
    setTopStatus("ready", `Host, ${metrics.cpus} vCPUs`);
    updateDriveIndicators();
    broadcastHostState();

    const paintPromise = await openInitialNotebookOrHome();
    if (warmUrlForPostPaint && pb.rawSha256) {
      scheduleBackgroundOpfsCacheFromUrl(
        "livebook",
        pb.rawSha256,
        warmUrlForPostPaint,
        pb.rawBytes || null,
        paintPromise
      );
    } else if (rawBytesForPostPaint && pb.rawSha256) {
      const activeShas = collectActiveManifestSnapShas(manifest);
      const bytesToCache = rawBytesForPostPaint;
      rawBytesForPostPaint = null;
      Promise.resolve(paintPromise)
        .then(() =>
          writeCachedSnap("livebook", pb.rawSha256, bytesToCache, {
            expectedBytes: pb.rawBytes || null,
            activeShas,
            onLog: logBoot,
            preverifiedSha256: pb.rawSha256,
          })
        )
        .catch(() => {});
    }

    startMaintenanceTimers();
    setTimeout(() => checkForUpdatesNow(false), 3000);
    return true;
  } catch (err) {
    console.warn("[preboot restore failed, falling back to cold boot]", err);
    detachHostPkgProxy();
    const staleVm = vm;
    vm = null;
    vmReady = false;
    aiAssistant?.syncVmBridge?.();
    hostBridge?.destroy?.();
    hostBridge = null;
    const stoppedCleanly = await waitForVmStopBounded(staleVm, 5000);
    if (!stoppedCleanly) {
      logBoot("Previous VM worker did not stop cleanly, reloading page...");
      location.reload();
      return new Promise(() => {});
    }
    if (pb.url && (err?.integrityError || isCorruptSnapshotRestoreError(err))) {
      await evictPrebootCache(pb.url);
    }
    logBoot(`Instant snapshot skipped (${err?.message || err}), booting fresh...`);
    return false;
  }
}

async function waitForLivebookHealth(timeoutMs = 60000, targetVm = vm) {
  const start = performance.now();
  while (performance.now() - start < timeoutMs) {
    if (!targetVm) throw new Error("VM stopped");
    try {
      const r = await targetVm.fetch("http://127.0.0.1:8080/public/health");
      if (r.status === 200) return true;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  const logOut = await targetVm.exec("tail", ["-n", "30", "/tmp/livebook.log"], { user: "root" }).catch(() => ({ stdout: "" }));
  throw new Error(`Livebook did not become ready in time.\n${logOut.stdout || ""}`);
}

async function startAsHost({ fresh = false } = {}) {
  bootGen++;
  tabRole = "host";
  lastSeenHostBridgeId = "";
  vmSuspended = false;
  livebookReady = false;
  pgRunning = false;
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
  const allowedOrigins = getAllowedManifestOrigins();

  // 1. Try resuming a single saved VM snapshot if compatible
  if (!freshRequested) {
    const saved = await loadVmSession();
    const canResume =
      saved?.meta?.version === 1 &&
      saved?.meta?.manifest?.images?.debian?.url &&
      saved?.meta?.manifest?.images?.runtime?.url &&
      validateManifestOrigins(saved.meta.manifest, allowedOrigins).ok &&
      saved?.bytes?.byteLength > 0 &&
      saved.meta.netEnabled === Boolean(configuredWispUrl) &&
      saved.meta.mac === configuredMac;

    if (canResume) {
      activeManifest = saved.meta.manifest;
      setBootHeadline("Resuming saved Livebook session...");
      logBoot("Found local VM snapshot, restoring...");
      try {
        const t0 = performance.now();
        const compiledKernel = await getCompiledKernelModule(activeManifest);
        const includeSavedPg =
          typeof saved.meta.hasPostgresSlot === "boolean" ? saved.meta.hasPostgresSlot : undefined;
        let resumeBytes = saved.bytes;
        vm = await createKernelWithOpfsRetry(
          async () => {
            if (!resumeBytes || resumeBytes.byteLength === 0) {
              const reloaded = await loadVmSession();
              resumeBytes = reloaded?.bytes || null;
            }
            if (!resumeBytes || resumeBytes.byteLength === 0) {
              throw new Error("Saved session buffer unavailable for retry");
            }
            return buildKernelOptions({
              manifest: activeManifest,
              cpus: saved.meta.cpus || configuredCpus,
              restoreSnap: decodeSnapshot(resumeBytes),
              compiledKernel,
              includePostgres: includeSavedPg,
            });
          },
          2
        );
        await clearVmSession();
        vmReady = true;
        metrics.cpus = vm.stats()?.cpus || configuredCpus;
        metrics.storageState = "OPFS (resumed)";
        logBoot(`Resumed VM in ${Math.round(performance.now() - t0)} ms`);

        await vm.exec("sh", ["-c", ENABLE_ZRAM_SWAP_CMD + PROTECT_LIVEBOOK_OOM_CMD], { user: "root" }).catch(() => {});
        await hostRefreshDriveStats();
        attachHostPkgProxy(vm);
        void checkGuestPkgRelayAvailable(vm);
        aiAssistant?.syncVmBridge?.();

        await registerHostBridge(vm);
        try {
          await waitForLivebookHealth(10000);
        } catch {
          await ensureLivebookRunning();
        }
        livebookReady = true;
        void refreshPostgresUiState();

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

  // 2. Fetch manifest and try 3-tier public pre-warmed snapshot restore
  const fetchedManifest = await fetchImageManifest(RUNTIME_CONFIG.manifestUrl, 4500, { allowedOrigins });
  const pinned = getPinnedManifest({ allowedOrigins });
  let candidateManifest = fetchedManifest || pinned || buildFallbackManifest(RUNTIME_CONFIG);
  if (!validateManifestOrigins(candidateManifest, allowedOrigins).ok) {
    setPinnedManifest(null);
    candidateManifest = buildFallbackManifest(RUNTIME_CONFIG);
    if (!validateManifestOrigins(candidateManifest, allowedOrigins).ok) {
      setTopStatus("error", "Manifest blocked");
      setBootHeadline("Image manifest origin validation failed.");
      return;
    }
  }
  activeManifest = candidateManifest;
  setPinnedManifest(activeManifest);

  if (await tryPublicPrebootRestore(activeManifest)) {
    return;
  }

  // 3. Cold boot fallback
  setBootHeadline("Booting aarch64 Linux kernel...");
  const tBoot = performance.now();
  try {
    const compiledKernel = await getCompiledKernelModule(activeManifest);
    vm = await createKernelWithOpfsRetry(
      () =>
        buildKernelOptions({
          manifest: activeManifest,
          cpus: configuredCpus,
          restoreSnap: null,
          compiledKernel,
        }),
      2
    );
  } catch (err) {
    setTopStatus("error", "Boot failed");
    setBootHeadline(`Kernel boot failed (${err.message})`);
    logBoot(String(err.stack || err));
    return;
  }

  metrics.cpus = vm.stats()?.cpus || configuredCpus;
  logBoot(`Booted aarch64 Linux (${metrics.cpus} vCPUs) in ${Math.round(performance.now() - tBoot)} ms`);

  // Mount /opt/livemd (EROFS /dev/wdb), /data (4 GiB OPFS /dev/wdc), and /home/user (8..32 GiB OPFS /dev/wdd)
  setBootHeadline("Mounting Elixir, Livebook, Pythonx, and OPFS drives...");
  const tMnt = performance.now();
  const mnt = await vm.exec(
    "sh",
    [
      "-c",
      'set -e\n' +
        'mkdir -p /opt/livemd /data /home/user /mnt/local\n' +
        'mountpoint -q /opt/livemd || mount -t erofs -o ro /dev/wdb /opt/livemd\n' +
        'if [ -b /dev/wdc ] && [ "$(cat /sys/block/wdc/ro 2>/dev/null)" = "0" ]; then\n' +
        '  if ! mountpoint -q /data; then\n' +
        '    o=noatime,commit=1\n' +
        '    [ "$(cat /sys/class/block/wdc/queue/discard_max_bytes 2>/dev/null)" -gt 0 ] 2>/dev/null && o=$o,discard\n' +
        '    mount -t ext4 -o "$o" /dev/wdc /data 2>/dev/null || mount -t ext4 /dev/wdc /data 2>/dev/null || true\n' +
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
        'if [ -b /dev/wdd ] && [ "$(cat /sys/block/wdd/ro 2>/dev/null)" = "0" ]; then\n' +
        '  if ! mountpoint -q /home/user; then\n' +
        '    o=noatime,commit=1\n' +
        '    [ "$(cat /sys/class/block/wdd/queue/discard_max_bytes 2>/dev/null)" -gt 0 ] 2>/dev/null && o=$o,discard\n' +
        '    mount -t ext4 -o "$o" /dev/wdd /home/user 2>/dev/null || mount -t ext4 /dev/wdd /home/user 2>/dev/null || true\n' +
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
        'export PATH="/opt/livemd/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:/opt/livemd/python/bin:/opt/postgres/bin:/run/kw/bin:$PATH"\n' +
        'export ELIXIR_ERL_OPTIONS="+fnu"\n' +
        'export ERL_LIBS="/opt/livemd/apps"\n' +
        'export MIX_HOME="/data/mix"\n' +
        'export HEX_HOME="/data/hex"\n' +
        'export XDG_CACHE_HOME="/data/cache"\n' +
        'export PYTHONX_CACHE_DIR="/data/cache/pythonx"\n' +
        'export PYTHONX_DL_PATH="/opt/livemd/python/lib/libpython3.13.so"\n' +
        'export PYTHONX_HOME="/opt/livemd/python"\n' +
        'export PYTHONX_EXECUTABLE="/opt/livemd/python/bin/python3.13"\n' +
        'if [ -x /usr/local/bin/llm-vsock-relay ] && (ss -tln 2>/dev/null | grep -q ":4098 " || grep -qi ":1002 " /proc/net/tcp 2>/dev/null); then\n' +
        '  export HEX_MIRROR="http://127.0.0.1:4098/hex"\n' +
        'fi\n' +
        'EOF\n' +
        ENABLE_ZRAM_SWAP_CMD,
    ],
    { user: "root" }
  );

  if ((mnt.exitCode ?? mnt.code) !== 0) {
    setTopStatus("error", "Mount failed");
    setBootHeadline(`Mount failed (${mnt.stderr || mnt.stdout})`);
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
  inspectAndSyncTempStorageBanner(vm);
  logBoot(
    `Mounted /opt/livemd, /data (${metrics.storageState}), /home/user (${metrics.personalStorageState}) in ${Math.round(
      performance.now() - tMnt
    )} ms`
  );

  attachHostPkgProxy(vm);
  await checkGuestPkgRelayAvailable(vm);
  aiAssistant?.syncVmBridge?.();

  // Mix browser CSPRNG entropy into /dev/urandom on cold boot as well
  const coldEntropy = generateBrowserEntropyPayload();
  if (coldEntropy.entropyB64) {
    await vm
      .exec(
        "sh",
        ["-c", 'if [ -w /dev/urandom ]; then printf \'%s\' "$1" | base64 -d > /dev/urandom 2>/dev/null || true; fi', "--", coldEntropy.entropyB64],
        { user: "root" }
      )
      .catch(() => {});
  }

  // Seed welcome.livemd ONCE if not present on the user's personal drive
  const hasWelcome = await vm.exec("test", ["-f", WELCOME_PATH], { user: "root" });
  if ((hasWelcome.exitCode ?? hasWelcome.code) !== 0) {
    await hostWriteFileBytes(WELCOME_PATH, new TextEncoder().encode(WELCOME_LIVEMD));
  }

  // Register multi-tab Service Worker bridge
  await registerHostBridge(vm);

  // Start Livebook daemonized via setsid with fresh LIVEBOOK_SECRET_KEY_BASE
  setBootHeadline("Starting Livebook v0.19.12 (OTP 29, Elixir 1.20)...");
  const tLb = performance.now();
  await vm.exec("sh", ["-c", buildLivebookStartCmd()], { user: "root" });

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
  void refreshPostgresUiState();
  logBoot(`Livebook ready in ${((performance.now() - tLb) / 1000).toFixed(2)}s`);
  setTopStatus("ready", `Host, ${metrics.cpus} vCPUs`);
  updateDriveIndicators();
  broadcastHostState();

  await openInitialNotebookOrHome();
  startMaintenanceTimers();
  setTimeout(() => checkForUpdatesNow(false), 3000);
}

// ---------- OPFS Owner & Multi-Tab Handoff Hardening (P1-1) ----------
function claimSwOpfsOwner() {
  try {
    navigator.serviceWorker?.controller?.postMessage({ type: "livemd-opfs-owner-claim" });
  } catch {}
}

function releaseSwOpfsOwner() {
  try {
    navigator.serviceWorker?.controller?.postMessage({ type: "livemd-opfs-owner-release" });
  } catch {}
}

function attachSwOpfsHandoffListener() {
  if (swOpfsListenerAttached || !("serviceWorker" in navigator)) return;
  swOpfsListenerAttached = true;
  navigator.serviceWorker.addEventListener("message", (event) => {
    if (event?.isTrusted !== true) return;
    if (typeof ServiceWorker !== "undefined" && !(event.source instanceof ServiceWorker)) return;
    if (event.origin && event.origin !== location.origin) return;
    const msg = event.data;
    if (!msg || msg.type !== "livemd-opfs-handoff-request") return;

    const replyPort = event.ports && event.ports[0];
    const requesterId = typeof msg.requesterId === "string" ? msg.requesterId : "";
    const sendReply = (status) => {
      const payload = {
        type: `livemd-opfs-handoff-${status}`,
        status,
        requesterId,
      };
      if (replyPort) {
        try { replyPort.postMessage(payload); } catch {}
        if (status !== "ack") {
          try { replyPort.close(); } catch {}
        }
      } else {
        try { navigator.serviceWorker.controller?.postMessage(payload); } catch {}
      }
    };

    if (tabRole !== "host") {
      releaseSwOpfsOwner();
      sendReply("ready");
      return;
    }

    if (suspendInProgress || backupInProgress || uploadInProgress || handoffInProgress) {
      sendReply("busy");
      return;
    }

    void (async () => {
      handoffInProgress = true;
      sendReply("ack");
      try {
        const stoppedOk = await teardownHostVmForHandoff();
        if (!stoppedOk) {
          sendReply("busy");
          location.reload();
          return;
        }
        sendReply("ready");
        await transitionToPeerAfterRelinquish();
      } catch {
        sendReply("busy");
      } finally {
        handoffInProgress = false;
      }
    })();
  });
}

async function teardownHostVmForHandoff() {
  stopLiveSharing(true);
  await unmountLocalFolder(true);
  detachHostPkgProxy();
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
  const oldVm = vm;
  vm = null;
  vmReady = false;
  livebookReady = false;
  pgRunning = false;
  aiAssistant?.syncVmBridge?.();

  const stopSettled = await waitForVmStopBounded(oldVm, 15000);
  if (!stopSettled) {
    return false;
  }

  releaseSwOpfsOwner();
  if (releaseHostLock) {
    try { releaseHostLock(); } catch {}
    releaseHostLock = null;
  }
  return true;
}

async function transitionToPeerAfterRelinquish() {
  tabRole = "peer";
  $("boot-screen").style.display = "flex";
  $("iframe-host").style.display = "none";
  livebookIframe = null;
  bootLogs = [];
  showToast("VM moved to another tab", "This tab is now connected as a Shared Peer Tab.", { durationMs: 4000 });
  await new Promise((r) => setTimeout(r, 350));
  queueStandbyHostFailover();
  await startAsPeer();
}

// ---------- Shared Peer Tab Mode & Automatic Failover ----------
function broadcastHostState() {
  if (!cluster || tabRole !== "host") return;
  cluster.postMessage({
    type: "HOST_STATE",
    tabId,
    hostBridgeId,
    vmReady,
    livebookReady,
    version: runningAppVersion,
    metrics,
  });
}

function syncPeerHostBridgeId(nextBridgeId) {
  if (tabRole !== "peer" || typeof nextBridgeId !== "string" || !nextBridgeId) return;
  if (!lastSeenHostBridgeId) {
    lastSeenHostBridgeId = nextBridgeId;
    return;
  }
  if (lastSeenHostBridgeId === nextBridgeId) return;
  lastSeenHostBridgeId = nextBridgeId;
  if (livebookReady && livebookIframe) {
    mountLivebookRoute(getCurrentLivebookRoute());
  }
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
  if (tabRole !== "host" || handoffInProgress) return;
  handoffInProgress = true;
  try {
    const ok = await teardownHostVmForHandoff();
    if (!ok) {
      location.reload();
      return;
    }
    await transitionToPeerAfterRelinquish();
  } finally {
    handoffInProgress = false;
  }
}

async function requestSwOpfsHandoff(timeoutMs = 20000) {
  if (
    typeof navigator === "undefined" ||
    !("serviceWorker" in navigator) ||
    !navigator.serviceWorker.controller
  ) {
    return { status: "unavailable" };
  }
  return new Promise((resolve) => {
    const mc = new MessageChannel();
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { mc.port1.close(); } catch {}
      resolve(val);
    };
    const timer = setTimeout(() => finish({ status: "timeout" }), timeoutMs);
    mc.port1.onmessage = (ev) => {
      const d = ev.data || {};
      if (d.status === "ack") return;
      if (d.status === "ready" || d.status === "busy" || d.status === "no-peer") {
        finish(d);
        return;
      }
      if (d.ok === false) {
        finish({ status: "error", error: d.error || "OPFS handoff failed" });
      }
    };
    mc.port1.start?.();
    try {
      navigator.serviceWorker.controller.postMessage(
        { type: "livemd-opfs-handoff-request", requesterId: `${tabId}_${Date.now()}` },
        [mc.port2]
      );
    } catch {
      finish({ status: "unavailable" });
    }
  });
}

async function requestTakeOverFromPeer() {
  if (tabRole !== "peer") return;
  const btn = $("btn-takeover");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Requesting...";
  }
  try {
    const handoff = await requestSwOpfsHandoff(20000);
    if (handoff?.status === "ready") {
      showToast("Taking over VM", "Switching the shared Linux VM to this tab...", { accent: true, durationMs: 3500 });
      return;
    }
    if (handoff?.status === "busy") {
      showToast(
        "Host tab is busy",
        "The current Host tab is saving a snapshot, backing up, or uploading files. Try again in a moment.",
        { accent: true, durationMs: 6000 }
      );
      return;
    }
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
  lastSeenHostBridgeId = "";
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

  const waitReady = async () => {
    const start = performance.now();
    let warnedSlow = false;
    while (tabRole === "peer" && performance.now() - start < 65000) {
      const q = await queryBridgeHost();
      if (q.hasHost) {
        try {
          const st = await callHostRpc("getStats");
          Object.assign(metrics, st);
          if (typeof st.pgAvailable === "boolean") pgAvailable = st.pgAvailable;
          if (typeof st.pgRunning === "boolean") pgRunning = st.pgRunning;
          if (st.version) checkPeerHostVersionMismatch(st.version);
          if (st.hostBridgeId) syncPeerHostBridgeId(st.hostBridgeId);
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
  if (tabRole !== "peer") return;

  if (ok) {
    setTopStatus("ready", "Shared Tab");
    updateDriveIndicators();
    renderPostgresControls();
    await openInitialNotebookOrHome();
    if (!statsPollTimer) {
      statsPollTimer = setInterval(async () => {
        if (tabRole !== "peer") return;
        try {
          const st = await callHostRpc("getStats");
          Object.assign(metrics, st);
          if (typeof st.pgAvailable === "boolean") pgAvailable = st.pgAvailable;
          if (typeof st.pgRunning === "boolean") pgRunning = st.pgRunning;
          if (st.version) checkPeerHostVersionMismatch(st.version);
          if (st.hostBridgeId) syncPeerHostBridgeId(st.hostBridgeId);
          updateDriveIndicators();
          renderPostgresControls();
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
      if (msg.hostBridgeId) syncPeerHostBridgeId(msg.hostBridgeId);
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
    attachSwOpfsHandoffListener();
  } catch (err) {
    if (err?.code === "IN_APP_WEBVIEW") {
      showWebViewWarningPanel(err.message);
      return;
    }
    setTopStatus("error", "Needs HTTPS");
    setBootHeadline(err?.message || "Service Worker failed to start.");
    return;
  }

  if (!navigator.locks) {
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

window.addEventListener("pagehide", (ev) => {
  if (tabRole === "host") {
    persistUiState();
    if (ev.persisted) {
      stopLiveSharing(true);
      detachHostPkgProxy();
      hostBridge?.destroy?.();
      hostBridge = null;
      const stale = vm;
      vm = null;
      vmReady = false;
      livebookReady = false;
      aiAssistant?.syncVmBridge?.();
      try { stale?.stop?.(); } catch {}
      releaseSwOpfsOwner();
      if (releaseHostLock) {
        try { releaseHostLock(); } catch {}
        releaseHostLock = null;
      }
    } else {
      // On normal page unload, let browser document teardown terminate workers and release the Web Lock atomically
      p2pHost?.stop();
    }
  } else if (tabRole === "peer") {
    closeAllTerminalTabs();
  }
});

window.addEventListener("pageshow", (ev) => {
  if (ev.persisted && tabRole === "host" && !vm) {
    location.reload();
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
    await unmountLocalFolder(true);
    detachHostPkgProxy();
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
          hasPostgresSlot: activeVmHasPostgresSlot,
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
    pgRunning = false;
    vmSuspended = true;
    aiAssistant?.syncVmBridge?.();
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
  await unmountLocalFolder(true);
  detachHostPkgProxy();
  closeAllTerminalTabs();
  await clearVmSession();
  hostBridge?.destroy?.();
  hostBridge = null;
  const oldVm = vm;
  vm = null;
  vmReady = false;
  livebookReady = false;
  pgRunning = false;
  aiAssistant?.syncVmBridge?.();
  await waitForVmStopBounded(oldVm, 15000);
  $("boot-screen").style.display = "flex";
  $("iframe-host").style.display = "none";
  livebookIframe = null;
  bootLogs = [];
  await startAsHost({ fresh: true });
}

function manifestChanged(latest, current) {
  if (!latest || !current) return false;
  if (latest.version !== current.version) return true;
  for (const k of ["debian", "runtime", "postgres"]) {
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

  const allowedOrigins = getAllowedManifestOrigins();
  const [latestManifestRaw, latestApp] = await Promise.all([
    tabRole === "host"
      ? fetchImageManifest(RUNTIME_CONFIG.manifestUrl, 4500, { allowedOrigins })
      : Promise.resolve(null),
    fetchAppVersion(),
  ]);
  const latestManifest =
    latestManifestRaw && validateManifestOrigins(latestManifestRaw, allowedOrigins).ok
      ? latestManifestRaw
      : null;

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
            label: "Update and Reload",
            primary: true,
            onClick: async () => {
              persistUiState();
              if (tabRole === "host" && vm && vmReady) {
                await vm.exec("sync", [], { user: "root" }).catch(() => {});
              }
              await clearVmSession();
              if (latestManifest && validateManifestOrigins(latestManifest, allowedOrigins).ok) {
                setPinnedManifest(latestManifest);
              }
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

// ---------- PostgreSQL 17 UI Wiring ----------
function renderPostgresControls() {
  const btnToggle = $("btn-pg-toggle");
  const btnSnippet = $("btn-pg-snippet");
  const desc = $("st-pg-desc");
  if (!btnToggle || !desc) return;

  if (pgBusy) {
    btnToggle.disabled = true;
    btnToggle.textContent = pgRunning ? "Stopping..." : "Starting...";
    return;
  }

  btnToggle.disabled = !livebookReady;
  if (pgRunning) {
    btnToggle.textContent = "Stop PG 17";
    btnToggle.classList.remove("primary");
    btnToggle.classList.add("danger");
    if (btnSnippet) btnSnippet.hidden = false;
    desc.textContent = "PostgreSQL 17 is running on 127.0.0.1:5432 with database livemd and user postgres.";
  } else {
    btnToggle.textContent = "Start PG 17";
    btnToggle.classList.remove("danger");
    btnToggle.classList.add("primary");
    if (btnSnippet) btnSnippet.hidden = true;
    desc.textContent =
      "Zero bytes downloaded until started. Enables local KinoDB and Postgrex SQL cells on 127.0.0.1:5432.";
  }
}

async function refreshPostgresUiState() {
  try {
    const st = await callHostRpc("postgresStatus");
    pgAvailable = Boolean(st?.available);
    pgRunning = Boolean(st?.running);
  } catch {}
  renderPostgresControls();
}

async function togglePostgres() {
  if (pgBusy) return;
  pgBusy = true;
  renderPostgresControls();

  if (pgRunning) {
    try {
      await callHostRpc("stopPostgres");
      pgRunning = false;
      showToast("PostgreSQL 17 stopped", "Cluster state was synced cleanly to /data/databases/postgres.");
    } catch (err) {
      showToast("Could not stop PostgreSQL 17", err?.message || String(err), { durationMs: 5500 });
    } finally {
      pgBusy = false;
      renderPostgresControls();
    }
    return;
  }

  const steps = [
    "Mounting PostgreSQL 17 EROFS",
    "Initializing database cluster",
    "Starting PostgreSQL on 127.0.0.1:5432",
    "Creating livemd database",
  ];
  showBusyOverlay("Starting PostgreSQL 17", steps, 0);
  try {
    if (tabRole === "host") {
      await hostStartPostgres({
        onStep: (idx) => updateBusyOverlayStep(idx),
      });
    } else {
      await callHostRpc("startPostgres");
      updateBusyOverlayStep(3);
    }
    pgRunning = true;
    pgAvailable = true;
    hideBusyOverlay();
    showToast("PostgreSQL 17 ready", "Listening on 127.0.0.1:5432 (user postgres, database livemd).", {
      accent: true,
      durationMs: 4500,
    });
  } catch (err) {
    hideBusyOverlay();
    showToast("Could not start PostgreSQL 17", err?.message || String(err), { durationMs: 6500 });
  } finally {
    pgBusy = false;
    renderPostgresControls();
  }
}

// ---------- Local Folder Mount UI (P1-3) ----------
function renderMountModalState() {
  const activeBox = $("mount-active-box");
  const pickerBox = $("mount-picker-box");
  const msg = $("mount-modal-msg");
  const btnPick = $("btn-mount-pick");
  if (!activeBox || !pickerBox) return;

  if (msg) msg.textContent = "";
  if (activeLocalMount) {
    activeBox.hidden = false;
    $("mount-active-name").textContent = activeLocalMount.name;
    $("mount-active-mode").textContent = activeLocalMount.readOnly
      ? "Mounted Read-Only at /mnt/local (/home/user/local)"
      : "Mounted Read and Write at /mnt/local (/home/user/local)";
  } else {
    activeBox.hidden = true;
  }

  document.querySelectorAll("#seg-mount-mode [data-mode]").forEach((b) => {
    b.classList.toggle("active", b.dataset.mode === selectedMountMode);
  });

  if (tabRole !== "host") {
    if (msg) msg.textContent = "Switch to the Host tab to mount a local folder.";
    if (btnPick) btnPick.disabled = true;
  } else if (typeof window.showDirectoryPicker !== "function") {
    if (msg) {
      msg.textContent =
        "This browser does not support showDirectoryPicker. Use Chrome or Edge to mount local folders.";
    }
    if (btnPick) btnPick.disabled = true;
  } else {
    if (btnPick) btnPick.disabled = !vm || !vmReady;
  }
}

async function pickAndMountLocalFolder() {
  if (tabRole !== "host" || !vm || !vmReady) return;
  if (typeof window.showDirectoryPicker !== "function") {
    renderMountModalState();
    return;
  }
  const readOnly = selectedMountMode !== "rw";
  const btn = $("btn-mount-pick");
  const msg = $("mount-modal-msg");
  if (msg) msg.textContent = "";

  let dirHandle;
  try {
    dirHandle = await window.showDirectoryPicker({ mode: readOnly ? "read" : "readwrite" });
  } catch (err) {
    if (err?.name === "AbortError") return;
    if (msg) msg.textContent = err?.message || String(err);
    return;
  }

  if (btn) {
    btn.disabled = true;
    btn.textContent = "Mounting...";
  }
  try {
    if (activeLocalMount) {
      await unmountLocalFolder(true);
    }
    await vm.exec("mkdir", ["-p", LOCAL_MOUNT_ROOT], { user: "root" });
    const mountHandle = await vm.mount(LOCAL_MOUNT_ROOT, browserFs(dirHandle, { readOnly }), { readOnly });
    await vm.exec("ln", ["-sfn", LOCAL_MOUNT_ROOT, "/home/user/local"], { user: "root" }).catch(() => {});
    activeLocalMount = {
      mountHandle,
      dirHandle,
      name: dirHandle.name || "Local Folder",
      readOnly,
    };
    $("btn-root-local").hidden = false;
    $("modal-mount").hidden = true;
    filesCurrentDir = LOCAL_MOUNT_ROOT;
    hideFilesInlineBar();
    await refreshFilesDrawer();
    showToast(
      "Local folder mounted",
      `Mounted "${activeLocalMount.name}" at /mnt/local (${readOnly ? "Read-Only" : "Read and Write"}).`,
      { accent: true, durationMs: 4000 }
    );
  } catch (err) {
    if (msg) msg.textContent = err?.message || String(err);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Choose Folder";
    }
  }
}

async function unmountLocalFolder(silent = false) {
  if (!activeLocalMount) return;
  const old = activeLocalMount;
  activeLocalMount = null;
  try {
    await old.mountHandle?.unmount?.();
  } catch {}
  if (vm && vmReady) {
    await vm.exec("rm", ["-f", "/home/user/local"], { user: "root" }).catch(() => {});
  }
  if ($("btn-root-local")) $("btn-root-local").hidden = true;
  if (filesCurrentDir === LOCAL_MOUNT_ROOT || filesCurrentDir.startsWith(`${LOCAL_MOUNT_ROOT}/`)) {
    filesCurrentDir = PERSONAL_DRIVE_ROOT;
  }
  renderMountModalState();
  if (!$("files-drawer").hidden) {
    refreshFilesDrawer();
  }
  if (!silent) {
    showToast("Local folder unmounted", `Unmounted "${old.name}" from /mnt/local.`, { durationMs: 3000 });
  }
}

// ---------- Drawers & Modals UI ----------
async function wipePersonalDriveCompletely() {
  if (tabRole !== "host") {
    showToast("Host tab action", "Switch to the Host tab to wipe and reset the OPFS drive.");
    return;
  }
  stopLiveSharing(true);
  await unmountLocalFolder(true);
  detachHostPkgProxy();
  closeAllTerminalTabs();
  setTopStatus("busy", "Wiping personal drive...");
  await clearVmSession();
  hostBridge?.destroy?.();
  hostBridge = null;
  const oldVm = vm;
  vm = null;
  vmReady = false;
  livebookReady = false;
  pgRunning = false;
  aiAssistant?.syncVmBridge?.();
  await waitForVmStopBounded(oldVm, 15000);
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
      backupInProgress = true;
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
        triggerDownload(new Blob([outBytes], { type: "application/octet-stream" }), filename);
        modal.hidden = true;
        showToast("Backup exported", `Downloaded ${filename} (${formatBytes(outBytes.length)}).`);
      } catch (err) {
        msg.textContent = err?.message || String(err);
      } finally {
        backupInProgress = false;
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
      backupInProgress = true;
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
        backupInProgress = false;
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
        <button id="btn-wipe-confirm" class="btn danger" type="button">Wipe and Reset Drive</button>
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
        desc.textContent =
          "Another open livemd.page tab currently hosts the shared Linux VM. Close that tab or take over here to run the VM in this tab.";
      }
    }
  }
  $("btn-suspend").disabled = !isHost;
  $("btn-restart-lb").disabled = !isHost;
  $("btn-reboot").disabled = !isHost;
  $("btn-wisp-save").disabled = !isHost;
  if (transportDropdown?.trigger) {
    transportDropdown.trigger.disabled = !isHost;
  }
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

// ---------- Files Drawer (Works in BOTH Host and Peer Tabs) ----------
function hideFilesInlineBar() {
  const bar = $("files-inline-bar");
  bar.className = "files-inline-bar";
  bar.innerHTML = "";
}

function renderFilesCrumbs() {
  const dir = normalizeGuestPath(filesCurrentDir);
  const inDrive = dir === PERSONAL_DRIVE_ROOT || dir.startsWith(`${PERSONAL_DRIVE_ROOT}/`);
  const inWs = dir === WORKSPACE_ROOT || dir.startsWith(`${WORKSPACE_ROOT}/`);
  const inLocal = dir === LOCAL_MOUNT_ROOT || dir.startsWith(`${LOCAL_MOUNT_ROOT}/`);

  $("btn-root-drive").classList.toggle("active", inDrive);
  $("btn-root-workspace").classList.toggle("active", inWs);
  if ($("btn-root-local")) {
    $("btn-root-local").hidden = !activeLocalMount;
    $("btn-root-local").classList.toggle("active", inLocal);
  }
  $("btn-files-up").disabled =
    dir === PERSONAL_DRIVE_ROOT || dir === WORKSPACE_ROOT || dir === LOCAL_MOUNT_ROOT;
  $("files-drop-overlay").textContent = `Drop files to save into ${dir}`;

  const crumbs = $("files-crumbs");
  crumbs.innerHTML = "";
  const baseRoot = inDrive ? PERSONAL_DRIVE_ROOT : inWs ? WORKSPACE_ROOT : LOCAL_MOUNT_ROOT;
  const baseLbl = inDrive ? "My Drive" : inWs ? "Workspace" : activeLocalMount?.name || "Local";
  const rel = dir.slice(baseRoot.length).replace(/^\/+/, "");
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

async function shareNotebookAsFragmentLink(fullPath, fileName) {
  try {
    $("files-status").textContent = `Creating share link for ${fileName}...`;
    const raw = await callHostRpc("readFile", { path: fullPath });
    const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw || 0);
    if (bytes.byteLength > MAX_FRAGMENT_SHARE_BYTES) {
      showToast(
        "Notebook too large for link",
        `This file is ${formatBytes(bytes.byteLength)}. URL fragment links support up to 1.5 MiB. Use Download or Live Share instead.`,
        { durationMs: 5500 }
      );
      $("files-status").textContent = "Notebook exceeds 1.5 MiB link limit";
      return;
    }
    const text = new TextDecoder().decode(bytes);
    const fragment = await encodeNotebookFragment(text, fileName);
    const shareLink = `${RUNTIME_CONFIG.siteOrigin}/${fragment}`;
    const copied = await copyTextToClipboard(shareLink);
    $("files-status").textContent = copied ? `Copied share link for ${fileName}` : "Ready";
    showToast(
      copied ? "Notebook link copied" : "Notebook link ready",
      copied
        ? `Copied zero-server #notebook= link (${formatBytes(shareLink.length)} URL) to clipboard.`
        : "Clipboard access was blocked by the browser.",
      { accent: copied, durationMs: 4000 }
    );
  } catch (err) {
    showToast("Could not create link", err?.message || String(err), { durationMs: 5000 });
  }
}

async function downloadFolderAsZip(fullPath, folderName) {
  try {
    $("files-status").textContent = `Packing ${folderName}.zip...`;
    const tree = await callHostRpc("readTree", { dir: fullPath });
    if (!Array.isArray(tree) || tree.length === 0) {
      showToast("Empty folder", `Folder "${folderName}" contains no files to download.`, { durationMs: 3500 });
      $("files-status").textContent = "Ready";
      return;
    }
    const zipEntries = tree.map((item) => ({
      name: item.name,
      bytes: item.data instanceof Uint8Array ? item.data : new Uint8Array(item.data || 0),
    }));
    const zipBytes = buildStoredZip(zipEntries);
    const safeZipName = `${folderName.replace(/[\\/\0\r\n]/g, "_") || "folder"}.zip`;
    triggerDownload(new Blob([zipBytes], { type: "application/zip" }), safeZipName);
    $("files-status").textContent = `Downloaded ${safeZipName}`;
    showToast("Folder exported", `Downloaded ${safeZipName} (${tree.length} files, ${formatBytes(zipBytes.byteLength)}).`, {
      durationMs: 3500,
    });
  } catch (err) {
    $("files-status").textContent = "ZIP export failed";
    showToast("Could not export folder", err?.message || String(err), { durationMs: 5500 });
  }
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

        const btnLink = document.createElement("button");
        btnLink.className = "row-ico-btn";
        btnLink.title = "Copy #notebook= Share Link";
        btnLink.innerHTML = ICONS.link;
        btnLink.addEventListener("click", (e) => {
          e.stopPropagation();
          void shareNotebookAsFragmentLink(fullPath, entry.name);
        });
        right.appendChild(btnLink);
      }

      const btnCopy = document.createElement("button");
      btnCopy.className = "row-ico-btn";
      btnCopy.title = `Copy path (${fullPath})`;
      btnCopy.innerHTML = ICONS.copy;
      btnCopy.addEventListener("click", async (e) => {
        e.stopPropagation();
        await copyTextToClipboard(fullPath);
        $("files-status").textContent = `Copied ${fullPath}`;
      });
      right.appendChild(btnCopy);

      if (entry.type === "d") {
        const btnZip = document.createElement("button");
        btnZip.className = "row-ico-btn";
        btnZip.title = "Download folder as .zip";
        btnZip.innerHTML = ICONS.download;
        btnZip.addEventListener("click", (e) => {
          e.stopPropagation();
          void downloadFolderAsZip(fullPath, entry.name);
        });
        right.appendChild(btnZip);
      } else {
        const btnDl = document.createElement("button");
        btnDl.className = "row-ico-btn";
        btnDl.title = "Download";
        btnDl.innerHTML = ICONS.download;
        btnDl.addEventListener("click", async (e) => {
          e.stopPropagation();
          try {
            $("files-status").textContent = `Downloading ${entry.name}...`;
            const data = await callHostRpc("readFile", { path: fullPath });
            triggerDownload(new Blob([data], { type: "application/octet-stream" }), entry.name);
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
    if (!name || name.includes("/") || name.includes("\\") || name === "." || name === "..") return;
    hideFilesInlineBar();
    try {
      await callHostRpc("mkdir", { path: joinGuestPath(filesCurrentDir, name) });
      refreshFilesDrawer();
    } catch (err) {
      showToast("Could not create folder", err?.message || String(err));
    }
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
    try {
      await callHostRpc("deletePath", { path: fullPath });
      refreshFilesDrawer();
    } catch (err) {
      showToast("Delete failed", err?.message || String(err));
    }
  });
  cancel.addEventListener("click", hideFilesInlineBar);
  bar.appendChild(txt);
  bar.appendChild(del);
  bar.appendChild(cancel);
}

async function uploadFilesIntoCurrentDir(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  uploadInProgress = true;
  try {
    for (let i = 0; i < files.length; i++) {
      const f = files[i];
      const safeName = (f.name || "upload.bin").replace(/[\\/\0\r\n]/g, "_").trim() || "upload.bin";
      const dest = joinGuestPath(filesCurrentDir, safeName);
      $("files-status").textContent = `Uploading ${safeName} (${i + 1}/${files.length})...`;
      const buf = await f.arrayBuffer();
      await callHostRpc("writeFile", { path: dest, bytes: buf }, tabRole === "peer" ? [buf] : []);
    }
    await refreshFilesDrawer();
    showToast("Files saved", `Saved ${files.length} file${files.length > 1 ? "s" : ""} to ${filesCurrentDir}.`, {
      durationMs: 3000,
    });
  } catch (err) {
    showToast("Upload failed", err?.message || String(err), { durationMs: 5000 });
  } finally {
    uploadInProgress = false;
  }
}

// ---------- Lazy-Loaded Multi-Tab Terminal Drawer (P2 Polish) ----------
function loadScriptOnce(src) {
  return new Promise((resolve, reject) => {
    const existing = document.querySelector(`script[data-lazy-src="${src}"]`);
    if (existing) {
      if (existing.dataset.loaded === "1") {
        resolve();
        return;
      }
      existing.addEventListener("load", () => resolve(), { once: true });
      existing.addEventListener("error", () => reject(new Error(`Failed to load ${src}`)), { once: true });
      return;
    }
    const s = document.createElement("script");
    s.src = src;
    s.dataset.lazySrc = src;
    s.onload = () => {
      s.dataset.loaded = "1";
      resolve();
    };
    s.onerror = () => {
      s.remove();
      reject(new Error(`Failed to load ${src}`));
    };
    document.head.appendChild(s);
  });
}

function ensureXtermLoaded() {
  if (typeof window.Terminal === "function" && typeof window.FitAddon?.FitAddon === "function") {
    return Promise.resolve();
  }
  if (xtermLoadPromise) return xtermLoadPromise;
  xtermLoadPromise = (async () => {
    if (!document.querySelector('link[href="/vendor/xterm.min.css"]')) {
      const link = document.createElement("link");
      link.rel = "stylesheet";
      link.href = "/vendor/xterm.min.css";
      document.head.appendChild(link);
    }
    await loadScriptOnce("/vendor/xterm.min.js");
    await loadScriptOnce("/vendor/addon-fit.min.js");
    if (typeof window.Terminal !== "function" || typeof window.FitAddon?.FitAddon !== "function") {
      throw new Error("Terminal library failed to initialize");
    }
  })().catch((err) => {
    xtermLoadPromise = null;
    throw err;
  });
  return xtermLoadPromise;
}

function getActiveTermTab() {
  return termTabs.find((t) => t.id === activeTermTabId) || null;
}

function hideTermCtxMenu() {
  const menu = $("term-ctx-menu");
  if (menu) {
    menu.hidden = true;
    menu.innerHTML = "";
  }
  termCtxTargetId = null;
}

function openTermCtxMenu(tabIdTarget, clientX, clientY) {
  const menu = $("term-ctx-menu");
  if (!menu) return;
  const idx = termTabs.findIndex((t) => t.id === tabIdTarget);
  if (idx === -1) return;
  termCtxTargetId = tabIdTarget;
  menu.innerHTML = "";

  const items = [
    {
      label: "Close Tab",
      disabled: false,
      onClick: () => closeTerminalTab(tabIdTarget),
    },
    {
      label: "Close Others",
      disabled: termTabs.length <= 1,
      onClick: () => {
        const toClose = termTabs.filter((t) => t.id !== tabIdTarget).map((t) => t.id);
        for (const id of toClose) closeTerminalTab(id);
      },
    },
    {
      label: "Close Tabs to the Right",
      disabled: idx >= termTabs.length - 1,
      onClick: () => {
        const toClose = termTabs.slice(idx + 1).map((t) => t.id);
        for (const id of toClose) closeTerminalTab(id);
      },
    },
    {
      label: "Close Tabs to the Left",
      disabled: idx <= 0,
      onClick: () => {
        const toClose = termTabs.slice(0, idx).map((t) => t.id);
        for (const id of toClose) closeTerminalTab(id);
      },
    },
    {
      label: "Close All",
      disabled: termTabs.length === 0,
      onClick: () => closeAllTerminalTabs(),
    },
  ];

  for (const item of items) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "ctx-menu-item";
    btn.setAttribute("role", "menuitem");
    btn.disabled = item.disabled;
    btn.textContent = item.label;
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      hideTermCtxMenu();
      item.onClick();
    });
    menu.appendChild(btn);
  }

  menu.hidden = false;
  const rect = menu.getBoundingClientRect();
  const maxX = Math.max(8, window.innerWidth - rect.width - 8);
  const maxY = Math.max(8, window.innerHeight - rect.height - 8);
  menu.style.left = `${Math.min(clientX, maxX)}px`;
  menu.style.top = `${Math.min(clientY, maxY)}px`;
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
    btn.addEventListener("contextmenu", (e) => {
      e.preventDefault();
      openTermCtxMenu(tab.id, e.clientX, e.clientY);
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
  tab.closed = true;
  if (tab.remotePtyPingTimer) {
    clearInterval(tab.remotePtyPingTimer);
    tab.remotePtyPingTimer = null;
  }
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
  hideTermCtxMenu();
  while (termTabs.length > 0) {
    closeTerminalTab(termTabs[0].id);
  }
}

async function attachPtyToTab(tab) {
  if (!tab || tab.closed || tab.spawning) return;
  tab.spawning = true;
  tab.exited = false;
  const term = tab.xterm;
  const cols = term.cols || 80;
  const rows = term.rows || 14;

  const markExited = (extraMsg = "") => {
    if (tab.closed) return;
    if (tab.remotePtyPingTimer) {
      clearInterval(tab.remotePtyPingTimer);
      tab.remotePtyPingTimer = null;
    }
    tab.localPty = null;
    tab.remotePtyPort = null;
    tab.exited = true;
    if (extraMsg) term.write(`\r\n[${extraMsg}]`);
    term.write("\r\n[Process exited. Press Enter to restart]\r\n");
  };

  try {
    if (tabRole === "host") {
      if (!vm || !vmReady) {
        markExited("Waiting for Linux VM to finish booting");
        return;
      }
      const pty = await spawnGuestShell(cols, rows, tab.kind);
      if (tab.closed) {
        try { pty.kill(); } catch {}
        return;
      }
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
          if (tab.localPty === pty) {
            markExited();
          }
        })
        .catch(() => {});
    } else if (tabRole === "peer" && navigator.serviceWorker?.controller) {
      const mc = new MessageChannel();
      tab.remotePtyPort = mc.port1;
      tab.remotePtyPort.onmessage = (ev) => {
        const m = ev.data;
        if (m?.type === "output") term.write(m.data);
        else if (m?.type === "exit" || m?.type === "error") {
          if (tab.remotePtyPort === mc.port1) {
            try { mc.port1.close(); } catch {}
            markExited(m.message || "");
          }
        }
      };
      tab.remotePtyPort.start();
      if (tab.remotePtyPingTimer) clearInterval(tab.remotePtyPingTimer);
      tab.remotePtyPingTimer = setInterval(() => {
        if (tab.closed || tab.remotePtyPort !== mc.port1) {
          clearInterval(tab.remotePtyPingTimer);
          tab.remotePtyPingTimer = null;
          return;
        }
        try {
          mc.port1.postMessage({ type: "ping" });
        } catch {}
      }, 45_000);
      navigator.serviceWorker.controller.postMessage(
        { type: "livemd-rpc", op: "openPty", args: { cols, rows, kind: tab.kind } },
        [mc.port2]
      );
    } else {
      markExited("Terminal is not connected to VM host");
    }
  } catch (err) {
    markExited(`Failed to spawn ${tab.kind} (${err?.message || err})`);
  } finally {
    tab.spawning = false;
  }
}

async function createTerminalTab(kind = "bash") {
  if (tabRole === "p2p-guest") return null;
  try {
    await ensureXtermLoaded();
  } catch (err) {
    showToast("Terminal unavailable", err?.message || String(err), { durationMs: 5000 });
    return null;
  }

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
    exited: false,
    spawning: false,
    closed: false,
  };

  term.onData((d) => {
    if (tab.exited) {
      if (d === "\r" || d === "\n") {
        void attachPtyToTab(tab);
      }
      return;
    }
    if (tab.localPty) tab.localPty.write(d);
    else if (tab.remotePtyPort) tab.remotePtyPort.postMessage({ type: "input", data: d });
  });

  termTabs.push(tab);
  activeTermTabId = id;
  renderTerminalTabs();

  term.open(paneEl);
  try { fitAddon.fit(); } catch {}

  await attachPtyToTab(tab);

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

// ---------- P2P WebRTC Live Collaboration (Host & Guest, P1-4) ----------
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

function updateShareButtonIcon() {
  const iconEl = $("ico-share");
  if (!iconEl) return;
  const isOpenAutoApprove = Boolean(
    p2pHost && p2pHostState?.active ? p2pHostState.autoApprove : $("chk-auto-approve")?.checked
  );
  iconEl.innerHTML = isOpenAutoApprove ? ICONS.shareBroadcast : ICONS.shareLock;
}

function setShareModeUi(mode) {
  selectedShareMode = mode === "app" ? "app" : "full";
  document.querySelectorAll("#seg-share-mode [data-mode]").forEach((b) => {
    b.classList.toggle("active", b.dataset.mode === selectedShareMode);
  });
  $("share-app-options").hidden = selectedShareMode !== "app";
  $("share-full-hint").hidden = selectedShareMode === "app";
  $("chk-auto-approve").checked = selectedShareMode === "app";
  updateShareButtonIcon();
}

async function populateShareAppsSelector(preferredSlug = "") {
  const slugs = await discoverDeployedApps();
  const opts = slugs.map((s) => ({
    value: `app:${s}`,
    label: s,
    sub: `/apps/${s}`,
  }));
  opts.push({
    value: "apps:*",
    label: "All deployed apps",
    sub: "/apps",
  });

  $("share-app-empty-hint").hidden = slugs.length > 0;

  let nextVal = "apps:*";
  if (preferredSlug && slugs.includes(preferredSlug)) {
    nextVal = `app:${preferredSlug}`;
  } else if (slugs.length > 0) {
    nextVal = `app:${slugs[0]}`;
  }
  shareAppDropdown?.setOptions(opts, nextVal);
  return slugs;
}

function startShareStatsPolling() {
  stopShareStatsPolling();
  const poll = async () => {
    if (!p2pHost || !p2pHostState?.active) return;
    try {
      const stats = await p2pHost.getConnectionStats();
      p2pPeerStats.clear();
      for (const item of stats?.peers || []) {
        p2pPeerStats.set(item.peerId, { mode: item.mode, rttMs: item.rttMs });
      }
      if (!$("modal-share").hidden) {
        renderShareModalState();
      }
    } catch {}
  };
  void poll();
  p2pStatsTimer = setInterval(() => void poll(), 5000);
}

function stopShareStatsPolling() {
  if (p2pStatsTimer) {
    clearInterval(p2pStatsTimer);
    p2pStatsTimer = null;
  }
  p2pPeerStats.clear();
}

function renderShareModalState() {
  const active = Boolean(p2pHost && p2pHostState?.active);
  $("share-setup-view").hidden = active;
  $("share-live-view").hidden = !active;

  const btnShare = $("btn-share");
  const pill = $("share-pill-count");
  btnShare.classList.toggle("sharing-live", active);
  updateShareButtonIcon();

  if (active) {
    const n = p2pHostState.connected.length;
    pill.hidden = false;
    pill.textContent = n > 0 ? `${n} live` : "Live";
  } else {
    pill.hidden = true;
    lastRenderedQrUrl = "";
    const qrWrap = $("share-qr-wrap");
    if (qrWrap) qrWrap.innerHTML = "";
    return;
  }

  const banner = $("share-scope-banner");
  if (p2pHostState.shareMode === "app" && p2pHostState.appSlug) {
    banner.textContent = `App-Only Mode, sharing "${p2pHostState.appSlug}" (/apps/${p2pHostState.appSlug}). Notebooks and settings are blocked.`;
  } else if (p2pHostState.shareMode === "apps") {
    banner.textContent = "App-Only Mode, sharing all deployed apps (/apps). Notebooks and settings are blocked.";
  } else {
    banner.textContent = "Full Livebook Collaboration Mode, guests can edit and run notebooks with you.";
  }

  $("out-share-link").value = p2pHostState.inviteUrl;
  $("chk-auto-approve-live").checked = Boolean(p2pHostState.autoApprove);
  $("share-access-label").textContent = p2pHostState.autoApprove
    ? "Share (Open) auto-approve active"
    : "Approval required";
  $("share-peer-total").textContent = String(p2pHostState.connected.length);

  // Render crisp inline QR SVG for the active invite link
  if (p2pHostState.inviteUrl && p2pHostState.inviteUrl !== lastRenderedQrUrl) {
    lastRenderedQrUrl = p2pHostState.inviteUrl;
    const qrWrap = $("share-qr-wrap");
    if (qrWrap) {
      try {
        const svg = renderQrSvg(p2pHostState.inviteUrl, { size: 100 });
        qrWrap.replaceChildren(svg);
      } catch {
        qrWrap.textContent = "";
      }
    }
  }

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
    peersList.innerHTML = `<div class="collab-empty">No guests connected yet. Share the invite link or QR code above to collaborate in real time.</div>`;
  } else {
    for (const p of p2pHostState.connected) {
      const stat = p2pPeerStats.get(p.peerId) || { mode: p.mode, rttMs: p.rttMs };
      const connParts = [];
      if (stat?.mode) connParts.push(stat.mode);
      if (typeof stat?.rttMs === "number" && Number.isFinite(stat.rttMs)) {
        connParts.push(`${stat.rttMs} ms`);
      }
      const statSuffix = connParts.length ? ` (${connParts.join(", ")})` : "";

      const row = document.createElement("div");
      row.className = "collab-row";
      row.innerHTML = `<div><strong>${escapeHtml(p.name)}</strong><div class="collab-row-meta">Connected ${escapeHtml(
        formatRelativeAge(p.joinedAt)
      )}${escapeHtml(statSuffix)}</div></div>`;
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
    const val = shareAppDropdown?.getValue() || "apps:*";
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
      shareOrigin: RUNTIME_CONFIG.shareOrigin,
      usePathShareUrl: RUNTIME_CONFIG.shareOrigin !== location.origin,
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
                primary: false,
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
    startShareStatsPolling();
    renderShareModalState();
    showToast("Live sharing active", "Copy the invite link or scan the QR code to collaborate peer-to-peer.", {
      accent: true,
      durationMs: 4000,
    });
  } catch (err) {
    stopShareStatsPolling();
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
  stopShareStatsPolling();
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
  $("btn-ai").hidden = true;
  $("btn-files").hidden = true;
  $("btn-terminal").hidden = true;
  $("btn-settings").hidden = true;
  $("btn-leave-p2p").hidden = false;

  setTopStatus("busy", "P2P Guest");
  $("boot-spinner").style.display = "none";
  setBootHeadline("Ready to join shared Livebook session (P2P WebRTC)");
  $("guest-join-panel").hidden = false;
  $("boot-log").textContent =
    "Room " +
    RUNTIME_CONFIG.joinRoomId +
    "\nEnd-to-end encrypted DTLS WebRTC DataChannel. Zero local VM or disk space used.";

  const savedName = localStorage.getItem("livemd_display_name") || `Guest-${Math.random().toString(36).slice(2, 6)}`;
  $("inp-guest-name").value = savedName;
  $("inp-guest-name").focus();

  if (!RUNTIME_CONFIG.joinKeyB64) {
    $("guest-join-msg").textContent = "Invite link is missing the #key= secret fragment. Ask the host for the full link.";
    $("btn-guest-join").disabled = true;
  }

  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) {
    showWebViewWarningPanel(
      "This in-app browser disables Service Workers, which are required for peer-to-peer Livebook sessions. Copy the full link below and open it in Safari or Chrome."
    );
    return;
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
      getIframeWindow: () => livebookIframe?.contentWindow || null,
      onStatus: (msg) => {
        setBootHeadline(msg);
        logBoot(msg);
      },
      onApprovalPending: () => {
        setBootHeadline("Waiting for host approval...");
      },
      onApproved: ({ hostName, route, p2pSid, shareMode, appSlug }) => {
        activeP2pSid = p2pSid || "";
        guestHomeRoute = route || "/";
        livebookReady = true;
        if (shareMode === "app" && appSlug) {
          setTopStatus("ready", `App ${appSlug} (P2P)`);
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
      if (err?.code === "IN_APP_WEBVIEW") {
        showWebViewWarningPanel(err.message);
        return;
      }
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
  let isRepo = false;
  if (isLikelyRepoImportInput(raw)) {
    try {
      parseRepoSpec(raw);
      isRepo = true;
    } catch {
      isRepo = false;
    }
  }
  const direct = isRepo
    ? `https://livemd.page/?repo=${encodeURIComponent(raw)}`
    : `https://livemd.page/?url=${encodeURIComponent(raw)}`;
  const badgeImg = "https://img.shields.io/badge/Run_.livemd-in_Browser-4f46e5?style=for-the-badge";
  $("out-badge-url").value = direct;
  $("out-badge-md").value = `[![Run .livemd in Browser](${badgeImg})](${direct})`;
  $("badge-preview-link").href = direct;
}

// ---------- Wire All UI Events ----------
function closeSideDrawers() {
  $("ai-drawer").hidden = true;
  $("files-drawer").hidden = true;
  $("settings-drawer").hidden = true;
  $("btn-ai").classList.remove("active");
  $("btn-files").classList.remove("active");
  $("btn-settings").classList.remove("active");
}

function closeAllModals() {
  $("modal-open").hidden = true;
  $("modal-badge").hidden = true;
  $("modal-backup").hidden = true;
  $("modal-share").hidden = true;
  $("modal-mount").hidden = true;
  $("modal-shortcuts").hidden = true;
  if (confirmImportResolver) {
    resolveConfirmImport(false);
  }
  hideTermCtxMenu();
  closeAllDropdowns();
}

function isTypingElement(el) {
  if (!el) return false;
  const tag = String(el.tagName || "").toUpperCase();
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  if (el.isContentEditable) return true;
  return false;
}

function initUI() {
  $("ico-open-url").innerHTML = ICONS.open;
  $("ico-badge").innerHTML = ICONS.badge;
  $("ico-home").innerHTML = ICONS.home;
  $("ico-ai").innerHTML = ICONS.ai;
  $("ico-ai-head").innerHTML = ICONS.ai;
  $("ico-files").innerHTML = ICONS.folder;
  $("ico-files-head").innerHTML = ICONS.folder;
  $("ico-terminal").innerHTML = ICONS.terminal;
  $("ico-settings").innerHTML = ICONS.settings;
  $("ico-settings-head").innerHTML = ICONS.settings;
  updateShareButtonIcon();

  applyTheme(currentTheme);
  $("inp-wisp").value = configuredWispUrl;

  // Custom Light/Dark Dropdowns (P1-4)
  transportDropdown = createDropdown($("dd-transport"), {
    options: [
      { value: "websocket", label: "WebSocket (RFC 6455)", sub: "Fastest direct LiveView stream" },
      { value: "longpoll", label: "HTTP LongPoll", sub: "Compatibility fallback transport" },
    ],
    value: livebookTransport,
    align: "right",
    onChange: async (nextVal) => {
      if (tabRole !== "host") return;
      livebookTransport = nextVal === "longpoll" ? "longpoll" : "websocket";
      localStorage.setItem("livemd_transport", livebookTransport);
      if (hostBridge) {
        await hostBridge.setTransport(livebookTransport);
        if (livebookReady) mountLivebookRoute(getCurrentLivebookRoute());
      }
    },
  });

  shareAppDropdown = createDropdown($("dd-share-app"), {
    options: [{ value: "apps:*", label: "All deployed apps", sub: "/apps" }],
    value: "apps:*",
    align: "left",
  });

  // WebView copy link button preserving full URL including #key=
  $("btn-webview-copy")?.addEventListener("click", async () => {
    const ok = await copyTextToClipboard(initialFullPageUrl);
    $("btn-webview-copy").textContent = ok ? "Link copied" : "Copy failed";
    setTimeout(() => {
      if ($("btn-webview-copy")) $("btn-webview-copy").textContent = "Copy Full Link";
    }, 1800);
  });

  // Temporary storage warning banner buttons
  $("btn-temp-export")?.addEventListener("click", () => openBackupModal("export"));
  $("btn-temp-dismiss")?.addEventListener("click", () => {
    tempBannerDismissed = true;
    hideTempStorageBanner();
  });

  // Confirm external import modal buttons
  $("btn-confirm-import-yes")?.addEventListener("click", () => resolveConfirmImport(true));
  $("btn-confirm-import-no")?.addEventListener("click", () => resolveConfirmImport(false));
  $("btn-confirm-import-cancel")?.addEventListener("click", () => resolveConfirmImport(false));
  $("modal-confirm-import")?.addEventListener("click", (e) => {
    if (e.target === $("modal-confirm-import")) resolveConfirmImport(false);
  });

  // Mount Local Folder modal
  $("btn-files-mount")?.addEventListener("click", () => {
    renderMountModalState();
    $("modal-mount").hidden = false;
  });
  $("btn-modal-mount-close")?.addEventListener("click", () => ($("modal-mount").hidden = true));
  $("modal-mount")?.addEventListener("click", (e) => {
    if (e.target === $("modal-mount")) $("modal-mount").hidden = true;
  });
  document.querySelectorAll("#seg-mount-mode [data-mode]").forEach((b) => {
    b.addEventListener("click", () => {
      selectedMountMode = b.dataset.mode === "rw" ? "rw" : "ro";
      renderMountModalState();
    });
  });
  $("btn-mount-pick")?.addEventListener("click", () => void pickAndMountLocalFolder());
  $("btn-mount-unmount")?.addEventListener("click", () => void unmountLocalFolder(false));

  // BYOK AI Notebook Assistant (P1-7)
  aiAssistant = createAiAssistant({
    containerEl: $("ai-mount"),
    callHostRpc,
    onOpenNotebook: (p) => {
      mountLivebookRoute(`/open?path=${encodeURIComponent(p)}`);
      closeSideDrawers();
    },
    getTheme: () => currentTheme,
    getVm: () => (tabRole === "host" ? vm : null),
    showToast: (msg) => showToast("AI Assistant", String(msg || ""), { durationMs: 3500 }),
  });

  const toggleAi = () => {
    if (tabRole === "p2p-guest") return;
    const opening = $("ai-drawer").hidden;
    closeSideDrawers();
    if (opening) {
      $("ai-drawer").hidden = false;
      $("btn-ai").classList.add("active");
    }
  };
  $("btn-ai").addEventListener("click", toggleAi);
  $("btn-ai-close").addEventListener("click", closeSideDrawers);

  // PostgreSQL 17 buttons (P1-6)
  $("btn-pg-toggle")?.addEventListener("click", () => void togglePostgres());
  $("btn-pg-snippet")?.addEventListener("click", async () => {
    const ok = await copyTextToClipboard(POSTGRES_KINODB_SNIPPET);
    $("btn-pg-snippet").textContent = ok ? "Copied" : "Copy failed";
    setTimeout(() => {
      if ($("btn-pg-snippet")) $("btn-pg-snippet").textContent = "Copy KinoDB Cell";
    }, 1500);
    if (ok) {
      showToast("KinoDB snippet copied", "Paste into an Elixir cell in Livebook to query 127.0.0.1:5432.", {
        durationMs: 3500,
      });
    }
  });
  renderPostgresControls();

  // CPU & Drive size toggles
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

  // Keyboard shortcuts modal
  const toggleShortcutsModal = () => {
    $("modal-shortcuts").hidden = !$("modal-shortcuts").hidden;
  };
  $("btn-shortcuts")?.addEventListener("click", toggleShortcutsModal);
  $("btn-modal-shortcuts-close")?.addEventListener("click", () => ($("modal-shortcuts").hidden = true));
  $("modal-shortcuts")?.addEventListener("click", (e) => {
    if (e.target === $("modal-shortcuts")) $("modal-shortcuts").hidden = true;
  });

  // Files drawer
  const toggleFiles = () => {
    if (tabRole === "p2p-guest") return;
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
  $("btn-root-local")?.addEventListener("click", () => {
    if (!activeLocalMount) return;
    filesCurrentDir = LOCAL_MOUNT_ROOT;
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
        if (typeof st.pgAvailable === "boolean") pgAvailable = st.pgAvailable;
        if (typeof st.pgRunning === "boolean") pgRunning = st.pgRunning;
      } catch {}
      updateDriveIndicators();
      renderPostgresControls();
    }
  };
  $("btn-settings").addEventListener("click", toggleSettings);
  $("btn-status").addEventListener("click", toggleSettings);
  $("btn-settings-close").addEventListener("click", closeSideDrawers);
  $("btn-takeover")?.addEventListener("click", requestTakeOverFromPeer);

  // Hardened livemd-takeover-request listener (isTrusted + origin + exact Livebook iframe source)
  window.addEventListener("message", (ev) => {
    if (
      ev.isTrusted !== true ||
      ev.origin !== location.origin ||
      !livebookIframe ||
      ev.source !== livebookIframe.contentWindow
    ) {
      return;
    }
    if (ev.data?.type === "livemd-takeover-request") {
      requestTakeOverFromPeer();
    } else if (ev.data?.type === "livemd-iframe-reauth" && tabRole !== "p2p-guest") {
      const rawPath = typeof ev.data.path === "string" ? ev.data.path : "/";
      const rel = rawPath.startsWith("/livebook/")
        ? rawPath.slice("/livebook".length)
        : rawPath === "/livebook"
          ? "/"
          : rawPath;
      const safeRel = isSandboxedLivebookSubpath(rel) ? "/" : rel || "/";
      mountLivebookRoute(safeRel);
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
  $("btn-restart-lb")?.addEventListener("click", () => void restartLivebookManual());
  $("btn-check-upd").addEventListener("click", () => checkForUpdatesNow(true));
  $("btn-reboot").addEventListener("click", rebootVm);

  // Multi-Tab Terminal drawer + ResizeObserver + context menu dismissal
  window.addEventListener("resize", () => fitActiveTerminal());
  if (typeof ResizeObserver === "function" && $("term-mount")) {
    termResizeObserver = new ResizeObserver(() => fitActiveTerminal());
    termResizeObserver.observe($("term-mount"));
  }
  document.addEventListener("pointerdown", (e) => {
    const ctx = $("term-ctx-menu");
    if (ctx && !ctx.hidden && !ctx.contains(e.target)) {
      hideTermCtxMenu();
    }
  });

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
    hideTermCtxMenu();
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

  // Open .livemd or Repository Modal
  const openUrlModal = () => {
    if (tabRole === "p2p-guest") return;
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
    const raw = $("inp-open-url").value.trim();
    if (!raw) return;
    const btn = $("btn-open-url-go");
    btn.disabled = true;
    btn.textContent = "Loading...";
    $("modal-open-msg").textContent = "";
    try {
      if (isLikelyRepoImportInput(raw)) {
        const spec = parseRepoSpec(raw);
        closeUrlModal();
        await importRepoIntoWorkspace(spec);
        const next = new URL(location.href);
        next.searchParams.delete("url");
        next.searchParams.set("repo", raw);
        history.replaceState(null, "", next.toString());
        return;
      }
      const res = await callHostRpc("importUrl", { url: raw });
      closeUrlModal();
      mountLivebookRoute(`/open?path=${encodeURIComponent(res.path)}`);
      const next = new URL(location.href);
      next.searchParams.delete("repo");
      next.searchParams.set("url", raw);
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
      const safeName = (file.name || "local.livemd").replace(/[\\/\0\r\n]/g, "_").trim() || "local.livemd";
      const dest = normalizeGuestPath(`/home/user/imported/${safeName}`);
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
    if (!$("inp-badge-url").value) {
      if (RUNTIME_CONFIG.initialRepoSpec) {
        $("inp-badge-url").value = RUNTIME_CONFIG.initialRepoSpec;
      } else if (RUNTIME_CONFIG.initialNotebookUrl) {
        $("inp-badge-url").value = RUNTIME_CONFIG.initialNotebookUrl;
      }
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
    await copyTextToClipboard($("out-badge-url").value);
    $("btn-copy-badge-url").textContent = "Copied";
    setTimeout(() => ($("btn-copy-badge-url").textContent = "Copy"), 1100);
  });
  $("btn-copy-badge-md").addEventListener("click", async () => {
    await copyTextToClipboard($("out-badge-md").value);
    $("btn-copy-badge-md").textContent = "Copied";
    setTimeout(() => ($("btn-copy-badge-md").textContent = "Copy Markdown"), 1100);
  });

  // Share Modal (P2P WebRTC)
  $("inp-host-name").value = localStorage.getItem("livemd_display_name") || "Host";
  document.querySelectorAll("#seg-share-mode [data-mode]").forEach((b) => {
    b.addEventListener("click", () => setShareModeUi(b.dataset.mode));
  });
  $("chk-auto-approve").addEventListener("change", updateShareButtonIcon);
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
  $("btn-share-rotate")?.addEventListener("click", async () => {
    if (!p2pHost) return;
    const btn = $("btn-share-rotate");
    btn.disabled = true;
    btn.textContent = "Rotating...";
    try {
      p2pHostState = await p2pHost.rotateLink();
      renderShareModalState();
      showToast(
        "New invite link created",
        "Previous room ID and secret key were invalidated.",
        { durationMs: 3500 }
      );
    } catch (err) {
      showToast("Could not rotate link", err?.message || String(err), { durationMs: 5000 });
    } finally {
      btn.disabled = false;
      btn.textContent = "New Link";
    }
  });
  $("chk-auto-approve-live").addEventListener("change", () => {
    p2pHost?.setAutoApprove($("chk-auto-approve-live").checked);
    updateShareButtonIcon();
  });
  $("btn-copy-share-link").addEventListener("click", async () => {
    await copyTextToClipboard($("out-share-link").value);
    $("btn-copy-share-link").textContent = "Copied";
    setTimeout(() => ($("btn-copy-share-link").textContent = "Copy Link"), 1100);
  });

  // Unload protection when suspend, backup, or upload is active
  window.addEventListener("beforeunload", (ev) => {
    if (suspendInProgress || backupInProgress || uploadInProgress) {
      ev.preventDefault();
      ev.returnValue = "";
    }
    p2pHost?.stop();
    p2pGuest?.disconnect();
  });

  // Global keyboard shortcuts (P2 Polish)
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeAllModals();
      closeSideDrawers();
      return;
    }

    const mod = e.metaKey || e.ctrlKey;
    const k = String(e.key || "").toLowerCase();

    if (mod && !e.shiftKey && !e.altKey && k === "o") {
      if (tabRole === "p2p-guest") return;
      e.preventDefault();
      openUrlModal();
      return;
    }
    if (mod && !e.shiftKey && !e.altKey && k === "j") {
      if (tabRole === "p2p-guest") return;
      e.preventDefault();
      void toggleTerminal();
      return;
    }
    if (mod && e.shiftKey && !e.altKey && k === "e") {
      if (tabRole === "p2p-guest") return;
      e.preventDefault();
      toggleFiles();
      return;
    }
    if (mod && e.shiftKey && !e.altKey && k === "i") {
      if (tabRole === "p2p-guest") return;
      e.preventDefault();
      toggleAi();
      return;
    }
    if (mod && !e.shiftKey && !e.altKey && e.key === ",") {
      if (tabRole === "p2p-guest") return;
      e.preventDefault();
      void toggleSettings();
      return;
    }
    if (!mod && !e.altKey && e.key === "?" && !isTypingElement(document.activeElement)) {
      e.preventDefault();
      toggleShortcutsModal();
    }
  });
}

// ---------- Bootstrap ----------
function bootstrapApp() {
  if (!RUNTIME_CONFIG.isLocal && RUNTIME_CONFIG.joinRoomId) {
    location.replace(
      `${RUNTIME_CONFIG.shareOrigin}/s/${encodeURIComponent(RUNTIME_CONFIG.joinRoomId)}${location.hash || ""}`
    );
    return;
  }
  initUI();
  if (RUNTIME_CONFIG.joinRoomId) {
    startAsP2pGuest();
  } else {
    requestBrowserPersistence();
    electTabRoleAndBoot();
  }
}

bootstrapApp();
