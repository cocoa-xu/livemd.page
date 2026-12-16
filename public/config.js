// Runtime configuration for livemd.page (Cloudflare Workers Static Assets + R2 + Wisp)
// URL overrides: ?url=..., ?path=..., ?images=..., ?manifest=..., ?wisp=..., ?cpus=...

function isLocalHost(host) {
  return (
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host.endsWith(".local") ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host)
  );
}

const params = new URLSearchParams(location.search);
const local = isLocalHost(location.hostname);

const prodImagesOrigin = "https://images.livemd.page";
const prodImagesBase = `${prodImagesOrigin}/v1`;
const localImagesBase = new URL("/distros", location.href).href.replace(/\/+$/, "");

const imagesBase = (
  params.get("images") ||
  window.__LIVEMD_CONFIG__?.imagesBase ||
  (local ? localImagesBase : prodImagesBase)
).replace(/\/+$/, "");

const manifestUrl =
  params.get("manifest") ||
  window.__LIVEMD_CONFIG__?.manifestUrl ||
  (local ? new URL("/distros/manifest.json", location.href).href : `${prodImagesOrigin}/manifest.json`);

const defaultWisp = local
  ? `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.hostname}:8091/`
  : "wss://wisp.livemd.page/";

let wispOverride = params.get("wisp");
if (wispOverride === "0" || wispOverride === "off" || wispOverride === "false") {
  wispOverride = "";
}

const cpusParam = Number(params.get("cpus"));

export const RUNTIME_CONFIG = {
  isLocal: local,
  imageVersion: "0.1.0",
  imagesBase,
  manifestUrl,
  distros: {
    debian: `${imagesBase}/debian.erofs`,
    runtime: `${imagesBase}/livemd-runtime.erofs`,
  },
  defaultWispUrl: defaultWisp,
  wispOverride,
  fetchRoutes:
    params.get("routes") === "0"
      ? undefined
      : {
          "raw.githubusercontent.com": "https://raw.githubusercontent.com",
          "gist.githubusercontent.com": "https://gist.githubusercontent.com",
          "huggingface.co": "https://huggingface.co",
          "cdn.jsdelivr.net": "https://cdn.jsdelivr.net",
          "pypi.org": "https://pypi.org",
        },
  cpusOverride: Number.isFinite(cpusParam) && cpusParam >= 1 && cpusParam <= 16 ? Math.floor(cpusParam) : null,
  initialNotebookUrl: params.get("url") || "",
  initialNotebookPath: params.get("path") || "",
};
