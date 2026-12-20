# Security Policy

## Architecture and Threat Model

`livemd.page` runs Erlang/OTP 29, Elixir 1.20, Livebook, Kino, and Pythonx (Python 3.13) inside a local WebAssembly Linux sandbox in your browser tab via `unkernel`. There is no application backend, no user account database, and no analytics or telemetry.

Key isolation boundaries include the following properties.

- **Local Browser VM and OPFS Isolation** Your notebooks, `/data` Mix/Hex/Pythonx caches, and `/home/user` personal drive stay locally inside your browser Origin Private File System (OPFS). Sensitive Livebook Hubs and Secrets stored under `/home/user/.livebook` remain inside your local browser OPFS drive, can be exported as AES-256-GCM encrypted backups or wiped on demand, and are blocked from reads or writes by the AI Notebook Assistant file tools.
- **Cross-Origin P2P Isolation (`live.livemd.page`)** Guest viewers connect on a separate origin (`live.livemd.page` in production and `live-staging.livemd.page` in staging) with a zero-Wasm bundle so untrusted shared sessions cannot access the host origin OPFS, Service Worker, or browser storage. All notebook HTTP and WebSocket traffic flows peer-to-peer over DTLS-encrypted WebRTC DataChannels, and the 256-bit room secret remains inside the URL `#key=` fragment so the signaling worker never receives it. Host approval mode is enabled by default, and App Only sharing blocks notebook editing, Settings, Hubs, and Secrets on the host before requests reach Livebook.
- **BYOK AI Key Storage and Trust Boundary** API keys entered in the AI Notebook Assistant are stored only in host browser `sessionStorage` by default (cleared when the tab closes) or opt-in `localStorage` if explicitly enabled by the user. Keys are never written to `/home/user` OPFS or `.livemd` files and never enter guest WebAssembly memory. However, because Livebook runs on the same browser origin as host-stored AI keys, executing arbitrary code or Kino HTML/JS inside an untrusted notebook can access same-origin browser storage. Only evaluate untrusted notebooks in a clean browser session without saved API keys. Direct provider requests use `credentials` omitted and `redirect` error with strict URL validation.
- **Optional AF_VSOCK `:4099` AI Bridge** Disabled by default. When explicitly enabled in AI settings so Elixir or Pythonx cells can call `http://127.0.0.1:4099/v1/...`, the host browser strips guest auth headers, injects the configured provider key only on the browser main thread, enforces method and payload size limits, rejects path traversal, and redacts host secrets from upstream responses and error messages.
- **Preboot Entropy Hygiene** Preboot VM snapshots mix fresh browser CSPRNG entropy into `/dev/urandom`, reseed BEAM `:rand`, rotate the Livebook `secret_key_base` and Erlang distribution cookie before mounting Livebook, and restart Livebook fail-closed with fresh secrets if RPC rotation fails.

## Reporting a Vulnerability

If you discover a security issue in `livemd.page` (such as Service Worker isolation, OPFS or `.livebook` secret handling, WebRTC signaling or P2P access controls, HexDocs allowlist enforcement, or cross-origin share viewer isolation), please open a private security advisory on GitHub at https://github.com/cocoa-xu/livemd.page/security/advisories/new rather than posting exploit details in a public issue.
