# Security Policy

## Architecture and Threat Model

`livemd.page` runs Erlang/OTP 29, Elixir 1.20, Livebook, Kino, Pythonx (Python 3.13), and optional PostgreSQL 17 inside a local WebAssembly Linux sandbox in your browser tab via `unkernel`. There is no application backend, no user account database, and no analytics or telemetry.

Key isolation boundaries include the following properties.

- **Local Browser VM and OPFS Isolation** Your notebooks, `/data` Mix/Hex/Pythonx caches, and `/home/user` personal drive stay locally inside your browser Origin Private File System (OPFS). Sensitive Livebook Hubs and Secrets stored under `/home/user/.livebook` remain inside your local browser OPFS drive, can be exported as AES-256-GCM encrypted backups or wiped on demand, and are blocked from reads or writes by the AI Notebook Assistant file tools.
- **Cross-Origin P2P Isolation (`live.livemd.page`)** Guest viewers connect on a separate origin (`live.livemd.page` in production and `live-staging.livemd.page` in staging) with a zero-Wasm bundle so untrusted shared sessions cannot access the host origin OPFS, Service Worker, or browser storage. All notebook HTTP and WebSocket traffic flows peer-to-peer over DTLS-encrypted WebRTC DataChannels, and the 256-bit room secret remains inside the URL `#key=` fragment so the signaling worker never receives it. Host approval mode is enabled by default, and App Only sharing blocks notebook editing, Settings, Hubs, and Secrets on the host before requests reach Livebook.
- **Dedicated Sandbox Origin Isolation (`sandbox.livemd.page`)** Untrusted external notebooks can run on a dedicated sandbox origin (`sandbox.livemd.page` in production and `sandbox-staging.livemd.page` in staging) that scrubs browser storage at millisecond zero before any module executes and remains excluded from search indexing.
- **BYOK AI Key Storage and Trust Boundary** API keys entered in the AI Notebook Assistant are stored only in host browser `sessionStorage` by default (cleared when the tab closes) or opt-in `localStorage` if explicitly enabled by the user. Keys are never written to `/home/user` OPFS or `.livemd` files and never enter guest WebAssembly memory. However, because Livebook runs on the same browser origin as host-stored AI keys, executing arbitrary code or Kino HTML/JS inside an untrusted notebook can access same-origin browser storage. Only evaluate untrusted notebooks in a clean browser session or dedicated sandbox origin without saved API keys. Direct provider requests use `credentials` omitted and `redirect` error with strict URL validation.
- **Optional AF_VSOCK `:4099` AI Bridge** Disabled by default. When explicitly enabled in AI settings so Elixir or Pythonx cells can call `http://127.0.0.1:4099/v1/...`, the host browser strips guest auth headers, injects the configured provider key only on the browser main thread, enforces method and payload size limits, rejects path traversal, and redacts host secrets from upstream responses and error messages.
- **Preboot Entropy Hygiene** Preboot VM snapshots mix fresh browser CSPRNG entropy into `/dev/urandom`, reseed BEAM `:rand`, rotate the Livebook `secret_key_base` and Erlang distribution cookie before mounting Livebook, and restart Livebook fail-closed with fresh secrets if RPC rotation fails.

## Reporting a Vulnerability

Please report suspected security vulnerabilities affecting `livemd.page`, `live.livemd.page`, `sandbox.livemd.page`, `collab.livemd.page`, or `wisp.livemd.page` privately rather than opening a public GitHub issue.

- **GitHub Security Advisories** [Submit a private advisory](https://github.com/cocoa-xu/livemd.page/security/advisories/new)
- **Security Email** `security@livemd.page`
- **RFC 9116 Contact File** [https://livemd.page/.well-known/security.txt](https://livemd.page/.well-known/security.txt)

Include affected URLs or components, reproduction steps, impact assessment, and any proof-of-concept details needed to verify the issue.

## In-Scope Components

- **Edge Site and Share Workers** `site-worker.js` and `share-worker.js` trailing-dot FQDN guards, HTTP 451 abuse blocklist enforcement, security headers, policy routes, and dedicated sandbox origin scrubbing.
- **Signaling and P2P Layer** `collab.livemd.page` strict origin checks, `#key=` URL fragment secrecy, mutual DTLS authentication, host approval gating, and App Only HTTP and WebSocket scope enforcement.
- **Browser Service Worker and Bridge Shims** `public/sw.js` request isolation, Kino CORS and CORP tightening, anchored HTML shim injection, and `public/bridge/ws_shim.js` primordial hardening, host-only cookie enforcement, and form-action blocking.
- **OPFS, AI Assistant, and VSOCK Bridges** `/home/user/.livebook` secret protection, HexDocs allowlist validation, SSRF protection, and `:4099` response redaction.

## Reporting Abuse and Policy Violations

`livemd.page` does not host or store user notebook content. Live sessions run inside each creator browser and stream peer-to-peer. When a shared room is used for phishing, malware, impersonation, illegal content, or copyright infringement, operators can suspend the offending room identifier at both the edge (`HTTP 451`) and signaling (`HTTP 403`) layers.

- **Abuse Email** `abuse@livemd.page`
- **Abuse and Takedown Policy** [https://livemd.page/abuse](https://livemd.page/abuse) ([https://livemd.page/terms](https://livemd.page/terms))

## Response Expectations and Safe Harbor

- **Acknowledgement** Initial acknowledgement target is within 72 hours for valid security reports and urgent abuse takedown notices.
- **Coordinated Disclosure** Please allow reasonable time to verify and deploy a fix before public disclosure.
- **Good-Faith Research** Good-faith security testing against your own browser workspaces and test rooms is welcome. Do not disrupt other users, degrade signaling or relay infrastructure, perform automated denial-of-service testing, or access data belonging to third parties.
