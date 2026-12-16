# livemd.page

Run [Livebook](https://livebook.dev/) (`.livemd`) notebooks directly in your browser on WebAssembly Linux, powered by [unkernel](https://github.com/pithings/unkernel), Erlang/OTP 29, Elixir 1.20, Kino, and Pythonx (Python 3.13).

Live site: [https://livemd.page](https://livemd.page)

> **Attribution and Trademark Notice:** Livebook is created and maintained by [Dashbit](https://dashbit.co/). `livemd.page` is an independent community project that runs official Livebook inside a local WebAssembly Linux environment in your browser.

## Highlights

- **Zero install, zero server compute**: runs real aarch64 Linux, OTP 29.2, Elixir 1.20.5, Livebook v0.19.12, Kino 0.19.1, and Pythonx v0.4.12 (Python 3.13.5) locally in your browser tab.
- **Instant Preboot Fast-Restore**: restores an 8-vCPU pre-warmed Livebook VM snapshot (Zstd compressed and cached in browser Cache API) in ~100 ms, then mounts your local OPFS drives automatically.
- **P2P WebRTC Live Collaboration**: click **Share** to invite collaborators directly into your browser Livebook (`?join=<room>#key=<secret>`). All notebook HTTP and WebSocket traffic stays DTLS-encrypted peer-to-peer over WebRTC DataChannels, the invite key stays strictly in the URL `#fragment`, and guests join with zero local VM or disk usage.
- **Native NIFs and Pythonx**: unlike stripped-down WASM BEAM interpreters, `livemd.page` runs full Linux userland, supporting `Mix.install` with precompiled aarch64-linux-gnu NIFs and native Python cells via Pythonx.
- **Single-VM Multi-Tab Sharing**: open multiple `.livemd` notebooks across browser tabs without spawning duplicate VMs. One tab automatically holds the shared Linux VM and OPFS disks via Web Locks, while all other tabs transparently share the same Livebook server, `/home/user` personal drive, and caches through the Service Worker. If the host tab closes, a peer tab automatically takes over.
- **Persistent Expandable Storage & Encrypted Backups**: 4 GiB sparse OPFS system/cache partition (`/data`, keeping Mix, Hex, and Pythonx caches across reloads) plus an expandable 8/16/32 GiB sparse OPFS personal drive (`/home/user`, including `.livebook` Hubs and Secrets) with plain `.tar.gz` or AES-256-GCM encrypted backup export/import and one-click wipe.
- **Open Any `.livemd` by URL**: pass `?url=<github-or-raw-url>` to load and open any public `.livemd` notebook straight into Livebook.

## Open Any Notebook via URL

```text
https://livemd.page/?url=https://github.com/owner/repo/blob/main/tutorial.livemd
```

Both `github.com/.../blob/...`, `raw.githubusercontent.com/...`, and `gist.github.com/...` URLs are supported.

### README Badge for Elixir Projects

```markdown
[![Run .livemd in Browser](https://img.shields.io/badge/Run_.livemd-in_Browser-6366f1?style=for-the-badge)](https://livemd.page/?url=https://github.com/owner/repo/blob/main/tutorial.livemd)
```

### URL Parameters

- `?url=<notebook-url>`: fetch and open a `.livemd` file directly in Livebook.
- `?path=/home/user/...`: open an existing notebook stored on your local OPFS drive.
- `?join=<roomId>#key=<secret>`: join a remote host's browser Livebook over P2P WebRTC (zero local VM).
- `?images=<base-url>`: override the EROFS runtime image base URL.
- `?wisp=<wss-url>`: override the Wisp WebSocket proxy, or `?wisp=0` to boot offline.
- `?collab=<wss-url>`: override the WebRTC signaling server URL.
- `?preboot=0`: bypass the public preboot snapshot and perform a cold Linux boot.
- `?cpus=<1..16>`: override guest vCPU count.

## Local Development

```bash
npm install
npm run build
```

Place `debian.erofs` and `livemd-runtime.erofs` in `public/distros/` (gitignored), or pass `DISTROS_DIR=/path/to/distros` (or `?images=https://images.livemd.page/v1`).

```bash
npm run dev
```

Open `http://localhost:8090`.

## Deployment (Cloudflare Workers Static Assets)

1. Connect `cocoa-xu/livemd.page` in Cloudflare Workers & Pages -> Create application -> From Git repository.
2. Build command: `npm run build`, Deploy command: `npx wrangler deploy` (uses `wrangler.jsonc` with `assets.directory = "./public"`).
3. `public/_headers` configures `COOP: same-origin` and `COEP: require-corp` required by `SharedArrayBuffer`, OPFS, and the Service Worker Livebook bridge.
4. Host `debian.erofs`, `livemd-runtime.erofs`, and `manifest.json` on Cloudflare R2 (`images.livemd.page`) with HTTP Range 206, CORS, and `CORP: cross-origin`.

## License

Apache-2.0. See [LICENSE](LICENSE).
