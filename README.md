# Sentinel Security Workbench

Sentinel is a cross-platform Tauri 2 desktop prototype with a Rust backend and a static web frontend. Its UI uses the requested blue, slate, and neutral dashboard palette.

## What works

- Dashboard and navigation for Targets, Proxy, Scanner, Repeater, Decoder / Compare, History, Browser, and Settings.
- Synthetic request/response fixtures, in-memory session history, capture pause/resume, request and response inspection, and a local-only replay simulator.
- Mark interesting transactions so they are easy to find in the session history.
- Local interaction tokens and simulated callback events, kept in memory without DNS, HTTP, or any external listener.
- Passive checks for missing `Content-Security-Policy` and `X-Content-Type-Options` headers and missing `HttpOnly` / `SameSite` cookie attributes.
- Base64 and URL encode/decode utilities, line-by-line text comparison, and light/dark themes.
- Rust-side URL validation and focused tests for the loopback boundary and passive findings.

## Safety and implementation limits

**This prototype is not a general-purpose proxy or vulnerability scanner.** The traffic is synthetic, and replay only appends a clearly labelled simulation record. The app does not open target connections, start a local HTTP server, intercept browser traffic, crawl sites, or send test payloads. Rust accepts target URLs only when their host is `127.0.0.1`, `::1`, or `localhost`; validation itself makes no connection.

TLS interception, real HTTP/2 interception, authenticated scanning, WebSocket capture, external out-of-band callbacks, a general embedded browser, and a plugin system are not implemented. The Browser view is an offline mock page. Callback interactions are simulated locally only; no external listener or callback endpoint exists. Traffic and interaction history are in memory and are cleared when the app exits.

## Development

Install the prerequisites listed in the [Tauri v2 prerequisites](https://v2.tauri.app/start/prerequisites/) for your operating system, then run:

```powershell
cargo install tauri-cli --version "^2.0.0" --locked
cd src-tauri
cargo test
cargo tauri dev
```

Tauri bundles the static files from `frontend`; no Node package manager is required.
