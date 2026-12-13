# 4o2-drive

A single native Rust executable connects a paired 4O2 web app to one model you choose. It speaks `4o2-drive.v1` over WebTransport (HTTP/3 over QUIC), loopback HTTP and optional HTTPS. Run the model engine separately. The companion needs no Node, Python, OpenSSL installation or cloud account.

## Start with Ollama

Use Rust 1.89 or newer to build. Start Ollama with a model already installed, then substitute its name below.

```sh
cargo build --release --locked
cd target/release
./4o2-drive init --device-name "Living room" --model gemma3:1b
./4o2-drive doctor
./4o2-drive pair
./4o2-drive serve
```

On Windows use `4o2-drive.exe`. The initial engine is Ollama at `http://127.0.0.1:11434`, with model `qwen2.5:7b` if none is specified. `doctor` checks readiness without sending a prompt. A model can still need time to load.

**Keep both pairing outputs secret.** Use the compact code in the trusted app's pairing UI. `pair --json` prints only the bundle. With the companion-capable 4O2 SDK and a task that publishes a local specification, the app can use

```js
O4O2.pairDevice(codeFromUser)
const ai = O4O2.connect(taskId, { localPolicy: "local-only" })
const result = await ai.run(input)
```

Never embed the code in a public page, logs or a URL. Anyone holding the shared token can invoke the configured model. If it leaks, stop the old server, initialize a fresh private `--state-dir` and pair again.

## Network and pairing

- HTTP listens on `127.0.0.1:14402` and requires loopback. WebTransport listens on `0.0.0.0:14403` (UDP). To keep both on this machine, set `--wt-bind 127.0.0.1:14403`. For a phone, select the computer's Wi-Fi address with `pair --lan-ip 192.168.1.20` if autodetection chose the wrong interface. Allow UDP on the trusted LAN. Loopback on a phone points to the phone.
- Defaults allow `https://4o2.org`, `https://yunongdai2005.github.io`, `http://localhost:*` and `http://127.0.0.1:*`. Add the actual app or iframe origin with `--allow-origin https://game.example`. Repeat as needed. Use a serialized origin without a trailing slash. Browser local-network permission, CSP, iframe restrictions and UDP availability still apply.
- Settings persist in `~/.config/4o2-drive/state.json` (Unix mode `0600`). Supply the same `--state-dir` to every command for an isolated device. Stop the server before changing settings. You can run `pair` and `doctor` while serving.
- The WebTransport pin covers the complete DER leaf. The P-256 certificate starts five minutes before creation and expires 13 days after creation. Startup rotates it below 48 hours remaining or when the address set changes. Restart long-running servers before expiry and pair again after rotation. The device ID and token survive certificate changes.
- Optional `--https-bind 0.0.0.0:14404` serves TLS REST with the device leaf for clients that trust it. Ordinary browser fetch needs its own trusted, matching certificate. Add `--https-cert chain.pem --https-key key.pem --https-host drive.example.org` for a DNS name resolving to this computer. Protect the key file. Use `--no-https` to disable this listener. [WebTransport certificate hashes](https://www.w3.org/TR/webtransport/#dom-webtransportoptions-servercertificatehashes) apply only to WebTransport.

## Local execution policy

Ollama local-only calls require a loopback upstream. The companion blocks cloud names and checks `/api/show` for nonempty `remote_host` or `remote_model` before sending input. Successful checks are cached for 15 seconds. Trust the engine operator and use an offline engine configuration if you need stronger isolation. No metadata check proves that a process cannot send data elsewhere.

For a local OpenAI-compatible server, configure the exact ID returned by `GET /v1/models`.

```sh
./4o2-drive init --backend openai-compat --upstream-url http://127.0.0.1:8080 --model my-model
./4o2-drive doctor
./4o2-drive serve --trust-local-compat
```

Only use `--trust-local-compat` after verifying that this loopback engine runs the model locally. This records your assertion for that URL and model. The companion checks that the model is listed before local-only inference. Without the assertion, `localVerified` is false and local-only requests (including the SDK's companion calls) are blocked. Change the model, URL or backend, or use `--trust-local-compat=false`, to clear the assertion.

## Wire and tests

- REST uses `GET /v1/status` and `POST /v1/run` with `Authorization: Bearer <token>`. WebTransport uses `/4o2-drive/v1`. Send one UTF-8 JSON object per bidirectional stream with `op` and `token`, then close the write half and read one JSON reply through EOF. See [live requests](tests/live.rs).
- Each request is limited to 256 KiB. Both transports share `--max-concurrency` (default 2) and a per-run budget clamped to 250–30,000 ms including queue time. Disconnects and cancellation drop the upstream request. How quickly inference stops depends on the engine.
- Outputs support text, labels, JSON objects and an offline schema subset covering types, enums, constants, required fields, properties, additional properties, items, length, count and numeric bounds, and bounded [regex-lite](https://docs.rs/regex-lite/) patterns. Unsupported rules and external references fail before inference. Malformed, truncated or nonconforming answers produce `invalid_output`.

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo fmt --check
# Optional, from the repo root after building release. Requires Node 22+ and Chrome.
node tests/chrome.mjs
SDK=/path/to/4o2.js COMPAT=1 node tests/chrome.mjs
```

The smoke test runs an isolated Chrome profile, local mock engine and ephemeral listeners. Set `CHROME` to override the macOS executable path. Set `SDK` to a trusted companion-capable script for the pairing and `connect` checks. To use an existing Ollama instance instead of the mock, set `OLLAMA_TEST_PORT` and `TEST_MODEL` to a local port and a model that can classify a puppy as a dog.
