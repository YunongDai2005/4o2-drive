# 4O2 Drive

Run a text action or a streaming file service on a computer you trust. Drive pairs an app with one engine. It starts no model downloads, writes no prompt history and makes no shared-pool calls. Choose an engine whose own network and logging behavior fits the work.

## First reply

Start Ollama with a model you have installed. Replace the example model ID. These flags keep both listeners on this computer.

```sh
4o2-drive init --model qwen2.5:7b --lan-ip 127.0.0.1 --wt-bind 127.0.0.1:14403
4o2-drive doctor
4o2-drive serve
```

In a second terminal, run `4o2-drive pair`. Paste the private code into a trusted app. Use the SDK from the V2 release. A local copy of the modules also works offline.

```js
import { drive, hybrid } from "./drive.mjs"
const send = drive(pairingCode)
const reply = await hybrid(send, "Write a short title.", note)
output.textContent = reply.outputText
```

Keep `4o2.mjs` next to `drive.mjs`. Loopback HTTP is the default. Select `drive(pairingCode, "wt")` for pinned WebTransport, or `"https"` for HTTPS with a trusted certificate. A second attempt on the shared service requires permission for the current text and `{allowCloud:true}`. The client stops after cancellation or any visible reply. Binary calls have one destination.

With the 4O2 V2 CLI and a private directory, use a temporary pairing file. Keep it out of source control, URLs, logs and chat.

```sh
umask 077
4o2-drive pair --json > pair.json
FOURO2_DRIVE="$PWD/pair.json" 4o2 ask "Write a title." "An owl by the river."
```

## Choose an engine

Stop the daemon before changing its configuration. Run `serve` again after `init`. Use a separate `--state-dir` and separate listener ports to run a second device.

- **Ollama** defaults to loopback port 11434. Drive checks model metadata before each call. Cloud markers stop dispatch. Engine reports cannot prove where every computation runs.
- **OpenAI-compatible** engines use their own model list and chat API. Verify the engine yourself, select its exact model ID and opt in with `--trust-local-compat`. Changes to the engine or model clear saved trust.
- **Raw** sends one POST to a fixed HTTP loopback URL with an octet-stream body. The health check only opens a TCP connection. Test the actual operation with harmless input. Use an explicit conversion endpoint with your own file format.

```sh
4o2-drive init --backend openai-compat --upstream-url http://127.0.0.1:8080 --model my-model --trust-local-compat
4o2-drive init --backend raw --upstream-url http://127.0.0.1:9000/convert
```

Choose one of those commands. For raw mode the client call is `await send("bytes", file, { signal })`. Pipe the response body into your destination. The CLI equivalent is `FOURO2_DRIVE="$PWD/pair.json" 4o2 invoke bytes < input.bin > output.bin`. Check the exit code before using an output file.

## Transport

The V2 device bundle uses `4o2-drive.v2` and a compact code beginning with `4o2drive2_`. Re-pair after upgrading. An old pairing code cannot select an operation. Local calls use the engine's resources and have no shared credit charge or gateway receipt.

| HTTP with a device bearer token | Request | Response |
| --- | --- | --- |
| GET /v2/status | Empty | Device, certificate and backend status |
| POST /v2/invoke/text | JSON pair of nonempty strings, task then input, up to 64 KiB | SSE or Ollama NDJSON up to 1 MiB |
| POST /v2/invoke/bytes | Opaque bytes up to 512 MiB | Opaque bytes up to 512 MiB |

WebTransport uses `/4o2-drive/v2`. Create a bidirectional stream for each call. Send an operation byte (0 status, 1 text, 2 bytes), then the 51 ASCII bytes of the device token and the request body. Close the write half even for status. The reply starts with a big-endian unsigned 16-bit HTTP status and a media byte (0 binary, 1 SSE, 2 NDJSON, 3 JSON). Read to EOF. Treat an interrupted transfer as incomplete. Text consumers also check the final stream marker. Cancel by closing the stream.

The default limit is two simultaneous engine calls with a 120-second deadline. Set `--max-concurrency` to fit the engine. Successful text data streams directly from the engine. Validate generated data in your app before applying it.

## Device care

- Private state lives under `~/.config/4o2-drive` by default. Keep this directory private. `rotate-token` revokes old pairings for subsequent operations, including new streams on an open transport. Run `pair` to issue a fresh bundle.
- HTTP stays on loopback port 14402. The default WebTransport listener uses UDP port 14403 on all interfaces. Use `--lan-ip` to select the advertised IPv4 address. For LAN connections choose an appropriate bind address and allow the app's exact origin with `--allow-origin https://app.example`. Defaults include https://4o2.org and HTTP localhost or 127.0.0.1 on any port. Browser permissions and network reachability still apply.
- Drive checks its WebTransport certificate every five minutes and renews it below 48 hours of remaining validity. Re-pair clients when the pin changes. `doctor` and status report the expiry and current pin. For ordinary HTTPS use `--https-bind` with `--https-cert`, `--https-key` and `--https-host` for your trusted certificate. Restart after replacing those files. Use `--no-https` to turn the listener off.

## Optional Rust library

Build with `cargo build --lib --locked --offline`. A trusted host can import these modules from `o4o2_drive`. They add no listener, pairing step or background job.

- `rotation` offers a local nearest-prototype `guest`, shortest-path `match_path` and a prepaid `Book`. Save the rotation atomically before consuming a dispatch permit. Never restart from an older balance.
- `prefix` schedules acknowledgements for a tariff with rebates. Pin distinct Ed25519 roles and a fresh 32-byte operation. Accept only delivered bytes, persist the latest 165-byte proof and settle the operation once.
- `q1` pins a witness policy, verifies signed range pages and calculates exposure with partial stop reports. Reserve the initial bound. Serialize each witness and executor bitmap in durable storage before authorizing work. Keep the residual liability for outstanding pages.

The matching JavaScript imports are [/zerosum.mjs](https://4o2.org/zerosum.mjs), [/prefix.mjs](https://4o2.org/prefix.mjs) and [/q1.mjs](https://4o2.org/q1.mjs). The signed examples in `tests/vectors` use public test seeds. Bring your own keys and authenticated storage for paid use.

## Build and verify

Use Rust 1.89 or newer. Build with `cargo build --locked --release`. Run `cargo test --locked`, `cargo fmt --all --check` and `cargo clippy --all-targets --locked -- -D warnings`. For Chrome, set `SDK` to the V2 module directory and `CHROME` to the browser executable. Run `node tests/chrome.mjs target/release/4o2-drive` with `BACKEND` set to each engine kind. Tests use temporary device directories and loopback fixtures.

On a matching host, `bash scripts/package-release.sh` builds and checks a native archive with Python 3.11+. On macOS and Linux, `bash tests/install.sh dist/*.tar.gz` tests the helpers under a temporary home. The extracted `scripts/install.sh` installs the binary for the current user. Add `--service` for a user service. `scripts/uninstall.sh` preserves private state.

[4O2 developer guide](https://4o2.org/docs) · contact@4o2.org
