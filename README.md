# 4O2 Drive

Link a browser or another device to one trusted engine. Drive runs on demand. Check the engine’s network and logging policy. For a terminal on the engine’s computer, [use direct mode](https://4o2.org/docs#local) without Drive.

## Link this computer

Build the V2 source with Rust 1.89+. Check for version `2.0.0` and choose an installed Ollama model. In a POSIX shell run

```sh
cargo build --locked --release
export PATH="$PWD/target/release:$PATH"
4o2-drive --version
4o2-drive serve --confirm --model qwen2.5:7b
```

A fresh `serve --confirm` uses loopback TCP 14402 and UDP 14403. Existing profiles keep their listeners. Ordinary `init` and `serve` default to UDP on all interfaces. Check settings before starting.

1. Open [Field log](https://4o2.org/takes) and choose **Link this computer**.
2. Match the exact site and six digits in the terminal. Press Return within 60 seconds. Decline unexpected requests with `n` and Return.
3. Review **Text to send** and choose **Suggest edit**. The browser remembers this link.

If HTTPS cannot reach loopback, serve the app on loopback. Directly opened files lack an eligible origin. Check the engine with `4o2-drive doctor`. In a trusted app, [link.mjs](https://4o2.org/link.mjs) provides `attach`, `restore` and `forget`. [Integration steps](https://4o2.org/.well-known/skills/4o2-connect/SKILL.md)

Trust every script on the approved site. The browser stores a non-exportable key and routing data per origin. **Forget Drive** removes that record. `4o2-drive rotate-token` revokes all links for future calls. Protect `~/.config/4o2-drive`.

## Another device

Stop the previous server. Substitute your private IPv4 address and exact HTTPS app origin.

```sh
4o2-drive serve --lan-ip 192.168.1.6 --wt-bind 192.168.1.6:14403 --allow-origin https://app.example
```

In a second terminal run `4o2-drive invite --origin https://app.example`. Paste the 79 characters privately into the app within two minutes. One use only. A new invite or restart invalidates the previous one. Keep it out of URLs and logs. This needs direct UDP, pinned WebTransport and browser permission. Get a new invite if addresses change or pins expire.

For loopback only, set `--wt-bind 127.0.0.1:14403 --lan-ip 127.0.0.1 --no-https`. Check `4o2-drive help serve` for TLS and origin options.

## Choose an engine

Stop Drive. Choose one configuration, then run `4o2-drive serve --confirm` again.

```sh
4o2-drive init --backend openai-compat --upstream-url http://127.0.0.1:8080 --model my-model --trust-local-compat
4o2-drive init --backend raw --upstream-url http://127.0.0.1:9000/convert
```

Ollama defaults to port 11434. Verify local execution before trusting a compatible server. Raw sends one octet-stream POST to the exact endpoint. Its health check tests TCP only.

## Terminal

With Node 22+ on the same OS account, save [setup.mjs](https://4o2.org/tools/setup.mjs). Select the command for the running engine.

```sh
node setup.mjs --local ask "Title" < note.txt
node setup.mjs --local invoke bytes < input.bin > output.part
```

Check the exit status and output before keeping the file. Set `FOURO2_DRIVE_BIN` or `FOURO2_STATE_DIR` for custom paths. The CLI requests a one-call permit. Manual `pair` prints a long-lived secret. Keep it private. `FOURO2_DRIVE` accepts a protected `pair --json` file.

<details>
<summary>Transport and limits</summary>

Default concurrency is two calls. Each has a 120-second deadline. Local replies carry no gateway receipt. Shared fallback requires explicit approval for that text and a local pre-execution 429.

| HTTP with device authorization | Request | Response |
| --- | --- | --- |
| GET /v2/status | Empty | Device and backend status |
| POST /v2/invoke/capability | Empty | `text` or `bytes` |
| POST /v2/invoke/text | JSON pair, 64 KiB | SSE or NDJSON, 1 MiB |
| POST /v2/invoke/bytes | Raw, 512 MiB | Raw, 512 MiB |

Read to EOF. Check the final text marker. For the V2 WebTransport wire format and link renewal see `src/server.rs`, `src/link.rs` and `src/state.rs`. Refresh manual single-pin codes after renewal.

</details>

## Verify

Run `cargo test --locked`, `cargo fmt --all --check` and `cargo clippy --all-targets --locked -- -D warnings`. For browser tests, set `SDK`, `CHROME` and `BACKEND`, then run `node tests/chrome.mjs target/release/4o2-drive`.

Package on the target host with Python 3.11+ and `bash scripts/package-release.sh`. The macOS and Linux archives include per-user install and uninstall scripts. Uninstall preserves private state.

The optional Rust library includes rotation, stream receipts and group spending bounds. [JavaScript modules](https://4o2.org/docs#settlement) · [MIT license](LICENSE) · contact@4o2.org
