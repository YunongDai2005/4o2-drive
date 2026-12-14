# 4o2-drive

Run a local model from a paired 4O2 web app. The companion is a single Rust executable. It talks to an engine you run separately, such as Ollama or an OpenAI-compatible server. The app can reach it over WebTransport, loopback HTTP or optional HTTPS. Running a release needs no Rust, Node, Python, OpenSSL installation or cloud account.

## Install a release

Download the archive **and** its matching `.tar.gz.sha256` file from the same trusted release. Pick the target that matches the machine running the model.

| Machine | Target |
| --- | --- |
| Mac with Apple silicon | `aarch64-apple-darwin` |
| Intel Mac | `x86_64-apple-darwin` |
| Linux x64 with glibc | `x86_64-unknown-linux-gnu` |
| Linux ARM64 with glibc | `aarch64-unknown-linux-gnu` |
| Windows x64 | `x86_64-pc-windows-msvc` |

### macOS and Linux

Run these commands in the download directory. Substitute your release version and target. Stop if the checksum fails.

```sh
name=4o2-drive-v0.1.0-aarch64-apple-darwin
shasum -a 256 -c "$name.tar.gz.sha256"   # Linux can use sha256sum -c "$name.tar.gz.sha256"
tar -xzf "$name.tar.gz"
cd "$name"
./scripts/install.sh
export PATH="$HOME/.local/bin:$PATH"
4o2-drive --version
```

The installer copies the executable to `~/.local/bin/4o2-drive`. Add the PATH line to your shell profile if needed. Keep the extracted scripts for service setup and removal. Run them as your own user without `sudo`.

### Windows

In PowerShell, check the digest before extracting the archive. Run `.\4o2-drive.exe` from this directory wherever the examples use `4o2-drive`.

```powershell
$name = "4o2-drive-v0.1.0-x86_64-pc-windows-msvc"
$expected = (Get-Content "$name.tar.gz.sha256" -Raw).Split(" ")[0]
if ((Get-FileHash "$name.tar.gz" -Algorithm SHA256).Hash -ne $expected) { throw "Checksum mismatch" }
tar -xzf "$name.tar.gz"
Set-Location $name
.\4o2-drive.exe --version
```

## Start with Ollama

Start Ollama and substitute an installed model ID. The default engine URL is `http://127.0.0.1:11434` and the default model is `qwen2.5:7b`. This example keeps both listeners on your computer.

```sh
4o2-drive init --device-name "Living room" --model gemma3:1b --wt-bind 127.0.0.1:14403
4o2-drive doctor
4o2-drive serve
```

`doctor` checks the model without sending a prompt. If `backend.ready` is false, check the engine, URL and model ID. The command prints diagnostics even when it exits with a failure. The model can still take time to load on the first run.

In another terminal, run `4o2-drive pair` and paste the compact code into the trusted app's pairing UI. Use `pair --json` for the machine-readable bundle. **Both outputs contain a secret token.** Anyone with the code can use the configured model. Keep it out of pages, logs and URLs.

Device settings, credentials and the P-256 leaf live in `~/.config/4o2-drive/state.json` (Unix mode `0600`). For a separate device, pass the same `--state-dir` to every command. Stop the server to change configuration. You can run `pair`, `doctor` and `rotate-token` while serving.

## Run in the background

On macOS or Linux, stop a foreground server with Ctrl+C first. From the extracted release directory, run `./scripts/install.sh --service`. It starts `4o2-drive serve` with your default device settings and enables it for your user at login. The model engine must also be running when you use the app.

| | macOS | Linux with a systemd user session |
| --- | --- | --- |
| Definition | `~/Library/LaunchAgents/org.4o2.drive.plist` | `~/.config/systemd/user/4o2-drive.service` |
| Check | `launchctl print "gui/$(id -u)/org.4o2.drive"` | `systemctl --user status 4o2-drive` |
| Logs | `tail -f ~/Library/Logs/4o2-drive.log` | `journalctl --user -u 4o2-drive -f` |
| Stop for changes | `launchctl bootout "gui/$(id -u)/org.4o2.drive"` | `systemctl --user stop 4o2-drive` |
| Start again | `launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/org.4o2.drive.plist"` | `systemctl --user start 4o2-drive` |

### Renew a pin or revoke a leaked code

- **Certificate rotation is automatic.** The WebTransport pin covers the complete DER leaf. A new certificate starts five minutes before creation and expires 13 days after creation. The server checks at startup and every five minutes. With less than 48 hours left, it replaces the leaf and key atomically and reloads WebTransport and built-in HTTPS on the same ports. Existing sessions can finish. The device ID and token stay the same. Changing certificate addresses at startup can also change the pin.
- **After a rotation notice**, run `4o2-drive pair` and replace the pairing in every pinned app before reconnecting. The old pin fails on new connections. Clients that explicitly trust the built-in HTTPS leaf need its replacement too. A custom HTTPS certificate is managed separately.
- **Check the countdown** with `doctor`, authenticated `GET /v1/status` or WebTransport `op: "status"`. All three report `certExpiresAt`, `certRemainingSeconds`, `certSha256Base64` and `certRenewalRequired`. The flag is true below 48 hours or when the pin has changed since the last bundle was issued. Printing a new bundle acknowledges the new pin for the device. It cannot confirm that every app has imported it.
- **If a code leaks**, run `4o2-drive rotate-token` immediately, then `4o2-drive pair`. Re-pair only trusted apps. All old codes lose access on the next request, including new streams on open sessions. HTTP returns 401 and WebTransport replies with `status: 401` and `error.code: "unauthorized"`. Already authorized runs can finish. The command keeps the device ID and certificate and never prints the replacement token.

## Upgrade or uninstall

Verify the new archive before upgrading. Stop a foreground process, run the new `./scripts/install.sh`, then restart it. For a managed service use `./scripts/install.sh --service` to replace the executable and restart the service. On Windows stop the old process and run the new executable. If an older server cannot reload tokens, stop it before running the new `rotate-token` command. Check `4o2-drive doctor` after upgrading. The same state directory preserves the device and settings.

To remove a foreground install, stop it and run `./scripts/uninstall.sh`. For a managed install, use `./scripts/uninstall.sh --service` to stop and remove the user service and executable. On Windows stop the process and delete the extracted release. Uninstalling leaves private state intact. If retiring a device, revoke its token before uninstalling and remove its private state only if you no longer need that identity.

## Network and model settings

HTTP requires loopback and defaults to `127.0.0.1:14402`. WebTransport uses HTTP/3 over QUIC and defaults to `0.0.0.0:14403` (UDP). To enable LAN access after the loopback example, stop the server and run `4o2-drive init --wt-bind 0.0.0.0:14403 --lan-ip 192.168.1.20` with the computer's Wi-Fi address. Restart and pair again. Allow UDP only on the trusted LAN. Loopback on a phone points to the phone.

New devices allow `https://4o2.org`, `http://localhost:*` and `http://127.0.0.1:*`. Upgrades keep saved origins. Add the actual app or iframe origin with `--allow-origin https://game.example`. Repeat as needed. Use a serialized origin without a trailing slash. Browser local-network permission, CSP, iframe restrictions and UDP availability still apply.

Use `--https-bind 0.0.0.0:14404` for HTTPS REST with the device leaf. Ordinary browser fetch needs a trusted, matching certificate. Add `--https-cert chain.pem --https-key key.pem --https-host drive.example.org` for a DNS name resolving to this computer. Protect the private key and restart after updating these files. Use `--no-https` to disable HTTPS. [WebTransport certificate hashes](https://www.w3.org/TR/webtransport/#dom-webtransportoptions-servercertificatehashes) apply only to WebTransport.

### Local execution policy

Ollama local-only calls require a loopback upstream. The companion blocks cloud names and checks `/api/show` for nonempty `remote_host` or `remote_model` before sending input. Successful checks are cached for 15 seconds. Trust the engine operator and use an offline engine configuration if you need stronger isolation. No metadata check proves that a process cannot send data elsewhere.

For a local OpenAI-compatible server, configure the exact ID returned by `GET /v1/models`.

```sh
4o2-drive init --backend openai-compat --upstream-url http://127.0.0.1:8080 --model my-model
4o2-drive doctor
4o2-drive serve --trust-local-compat
```

Only use `--trust-local-compat` after verifying that this loopback engine runs the model locally. This records your assertion for that URL and model. The companion checks that the model is listed before local-only inference. Without the assertion, `localVerified` is false and local-only requests (including the SDK's companion calls) are blocked. Change the model, URL or backend, or use `--trust-local-compat=false`, to clear the assertion.

## Developer guide

### SDK and wire protocol

With the companion-capable 4O2 SDK and a task that publishes a local specification, the app can use the pairing code directly.

```js
O4O2.pairDevice(codeFromUser)
const ai = O4O2.connect(taskId, { localPolicy: "local-only" })
const result = await ai.run(input)
```

- `4o2-drive.v1` REST uses `GET /v1/status` and `POST /v1/run` with `Authorization: Bearer <token>`. WebTransport uses `/4o2-drive/v1`. Send one UTF-8 JSON object per bidirectional stream with `op` and `token`, close the write half and read one JSON reply through EOF. See [live requests](tests/live.rs).
- Each request is limited to 256 KiB. Both transports share `--max-concurrency` (default 2) and a per-run budget clamped to 250–30,000 ms including queue time. Disconnects and cancellation drop the upstream request. How quickly inference stops depends on the engine.
- Outputs support text, labels, JSON objects and an offline schema subset covering types, enums, constants, required fields, properties, additional properties, items, length, count and numeric bounds, and bounded [regex-lite](https://docs.rs/regex-lite/) patterns. Unsupported rules and external references fail before inference. Malformed, truncated or nonconforming answers produce `invalid_output`.

### Build and test

Use a current stable Rust toolchain. The release build produces `target/release/4o2-drive` or `4o2-drive.exe`. The Unix installer also works from a built source checkout.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
SDK=/path/to/4o2.js node tests/chrome.mjs
SDK=/path/to/4o2.js COMPAT=1 node tests/chrome.mjs
```

The live suite uses mock engines and ephemeral ports. It seeds a certificate just above the 48-hour cutoff and runs `serve --cert-check-seconds 1` to exercise renewal. This option changes only the polling interval (1–3600 seconds, default 300).

The optional Chrome test needs Node 22+ and Chrome. It runs an isolated profile, mock engine and ephemeral listeners. Set `CHROME` to override the macOS executable path. Set `SDK` to a trusted companion-capable script for the pairing and `connect` checks. To use an existing Ollama instance instead of the mock, set `OLLAMA_TEST_PORT` and `TEST_MODEL` to a local port and a model that can classify a puppy as a dog.

### Package a release

Run `scripts/package-release.sh` on the target platform with Bash and Python 3.12+ (`PYTHON=python` in Git Bash on Windows). It builds the locked, stripped binary, extracts the archive and runs `--version` and `doctor` against an isolated loopback mock. Find `4o2-drive-v<version>-<target>.tar.gz` and its `.sha256` sidecar in `dist/`. On Unix, run `bash tests/install.sh dist/<archive>.tar.gz` to check the checksum, upgrades and removal with temporary homes and simulated service managers.

Pushing a `v<version>` tag matching `Cargo.toml` starts the [release workflow](.github/workflows/release.yml). Each of the five native jobs uploads an Actions artifact containing its archive and checksum. Distribute those two files together. The workflow does not sign, notarize or publish a GitHub Release.
