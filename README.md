# 4O2 Drive

For a shared reply, [call `ask(task, input)`](https://4o2.org/docs). No account or installation is needed. Cyclic capacity comes first. An optional private `{ token }` spends one reserved priority slot per attempt. Capacity carries no resale guarantee.

Already running Ollama, a local OpenAI-compatible server or a raw HTTP service? Use the [direct CLI or Node module](https://4o2.org/docs#local) on that computer without installing Drive.

Use the optional Drive bridge on demand for a browser reaching a local engine or for unattended compute on another device. One click starts linking. Confirm the site and digits in the terminal once. The browser remembers the link without a camera. A macOS lab build used about 6.9 MiB of memory at idle. Pinned WebTransport keeps the engine behind the bridge. Browser permissions still apply. WebKit may require serving the app on loopback when a hosted page cannot reach HTTP loopback.

Run a text action or a streaming file service on a computer you trust. Drive pairs an app with one engine. It starts no model downloads, writes no prompt history and makes no shared-pool calls. Choose an engine whose own network and logging behavior fits the work.

## First browser reply

Use the matching V2 source. Build with `cargo build --locked --release`. Put `target/release/4o2-drive` on PATH or run it by path. Check `4o2-drive --version` and `4o2-drive help invite` before connecting. Older downloads can use a different protocol.

Start Ollama with a model you trust. This command creates a private loopback profile on first run. Existing profiles retain their listener addresses. Replace the model ID with an installed one.

```sh
4o2-drive serve --confirm --model qwen2.5:7b
```

In [Field Log](https://4o2.org/takes), press **Link this computer**. Compare the exact origin and six digits with the terminal before pressing Return there. Decline any unexpected request with n and Return. Approval expires after 60 seconds. Review the summary before pressing **Suggest edit**. The browser remembers the link. Use `4o2-drive doctor` to check the local engine without inference.

For your own app, keep the release’s `link.mjs`, `drive.mjs` and `4o2.mjs` together. Serve them on a trusted HTTPS or loopback origin. Browser permission and network policy apply. If HTTPS to HTTP loopback is blocked, use a loopback page on the same machine. A file opened directly lacks an eligible origin. Only trust sites whose scripts may use this engine.

```js
import { attach, restore, forget } from "./link.mjs"
import { ask } from "./4o2.mjs"
let send = await restore() // Reads site storage only
connect.onclick = async () => {
  send = await attach("", { confirm: digits => comparison.textContent = digits })
}
submit.onclick = async () => {
  if (!send) return
  const reply = await ask("Write a short title.", note.value, { send })
  output.textContent = reply.outputText
}
removeLink.onclick = async () => { send = undefined; await forget() }
```

If Drive is already running on this computer, use the matching [setup.mjs](https://4o2.org/tools/setup.mjs) with Node 22+. Run `node setup.mjs --local ask "Title" < note.txt`. The CLI requests a short-lived call permit through a pipe and checks the listener before forwarding the input. It also works with a noninteractive `serve`. Set `FOURO2_DRIVE_BIN` and `FOURO2_STATE_DIR` for nonstandard paths.

## Another device

Select your computer’s private IPv4 address and the exact trusted page origin. Use your own network and addresses in these examples. Stop the previous server before changing listeners.

```sh
4o2-drive serve --lan-ip 192.168.1.6 --wt-bind 192.168.1.6:14403 --allow-origin https://app.example
```

In another terminal run `4o2-drive invite --origin https://app.example`. The default origin for `invite` is `https://4o2.org`. Transfer the 79 characters privately and paste once into the trusted page within two minutes. Use `send = await attach(invite)` in that page. Keep invitations out of URLs, chat, logs and exports. Each new invitation replaces the previous one. Restarting Drive clears pending invitations. An observer with the invitation can race its owner. The connection requires direct UDP, pinned WebTransport and browser permission. No discovery service, relay or camera is involved.

## Manual compatibility

`4o2-drive pair` prints the long-lived device credential. Keep it private. Use `drive(code)` from `drive.mjs` in memory for HTTP, `drive(code, "wt")` for a single WebTransport pin or `drive(code, "https")` with a trusted certificate. The CLI can still read a private `pair --json` file using `FOURO2_DRIVE`. Shared text fallback through `hybrid` requires the caller’s consent to send that input and literal `allowCloud: true`. Only a pre-execution 429 allows a switch. Cancellation, a timeout or any transport failure ends the turn.

## Choose an engine

Stop the daemon before changing its configuration. Run `serve` again after `init`. Use a separate `--state-dir` and separate listener ports to run a second device.

- **Ollama** defaults to loopback port 11434. Drive checks model metadata before each call. Cloud markers stop dispatch. Engine reports cannot prove where every computation runs.
- **OpenAI-compatible** engines use their own model list and chat API. Verify the engine yourself, select its exact model ID and opt in with `--trust-local-compat`. Changes to the engine or model clear saved trust.
- **Raw** sends one POST to a fixed HTTP loopback URL with an octet-stream body. The health check only opens a TCP connection. Test the actual operation with harmless input. Use an explicit conversion endpoint with your own file format.

```sh
4o2-drive init --backend openai-compat --upstream-url http://127.0.0.1:8080 --model my-model --trust-local-compat
4o2-drive init --backend raw --upstream-url http://127.0.0.1:9000/convert
```

Choose one of those commands. For raw mode the client call is `await send("bytes", file, { signal })`. Pipe the response body into your destination. The CLI equivalent is `node setup.mjs --local invoke bytes < input.bin > output.bin`. A raw reply may start early. Successful EOF requires a complete upload and complete output. Check the exit code before using an output file.

## Transport

The V2 device bundle uses `4o2-drive.v2` and a compact code beginning with `4o2drive2_`. Create a new link when upgrading from an earlier protocol. Local calls use the engine's resources and have no shared credit charge or gateway receipt.

| HTTP with a device bearer token | Request | Response |
| --- | --- | --- |
| GET /v2/status | Empty | Device, certificate and backend status |
| POST /v2/invoke/capability | Empty | Engine kind, `text` or `bytes`, without starting a job |
| POST /v2/invoke/text | JSON pair of nonempty strings, task then input, up to 64 KiB | SSE or Ollama NDJSON up to 1 MiB |
| POST /v2/invoke/bytes | Opaque bytes up to 512 MiB | Opaque bytes up to 512 MiB |

WebTransport uses `/4o2-drive/v2`. Create a bidirectional stream for each call. Send an operation byte (0 status, 1 text, 2 bytes), then the 51 ASCII bytes of the device token and the request body. Close the write half even for status. The reply starts with a big-endian unsigned 16-bit HTTP status and a media byte (0 binary, 1 SSE, 2 NDJSON, 3 JSON). Read to EOF. Treat an interrupted transfer as incomplete. Text consumers also check the final stream marker. Cancel by closing the stream.

The default limit is two simultaneous engine calls with a 120-second deadline. Set `--max-concurrency` to fit the engine. Successful text data streams directly from the engine. Validate generated data in your app before applying it.

### Linked calls

A browser saves one non-exportable HMAC key, random record ID and routing data in this site’s IndexedDB. The key is scoped to device, token generation, exact origin, transport, backend, URL and model. Profiles on the same site and transport share the authorization scope. Forget removes this browser’s record. Use `rotate-token` to revoke every link. Access depends on the local OS, private state and all scripts at the approved origin.

- Loopback HTTP `POST /v2/link` accepts six digits and an optional W for local WebTransport. It requires an allowed origin, the exact loopback Host and interactive `serve --confirm`. `POST /v2/proof` authenticates the current server run for plain loopback calls or a replacement local WebTransport route. The native pipe uses a separate empty-origin scope. Keep the HTTP listener on the trusted machine.
- WebTransport operation 3 consumes the one-use invitation under the state lock and returns the scoped key and leaf pins. Operations 4 and 5 carry text and bytes. Operation 7 reads the engine kind using proof domain 4. Each replaces the old 51-byte credential with four bytes of UTC seconds, eight random bytes, seven bytes of pin cursor and a 32-byte HMAC. The cursor requests an update. Authentication always uses full certificate hashes. HTTP uses the same proof layout with a boot-bound MAC and a base64url `lnk_` bearer. Keep clocks within 60 seconds. The running daemon checks replay tags in a bounded volatile set.
- A changed leaf sets the high bit of the successful reply’s type byte, followed by a count byte and that many 32-byte SHA-256 leaf hashes. Overlapping windows carry the next eight independently keyed leaves, each scheduled 11 days apart. A long sleep can cross several renewals. The nominal remote horizon is about 88–99 days, depending on the current leaf and maintenance timing. After losing that window or changing remote addresses, obtain a fresh invitation. A local link can recover a changed roster through its authenticated HTTP port before writing a call. A changed HTTP port needs a fresh attachment. No payload is retried.

## Device care

- Private state lives under `~/.config/4o2-drive` by default. Keep this directory private. `rotate-token` revokes old pairings for subsequent operations, including new streams on an open transport. Link again after revocation. Keep the profile private, including future keys.
- HTTP stays on loopback port 14402. For a fresh profile, `serve --confirm` uses loopback UDP 14403 unless you supply an address. Ordinary `init` and `serve` retain the default of all interfaces. Use `--wt-bind 127.0.0.1:14403 --lan-ip 127.0.0.1` to switch an existing profile to loopback and `--no-https` to disable a configured HTTPS listener. Use `--lan-ip` to select the advertised IPv4 address. For LAN connections choose an appropriate bind address and allow the app's exact origin with `--allow-origin https://app.example`. Defaults include https://4o2.org and HTTP localhost or 127.0.0.1 on any port. Browser permissions and network reachability still apply.
- Drive checks its WebTransport certificate every five minutes and renews it below 48 hours of remaining validity. Linked apps follow normal pin changes. Refresh single-pin manual WebTransport codes after renewal. `doctor` and status report the expiry and current pin. For ordinary HTTPS use `--https-bind` with `--https-cert`, `--https-key` and `--https-host` for your trusted certificate. Restart after replacing those files. Use `--no-https` to turn the listener off.

## Optional Rust library

Build with `cargo build --lib --locked --offline`. A trusted host can import these modules from `o4o2_drive`. They add no listener, pairing step or background job.

- `rotation` offers a local nearest-prototype `guest`, shortest-path `match_path` and a prepaid `Book`. Save the rotation atomically before consuming a dispatch permit. Never restart from an older balance.
- `prefix` schedules acknowledgements for a tariff with rebates. Curve `units()` gives the count and `ceiling()` gives the maximum terminal price, matching the JavaScript compiler. Pin distinct Ed25519 roles and a fresh 32-byte operation. Accept only delivered bytes, persist the latest 165-byte proof and settle the operation once.
- `q1` pins a witness policy, verifies signed range pages and calculates exposure with partial stop reports. Reserve the initial bound. Serialize each witness and executor bitmap in durable storage before authorizing work. Keep the residual liability for outstanding pages.

The matching JavaScript imports are [/zerosum.mjs](https://4o2.org/zerosum.mjs), [/prefix.mjs](https://4o2.org/prefix.mjs) and [/q1.mjs](https://4o2.org/q1.mjs). The signed examples in `tests/vectors` use public test seeds. Bring your own keys and authenticated storage for paid use.

## Build and verify

Use Rust 1.89 or newer. Build with `cargo build --locked --release`. Run `cargo test --locked`, `cargo fmt --all --check` and `cargo clippy --all-targets --locked -- -D warnings`. For Chrome, set `SDK` to the V2 module directory and `CHROME` to the browser executable. Run `node tests/chrome.mjs target/release/4o2-drive` with `BACKEND` set to each engine kind. Tests use temporary device directories and loopback fixtures.

On a matching host, `bash scripts/package-release.sh` builds and checks a native archive with Python 3.11+. On macOS and Linux, `bash tests/install.sh dist/*.tar.gz` tests the helpers under a temporary home. The extracted `scripts/install.sh` installs the binary for the current user. Add `--service` for a user service. `scripts/uninstall.sh` preserves private state.

[MIT license](LICENSE) · [4O2 developer guide](https://4o2.org/docs) · contact@4o2.org
