# Credential Bridge

Credential Bridge explores user-approved passkey authentication for Chrome and
Playwright sessions viewed through noVNC. The local Mac owns the passkey
provider. The remote browser receives the result of an approved WebAuthn
request. The vault and private keys stay local.

## First milestone

Measure local Chrome compatibility with Apple Passwords and 1Password
independently, then test forwarding against a controlled relying party.
Keep noVNC as the display and input channel. The initial design uses a
separately hosted trusted client and a dedicated authenticated transport.

Chrome's [Web Authentication Proxy API](https://developer.chrome.com/docs/extensions/reference/api/webAuthenticationProxy)
exposes an opaque request ID and serialized options. The documented
request event has no caller-origin field. Before forwarding credential
operations, establish how the trusted client will bind each operation to
its intended origin, RP ID, challenge and paired session. A claimed
origin from the relay or an active-tab lookup cannot establish that
binding. Each operation requires local approval and must expire on timeout
or disconnect. The remote browser retains access to its authenticated
site session, so use a dedicated profile and disposable test accounts.

## Local provider smoke test

Run `python3 -m http.server 8765 --bind 127.0.0.1 --directory fixture` and
open [the fixture in local Chrome](http://localhost:8765).
Use a disposable Chrome profile and choose a test passkey provider when
prompted. Create a test passkey, then request an assertion in the same tab.
Repeat with the other provider and record the Chrome and macOS versions,
the provider Chrome offered, and the outcome. Delete the test passkey in
the provider after testing.

The page displays the origin Chrome is using. Open the URL directly in a
Chrome tab and keep `localhost` in the address bar. The server binds to
`127.0.0.1`, but Chrome requires a domain name for the WebAuthn RP ID.
[Chromium permits WebAuthn on HTTP loopback hostnames](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/content/browser/webauth/origins.md),
including `localhost` and names ending in `.localhost`. If the provider
rejects the bare hostname, try
[http://bridge.localhost:8765](http://bridge.localhost:8765) with the same
server and create a fresh test passkey for that hostname.

The fixture checks whether Chrome can create a credential and obtain an
assertion through the selected provider. It has no server-side assertion
verification or remote forwarding. A successful run measures local
provider support only.

## Chrome proxy diagnostic

Use a disposable remote Chrome profile. While attached, the diagnostic
rejects WebAuthn creation and assertion requests across that profile.

1. Start the fixture server inside the remote desktop and open
   `http://localhost:8765` in remote Chrome through noVNC.
2. In that Chrome profile, enable **Developer mode** at
   `chrome://extensions` and **Load unpacked** from `chrome-diagnostic/`.
3. Open the extension's service worker console from the extension card.
   Click the extension toolbar icon and choose **Attach diagnostic**.
4. Click **Create test passkey** on the fixture. Expect `NotAllowedError`
   in the fixture and a `WebAuthn diagnostic` console entry for `create`.
   Check the origin-presence flags. These flags describe field presence,
   with no implication about origin authenticity.
5. Click **Detach diagnostic**, then disable the extension in that
   profile when finished. The extension records only operation names and
   metadata flags. This step measures the Chrome API through noVNC,
   with no relay or local authenticator connected.

Run the diagnostic unit test with `node --test tests/proxy.test.mjs`.

## Docker Compose end-to-end tests

Start the disposable Linux desktop from the repository root:

```sh
docker compose up --build -d --wait
```

Open [the noVNC desktop](http://127.0.0.1:6091/vnc.html?autoconnect=1&resize=scale).
Chromium opens the fixture in the container and preloads the diagnostic
extension. To inspect the extension or reproduce the rejection manually,
follow the Chrome proxy diagnostic steps starting with the service worker
console. Use the puzzle-piece menu to open **Credential Bridge Diagnostic**.

Run the automated checks:

```sh
docker compose exec -T desktop python3 docker/e2e.py
```

The suite opens the noVNC page and checks for an RFB greeting over its
WebSocket endpoint. It then uses a separate Chromium profile to verify
that the attached extension rejects passkey creation. After detaching
the extension, it verifies creation and assertion with Chromium's virtual
authenticator. These tests cover the current diagnostic and local browser
flow. Live forwarding and Apple Passwords or 1Password integration
require separate tests.

The desktop port is bound to host loopback. Use `NOVNC_PORT=16080` with
the Compose command if port 6091 is already in use, and open noVNC on the
chosen port. The container runs Chromium with its browser sandbox disabled.
Use this stack with the included fixture and test profiles.

Stop and remove the desktop:

```sh
docker compose down
```

## Forward a test passkey from the Mac

This experimental flow uses an explicit copy-and-paste handoff for
`credential-bridge.localhost`. Run the approval server on your Mac from
your trusted checkout. It binds to loopback on port 8766. If you have an
older fixture server on 8766, stop that fixture before starting this
server.

```sh
docker compose up --build -d --wait
python3 local-client/serve.py
```

1. In **Safari or Chrome on your Mac**, open the
   [Mac approval page](http://credential-bridge.localhost:8766/local-client/).
   Click **Create test passkey on this Mac** and choose 1Password.
2. In the [noVNC desktop](http://127.0.0.1:6091/vnc.html?autoconnect=1&resize=scale),
   open `http://credential-bridge.localhost:8765` in remote Chromium.
   Open the extension popup and click **Attach forwarding**.
3. Click **Request Mac passkey** on the remote fixture. Reopen the
   extension popup and click **Read pending request**. Copy its JSON
   to **Request from Chromium** on the Mac approval page. Use noVNC's
   clipboard panel to move the text between desktops if needed.
4. Click **Approve with my local passkey**, choose the test passkey, and
   copy the resulting assertion into **Assertion from Mac** in the remote
   extension. Click **Return assertion**. The remote fixture should show
   **Chromium received the assertion from the Mac.**
5. Click **Detach diagnostic** and delete the disposable passkey from
   1Password when finished.

The pending request stays open for up to five minutes. **Read pending
request** shows how much time is left. If it expires, start a fresh request
from step 3 and approve the new challenge. Forwarding covers assertions for this test RP only.
The fixture checks that Chromium receives the assertion. It has no
application server or account state and does not verify signatures.
The Chrome proxy event lacks authenticated caller-origin metadata,
so this flow is restricted to a disposable test profile and test RP.
