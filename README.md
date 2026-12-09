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

Open the [Credential Bridge home page](http://credential-bridge.localhost:8766/)
for all test links and the extension address, or open
[the noVNC desktop](http://127.0.0.1:6091/vnc.html?autoconnect=1&resize=scale).
Chromium opens the home page in the container and preloads the diagnostic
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
authenticator. It also exercises paired forwarding between two browser
profiles and verifies protected access and replay rejection. Live provider tests use the Mac page.

The desktop port is bound to host loopback. Use `NOVNC_PORT=16080` with
the Compose command if port 6091 is already in use, and open noVNC on the
chosen port. The container runs Chromium with its browser sandbox disabled.
Use this stack with the included fixture and test profiles.

Stop and remove the desktop:

```sh
docker compose down
```

## Forward a test passkey from the Mac

Paired forwarding is limited to the disposable test RP
`credential-bridge.localhost`. Start the noVNC desktop and run the
approval server on your Mac from your trusted checkout:

```sh
docker compose up --build -d --wait
python3 local-client/serve.py
```

The Mac page listens on loopback port 8766. The Compose relay is bound
to host loopback port 8767. The separate relying-party service is on
loopback port 8768. If an older approval server is running,
restart it to load the relay endpoints.

1. In Safari or Chrome on your Mac, open the
   [Mac approval page](http://credential-bridge.localhost:8766/local-client/).
   Click **Create test passkey on this Mac** and choose 1Password.
   Reuse an existing disposable passkey for this test RP if you have one.
2. On the Mac page, click **Generate pairing code**. In the
   [noVNC desktop](http://127.0.0.1:6091/vnc.html?autoconnect=1&resize=scale),
   open the following address in a separate remote Chromium tab:

   ```text
   chrome-extension://lfnjbbnjnakmipljkljnnmnepeefkgnj/popup.html
   ```

3. Enter the pairing code in **Mac pairing code**, then click
   **Attach paired forwarding**. Keep the extension tab open so it can
   deliver the assertion. In a second remote Chromium tab, open
   `http://credential-bridge.localhost:8769/` and click **Sign in to verified
   test account** after registering a test account on the Mac.
4. On the Mac, check that the approval shows the intended origin and click
   **Approve paired request**. Confirm in 1Password. The remote fixture
   should show **Verified sign-in as…**.
5. Click **Detach diagnostic** and delete the disposable passkey from
   1Password when finished.

A pending request expires after five minutes. The relay holds requests
and assertions in memory, consumes each returned assertion once, and
never receives the private key. The pairing code is a relay bearer
token for this test session. **Request Mac passkey** is the raw forwarding check. **Sign in to
verified test account** runs the server-side verification described below. The Chrome proxy event lacks authenticated
caller-origin metadata, so use a disposable profile and test RP.

For an explicit clipboard handoff, select **Attach forwarding** in the
extension instead and use **Request Mac passkey**. Click **Read pending request** and paste its JSON into
the Mac page's **Manual handoff** section. Use **Approve with my local
passkey**, then paste the resulting assertion into the extension and
click **Return assertion**.

## Verified test-account sign-in

1. On the [Mac approval page](http://credential-bridge.localhost:8766/local-client/),
   click **Register verified test account** and choose a passkey provider.
   Note the displayed `bridge-verified-…` account name. A passkey created
   by the older raw fixture must be registered again through this button.
2. Pair the remote extension as above. In the remote Chromium fixture,
   choose **Sign in to verified test account**.
3. Click **Approve paired request** on the Mac and choose the newly
   registered passkey. Chromium should report **Verified sign-in as…**.
   Click **Open protected page** to confirm the server accepted its session.
4. To test Apple Passwords, repeat enrollment with that provider and
   choose that account during approval. Run the same steps with 1Password
   for a provider comparison.

The relying party uses py_webauthn to verify the signature, exact Mac
approval origin, RP ID, challenge, and user verification. Each challenge
expires after five minutes and can be consumed once. Sessions expire
after fifteen minutes. Test accounts and sessions live only in the relying-party container's
memory, so recreating that service requires fresh enrollment.

Run the origin, pairing, expiry, and single-use challenge tests with
`docker compose exec -T authority /opt/bridge/bin/python docker/rp_test.py`.

### What the Mac verifies before approval

The two test origins are `http://credential-bridge.localhost:8765` and
`http://credential-bridge.localhost:8769`. They share one test RP ID.
The cooperative page asks the remote extension to bind a server-issued
challenge and attempt ID. The extension uses Chromium's external-message
sender origin and checks that the sender is the top-level test page.
The relying party accepts the binding only for the origin that requested
the challenge. The Mac checks the challenge, origin and pairing with the
authority service directly before enabling approval. Relay data alone
cannot enable the approval button.

The Chrome proxy event itself carries no authenticated caller origin.
The cooperative page flow therefore remains limited to the two test
origins. Treat the extension, browser and Docker host as part of the test
environment's trust boundary.

## Native macOS passkey access probe

```sh
osascript -l JavaScript native-mac/check-passkey-access.js
```

The probe queries the authorization state for the script host. It does
not request authorization or read credential metadata. A result of
`not determined` does not establish eligibility for the managed
entitlement or support for a specific passkey provider.

Apple reserves this capability for apps that can act as a user's web browser.
An organization's Apple Developer Account Holder must apply for the managed
capability. Apple requires the app to handle HTTP and HTTPS, let users enter
or select destinations, and render the requested web pages. A standalone
companion that only prompts for a passkey does not meet those documented
browser requirements. See [Apple's browser passkey entitlement
requirements](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.web-browser.public-key-credential).

The probe is a preflight check. It does not implement a native passkey
ceremony or verify provider compatibility. The existing paired browser
test remains available for the controlled relying party.

The native client can use the existing design with a separate,
session-bound credential channel alongside noVNC. A deployment that
allows one HTTPS port can route separate WebSocket paths for VNC and the
credential channel through a reverse proxy. If only the existing VNC
WebSocket can traverse the deployment, sharing that connection would
require explicit protocol support and changes in both endpoints.
