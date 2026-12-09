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
