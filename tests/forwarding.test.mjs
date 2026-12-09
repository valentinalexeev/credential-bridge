import assert from "node:assert/strict";
import test from "node:test";
import { checkAssertion, LOCAL_ORIGIN, readTicket, RP_ID } from "../chrome-diagnostic/forwarding.mjs";

const challenge = "a".repeat(43);

test("tickets are limited to the test RP and drop optional request fields", () => {
  assert.deepEqual(readTicket({ rpId: RP_ID, challenge, allowCredentials: [] }), {
    rpId: RP_ID, challenge, userVerification: "required",
  });
  assert.throws(() => readTicket({ rpId: "another.localhost", challenge }));
  assert.throws(() => readTicket({ rpId: RP_ID, challenge: "short" }));
});

function assertion(clientData) {
  return {
    type: "public-key",
    id: "dGVzdA",
    rawId: "dGVzdA",
    response: {
      clientDataJSON: Buffer.from(JSON.stringify(clientData)).toString("base64url"),
      authenticatorData: "dGVzdA",
      signature: "dGVzdA",
    },
  };
}

test("an assertion must match the pending challenge and exact local test origin", () => {
  const data = { challenge, origin: LOCAL_ORIGIN, type: "webauthn.get" };
  assert.doesNotThrow(() => checkAssertion(assertion(data), challenge));
  for (const changes of [
    { origin: "http://credential-bridge.localhost:8765" },
    { challenge: "b".repeat(43) },
    { type: "webauthn.create" },
    { crossOrigin: true },
  ]) {
    assert.throws(() => checkAssertion(assertion({ ...data, ...changes }), challenge));
  }
});
