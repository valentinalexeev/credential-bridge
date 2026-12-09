export const RP_ID = "credential-bridge.localhost";
export const LOCAL_ORIGIN = `http://${RP_ID}:8766`;
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;

export function readTicket(value) {
  if (value?.rpId !== RP_ID || typeof value.challenge !== "string" || !CHALLENGE.test(value.challenge)) {
    throw new Error("Expected a challenge for credential-bridge.localhost.");
  }
  return { rpId: RP_ID, challenge: value.challenge, userVerification: "required" };
}

export function checkAssertion(credential, challenge) {
  const { response } = credential ?? {};
  if (credential?.type !== "public-key" ||
      !/^[A-Za-z0-9_-]+$/.test(credential.id ?? "") ||
      credential.id !== credential.rawId) {
    throw new Error("Expected a public-key assertion.");
  }
  for (const field of ["clientDataJSON", "authenticatorData", "signature"]) {
    if (!/^[A-Za-z0-9_-]+$/.test(response?.[field] ?? "")) {
      throw new Error("The assertion is incomplete.");
    }
  }
  const clientData = JSON.parse(atob(response.clientDataJSON.replace(/-/g, "+").replace(/_/g, "/")));
  if (clientData.origin !== LOCAL_ORIGIN || clientData.type !== "webauthn.get" ||
      clientData.challenge !== challenge || clientData.crossOrigin === true) {
    throw new Error("The assertion does not match the local test origin and pending challenge.");
  }
}
