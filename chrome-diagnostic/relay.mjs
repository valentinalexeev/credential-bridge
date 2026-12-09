export function pairingCode(value) {
  const code = typeof value === "string" ? value.trim().toLowerCase() : "";
  if (!/^[0-9a-f]{16}$/.test(code)) throw new Error("Enter the 16-character pairing code.");
  return code;
}

export async function relayRequest(base, path, code, method = "GET", body) {
  const response = await fetch(base + path, {
    method,
    headers: { Authorization: `Bearer ${code}`, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(3_000),
    cache: "no-store",
    redirect: "error",
  });
  if (!response.ok) throw new Error(`Relay request failed (HTTP ${response.status}).`);
  return response.status === 200 ? response.json() : null;
}
