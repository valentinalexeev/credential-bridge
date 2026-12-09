import assert from "node:assert/strict";
import test from "node:test";
import { registerDiagnostic } from "../chrome-diagnostic/diagnostic.mjs";

test("reports only origin-field presence and rejects credential operations", async () => {
  const listeners = {};
  const completions = [];
  const reports = [];
  const proxy = {
    onCreateRequest: { addListener: listener => { listeners.create = listener; } },
    onGetRequest: { addListener: listener => { listeners.get = listener; } },
    onIsUvpaaRequest: { addListener: listener => { listeners.uvpaa = listener; } },
    completeCreateRequest: async result => { completions.push(result); },
    completeGetRequest: async result => { completions.push(result); },
    completeIsUvpaaRequest: async result => { completions.push(result); },
  };
  registerDiagnostic(proxy, report => reports.push(report));

  await listeners.create({ requestId: 1, requestDetailsJson: '{"rp":{"id":"test.invalid"},"challenge":"private"}' });
  await listeners.get({ requestId: 2, requestDetailsJson: '{"challenge":"private","origin":"https://test.invalid"}' });
  await listeners.get({ requestId: 3, requestDetailsJson: "invalid" });
  await listeners.uvpaa({ requestId: 4 });

  assert.deepEqual(reports, [
    { operation: "create", eventOriginPresent: false, optionsOriginPresent: false },
    { operation: "get", eventOriginPresent: false, optionsOriginPresent: true },
    { operation: "get", eventOriginPresent: false, optionsOriginPresent: false },
  ]);
  assert.equal(completions.length, 4);
  for (const [index, result] of completions.slice(0, 3).entries()) {
    assert.deepEqual(result, {
      requestId: index + 1,
      error: { name: "NotAllowedError", message: "Credential Bridge diagnostic request ended." },
    });
  }
  assert.deepEqual(completions[3], { requestId: 4, isUvpaa: false });
});
