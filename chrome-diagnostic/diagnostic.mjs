function optionsOriginPresent(json) {
  try {
    return typeof JSON.parse(json)?.origin === "string";
  } catch {
    return false;
  }
}

function rejectRequest(operation, complete, report) {
  return async request => {
    report({
      operation,
      eventOriginPresent: typeof request.origin === "string",
      optionsOriginPresent: optionsOriginPresent(request.requestDetailsJson),
    });

    try {
      await complete({
        requestId: request.requestId,
        error: { name: "NotAllowedError", message: "Credential Bridge diagnostic request ended." },
      });
    } catch {
      // Chrome can cancel the request before it accepts the completion.
      report({ operation, completionRejected: true });
    }
  };
}

export function registerDiagnostic(proxy, report, routeGet) {
  proxy.onCreateRequest.addListener(
    rejectRequest("create", result => proxy.completeCreateRequest(result), report),
  );
  const rejectGet = rejectRequest("get", result => proxy.completeGetRequest(result), report);
  proxy.onGetRequest.addListener(async request => {
    if (!routeGet || !await routeGet(request)) await rejectGet(request);
  });
  proxy.onIsUvpaaRequest.addListener(async ({ requestId }) => {
    try {
      await proxy.completeIsUvpaaRequest({ requestId, isUvpaa: false });
    } catch {
      report({ operation: "uvpaa", completionRejected: true });
    }
  });
}
