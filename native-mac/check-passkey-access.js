ObjC.import("AuthenticationServices");

const manager = $.ASAuthorizationWebBrowserPublicKeyCredentialManager.alloc.init;
// Values from ASAuthorizationWebBrowserPublicKeyCredentialManagerAuthorizationState.
const states = {
  0: "authorized",
  1: "denied",
  2: "not determined",
};

console.log("Platform credential authorization: " +
  (states[Number(manager.authorizationStateForPlatformCredentials)] ?? "unknown"));
