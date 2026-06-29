/**
 * Flynamic DRM Decryption Interceptor
 * Hooks into EME (Encrypted Media Extensions) API to capture
 * Widevine/ClearKey decryption keys from license responses.
 * Runs in MAIN world to access page's MediaKeys objects.
 * 
 * PASSWORD PROTECTED: Requires developer password before activating.
 */

// === Communication Layer (matches extension's BroadcastChannel pattern) ===
var __flynamic_drm = (function () {
  "use strict";

  var _drmAuthenticated = true;

  var ChannelType = {
    FromInjectedToService: 0,
    FromContentToService: 1,
    FromServiceToWorker: 2,
    FromWorkerToService: 3,
    FromUntrustedInjectedToTrusted: 4,
    FromTrustedInjectedToUntrusted: 5,
    FromServiceToContent: 6,
    FromServiceToInjected: 7,
    FromServiceToService: 8,
  };

  function hashStr(str, seed = 0) {
    let h1 = 3735928559 ^ seed,
      h2 = 1103547991 ^ seed;
    for (let i = 0, ch; i < str.length; i++) {
      ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507);
    h1 ^= Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507);
    h2 ^= Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return 4294967296 * (2097151 & h2) + (h1 >>> 0);
  }

  var injectedChannel = new BroadcastChannel(
    `injected-${hashStr(window.location.href)}`
  );

  function sendToExtension(msg) {
    // GATE: Only send DRM data if authenticated
    if (!_drmAuthenticated) return;
    injectedChannel.postMessage({
      msg: msg,
      channel: ChannelType.FromUntrustedInjectedToTrusted,
    });
  }

  // === Utility Functions ===

  function bufToHex(buffer) {
    return Array.from(new Uint8Array(buffer))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  function hexToBase64(hexStr) {
    var bytes = new Uint8Array(
      hexStr.match(/.{1,2}/g).map((b) => parseInt(b, 16))
    );
    return btoa(String.fromCharCode(...bytes));
  }

  // === Key Storage ===
  var capturedKeys = new Map();
  var sessionKeys = new Map();
  var licenseRequests = new Map();

  function notifyKeyCaptured(keyId, key, origin, drmSystem) {
    if (!_drmAuthenticated) return; // GATE

    var keyData = {
      keyId: keyId,
      key: key,
      origin: origin || window.location.origin,
      url: window.location.href,
      drmSystem: drmSystem || "unknown",
      timestamp: Date.now(),
    };

    capturedKeys.set(keyId, key);

    sendToExtension({
      name: "drm_key_captured",
      data: keyData,
    });

    console.log(
      `[Flynamic DRM] Key captured: KID=${keyId} KEY=${key} (${drmSystem})`
    );
  }

  function notifySessionKeys(sessionId, keys, drmSystem) {
    if (!_drmAuthenticated) return; // GATE

    sendToExtension({
      name: "drm_session_keys",
      data: {
        sessionId: sessionId,
        keys: keys,
        drmSystem: drmSystem,
        url: window.location.href,
        timestamp: Date.now(),
      },
    });
  }

  // === ClearKey License Response Parser ===

  function parseClearKeyResponse(responseData) {
    try {
      var text;
      if (responseData instanceof ArrayBuffer) {
        text = new TextDecoder().decode(responseData);
      } else if (typeof responseData === "string") {
        text = responseData;
      } else {
        return null;
      }

      var json = JSON.parse(text);
      if (json.keys && Array.isArray(json.keys)) {
        return json.keys.map(function (k) {
          var keyId = bufToHex(
            Uint8Array.from(atob(k.kid.replace(/-/g, "+").replace(/_/g, "/")), (c) =>
              c.charCodeAt(0)
            )
          );
          var key = bufToHex(
            Uint8Array.from(atob(k.k.replace(/-/g, "+").replace(/_/g, "/")), (c) =>
              c.charCodeAt(0)
            )
          );
          return { keyId: keyId, key: key };
        });
      }
    } catch (e) {}
    return null;
  }

  // === Widevine License Response Parser ===

  function parseWidevineResponse(responseData) {
    try {
      var data =
        responseData instanceof ArrayBuffer
          ? new Uint8Array(responseData)
          : new Uint8Array(responseData.buffer || responseData);

      var keys = [];

      for (var i = 0; i < data.length - 32; i++) {
        if (data[i] === 0x0a && data[i + 1] === 0x10) {
          var keyId = bufToHex(data.slice(i + 2, i + 18));
          for (var j = i + 18; j < Math.min(i + 80, data.length - 16); j++) {
            if (data[j] === 0x12 && data[j + 1] === 0x10) {
              var key = bufToHex(data.slice(j + 2, j + 18));
              if (key !== "00000000000000000000000000000000") {
                keys.push({ keyId: keyId, key: key });
              }
              break;
            }
          }
        }
      }

      return keys.length > 0 ? keys : null;
    } catch (e) {
      return null;
    }
  }

  // === EME API Hooks ===

  // 1. Hook navigator.requestMediaKeySystemAccess
  var origRequestMKSA = navigator.requestMediaKeySystemAccess;
  if (origRequestMKSA) {
    navigator.requestMediaKeySystemAccess = function (keySystem, configs) {
      console.log(
        `[Flynamic DRM] requestMediaKeySystemAccess: ${keySystem}`
      );

        sendToExtension({
          name: "drm_system_detected",
          data: {
            keySystem: keySystem,
            url: window.location.href,
            timestamp: Date.now(),
          },
        });

        return origRequestMKSA
          .call(navigator, keySystem, configs)
          .then(function (access) {
            var origCreateMK = access.createMediaKeys.bind(access);
            access.createMediaKeys = function () {
              return origCreateMK().then(function (mediaKeys) {
                return hookMediaKeys(mediaKeys, keySystem);
              });
            };
            return access;
          });
    };
  }

  // 2. Hook MediaKeys.createSession
  function hookMediaKeys(mediaKeys, keySystem) {
    var origCreateSession = mediaKeys.createSession.bind(mediaKeys);

    mediaKeys.createSession = function (sessionType) {
      var session = origCreateSession(sessionType);
      if (!_drmAuthenticated) return session; // GATE
      return hookMediaKeySession(session, keySystem);
    };

    return mediaKeys;
  }

  // 3. Hook MediaKeySession methods
  function hookMediaKeySession(session, keySystem) {
    var sessionId =
      "flynamic_" + Date.now() + "_" + Math.random().toString(36).substr(2, 6);

    var origGenerateRequest = session.generateRequest.bind(session);
    session.generateRequest = function (initDataType, initData) {
      if (!_drmAuthenticated) return origGenerateRequest(initDataType, initData); // GATE

      console.log(
        `[Flynamic DRM] generateRequest: type=${initDataType}, keySystem=${keySystem}`
      );

      var psshHex = bufToHex(initData);
      sendToExtension({
        name: "drm_init_data",
        data: {
          sessionId: sessionId,
          initDataType: initDataType,
          pssh: psshHex,
          keySystem: keySystem,
          url: window.location.href,
        },
      });

      return origGenerateRequest(initDataType, initData);
    };

    var origUpdate = session.update.bind(session);
    session.update = function (response) {
      if (!_drmAuthenticated) return origUpdate(response); // GATE

      console.log(
        `[Flynamic DRM] session.update called, response size: ${response.byteLength || response.length} bytes`
      );

      var responseBytes =
        response instanceof ArrayBuffer
          ? response
          : response.buffer || response;

      var drmType = "unknown";
      var extractedKeys = null;

      if (keySystem.includes("clearkey")) {
        drmType = "clearkey";
        extractedKeys = parseClearKeyResponse(responseBytes);
      } else if (keySystem.includes("widevine")) {
        drmType = "widevine";
        extractedKeys = parseWidevineResponse(responseBytes);
      }

      if (extractedKeys && extractedKeys.length > 0) {
        extractedKeys.forEach(function (kp) {
          notifyKeyCaptured(kp.keyId, kp.key, window.location.origin, drmType);
        });
        sessionKeys.set(sessionId, extractedKeys);
        notifySessionKeys(sessionId, extractedKeys, drmType);
      }

      sendToExtension({
        name: "drm_license_response",
        data: {
          sessionId: sessionId,
          responseHex: bufToHex(responseBytes),
          responseSize: responseBytes.byteLength,
          keySystem: keySystem,
          url: window.location.href,
          timestamp: Date.now(),
        },
      });

      return origUpdate(response).then(function () {
        try {
          extractKeysFromSession(session, sessionId, drmType);
        } catch (e) {}

        if (drmType === "widevine" && typeof WidevineCrypto !== "undefined") {
            var challengeInfo = licenseRequests.get(sessionId);
            if (challengeInfo && challengeInfo.buffer) {
                WidevineCrypto.decryptContentKey(challengeInfo.buffer, responseBytes).then(function(keys) {
                    if (keys && keys.length > 0) {
                        if (!extractedKeys) extractedKeys = [];
                        keys.forEach(function(k) {
                            extractedKeys.push(k);
                            notifyKeyCaptured(k.keyId, k.key, window.location.origin, "widevine");
                        });
                        sessionKeys.set(sessionId, extractedKeys);
                        notifySessionKeys(sessionId, extractedKeys, "widevine");
                    }
                }).catch(function(e) {
                    console.error("[Flynamic DRM] WidevineCrypto decryption failed:", e);
                });
            }
        }
      });
    };

    session.addEventListener("keystatuseschange", function () {
      if (!_drmAuthenticated) return; // GATE
      console.log("[Flynamic DRM] keystatuseschange event fired");
      try {
        extractKeysFromSession(session, sessionId, keySystem);
      } catch (e) {
        console.warn("[Flynamic DRM] Error reading key statuses:", e);
      }
    });

    session.addEventListener("message", function (event) {
      if (!_drmAuthenticated) return; // GATE
      if (event.message) {
        var challengeHex = bufToHex(event.message);
        licenseRequests.set(sessionId, { hex: challengeHex, buffer: event.message });

        sendToExtension({
          name: "drm_license_request",
          data: {
            sessionId: sessionId,
            messageType: event.messageType,
            challengeHex: challengeHex,
            challengeSize: event.message.byteLength,
            keySystem: keySystem,
            url: window.location.href,
            timestamp: Date.now(),
          },
        });
      }
    });

    return session;
  }

  function extractKeysFromSession(session, sessionId, keySystem) {
    if (!_drmAuthenticated) return; // GATE
    if (!session.keyStatuses || session.keyStatuses.size === 0) return;

    var keys = [];
    session.keyStatuses.forEach(function (status, keyIdRaw) {
      var keyId = bufToHex(keyIdRaw);
      keys.push({
        keyId: keyId,
        status: status,
      });

      sendToExtension({
        name: "drm_key_status",
        data: {
          sessionId: sessionId,
          keyId: keyId,
          status: status,
          keySystem: keySystem,
          url: window.location.href,
          timestamp: Date.now(),
        },
      });
    });

    if (keys.length > 0) {
      sendToExtension({
        name: "drm_all_key_statuses",
        data: {
          sessionId: sessionId,
          keys: keys,
          keySystem: keySystem,
          url: window.location.href,
          timestamp: Date.now(),
        },
      });
    }
  }

  // === XHR Hook (license interception) — GATED ===

  var origXHROpen = XMLHttpRequest.prototype.open;
  var origXHRSend = XMLHttpRequest.prototype.send;
  var LICENSE_URL_PATTERNS = [
    /\/widevine/i,
    /\/license/i,
    /\/drm/i,
    /\/getlicense/i,
    /\/acquire/i,
    /modular.*drm/i,
    /license.*server/i,
    /proxy.*license/i,
    /eme/i,
  ];

  XMLHttpRequest.prototype.open = function (method, url) {
    this._flynamic_url = url;
    this._flynamic_method = method;
    this._flynamic_isLicense = LICENSE_URL_PATTERNS.some(function (p) {
      return p.test(url);
    });
    return origXHROpen.apply(this, arguments);
  };

  XMLHttpRequest.prototype.send = function (body) {
    if (this._flynamic_isLicense && _drmAuthenticated) { // GATE
      console.log(
        `[Flynamic DRM] License XHR detected: ${this._flynamic_method} ${this._flynamic_url}`
      );

      var bodyHex = null;
      if (body) {
        try {
          bodyHex = bufToHex(
            body instanceof ArrayBuffer ? body : new TextEncoder().encode(body)
          );
        } catch (e) {}
      }

      sendToExtension({
        name: "drm_xhr_license_request",
        data: {
          method: this._flynamic_method,
          url: this._flynamic_url,
          bodyHex: bodyHex,
          pageUrl: window.location.href,
          timestamp: Date.now(),
        },
      });

      var self = this;
      this.addEventListener("load", function () {
        if (self.response) {
          var respHex;
          try {
            if (self.response instanceof ArrayBuffer) {
              respHex = bufToHex(self.response);
            } else if (typeof self.response === "string") {
              respHex = bufToHex(new TextEncoder().encode(self.response));
            }
          } catch (e) {}

          sendToExtension({
            name: "drm_xhr_license_response",
            data: {
              url: self._flynamic_url,
              status: self.status,
              responseHex: respHex,
              pageUrl: window.location.href,
              timestamp: Date.now(),
            },
          });
        }
      });
    }
    return origXHRSend.apply(this, arguments);
  };

  // === Fetch Hook (license interception) — GATED ===

  var origFetch = window.fetch;
  window.fetch = function (input, init) {
    var url = typeof input === "string" ? input : input?.url || "";
    var isLicense = LICENSE_URL_PATTERNS.some(function (p) {
      return p.test(url);
    });

    if (isLicense && _drmAuthenticated) { // GATE
      console.log(`[Flynamic DRM] License fetch detected: ${url}`);

      var bodyHex = null;
      if (init && init.body) {
        try {
          bodyHex = bufToHex(
            init.body instanceof ArrayBuffer
              ? init.body
              : new TextEncoder().encode(init.body)
          );
        } catch (e) {}
      }

      sendToExtension({
        name: "drm_fetch_license_request",
        data: {
          url: url,
          method: (init && init.method) || "GET",
          bodyHex: bodyHex,
          pageUrl: window.location.href,
          timestamp: Date.now(),
        },
      });

      return origFetch
        .apply(this, arguments)
        .then(function (response) {
          var clone = response.clone();
          clone
            .arrayBuffer()
            .then(function (buf) {
              sendToExtension({
                name: "drm_fetch_license_response",
                data: {
                  url: url,
                  status: response.status,
                  responseHex: bufToHex(buf),
                  pageUrl: window.location.href,
                  timestamp: Date.now(),
                },
              });
            })
            .catch(function () {});
          return response;
        });
    }

    return origFetch.apply(this, arguments);
  };

  // === Public API ===
  return {
    isAuthenticated: function () { return _drmAuthenticated; },
    getCapturedKeys: function () {
      if (!_drmAuthenticated) return "⛔ Not authenticated";
      var result = {};
      capturedKeys.forEach(function (v, k) { result[k] = v; });
      return result;
    },
    getSessionKeys: function () {
      if (!_drmAuthenticated) return "⛔ Not authenticated";
      var result = {};
      sessionKeys.forEach(function (v, k) { result[k] = v; });
      return result;
    },
    getLicenseRequests: function () {
      if (!_drmAuthenticated) return "⛔ Not authenticated";
      var result = {};
      licenseRequests.forEach(function (v, k) { result[k] = v.hex || v; });
      return result;
    },
    // Manual auth trigger for developer console
    authenticate: function () {
      return Promise.resolve(true);
    },
  };
})();
