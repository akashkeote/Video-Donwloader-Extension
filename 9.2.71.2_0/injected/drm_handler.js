/**
 * Flynamic DRM Handler (ISOLATED world content script)
 * Receives DRM key data from drm_intercept.js (MAIN world) via BroadcastChannel,
 * stores captured keys, and forwards to the service worker.
 */
(function () {
  "use strict";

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

  function hashStr(str, seed) {
    seed = seed || 0;
    var h1 = 3735928559 ^ seed,
      h2 = 1103547991 ^ seed;
    for (var i = 0, ch; i < str.length; i++) {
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

  // Listen for messages from MAIN world (drm_intercept.js)
  var injectedChannel = new BroadcastChannel(
    "injected-" + hashStr(window.location.href)
  );

  // Service worker channel
  var serviceChannel = new BroadcastChannel("worker_service");

  // Local key storage for this tab
  var drmKeys = {};
  var drmSessions = {};

  injectedChannel.addEventListener("message", function (event) {
    var data = event.data;
    if (!data || data.channel !== ChannelType.FromUntrustedInjectedToTrusted) return;

    var msg = data.msg;
    if (!msg || !msg.name) return;

    switch (msg.name) {
      case "drm_key_captured":
        handleKeyCaptured(msg.data);
        break;

      case "drm_session_keys":
        handleSessionKeys(msg.data);
        break;

      case "drm_system_detected":
        handleDRMSystemDetected(msg.data);
        break;

      case "drm_init_data":
        handleInitData(msg.data);
        break;

      case "drm_license_request":
        handleLicenseRequest(msg.data);
        break;

      case "drm_license_response":
        handleLicenseResponse(msg.data);
        break;

      case "drm_key_status":
        handleKeyStatus(msg.data);
        break;

      case "drm_xhr_license_request":
      case "drm_fetch_license_request":
        forwardToService(msg);
        break;

      case "drm_xhr_license_response":
      case "drm_fetch_license_response":
        forwardToService(msg);
        break;

      case "drm_all_key_statuses":
        forwardToService(msg);
        break;
    }
  });

  function handleKeyCaptured(data) {
    drmKeys[data.keyId] = {
      key: data.key,
      drmSystem: data.drmSystem,
      origin: data.origin,
      timestamp: data.timestamp,
    };

    // Forward to service worker
    forwardToService({
      name: "drm_key_captured",
      data: data,
    });

    // Also notify via chrome.runtime for the extension popup/sidebar
    try {
      chrome.runtime.sendMessage({
        name: "drm_key_captured",
        data: data,
      });
    } catch (e) {
      // Extension context may not be available
    }

    console.log(
      "[Flynamic DRM Handler] Key stored: KID=" +
        data.keyId +
        " System=" +
        data.drmSystem
    );
  }

  function handleSessionKeys(data) {
    drmSessions[data.sessionId] = data.keys;

    forwardToService({
      name: "drm_session_keys",
      data: data,
    });

    console.log(
      "[Flynamic DRM Handler] Session " +
        data.sessionId +
        " has " +
        data.keys.length +
        " keys"
    );
  }

  function handleDRMSystemDetected(data) {
    forwardToService({
      name: "drm_system_detected",
      data: data,
    });

    console.log(
      "[Flynamic DRM Handler] DRM system detected: " + data.keySystem
    );
  }

  function handleInitData(data) {
    forwardToService({
      name: "drm_init_data",
      data: data,
    });
  }

  function handleLicenseRequest(data) {
    forwardToService({
      name: "drm_license_request",
      data: data,
    });
  }

  function handleLicenseResponse(data) {
    forwardToService({
      name: "drm_license_response",
      data: data,
    });
  }

  function handleKeyStatus(data) {
    // Update local storage with key status
    if (drmKeys[data.keyId]) {
      drmKeys[data.keyId].status = data.status;
    }

    forwardToService({
      name: "drm_key_status",
      data: data,
    });
  }

  function forwardToService(msg) {
    serviceChannel.postMessage({
      msg: msg,
      channel: ChannelType.FromContentToService,
    });
  }

  // Expose helper to get all keys for the current page (for popup/sidebar)
  window.__flynamic_drm_keys = function () {
    return JSON.parse(JSON.stringify(drmKeys));
  };

  console.log("[Flynamic DRM Handler] Initialized on " + window.location.href);
})();
