/**
 * Offscreen Key Extraction - Automated pywidevine via Pyodide
 * Receives PSSH + license data from service worker, extracts Widevine keys,
 * and sends them back for the download worker's CENC decryption pipeline.
 */
var _pyodideReady = false;
var _pyodide = null;

// Wheels needed for pywidevine
var WHEELS = [
    "certifi-2024.2.2-py3-none-any.whl",
    "charset_normalizer-3.3.2-py3-none-any.whl",
    "construct-2.8.8-py2.py3-none-any.whl",
    "idna-3.6-py3-none-any.whl",
    "packaging-23.2-py3-none-any.whl",
    "protobuf-4.24.4-cp312-cp312-emscripten_3_1_52_wasm32.whl",
    "pycryptodome-3.20.0-cp35-abi3-emscripten_3_1_52_wasm32.whl",
    "pymp4-1.4.0-py3-none-any.whl",
    "pyodide_http-0.2.1-py3-none-any.whl",
    "pywidevine-1.8.0-py3-none-any.whl",
    "requests-2.31.0-py3-none-any.whl",
    "urllib3-2.2.1-py3-none-any.whl"
];

// Proxy fetch through service worker → content script
async function proxyFetch(url, method, headers, bodyB64) {
    return new Promise(function(resolve, reject) {
        chrome.runtime.sendMessage({
            type: "KEYGEN_FETCH",
            url: url, method: method, headers: headers, body: bodyB64
        }, function(response) {
            if (chrome.runtime.lastError) {
                reject(new Error(chrome.runtime.lastError.message));
            } else if (!response) {
                reject(new Error("No response from service worker"));
            } else if (response.error || response.success === false) {
                reject(new Error(response.error || "Fetch failed"));
            } else if (response.success && response.data !== undefined) {
                resolve(response.data); // This is the base64 string
            } else {
                // Fallback for old behavior or unexpected format
                resolve(response);
            }
        });
    });
}

// Listen for extraction requests from service worker
chrome.runtime.onMessage.addListener(function(msg, sender, sendResponse) {
    if (msg.type === "EXTRACT_KEYS") {
        extractKeys(msg.data).then(function(keys) {
            sendResponse({ success: true, keys: keys });
        }).catch(function(err) {
            console.error("[AutoKeygen] Error:", err);
            sendResponse({ success: false, error: err.message || String(err) });
        });
        return true; // async
    }
});

async function extractKeys(data) {
    console.log("[AutoKeygen] Starting key extraction...");
    console.log("[AutoKeygen] PSSH:", data.pssh);
    console.log("[AutoKeygen] License URL:", data.licUrl);
    console.log("[AutoKeygen] Scheme:", data.scheme);

    // Load Pyodide if not ready
    if (!_pyodide) {
        console.log("[AutoKeygen] Loading Pyodide...");
        _pyodide = await loadPyodide();
        await _pyodide.loadPackage(WHEELS.map(function(w) { return "/libs/wheels/" + w; }));
        _pyodideReady = true;
        console.log("[AutoKeygen] Pyodide ready.");
    }

    // Set globals for Python
    _pyodide.globals.set("pssh", data.pssh);
    _pyodide.globals.set("licUrl", data.licUrl);
    _pyodide.globals.set("licHeaders", data.licHeaders);
    _pyodide.globals.set("licBody", data.licBody);

    // Register corsFetch as a JS function callable from Python
    self.corsFetch = async function(u, m, h, b) {
        return await proxyFetch(u, m, h, b);
    };
    _pyodide.globals.set("js", self);

    // Load Python scripts
    var pre = await fetch('/python/pre.py').then(function(r) { return r.text(); });
    var after = await fetch('/python/after.py').then(function(r) { return r.text(); });
    var schemeCode = await fetch('/python/schemes/' + data.scheme + '.py').then(function(r) { return r.text(); });

    console.log("[AutoKeygen] Running pywidevine...");
    var result = await _pyodide.runPythonAsync([pre, schemeCode, after].join("\n"));
    console.log("[AutoKeygen] Result:", result);

    // Parse "kid:key\n" format
    var keys = [];
    if (result) {
        var lines = result.trim().split("\n");
        for (var i = 0; i < lines.length; i++) {
            var parts = lines[i].split(":");
            if (parts.length >= 2) {
                keys.push({ keyId: parts[0].trim(), key: parts[1].trim() });
            }
        }
    }

    console.log("[AutoKeygen] Extracted " + keys.length + " keys");
    return keys;
}

console.log("[AutoKeygen] Offscreen keygen document loaded.");
