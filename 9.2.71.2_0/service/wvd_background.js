let psshs = [];
let requests = [];
let bodys = [];
let mpds = [];
let targetIds = [];
let pageURL = "";
let clearkey = "";
let isBlock = false;
let blockRules = [];

chrome.storage.local.get("isBlock", (value) => {
    isBlock = !!value.isBlock;
});

function convertHeaders(obj){
    if (!obj) return "{}";
    return JSON.stringify(Object.fromEntries(obj.map(header => [header.name, header.value])))
}

fetch(chrome.runtime.getURL("blockRules.conf")).then((r)=>r.text()).then(text => {
    blockRules = text.replace(/\n^\s*$|\s*\/\/.*|\s*$/gm, "").split("\n");
}).catch(e => console.error(e));

function testBlock(url) {
    return isBlock && blockRules.some(e => url.includes(e));
}

// License URL patterns for auto-detection
var _licensePatterns = ['license.vdocipher.com', 'widevine', '/license', '/drm', 'getlicense', 'acquire', 'eme'];

//Get URL and headers from POST requests
chrome.webRequest.onBeforeSendHeaders.addListener(
    function(details) {
        if (details.method === "POST") {
            let bodyObj = bodys.find((b) => b.id == details.requestId);
            requests.push({
                url:details.url,
                headers:convertHeaders(details.requestHeaders),
                body: bodyObj ? bodyObj.body : ""
            });
            if(testBlock(details.url)){
                console.log("Blocked by WVD rule:", details.url);
            }
            // Auto-trigger when a license URL is captured
            if (_licensePatterns.some(p => details.url.toLowerCase().includes(p))) {
                console.log("[AutoDRM] License URL captured:", details.url);
                setTimeout(tryAutoExtract, 500);
            }
        }
    },
    {urls: ["<all_urls>"]},
    ["requestHeaders", "extraHeaders"]
);

//Get requestBody from POST requests and capture MPD URLs
chrome.webRequest.onBeforeRequest.addListener(
    function(details) {
        // Capture MPD URLs
        if (details.url.includes(".mpd") && !mpds.includes(details.url)) {
            mpds.push(details.url);
        }

        if (details.method === "POST" && details.requestBody) {
            bodys.push({
                body:details.requestBody.raw ? btoa(String.fromCharCode(...new Uint8Array(details.requestBody.raw[0]['bytes']))) : "",
                id:details.requestId
            });
        }
    },
    {urls: ["<all_urls>"]},
    ["requestBody"]
);

//Receive PSSH from wvd_content.js
chrome.runtime.onMessage.addListener(
    function (request, sender, sendResponse) {
        if (!request || !request.type) return;
        switch(request.type){
            case "RESET":
                psshs = []; requests = []; bodys = []; mpds = [];
                targetIds = []; pageURL = ""; clearkey = "";
                _autoKeysDone = false;
                break;
            case "PSSH":
                psshs.push(request.text)
                if(sender && sender.tab){
                    pageURL=sender.tab.url
                    targetIds=[sender.tab.id, sender.frameId]
                }
                // Auto-trigger key extraction with retries
                setTimeout(tryAutoExtract, 3000);
                setTimeout(tryAutoExtract, 6000);
                setTimeout(tryAutoExtract, 10000);
                break;
            case "CLEARKEY":
                clearkey=request.text
                break;
            case "GET_WVD_DATA":
                sendResponse({
                    psshs, requests, bodys, mpds, targetIds, pageURL, clearkey
                });
                break;
            case "EXTRACT_KEYS":
                // Handled by offscreen document, ignore here
                return;
            case "KEYGEN_FETCH":
                // Proxy fetch for offscreen keygen → content script
                if (targetIds && targetIds.length >= 2) {
                    chrome.tabs.sendMessage(targetIds[0],
                        {type:"FETCH", u:request.url, m:request.method, h:request.headers, b:request.body},
                        {frameId:targetIds[1]},
                        function(res) {
                            if (chrome.runtime.lastError) {
                                console.error("[AutoDRM] KEYGEN_FETCH error:", chrome.runtime.lastError.message);
                                sendResponse(null);
                            } else {
                                sendResponse(res || null);
                            }
                        }
                    );
                } else {
                    sendResponse(null);
                }
                return true; // async
        }
    }
);

// === AUTO KEY EXTRACTION ===
let _autoKeysDone = false;
let _selectRulesCache = null;
let _offscreenCreated = false;
let _drmBroadcast = new BroadcastChannel('worker_service');

async function loadSelectRules() {
    if (_selectRulesCache) return _selectRulesCache;
    try {
        let text = await fetch(chrome.runtime.getURL("selectRules.conf")).then(r => r.text());
        text = text.replace(/\n^\s*$|\s*\/\/.*|\s*$/gm, "");
        _selectRulesCache = text.split("\n").map(row => row.split("$$"));
        return _selectRulesCache;
    } catch(e) { return []; }
}

function detectScheme(licUrl) {
    if (!_selectRulesCache) return "CommonWV";
    for (let rule of _selectRulesCache) {
        if (rule[0] && licUrl.includes(rule[0]) && rule[1]) {
            return rule[1];
        }
    }
    return "CommonWV";
}

async function ensureOffscreen() {
    if (_offscreenCreated) return;
    try {
        // Check if already exists
        let contexts = await chrome.runtime.getContexts({
            contextTypes: ['OFFSCREEN_DOCUMENT']
        });
        if (contexts && contexts.length > 0) {
            _offscreenCreated = true;
            return;
        }
        await chrome.offscreen.createDocument({
            url: "offscreen_keygen.html",
            reasons: ["WORKERS"],
            justification: "Automated Widevine key extraction via pywidevine"
        });
        _offscreenCreated = true;
        console.log("[AutoDRM] Offscreen document created.");
        // Wait for it to load
        await new Promise(r => setTimeout(r, 1000));
    } catch(e) {
        console.error("[AutoDRM] Offscreen creation error:", e);
    }
}

async function tryAutoExtract() {
    if (_autoKeysDone) return;
    if (!psshs.length || !requests.length) return;
    if (!targetIds || targetIds.length < 2) return;

    await loadSelectRules();

    // Find a license URL that matches a SPECIFIC scheme (with $$ mapping)
    let licIdx = -1;
    let scheme = null;
    for (let i = 0; i < requests.length; i++) {
        let url = requests[i].url;
        for (let rule of (_selectRulesCache || [])) {
            if (rule[0] && rule[1] && url.includes(rule[0])) {
                licIdx = i;
                scheme = rule[1];
                break;
            }
        }
        if (licIdx >= 0) break;
    }

    // If no specific scheme found, try generic license URL patterns
    if (licIdx < 0) {
        for (let i = 0; i < requests.length; i++) {
            let url = requests[i].url.toLowerCase();
            if (url.includes('license') || url.includes('widevine') || url.includes('/drm')) {
                // Skip obvious non-DRM URLs
                if (url.includes('get_access_token') || url.includes('tagmango.com/get_')) continue;
                licIdx = i;
                scheme = "CommonWV";
                break;
            }
        }
    }

    // Still no license URL? Retry later
    if (licIdx < 0) {
        console.log("[AutoDRM] No license URL found yet, will retry... (requests: " + requests.length + ")");
        return; // Don't set _autoKeysDone, allow retry
    }

    _autoKeysDone = true;
    console.log("[AutoDRM] DRM detected! Starting automatic key extraction...");
    console.log("[AutoDRM] Scheme: " + scheme + " | License: " + requests[licIdx].url);

    try {
        await ensureOffscreen();

        // Send extraction request to offscreen document
        let result = await new Promise((resolve, reject) => {
            chrome.runtime.sendMessage({
                type: "EXTRACT_KEYS",
                data: {
                    pssh: psshs[0],
                    licUrl: requests[licIdx].url,
                    licHeaders: requests[licIdx].headers,
                    licBody: requests[licIdx].body || "",
                    scheme: scheme
                }
            }, function(resp) {
                if (chrome.runtime.lastError) {
                    reject(new Error(chrome.runtime.lastError.message));
                } else {
                    resolve(resp);
                }
            });
        });

        if (result && result.success && result.keys && result.keys.length > 0) {
            console.log("[AutoDRM] ✅ " + result.keys.length + " keys extracted!");
            // Broadcast each key to download worker
            for (let k of result.keys) {
                console.log("[AutoDRM] KID=" + k.keyId + " KEY=" + k.key);
                _drmBroadcast.postMessage({
                    msg: {
                        name: "drm_key_captured",
                        data: {
                            keyId: k.keyId,
                            key: k.key,
                            drmSystem: "widevine",
                            origin: pageURL,
                            timestamp: Date.now()
                        }
                    },
                    channel: 1 // FromContentToService
                });
            }
            // Store keys for later use
            chrome.storage.local.set({ ["keys_" + pageURL]: result.keys });
        } else {
            console.warn("[AutoDRM] ❌ Key extraction failed:", result && result.error);
            _autoKeysDone = false; // Allow retry
        }
    } catch(e) {
        console.error("[AutoDRM] Error:", e);
        _autoKeysDone = false;
    }
}

// WVD context menu
function createMenu(){
    chrome.storage.local.set({'isBlock': false}, null);
    chrome.contextMenus.create({
        id: "openWvdUi",
        title: "Open Widevine Decrypter UI",
        contexts: ["all"]
    }, () => chrome.runtime.lastError);
    chrome.contextMenus.create({
        id: "toggleBlocking",
        title: "Enable License Blocking",
        contexts: ["all"]
    }, () => chrome.runtime.lastError);
}
chrome.runtime.onInstalled.addListener(createMenu)

chrome.contextMenus.onClicked.addListener((item, tab) => {
    if(item.menuItemId == "openWvdUi"){
        if(chrome.windows){
            chrome.windows.create({
                url: "wvd_popup/main.html",
                type: "popup",
                width: 820,
                height: 600
            });
        } else {
            chrome.tabs.create({url: 'wvd_popup/main.html'})
        }
    } else if(item.menuItemId == "toggleBlocking"){
        chrome.storage.local.get("isBlock", (value) => {
            if(value.isBlock){
                chrome.storage.local.set({'isBlock': false}, null);
                isBlock = false;
                chrome.contextMenus.update("toggleBlocking",{title: "Enable License Blocking"})
            } else {
                chrome.storage.local.set({'isBlock': true}, null);
                isBlock = true;
                chrome.contextMenus.update("toggleBlocking",{title: "Disable License Blocking"})
            }
        })
    }
});

self.wvd_data = {
    getPsshs: () => psshs,
    getRequests: () => requests,
    getMpds: () => mpds,
    getClearkey: () => clearkey
};
