const script = document.createElement('script');
script.type = 'text/javascript';
script.defer = false;
script.async = false;
script.src = chrome.runtime.getURL("wvd_inject.js");
(document.head || document.documentElement).appendChild(script);

//Reset variables at every page load in background.js
if (window === window.parent){
    chrome.runtime.sendMessage({type: "RESET"},null);
}

//Send PSSH into background.js
document.addEventListener('pssh', (e) => {
    chrome.runtime.sendMessage({
        type: "PSSH",
        text: e.detail
    },null);
});

//Send Clearkey into background.js
document.addEventListener('clearkey', (e) => {
    chrome.runtime.sendMessage({
        type: "CLEARKEY",
        text: e.detail
    },null);
});

//Fetch from original origin
chrome.runtime.onMessage.addListener(
    function (request, sender, sendResponse) {
        if(request.type=="FETCH"){
            try {
                let bodyData = null;
                if (request.b) {
                    bodyData = Uint8Array.from(atob(request.b), c => c.charCodeAt(0));
                }
                
                let headersData = {};
                try {
                    headersData = typeof request.h === 'string' ? JSON.parse(request.h) : request.h;
                } catch(e) {}

                fetch(request.u, {
                    method: request.m,
                    headers: headersData,
                    body: bodyData
                }).then(r => {
                    if (!r.ok) {
                        console.warn("[AutoDRM] Fetch returned status:", r.status);
                    }
                    return r.arrayBuffer();
                }).then(r => {
                    let binary = '';
                    let bytes = new Uint8Array(r);
                    let len = bytes.byteLength;
                    for (let i = 0; i < len; i++) {
                        binary += String.fromCharCode(bytes[i]);
                    }
                    sendResponse({ success: true, data: btoa(binary) });
                }).catch(e => {
                    console.error("[AutoDRM] wvd_content.js fetch error:", e);
                    sendResponse({ success: false, error: e.message || String(e) });
                });
            } catch(err) {
                console.error("[AutoDRM] wvd_content.js fetch setup error:", err);
                sendResponse({ success: false, error: err.message || String(err) });
            }
        }
        return true;
    }
);
