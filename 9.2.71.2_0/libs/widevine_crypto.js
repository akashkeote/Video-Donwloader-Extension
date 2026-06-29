/**
 * WidevineCrypto — Widevine L3 Content Key Decryption
 * Integrated from: https://github.com/tomer8007/widevine-l3-decryptor
 * 
 * Uses the Chrome L3 RSA device private key to properly decrypt
 * Widevine content keys from license request/response pairs.
 * 
 * Runs in MAIN world (injected before drm_intercept.js).
 * Requires: Pbf (pbf.min.js), CryptoJS with CMAC (cryptojs-aes.min.js),
 *           SignedMessage/License (license_protocol.proto.js)
 * 
 * NOTE: This key pair was extracted from Chrome's widevinecdm.dll and
 * was publicly disclosed. Google has since rotated the CDM. This is
 * preserved for educational/research purposes as the original repo states.
 */
(function () {
  "use strict";

  var WidevineCrypto = {};

  // The public 2048-bit RSA key Widevine uses for Chrome devices in L3, on Windows
  WidevineCrypto.chromeRSAPublicKey =
    "-----BEGIN PUBLIC KEY-----\n" +
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtdHcRBiDWWxdJyKDLTPO\n" +
    "9OTapumVnW+9g6k3RSflM0CESFEufZUJGC73UKe9e+u789HVZT04pB5or3WB0XOx\n" +
    "aOibJklLBkd7Yfn1OndVrenMKTE1F4/6jg5rmwyv4qFQ1u8M/ThZUrAgb8pTmKfb\n" +
    "9vrv1V8AApwVzcQg3s48eESnKjBU99Vk8alPTjPSfOgoTDluGxQONWiwCaMwftNs\n" +
    "YrOzlde+V3UOb5FVzPcrOmaERfyujV3h4sHGRbTCsqYVwMalO7hmNmtemwt0xBuf\n" +
    "5Juia7t1scuJypQ8lI1iEsB+JZVo3Uovfa9nNX0gl5TAq1tAh6M55/ttpWAirWHv\n" +
    "CQIDAQAB\n" +
    "-----END PUBLIC KEY-----";

  // The private 2048-bit RSA key extracted from Chrome widevinecdm.dll (L3, Windows)
  WidevineCrypto.chromeRSAPrivateKey =
    "-----BEGIN PRIVATE KEY-----\n" +
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC10dxEGINZbF0n\n" +
    "IoMtM8705Nqm6ZWdb72DqTdFJ+UzQIRIUS59lQkYLvdQp71767vz0dVlPTikHmiv\n" +
    "dYHRc7Fo6JsmSUsGR3th+fU6d1Wt6cwpMTUXj/qODmubDK/ioVDW7wz9OFlSsCBv\n" +
    "ylOYp9v2+u/VXwACnBXNxCDezjx4RKcqMFT31WTxqU9OM9J86ChMOW4bFA41aLAJ\n" +
    "ozB+02xis7OV175XdQ5vkVXM9ys6ZoRF/K6NXeHiwcZFtMKyphXAxqU7uGY2a16b\n" +
    "C3TEG5/km6Jru3Wxy4nKlDyUjWISwH4llWjdSi99r2c1fSCXlMCrW0CHoznn+22l\n" +
    "YCKtYe8JAgMBAAECggEAGOPDJvFCHd43PFG9qlTyylR/2CSWzigLRfhGsClfd24o\n" +
    "DaxLVHav+YcIZRqpVkr1flGlyEeittjQ1OAdptoTGbzp7EpRQmlLqyRoHRpT+MxO\n" +
    "Hf91+KVFk+fGdEG+3CPgKKQt34Y0uByTPCpy2i10b7F3Xnq0Sicq1vG33DhYT9A/\n" +
    "DRIjYr8Y0AVovq0VDjWqA1FW5OO9p7vky6e+PDMjSHucQ+uaLzVZSc7vWOh0tH5M\n" +
    "0GVk17YpBiB/iTpw4zBUIcaneQX3eaIfSCDHK0SCD6IRF7kl+uORzvWqiWlGzpdG\n" +
    "2B96uyP4hd3WoPcZntM79PKm4dAotdgmalbueFJfpwKBgQDUy0EyA9Fq0aPF4LID\n" +
    "HqDPduIm4hEAZf6sQLd8Fe6ywM4p9KOEVx7YPaFxQHFSgIiWXswildPJl8Cg5cM2\n" +
    "EyMU1tdn5xaR4VIDk8e2JEDfhPtaWskpJp2rU2wHvAXOeAES7UFMrkhKVqqVOdbo\n" +
    "IhlLdcYp5KxiJ3mwINSSO94ShwKBgQDavJvF+c8AINfCaMocUX0knXz+xCwdP430\n" +
    "GoPQCHa1rUj5bZ3qn3XMwSWa57J4x3pVhYmgJv4jpEK+LBULFezNLV5N4C7vH63a\n" +
    "Zo4OF7IUedFBS5B508yAq7RiPhN2VOC8LRdDh5oqnFufjafF82y9d+/czCrVIG43\n" +
    "D+KO2j4F7wKBgDg/HZWF0tYEYeDNGuCeOO19xBt5B/tt+lo3pQhkl7qiIhyO8KXr\n" +
    "jVilOcZAvXOMTA5LMnQ13ExeE2m0MdxaRJyeiUOKnrmisFYHuvNXM9qhQPtKIgAB\n" +
    "mA2QOG728SX5LHd/RRJqwur7a42UQ00Krlr235F1Q2eSfaTjmKyqrHGDAoGAOTrd\n" +
    "2ueoZFUzfnciYlRj1L+r45B6JlDpmDOTx0tfm9sx26j1h1yfWqoyZ5w1kupGNLgS\n" +
    "sSdimPqyR8WK3/KlmW1EXkXIoeH8/8aTZlaGzlqtCFN4ApgKyqOiN44cU3qTrkhx\n" +
    "7MY+7OUqB83tVpqBGfWWeYOltUud6qQqV8v8LFsCgYEAnOq+Ls83CaHIWCjpVfiW\n" +
    "C+R7mqW+ql1OGtoaajtA4AzhXzX8HIXpYjupPBlXlQ1FFfPem6jwa1UTZf8CpIb8\n" +
    "pPULAN9ZRrxG8V+bvkZWVREPTZj7xPCwPaZHNKoAmi3Dbv7S5SEYDbBX/NyPCLE4\n" +
    "sj/AgTPbUsUtaiw5TvrPsFE=\n" +
    "-----END PRIVATE KEY-----";

  // ─── Key initialization ────────────────────────────────────────────────────

  WidevineCrypto.keysInitialized = false;

  WidevineCrypto.initializeKeys = async function () {
    try {
      this.publicKeyVerify = await crypto.subtle.importKey(
        "spki",
        PEM2Binary(this.chromeRSAPublicKey),
        { name: "RSA-PSS", hash: { name: "SHA-1" } },
        true,
        ["verify"]
      );
      this.privateKeyDecrypt = await crypto.subtle.importKey(
        "pkcs8",
        PEM2Binary(this.chromeRSAPrivateKey),
        { name: "RSA-OAEP", hash: { name: "SHA-1" } },
        true,
        ["decrypt"]
      );
      this.keysInitialized = true;
      console.log("[WidevineCrypto] RSA keys loaded successfully.");
    } catch (e) {
      console.warn("[WidevineCrypto] Failed to load RSA keys:", e);
      this.keysInitialized = false;
    }
  };

  // ─── Main decryption function ──────────────────────────────────────────────

  /**
   * Attempt to decrypt a Widevine L3 content key.
   * @param {ArrayBuffer|Uint8Array} licenseRequestBytes  — the raw EME message challenge
   * @param {ArrayBuffer|Uint8Array} licenseResponseBytes — the raw license response
   * @returns {Promise<Array<{keyId:string, key:string}> | null>}
   */
  WidevineCrypto.decryptContentKey = async function (licenseRequestBytes, licenseResponseBytes) {
    try {
      if (!licenseRequestBytes || !licenseResponseBytes) return null;

      // Ensure Uint8Array
      var reqBuf = licenseRequestBytes instanceof ArrayBuffer
        ? licenseRequestBytes
        : licenseRequestBytes.buffer
          ? licenseRequestBytes.buffer.slice(licenseRequestBytes.byteOffset, licenseRequestBytes.byteOffset + licenseRequestBytes.byteLength)
          : licenseRequestBytes;

      var respBuf = licenseResponseBytes instanceof ArrayBuffer
        ? licenseResponseBytes
        : licenseResponseBytes.buffer
          ? licenseResponseBytes.buffer.slice(licenseResponseBytes.byteOffset, licenseResponseBytes.byteOffset + licenseResponseBytes.byteLength)
          : licenseResponseBytes;

      // Parse protobufs
      var licenseRequest = SignedMessage.read(new Pbf(reqBuf));
      var licenseResponse = SignedMessage.read(new Pbf(respBuf));

      if (licenseRequest.type !== SignedMessage.MessageType.LICENSE_REQUEST.value) {
        console.log("[WidevineCrypto] Not a LICENSE_REQUEST, skipping.");
        return null;
      }

      var license = License.read(new Pbf(licenseResponse.msg));

      if (!this.keysInitialized) await this.initializeKeys();
      if (!this.keysInitialized) {
        console.warn("[WidevineCrypto] Keys not initialized, cannot decrypt.");
        return null;
      }

      // Verify license request signature
      var signatureVerified = await window.crypto.subtle.verify(
        { name: "RSA-PSS", saltLength: 20 },
        this.publicKeyVerify,
        licenseRequest.signature,
        licenseRequest.msg
      );

      if (!signatureVerified) {
        console.log("[WidevineCrypto] Signature verification failed — CDM key may have rotated.");
        return null;
      }

      // Decrypt session key
      var sessionKey = await crypto.subtle.decrypt(
        { name: "RSA-OAEP" },
        this.privateKeyDecrypt,
        licenseResponse.session_key
      );

      // Derive encryption key via CMAC
      var encoder = new TextEncoder();
      var keySize = 128;
      var context_enc = concatBuffers([
        [0x01],
        encoder.encode("ENCRYPTION"),
        [0x00],
        licenseRequest.msg,
        intToBuffer(keySize),
      ]);

      var encryptKey = wordToByteArray(
        CryptoJS.CMAC(
          arrayToWordArray(new Uint8Array(sessionKey)),
          arrayToWordArray(new Uint8Array(context_enc))
        ).words
      );

      // Decrypt each CONTENT key
      var contentKeys = [];
      for (var i = 0; i < license.key.length; i++) {
        var currentKey = license.key[i];
        if (currentKey.type !== License.KeyContainer.KeyType.CONTENT.value) continue;

        var keyId    = currentKey.id;
        var keyData  = currentKey.key.slice(0, 16);
        var keyIv    = currentKey.iv.slice(0, 16);

        var decryptedKey = wordToByteArray(
          CryptoJS.AES.decrypt(
            { ciphertext: arrayToWordArray(keyData) },
            arrayToWordArray(encryptKey),
            { iv: arrayToWordArray(keyIv) }
          ).words
        );

        var kidHex = toHexString(Array.from(keyId));
        var keyHex = toHexString(decryptedKey);
        contentKeys.push({ keyId: kidHex, key: keyHex });

        console.log("[WidevineCrypto] ✅ Found key: " + keyHex + " (KID=" + kidHex + ")");
      }

      return contentKeys.length > 0 ? contentKeys : null;
    } catch (e) {
      console.warn("[WidevineCrypto] Decryption error:", e);
      return null;
    }
  };

  // ─── Helper utilities ──────────────────────────────────────────────────────

  function concatBuffers(arrays) {
    var length = 0;
    arrays.forEach(function (item) { length += item.length; });
    var merged = new Uint8Array(length);
    var offset = 0;
    arrays.forEach(function (item) {
      merged.set(new Uint8Array(item), offset);
      offset += item.length;
    });
    return merged;
  }

  function wordToByteArray(wordArray) {
    var byteArray = [], word, i, j;
    for (i = 0; i < wordArray.length; i++) {
      word = wordArray[i];
      for (j = 3; j >= 0; j--) {
        byteArray.push((word >> (8 * j)) & 0xff);
      }
    }
    return byteArray;
  }

  function arrayToWordArray(u8Array) {
    var words = [], i = 0, len = u8Array.length;
    while (i < len) {
      words.push(
        (u8Array[i++] << 24) |
        (u8Array[i++] << 16) |
        (u8Array[i++] << 8)  |
         u8Array[i++]
      );
    }
    return { sigBytes: len, words: words };
  }

  function toHexString(bytes) {
    return bytes.reduce(function (str, byte) {
      return str + ("0" + (byte & 0xff).toString(16)).slice(-2);
    }, "");
  }

  function intToBuffer(num) {
    var b = new ArrayBuffer(4);
    new DataView(b).setUint32(0, num);
    return Array.from(new Uint8Array(b));
  }

  function PEM2Binary(pem) {
    var encoded = "";
    var lines = pem.split("\n");
    for (var i = 0; i < lines.length; i++) {
      if (lines[i].indexOf("-----") < 0) {
        encoded += lines[i].trim();
      }
    }
    var byteStr = atob(encoded);
    var bytes = new Uint8Array(byteStr.length);
    for (var j = 0; j < byteStr.length; j++) {
      bytes[j] = byteStr.charCodeAt(j);
    }
    return bytes.buffer;
  }

  // ─── Expose globally ───────────────────────────────────────────────────────
  window.__WidevineCrypto = WidevineCrypto;
  console.log("[WidevineCrypto] Module loaded — Widevine L3 decryptor ready.");
})();
