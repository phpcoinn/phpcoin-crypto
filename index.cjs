const ellipticcurve = require("starkbank-ecdsa");
const Base58 = require("base-58")
const crypto = require("crypto");
const Ecdsa = ellipticcurve.Ecdsa;
const PrivateKey = ellipticcurve.PrivateKey;
const PublicKey = ellipticcurve.PublicKey;
const Signature = ellipticcurve.Signature;
const md5 = require("md5")
const bigInt = require("big-integer")

const chain_prefix = "38"

let pem2coin = (pem) => {
    let pemB58 = pem.replace('-----BEGIN EC PRIVATE KEY-----','')
    pemB58 = pemB58.replace('-----END EC PRIVATE KEY-----','')
    pemB58 = pemB58.replace('-----BEGIN PUBLIC KEY-----','')
    pemB58 = pemB58.replace('-----END PUBLIC KEY-----','')
    pemB58 = pemB58.replace(/\n/g,'')
    pemB58 = Buffer.from(pemB58, 'base64')
    pemB58 = Base58.encode(pemB58)
    return pemB58
}

let coin2pem = (coin, private_key = false) => {
    let data = Base58.decode(coin)
    data = Buffer.from(data).toString('base64')
    let lines = str_split(data, 64)
    lines = lines.join('\n')
    if(private_key) {
        return '-----BEGIN EC PRIVATE KEY-----\n' + lines + '\n-----END EC PRIVATE KEY-----\n'
    } else {
        return '-----BEGIN EC PUBLIC KEY-----\n' + lines + '\n-----END EC PUBLIC KEY-----\n'
    }
}

let getAddress = (pubkey) => {
    let hash1 = crypto.createHash('sha256').update(pubkey).digest('hex');
    let hash2 = crypto.createHash('ripemd160').update(hash1).digest('hex');
    let baseAddress = chain_prefix + hash2
    let checksumCalc1 = crypto.createHash('sha256').update(baseAddress).digest('hex')
    let checksumCalc2 = crypto.createHash('sha256').update(checksumCalc1).digest('hex')
    let checksumCalc3 = crypto.createHash('sha256').update(checksumCalc2).digest('hex')
    let checksum = checksumCalc3.substr(0, 8)
    let addreessHex = baseAddress + checksum
    let address = Buffer.from(addreessHex, 'hex')
    let addressB58 = Base58.encode(address)
    return addressB58
}

let verifyAddress = (address) => {
    let addressBin = Base58.decode(address)
    let addressHex = Buffer.from(addressBin).toString('hex')
    let addressChecksum = addressHex.substr(addressHex.length - 8, addressHex.length)
    let baseAddress = addressHex.substr(0, addressHex.length-8)
    if(baseAddress.substr(0,2)!==chain_prefix) {
        return false
    }
    let checksumCalc1 = crypto.createHash('sha256').update(baseAddress).digest('hex')
    let checksumCalc2 = crypto.createHash('sha256').update(checksumCalc1).digest('hex')
    let checksumCalc3 = crypto.createHash('sha256').update(checksumCalc2).digest('hex')
    let checksum = checksumCalc3.substr(0, 8)
    let valid = addressChecksum === checksum
    return valid
}

function str_split (string, splitLength) { // eslint-disable-line camelcase
    //  discuss at: https://locutus.io/php/str_split/
    // original by: Martijn Wieringa
    // improved by: Brett Zamir (https://brett-zamir.me)
    // bugfixed by: Onno Marsman (https://twitter.com/onnomarsman)
    //  revised by: Theriault (https://github.com/Theriault)
    //  revised by: Rafał Kukawski (https://blog.kukawski.pl)
    //    input by: Bjorn Roesbeke (https://www.bjornroesbeke.be/)
    //   example 1: str_split('Hello Friend', 3)
    //   returns 1: ['Hel', 'lo ', 'Fri', 'end']
    if (splitLength === null) {
        splitLength = 1
    }
    if (string === null || splitLength < 1) {
        return false
    }
    string += ''
    const chunks = []
    let pos = 0
    const len = string.length
    while (pos < len) {
        chunks.push(string.slice(pos, pos += splitLength))
    }
    return chunks
}

function privateKeyToPem(privateKeyBase58) {
    let private_key_bin = Base58.decode(privateKeyBase58)
    let private_key_base64 = Buffer.from(private_key_bin).toString('base64');
    let private_key_pem = '-----BEGIN EC PRIVATE KEY-----\n'
        + str_split(private_key_base64, 64)
            .join('\n')
        + '\n-----END EC PRIVATE KEY-----\n'
    let privateKey = PrivateKey.fromPem(private_key_pem)
    return privateKey
}

function generateDeterministicAccount(input, salt) {
    const md5Input = md5(input + salt);
    const hashBytes = crypto.createHash('sha256').update(md5Input).digest();
    const privKeyInt = bigInt.fromArray([...hashBytes], 256);

    const secp256k1N = bigInt("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16);
    let finalPrivKey = privKeyInt.mod(secp256k1N);

    if (finalPrivKey.equals(bigInt.zero)) {
        finalPrivKey = finalPrivKey.add(bigInt.one);
    }

    // Convert to regular string without '0x' prefix
    const privateKeyHex = finalPrivKey.toString(16).padStart(64, '0');

    // Convert hex string to binary string
    const privateKeyBin = Buffer.from(privateKeyHex, 'hex').toString('binary');

    return module.exports.generateAccount(privateKeyBin)
}

function handleWindowClose(walletWindow, reject) {
    const closeTimer = setInterval(() => {
        if (walletWindow.closed) {
            clearInterval(closeTimer);
            reject('The window has been closed!');
        }
    }, 500); // Checks every 500ms
}

function connectWallet(options = {}) {

    const WALLET_URL = options.walletUrl || "https://wallet.phpcoin.net/#/connect";
    const WALLET_ORIGIN = new URL(WALLET_URL).origin;

    function generateNonce() {
        return Math.random().toString(36).slice(2) + Date.now();
    }

    return new Promise((resolve, reject) => {

        const timeoutMs = options.timeout || 60000;
        const width = options.width || 600;
        const height = options.height || 750;
        const nonce = generateNonce();
        const issued_at = Date.now();
        const domain = window.location.origin;

        let walletWindow = window.open(
            WALLET_URL,
            "phpcoin_wallet",
            `width=${width},height=${height}`
        );

        if (!walletWindow) {
            reject("Wallet popup blocked");
            return;
        }

        const timer = setTimeout(() => {
            cleanup();
            reject("Wallet connection timeout");
        }, timeoutMs);

        handleWindowClose(walletWindow, reject);

        function messageHandler(event) {

            if (event.origin !== WALLET_ORIGIN) return;
            if (!event.data) return;

            const { type, payload } = event.data;

            // 1️⃣ Handshake step
            if (type === "PHPCOIN_WALLET_READY") {
                walletWindow.postMessage({
                    type: "PHPCOIN_REQUEST_AUTH",
                    payload: {
                        domain,
                        nonce,
                        issued_at
                    }
                }, WALLET_ORIGIN);
                return;
            }

            // 2️⃣ User rejected
            if (type === "PHPCOIN_AUTH_REJECTED") {
                cleanup();
                reject("User rejected login request");
                return;
            }

            // 3️⃣ Successful auth
            if (type === "PHPCOIN_AUTH_RESPONSE") {

                const { address, message, signature, publicKey } = payload;

                try {
                    const valid = phpcoinCrypto.verify(message, signature, publicKey);

                    if (!valid) {
                        cleanup();
                        reject("Invalid signature");
                        return;
                    }

                    const parsed = JSON.parse(message);

                    if (parsed.domain !== domain || parsed.nonce !== nonce) {
                        cleanup();
                        reject("Invalid login payload");
                        return;
                    }

                    cleanup();

                    resolve({
                        address,
                        publicKey,
                        signature,
                        message
                    });

                } catch (err) {
                    cleanup();
                    reject("Verification error: " + err.message);
                }
            }
        }

        function cleanup() {
            clearTimeout(timer);
            window.removeEventListener("message", messageHandler);
        }

        window.addEventListener("message", messageHandler);

    });
};

function signTransactionWithWallet(options = {}) {

    const WALLET_URL = options.walletUrl || "https://wallet.phpcoin.net/#/connect";
    const WALLET_ORIGIN = new URL(WALLET_URL).origin;
    const transaction = options.transaction;
    const chainId = options.chainId != null ? String(options.chainId) : "00";

    if (!transaction || typeof transaction !== "object") {
        return Promise.reject(new Error("transaction is required"));
    }

    return new Promise((resolve, reject) => {

        const timeoutMs = options.timeout || 60000;
        const width = options.width || 600;
        const height = options.height || 750;
        const issued_at = Date.now();
        const domain = window.location.origin;

        let walletWindow = window.open(
            WALLET_URL,
            "phpcoin_wallet",
            `width=${width},height=${height}`
        );

        if (!walletWindow) {
            reject(new Error("Wallet popup blocked"));
            return;
        }

        const timer = setTimeout(() => {
            cleanup();
            reject(new Error("Wallet connection timeout"));
        }, timeoutMs);

        handleWindowClose(walletWindow, reject);

        function messageHandler(event) {

            if (event.origin !== WALLET_ORIGIN) return;
            if (!event.data) return;

            const { type, payload } = event.data;

            if (type === "PHPCOIN_WALLET_READY") {
                walletWindow.postMessage({
                    type: "PHPCOIN_REQUEST_SIGN_TX",
                    payload: {
                        domain,
                        issued_at,
                        transaction,
                        chainId
                    }
                }, WALLET_ORIGIN);
                return;
            }

            if (type === "PHPCOIN_SIGN_TX_REJECTED") {
                cleanup();
                reject(new Error(payload && payload.reason ? payload.reason : "User rejected signing"));
                return;
            }

            if (type === "PHPCOIN_SIGN_TX_RESPONSE") {
                cleanup();
                const signed = payload && payload.signedTransaction;
                if (!signed) {
                    reject(new Error("Invalid sign response"));
                    return;
                }
                resolve(typeof signed === "string" ? JSON.parse(atob(signed)) : signed);
            }
        }

        function cleanup() {
            clearTimeout(timer);
            window.removeEventListener("message", messageHandler);
        }

        window.addEventListener("message", messageHandler);
    });
}

function walletListen(options = {}) {

    const allowedOrigins = options.allowedOrigins || null;
    const requestHandler = options.onRequest || null;
    const signTxHandler = options.onSignTransaction || null;

    // Notify opener when wallet ready
    window.addEventListener("load", () => {
        if (window.opener) {
            window.opener.postMessage({
                type: "PHPCOIN_WALLET_READY"
            }, "*");
        }
    });

    window.addEventListener("message", async (event) => {

        if (!event.data) return;

        const msgType = event.data.type;

        // Optional origin whitelist
        if (allowedOrigins && !allowedOrigins.includes(event.origin)) {
            return;
        }

        // ----- Sign transaction request -----
        if (msgType === "PHPCOIN_REQUEST_SIGN_TX") {

            const payload = event.data.payload || {};
            const { domain, issued_at, transaction, chainId } = payload;

            if (!transaction || typeof transaction !== "object") return;
            if (domain !== event.origin) return;
            if (Math.abs(Date.now() - issued_at) > 120000) return;

            const request = {
                origin: event.origin,
                domain,
                issued_at,
                transaction,
                chainId: chainId != null ? String(chainId) : "00"
            };

            if (signTxHandler) {
                signTxHandler(request, {
                    approve: (privateKey) => approveSignTx(event, request, privateKey),
                    reject: () => rejectSignTx(event, request.origin)
                });
            }
            return;
        }

        // ----- Auth request -----
        if (msgType !== "PHPCOIN_REQUEST_AUTH") return;

        const { domain, nonce, issued_at } = event.data.payload || {};

        if (!domain || !nonce || !issued_at) return;
        if (domain !== event.origin) return;
        if (Math.abs(Date.now() - issued_at) > 120000) return;

        const request = {
            origin: event.origin,
            domain,
            nonce,
            issued_at
        };

        if (requestHandler) {
            requestHandler(request, {
                approve: (privateKey) => approve(event, request, privateKey),
                reject: () => reject(event)
            });
        }
    });

    function approve(event, request, providedPrivateKey) {

        try {
            if (!providedPrivateKey) throw new Error("No private key provided");
            const privateKey = providedPrivateKey;

            const account = phpcoinCrypto.importPrivateKey(privateKey);

            const message = JSON.stringify({
                domain: request.domain,
                address: account.address,
                nonce: request.nonce,
                issued_at: request.issued_at
            });

            const signature = phpcoinCrypto.sign(message, privateKey);

            event.source.postMessage({
                type: "PHPCOIN_AUTH_RESPONSE",
                payload: {
                    address: account.address,
                    publicKey: account.publicKey,
                    message,
                    signature
                }
            }, request.origin);

        } catch (err) {
            console.error("Wallet approve error:", err);
            throw new Error("Wallet approve error");
        }
    }

    function approveSignTx(event, request, providedPrivateKey) {

        try {
            if (!providedPrivateKey) throw new Error("No private key provided");
            const signed = phpcoinCrypto.signTransaction(
                request.transaction,
                providedPrivateKey,
                request.chainId
            );
            const signedB64 = btoa(JSON.stringify(signed));
            event.source.postMessage({
                type: "PHPCOIN_SIGN_TX_RESPONSE",
                payload: { signedTransaction: signedB64 }
            }, request.origin);
        } catch (err) {
            console.error("Wallet sign tx error:", err);
            event.source.postMessage({
                type: "PHPCOIN_SIGN_TX_REJECTED",
                payload: { reason: err.message || "Sign failed" }
            }, request.origin);
        }
    }

    function reject(event) {
        event.source.postMessage({
            type: "PHPCOIN_AUTH_REJECTED",
            payload: { reason: "User rejected login request" }
        }, event.origin);
    }

    function rejectSignTx(event, origin) {
        event.source.postMessage({
            type: "PHPCOIN_SIGN_TX_REJECTED",
            payload: { reason: "User rejected signing" }
        }, origin);
    }

};

module.exports = {
    generateAccount(string = null) {
        let privateKey
        if(string) {
            privateKey = PrivateKey.fromString(string);
        } else {
            privateKey = new PrivateKey();
        }
        let privateKeyPem = privateKey.toPem()
        let privateKeyB58 = pem2coin(privateKeyPem)
        let publicKey = privateKey.publicKey();
        let publicKeyPem = publicKey.toPem()
        let publicKeyB58 = pem2coin(publicKeyPem)
        let address = getAddress(publicKeyB58)
        return {
            privateKey: privateKeyB58,
            publicKey: publicKeyB58,
            address
        }
    },
    getAddress,
    pem2coin,
    coin2pem,
    sign(data, privateKey) {
        let privateKeyPem = privateKeyToPem(privateKey)
        let signature = Ecdsa.sign(data, privateKeyPem);
        let signature_b64 = signature.toBase64()
        let signature_bin = Buffer.from(signature_b64, 'base64')
        let signature_b58 = Base58.encode(signature_bin)
        return signature_b58
    },
    verify (data, signature, publicKey) {
        let signature_bin = Base58.decode(signature)
        let signature_b64 = Buffer.from(signature_bin).toString('base64')
        let signatureDer = Signature.fromBase64(signature_b64)
        let publicKeyPem = coin2pem(publicKey)
        let publicKeyDer = PublicKey.fromPem(publicKeyPem);
        let res = Ecdsa.verify(data, signatureDer, publicKeyDer)
        return res
    },
    encryptString(str, pass) {
        let passphrase = crypto.createHash('sha256').update(pass).digest().toString('hex').substr(0, 32)
        let iv = crypto.randomBytes(16).toString('hex').substr(0, 16)
        let cipher = crypto.createCipheriv('aes-256-cbc', passphrase, iv)
        let enc = cipher.update(str, 'utf8', 'base64')
        enc += cipher.final('base64')
        let enc2 = iv + enc
        let enc3 = Buffer.from(enc2).toString('base64')
        return enc3
    },
    decryptString(encrypted, pass) {
        let passphrase = crypto.createHash('sha256').update(pass).digest().toString('hex').substr(0, 32)
        let enc2 = Buffer.from(encrypted, 'base64').toString()
        let iv = enc2.substr(0, 16)
        let enc = enc2.substr(16)
        let decipher = crypto.createDecipheriv('aes-256-cbc', passphrase, iv)
        let decrypted = decipher.update(enc, 'base64', 'utf8')
        let str = (decrypted + decipher.final('utf8'))
        return str
    },
    importPrivateKey(privateKey) {
        try {
            let privateKeyPem = privateKeyToPem(privateKey)
            let publicKeyDer = privateKeyPem.publicKey()
            let publicKeyPem = publicKeyDer.toPem()
            let publicKey = pem2coin(publicKeyPem)
            let address = getAddress(publicKey)
            if(!verifyAddress(address)) {
                return false
            }
            return {
                privateKey,publicKey,address
            }
        } catch (e) {
            return false
        }
    },
    getPublicKey(private_key) {
        let privateKeyPem = privateKeyToPem(private_key)
        let publicKeyDer = privateKeyPem.publicKey()
        let publicKeyPem = publicKeyDer.toPem()
        let publicKey = pem2coin(publicKeyPem)
        return publicKey
    },
    privateKeyToPem,
    generateRandomString(length) {
        return crypto.randomBytes(length).toString('hex');
    },
    sha256(input) {
        return crypto.createHash('sha256').update(input).digest('hex');
    },
    verifyAddress,
    generateDeterministicAccount,
    connectWallet,
    signTransactionWithWallet,
    walletListen,
    /**
     * Sign a transaction. Builds the canonical tx_base string and signs with private key.
     * @param {Object} tx - Transaction object { src, dst, val, fee, msg, type, date }
     * @param {string} privateKey - Private key (base58)
     * @param {string} chainId - Chain ID (e.g. "00")
     * @returns {Object} Signed transaction with public_key and signature added (same shape as tx)
     */
    signTransaction(tx, privateKey, chainId) {
        const publicKey = this.getPublicKey(privateKey);
        const tx_base = Number(tx.val || 0).toFixed(8)
            + '-' + Number(tx.fee || 0).toFixed(8)
            + '-' + (tx.dst == null ? '' : tx.dst)
            + '-' + (tx.msg || '')
            + '-' + (tx.type != null ? tx.type : 1)
            + '-' + publicKey
            + '-' + (tx.date || Math.floor(Date.now() / 1000));
        const signature = this.sign(chainId + tx_base, privateKey);
        return Object.assign({}, tx, { public_key: publicKey, signature });
    }
}


