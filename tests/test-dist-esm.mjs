
import phpcoinCrypto from '../dist/phpcoin-crypto.esm.js';

globalThis.phpcoinCrypto = phpcoinCrypto;

if (typeof phpcoinCrypto.generateEncryptionKeyPair !== 'function' ||
    typeof phpcoinCrypto.encryptForPublicKey !== 'function' ||
    typeof phpcoinCrypto.decryptWithPrivateKey !== 'function') {
    throw new Error('Asymmetric crypto exports missing from ESM build');
}

await import('./test.js');
