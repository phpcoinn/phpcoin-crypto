
let phpcoinCrypto = global.phpcoinCrypto

let account = phpcoinCrypto.generateAccount()
console.log(account)

let msg = "some message";
let signature = phpcoinCrypto.sign(msg, account.privateKey)

console.log({signature})
let verified = phpcoinCrypto.verify(msg, signature, account.publicKey)
console.log({verified})

if(!verified) throw new Error( "Signature verification failed")

let string = "SOME STRING"
let pass = "SOME PASS"
console.log({string, pass})
let encrypted = phpcoinCrypto.encryptString(string, pass)
console.log({encrypted})

let decrypted = phpcoinCrypto.decryptString(encrypted, pass)
console.log({decrypted})

if(decrypted !== string) throw new Error("Decryption failed")

let account2 = phpcoinCrypto.importPrivateKey(account.privateKey)
console.log({account2})

if(account.address !== account.address) throw new Error("Importing private key failed")

let publicKey = phpcoinCrypto.getPublicKey(account2.privateKey)
console.log({publicKey})

if(publicKey !== account2.publicKey) throw new Error("Getting public key failed")

let randomString = phpcoinCrypto.generateRandomString(10)
console.log({randomString})

let input = 'some_input'
let hash = phpcoinCrypto.sha256(input)
console.log({hash})

if(hash !== '0dc1e7e935329cc6e86c871f63df89fbbfdf0c3d264030e5da42316dcc332427') {
    throw new Error("Hashing failed")
}

let asymAccount = phpcoinCrypto.generateEncryptionKeyPair()
console.log(asymAccount)

let asymEncrypted = phpcoinCrypto.encryptForPublicKey('asym message', asymAccount.publicKey)
console.log({asymEncrypted})
if (typeof asymEncrypted !== 'string') {
    throw new Error("Asymmetric encryption should return a base64 string")
}

let asymDecrypted = phpcoinCrypto.decryptWithPrivateKey(asymEncrypted, asymAccount.privateKey)
console.log({asymDecrypted})

if(asymDecrypted !== 'asym message') {
    throw new Error("Asymmetric encryption failed")
}

let deterministicAccount = phpcoinCrypto.generateDeterministicAccount('abc', '123')
console.log(deterministicAccount)

if(deterministicAccount.address !== 'PccNcR5ftNNGQr6zcq3Eqhnredn7usdn73') {
    throw new Error("Deterministic account failed")
}





console.info("All tests passed")
