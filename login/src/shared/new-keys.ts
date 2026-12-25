// New key pair of a service that receives sealed secrets. Prints one JSON line: { "private": JWK, "public": JWK }.
// Meant to be split by a script and stored unseen, not to be read on a screen.
import { exportJWK, generateKeyPair } from 'jose';

const { publicKey, privateKey } = await generateKeyPair('ECDH-ES', { crv: 'X25519', extractable: true });
console.log(JSON.stringify({ private: await exportJWK(privateKey), public: await exportJWK(publicKey) }));
