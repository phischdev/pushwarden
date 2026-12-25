import { EncryptJWT, importJWK, jwtDecrypt, type JWK } from 'jose';
import type { Secret } from './secret.ts';

// JWE (RFC 7516) with ephemeral X25519 key agreement. Everything between store and recipient, Airlock included,
// sees ciphertext. This hides the content; it does not prove who sealed it: that comes from the bearer tokens on the way.
const ALG = 'ECDH-ES';
const ENC = 'A256GCM';
const ISSUER = 'secret-store';
const TTL_S = 60;

export async function seal(secret: Secret, recipient: string, publicKey: JWK): Promise<string> {
  if ('d' in publicKey) throw new Error('refusing to seal to a private key');
  return new EncryptJWT({ secret })
    .setProtectedHeader({ alg: ALG, enc: ENC })
    .setIssuer(ISSUER)
    .setAudience(recipient)
    .setSubject(secret.entry)
    .setIssuedAt()
    .setExpirationTime(`${TTL_S}s`)
    .encrypt(await importJWK(publicKey, ALG));
}

export async function unseal(sealed: string, recipient: string, entry: string, privateKey: JWK): Promise<Secret> {
  const { payload } = await jwtDecrypt(sealed, await importJWK(privateKey, ALG), {
    issuer: ISSUER,
    audience: recipient,
    subject: entry,
    keyManagementAlgorithms: [ALG],
    contentEncryptionAlgorithms: [ENC],
    requiredClaims: ['exp', 'iat'],
    clockTolerance: 5,
  });
  return payload.secret as Secret;
}

/** Airlock wraps tool output in an "untrusted" envelope, so pick the compact JWE out of the text. */
export const findSealed = (text: string): string | null => /eyJ[\w-]+\.\.[\w-]+\.[\w-]+\.[\w-]+/.exec(text)?.[0] ?? null;
