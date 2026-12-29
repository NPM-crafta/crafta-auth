// src/services/passkey.service.js
/**
 * PasskeyService — passwordless login via WebAuthn (FIDO2).
 *
 * Backs the `passkeys` feature flag. Credentials are stored per-user on the
 * User model (`passkeys` array). Uses Node's built-in WebCrypto so there are
 * no new runtime dependencies; the only parsing we do ourselves is a small,
 * correct CBOR reader for the attestation object and the COSE key.
 *
 * Standard WebAuthn flow exposed:
 *   beginRegistration()     -> PublicKeyCredentialCreationOptions (challenge stored on user)
 *   completeRegistration()  -> verify attestation, store the credential
 *   beginAuthentication()   -> PublicKeyCredentialRequestOptions (challenge stored on user)
 *   completeAuthentication()-> verify the signature, return the user
 *   removePasskey()         -> drop a credential by id
 */
const { webcrypto } = require('crypto');

const subtle = webcrypto.subtle;
const { createHash } = require('crypto');

const b64u = {
  enc(buf) {
    return Buffer.from(buf).toString('base64url');
  },
  dec(str) {
    return new Uint8Array(Buffer.from(String(str), 'base64url'));
  }
};

function sha256Sync(buf) {
  return createHash('sha256').update(buf).digest();
}

async function sha256(buf) {
  return subtle.digest('SHA-256', Buffer.from(buf));
}

/** Convert a user id to the byte sequence WebAuthn expects as a userHandle. */
function userHandleBytes(userId) {
  return new Uint8Array(Buffer.from(String(userId)));
}

/* --------------------------------------------------------------------
   Minimal CBOR decoder. Supports the types present in WebAuthn
   attestation objects: unsigned/negative ints, byte strings, text
   strings, arrays, maps, and simple values (true/false/null/floating).
   Integer keys are first-class, which is required for COSE key maps.
--------------------------------------------------------------------- */
function cborReadLength(buf, pos, len) {
  if (len < 24) return { value: len, pos };
  if (len === 24) return { value: buf[pos], pos: pos + 1 };
  if (len === 25) return { value: buf.readUInt16BE(pos), pos: pos + 2 };
  if (len === 26) return { value: buf.readUInt32BE(pos), pos: pos + 4 };
  if (len === 27) return { value: Number(buf.readBigUInt64BE(pos)), pos: pos + 8 };
  throw new Error('Invalid CBOR length');
}

function cborDecode(buf, pos) {
  const head = buf[pos++];
  const major = head >> 5;
  let len = head & 0x1f;

  switch (major) {
    case 0: {
      const { value, pos: next } = cborReadLength(buf, pos, len);
      return [value, next];
    }
    case 1: {
      const { value, pos: next } = cborReadLength(buf, pos, len);
      return [-1 - value, next];
    }
    case 2: {
      const { value: dataLen, pos: start } = cborReadLength(buf, pos, len);
      return [buf.slice(start, start + dataLen), start + dataLen];
    }
    case 3: {
      const { value: dataLen, pos: start } = cborReadLength(buf, pos, len);
      return [buf.toString('utf8', start, start + dataLen), start + dataLen];
    }
    case 4: {
      const { value: count, pos: next } = cborReadLength(buf, pos, len);
      const arr = [];
      let p = next;
      for (let i = 0; i < count; i++) {
        const [v, p2] = cborDecode(buf, p);
        arr.push(v);
        p = p2;
      }
      return [arr, p];
    }
    case 5: {
      const { value: count, pos: next } = cborReadLength(buf, pos, len);
      const obj = {};
      let p = next;
      for (let i = 0; i < count; i++) {
        const [k, p1] = cborDecode(buf, p);
        const [v, p2] = cborDecode(buf, p1);
        obj[k] = v;
        p = p2;
      }
      return [obj, p];
    }
    case 6: {
      // tag: skip the tag value, then decode the tagged item
      const { pos: afterTag } = cborReadLength(buf, pos, len);
      return cborDecode(buf, afterTag);
    }
    case 7: {
      const value = len === 20 ? false : len === 21 ? true : len === 22 ? null : len;
      return [value, pos];
    }
    default:
      return [null, pos];
  }
}

/**
 * Convert a COSE key (from authData attested data) to a flat, JSON-safe shape
 * suitable for storage in Mongo (Mixed). Byte-string components become
 * base64url strings.
 */
function normalizeCoseKey(cose) {
  const kty = cose[1]; // 2 = EC2, 3 = RSA
  if (kty === 2) {
    // COSE EC2 (RFC 8152): -1 = crv, -2 = x, -3 = y
    return { kty, crv: cose[-1] || 1, x: b64u.enc(cose[-2]), y: b64u.enc(cose[-3]) };
  }
  return { kty, n: b64u.enc(cose[-1]), e: b64u.enc(cose[-2]) };
}

/** Import a stored (normalized) COSE key as a WebCrypto verify key. */
async function importCoseKey(cose) {
  const jwk = { kty: cose.kty === 3 ? 'RSA' : 'EC' };

  if (cose.kty === 2) {
    // crv 1 = P-256
    jwk.crv = 'P-256';
    jwk.x = cose.x;
    jwk.y = cose.y;
    const key = await subtle.importKey(
      'jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']
    );
    return { key, hash: 'SHA-256', algo: { name: 'ECDSA', hash: 'SHA-256' } };
  }

  jwk.n = cose.n;
  jwk.e = cose.e;
  const key = await subtle.importKey(
    'jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']
  );
  return { key, hash: 'SHA-256', algo: { name: 'RSASSA-PKCS1-v1_5' } };
}

/**
 * Parse an authData byte string (from a registration). Returns the fields we
 * need: rpIdHash, flags, signCounter, credentialId, and the COSE key.
 *
 * Layout: rpIdHash(32) | flags(1) | signCounter(4)
 *         [ if AT flag: aaguid(16) | credIdLen(2) | credId | COSE key ]
 */
function parseAuthData(authData) {
  const rpIdHash = authData.slice(0, 32);
  const flags = authData[32];
  const signCounter = authData.readUInt32BE(33);

  const parsed = { rpIdHash, flags, signCounter };
  const hasAttestation = (flags & 0x40) !== 0; // AT

  if (hasAttestation) {
    let offset = 37; // skip rpIdHash+flags+signCounter
    offset += 16;   // skip aaguid
    const credIdLen = authData.readUInt16BE(offset);
    offset += 2;
    const credentialId = authData.slice(offset, offset + credIdLen);
    offset += credIdLen;
    const [cose] = cborDecode(authData, offset);
    parsed.credentialId = credentialId;
    parsed.cose = cose;
  }

  return parsed;
}

class PasskeyService {
  constructor(config = {}) {
    this.config = config;
    const pk = config.passkeys || {};
    this.baseUrl = config.baseUrl || 'http://localhost';
    this.rpName = pk.relyingPartyName || this.originHost() || 'Crafta';
    this.rpId = pk.relyingPartyId || this.originHost();
    this.ttlMs = pk.ttlMs || 10 * 60 * 1000;
    this.requireUserVerification = pk.requireUserVerification !== false;
  }

  originHost() {
    try { return new URL(this.baseUrl).hostname; }
    catch (_e) { return 'localhost'; }
  }

  _newChallenge() {
    return b64u.enc(webcrypto.getRandomValues(new Uint8Array(32)));
  }

  /* --------------------------- REGISTRATION ------------------------- */

  async beginRegistration(user, displayName) {
    const challenge = this._newChallenge();
    user.passkeyNonce = challenge;
    user.passkeyNonceExpires = new Date(Date.now() + this.ttlMs);
    await user.save();

    const options = {
      challenge,
      rp: { id: this.rpId, name: this.rpName },
      user: {
        id: b64u.enc(userHandleBytes(user._id)),
        name: displayName || user.email,
        displayName: displayName || user.email
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },    // ES256
        { type: 'public-key', alg: -257 }   // RS256
      ],
      timeout: 60000,
      attestation: 'none',
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: this.requireUserVerification ? 'required' : 'preferred'
      }
    };

    return { options, challenge };
  }

  async completeRegistration(user, response, displayName) {
    const ApiError = require('../utils/api-error');
    if (!user.passkeyNonce) {
      throw ApiError.badRequest('No pending passkey registration challenge');
    }
    if (user.passkeyNonceExpires && Date.now() > user.passkeyNonceExpires) {
      user.passkeyNonce = null;
      throw ApiError.badRequest('Passkey challenge expired');
    }

    if (!response || typeof response !== 'object' || !response.clientDataJSON || !response.attestationObject) {
      throw ApiError.badRequest('Malformed passkey registration response');
    }

    const { clientDataJSON, attestationObject } = response;
    let clientDataBytes;
    let clientData;
    try {
      clientDataBytes = b64u.dec(clientDataJSON);
      clientData = JSON.parse(Buffer.from(clientDataBytes).toString('utf8'));
    } catch (_err) {
      throw ApiError.badRequest('Malformed clientDataJSON');
    }

    // 1. origin + type must match
    const expectedOrigin = new URL(this.baseUrl).origin;
    if (clientData.origin !== expectedOrigin || clientData.type !== 'webauthn.create') {
      throw ApiError.badRequest('Invalid WebAuthn origin or type');
    }

    // 2. challenge must match the stored nonce
    if (clientData.challenge !== user.passkeyNonce) {
      throw ApiError.badRequest('Challenge mismatch');
    }

    // 3. parse attestation object
    let authData;
    try {
      const attObjBytes = Buffer.from(b64u.dec(attestationObject));
      const [attObj] = cborDecode(attObjBytes, 0);
      authData = parseAuthData(Buffer.from(attObj[1])); // key 1 = authData
    } catch (_err) {
      throw ApiError.badRequest('Malformed attestation data');
    }

    if (!authData.cose || !authData.credentialId) {
      throw ApiError.badRequest('Malformed attestation data');
    }

    // 4. rpIdHash must equal SHA-256(rpId)
    const expectedRpHash = sha256Sync(Buffer.from(this.rpId));
    if (!Buffer.from(authData.rpIdHash).equals(expectedRpHash)) {
      throw ApiError.badRequest('rpId hash mismatch');
    }

    // 5. user-verification flag (if required)
    if (this.requireUserVerification && (authData.flags & 0x04) === 0) {
      throw ApiError.badRequest('User verification required for this passkey');
    }

    // 6. store credential (id is base64url of the credentialId bytes), unique per user
    const credIdStr = b64u.enc(authData.credentialId);
    user.passkeys = user.passkeys || [];
    if (user.passkeys.some((c) => c.id === credIdStr)) {
      throw ApiError.conflict('Passkey already registered');
    }

    user.passkeys.push({
      id: credIdStr,
      name: displayName || 'Passkey',
      cose: normalizeCoseKey(authData.cose),
      signCount: authData.signCounter || 0,
      createdAt: new Date()
    });

    user.passkeyNonce = null;
    user.passkeyNonceExpires = null;
    await user.save();

    return user.passkeys[user.passkeys.length - 1];
  }

  /* ------------------------- AUTHENTICATION ------------------------ */

  async beginAuthentication(user) {
    const challenge = this._newChallenge();
    user.passkeyNonce = challenge;
    user.passkeyNonceExpires = new Date(Date.now() + this.ttlMs);
    await user.save();

    const options = {
      challenge,
      rpId: this.rpId,
      timeout: 60000,
      userVerification: this.requireUserVerification ? 'required' : 'preferred',
      allowCredentials: (user.passkeys || []).map((p) => ({
        type: 'public-key',
        id: p.id  // already base64url string
      }))
    };

    return { options, challenge };
  }

  async completeAuthentication(user, response) {
    const ApiError = require('../utils/api-error');
    if (!user.passkeyNonce) {
      throw ApiError.badRequest('No pending passkey authentication challenge');
    }
    if (user.passkeyNonceExpires && Date.now() > user.passkeyNonceExpires) {
      user.passkeyNonce = null;
      throw ApiError.badRequest('Passkey challenge expired');
    }

    if (!response || typeof response !== 'object' || !response.clientDataJSON || !response.authenticatorData || !response.signature || !response.credentialID) {
      throw ApiError.badRequest('Malformed passkey authentication response');
    }

    const { clientDataJSON, authenticatorData, signature, credentialID } = response;
    let clientDataBytes;
    let clientData;
    try {
      clientDataBytes = b64u.dec(clientDataJSON);
      clientData = JSON.parse(Buffer.from(clientDataBytes).toString('utf8'));
    } catch (_err) {
      throw ApiError.badRequest('Malformed clientDataJSON');
    }

    // 1. origin + type must match
    const expectedOrigin = new URL(this.baseUrl).origin;
    if (clientData.origin !== expectedOrigin || clientData.type !== 'webauthn.get') {
      throw ApiError.badRequest('Invalid WebAuthn origin or type');
    }

    // 2. challenge must match the stored nonce
    if (clientData.challenge !== user.passkeyNonce) {
      throw ApiError.badRequest('Challenge mismatch');
    }

    const authDataBytes = Buffer.from(b64u.dec(authenticatorData));
    const credBytes = b64u.dec(credentialID);

    // 3. locate the credential
    const cred = (user.passkeys || []).find((p) => b64u.enc(credBytes) === p.id);
    if (!cred) {
      throw ApiError.badRequest('Unknown passkey credential');
    }

    // 4. rpIdHash check on the authenticator data
    const authData = parseAuthData(authDataBytes);
    const expectedRpHash = sha256Sync(Buffer.from(this.rpId));
    if (!Buffer.from(authData.rpIdHash).equals(expectedRpHash)) {
      throw ApiError.badRequest('rpId hash mismatch');
    }

    // 5. user-verification flag (if required)
    if (this.requireUserVerification && (authData.flags & 0x04) === 0) {
      throw ApiError.badRequest('User verification required for this passkey');
    }

    // 6. verify signature: message = authData || SHA-256(clientDataJSON)
    const clientDataHash = await sha256(clientDataBytes);
    const message = Buffer.concat([authDataBytes, Buffer.from(clientDataHash)]);

    const { key, algo } = await importCoseKey(cred.cose);
    const sig = b64u.dec(signature);

    const ok = await subtle.verify(algo, key, sig, message);
    if (!ok) {
      throw ApiError.badRequest('Passkey signature verification failed');
    }

    // 7. bump sign counter, clear nonce
    cred.signCount = authData.signCounter || (cred.signCount || 0) + 1;
    user.passkeyNonce = null;
    user.passkeyNonceExpires = null;
    await user.save();

    return user;
  }

  /** Remove a specific passkey credential. */
  async removePasskey(user, credentialId) {
    user.passkeys = (user.passkeys || []).filter((p) => p.id !== credentialId);
    await user.save();
    return user.passkeys;
  }
}

module.exports = PasskeyService;
