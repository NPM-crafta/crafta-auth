// src/services/device-auth.service.js
/**
 * DeviceAuthService — OAuth 2.0 Device Authorization Grant (RFC 8628).
 *
 * Backs the `deviceAuth` feature flag. Headless clients (CLIs, TVs, kiosks,
 * embedded devices) that can't run a browser get a short userCode ("ABCD-1234")
 * to type on a normal device; the device itself polls with an opaque
 * deviceCode until the user approves the request, then receives tokens once.
 *
 * Records are persisted via Mongoose so the flow survives restarts; the store
 * is deliberately a tiny, RFC-shaped layer:
 *   - deviceCode: opaque, high-entropy, kept secret (select: false)
 *   - userCode:   short, human-friendly, unique, shown to the user
 *   - states: pending → approved → verified (tokens issued, single-use)
 *   - slow_down:  RFC 8628 §3.5 — back-off signal when polling too fast
 */
const crypto = require('crypto');
const DeviceAuth = require('../models/device-auth');
const ApiError = require('../utils/api-error');

// RFC 8628 §3.3 recommends user codes resist typo ambiguity; we use
// unambiguous characters (no I, L, O, 0, 1) in the "XXXX-XXXX" shape.
const USER_CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTVWXYZ23456789';

const DEFAULTS = {
  expiresIn: 10 * 60, // 10 minutes (RFC §3.4 recommended floor)
  interval: 5,        // suggested polling seconds
  slowDownAfter: 3,   // consecutive polls without progress before slow_down
  userCodeLength: 8,  // 4 + dash + 4
  deviceIdMax: 64
};

function randUserCode() {
  let out = '';
  for (let i = 0; i < DEFAULTS.userCodeLength; i++) {
    out += USER_CODE_ALPHABET[crypto.randomInt(USER_CODE_ALPHABET.length)];
  }
  return out.slice(0, 4) + '-' + out.slice(4);
}

class DeviceAuthService {
  constructor(config = {}) {
    const da = config.deviceAuth || {};
    this.config = da;
    this.expiresIn = da.expiresIn || DEFAULTS.expiresIn;
    this.interval = da.interval || DEFAULTS.interval;
    this.slowDownAfter = da.slowDownAfter ?? DEFAULTS.slowDownAfter;
    this.baseUrl = config.baseUrl || 'http://localhost';
    this._lastPoll = new Map(); // deviceCode -> { count, t }
  }

  originHost() {
    try { return new URL(this.baseUrl).hostname; }
    catch (_e) { return 'localhost'; }
  }

  /**
   * RFC 8628 §3.1 — device_authorization response.
   * Caller should surface verification_uri (with user_code) to the human
   * and return device_code to the headless device.
   */
  async createGrant({ deviceId = null, scope = null, clientIp = null } = {}) {
    // Keep a bounded number of active grants per client IP to blunt abuse
    const active = await DeviceAuth.countDocuments({
      clientIp: clientIp || undefined,
      approved: false,
      verified: false
    });
    if (clientIp && active >= 20) {
      throw ApiError.tooManyRequests('Too many pending device codes from this address');
    }

    const userCode = randUserCode();
    const deviceCode = crypto.randomBytes(32).toString('base64url');

    await DeviceAuth.create({
      userCode,
      deviceCode,
      clientIp: clientIp ? String(clientIp).slice(0, 64) : undefined,
      expiresAt: new Date(Date.now() + this.expiresIn * 1000)
    });

    const verifyPath = `${this.baseUrl}/auth/device/verify`;
    return {
      device_code: deviceCode,
      user_code: userCode,
      verification_uri: verifyPath,
      verification_uri_complete: `${verifyPath}?user_code=${userCode}`,
      interval: this.interval,
      expires_in: this.expiresIn
    };
  }

  /**
   * RFC 8628 §3.4 — the user (logged in) approves a user code for a device.
   * @returns the approval record (with the userId that approved it)
   */
  async approve(userCode, user, deviceId = null) {
    if (!userCode || typeof userCode !== 'string') {
      throw ApiError.validation('userCode is required');
    }
    const code = userCode.trim().toUpperCase();
    const rec = await DeviceAuth.findOne({ userCode: code }).select('+deviceCode').exec();
    if (!rec) throw ApiError.notFound('Unknown user code');
    if (rec.verified) throw ApiError.badRequest('Device code already used');
    if (rec.expiresAt && Date.now() > rec.expiresAt) {
      throw ApiError.badRequest('Device code expired');
    }

    rec.userId = user._id;
    rec.approved = true;
    rec.approvedAt = new Date();
    if (deviceId) rec.deviceId = String(deviceId).slice(0, 64);
    await rec.save();

    return {
      userCode: rec.userCode,
      approvedBy: user._id,
      deviceCode: rec.deviceCode // only in-memory hand-off; the device polls
    };
  }

  /**
   * RFC 8628 §3.4/3.5 — device polls with its device_code.
   * @returns one of:
   *   { status: 'pending' | 'slow_down' }  → keep polling
   *   { status: 'authorized', user, record } → ready to mint tokens (once)
   * Throws AUTH_DEVICE errors for expired/invalid codes.
   */
  async poll(deviceCode) {
    if (!deviceCode || typeof deviceCode !== 'string') {
      throw new ApiError('Unknown device code', 'AUTH_DEVICE_NOT_FOUND', 400, { error: 'invalid_grant' });
    }
    const rec = await DeviceAuth.findOne({ deviceCode }).select('+userId +deviceCode').exec();
    if (!rec) {
      throw new ApiError('Unknown device code', 'AUTH_DEVICE_NOT_FOUND', 400, { error: 'invalid_grant' });
    }
    if (rec.verified) {
      throw new ApiError('Device code already used', 'AUTH_DEVICE_USED', 400, { error: 'invalid_grant' });
    }
    if (rec.expiresAt && Date.now() > rec.expiresAt) {
      throw new ApiError('Device code has expired', 'AUTH_DEVICE_EXPIRED', 400, { error: 'expired_token' });
    }

    if (rec.approved && rec.userId) {
      // Reset the poll tracker for this code
      this._lastPoll.delete(rec.deviceCode);
      return { status: 'authorized', user: rec.userId, record: rec };
    }

    // Not yet approved — implement RFC 8628 slow_down backoff signalling
    const key = rec.deviceCode;
    const now = Date.now();
    const state = this._lastPoll.get(key) || { count: 0, t: now };
    if (now - state.t > 30000) { state.count = 0; state.t = now; } // decay window
    state.count += 1;
    state.t = now;
    this._lastPoll.set(key, state);

    if (state.count > this.slowDownAfter) {
      return { status: 'slow_down', interval: this.interval * 2 };
    }
    return { status: 'pending', interval: this.interval };
  }

  /**
   * Mark a grant verified (tokens were issued) so it can't be replayed.
   */
  async markVerified(deviceCode) {
    await DeviceAuth.updateOne(
      { deviceCode: String(deviceCode), verified: false },
      { $set: { verified: true, verifiedAt: new Date() } }
    );
  }

  /**
   * Atomically claim an approved, unverified grant so concurrent pollers cannot
   * both mint tokens for the same device_code.
   */
  async claimApproved(deviceCode) {
    return DeviceAuth.findOneAndUpdate(
      { deviceCode: String(deviceCode), approved: true, verified: false },
      { $set: { verified: true, verifiedAt: new Date() } },
      { new: true }
    ).select('+userId +deviceCode').exec();
  }

  /**
   * Convenience for the approval endpoint UI: show pending grants for a
   * device/user pair (e.g. "device 'my-laptop' is waiting for approval").
   */
  async pendingForUser(userId) {
    const docs = await DeviceAuth.find({
      userId,
      approved: false,
      verified: false,
      expiresAt: { $gt: new Date() }
    }).exec();
    return docs.map((d) => ({
      userCode: d.userCode,
      deviceId: d.deviceId || null,
      createdAt: d.createdAt
    }));
  }

  /** Prune expired records (call from a cron or on demand). */
  async pruneExpired() {
    const res = await DeviceAuth.deleteMany({
      $or: [
        { expiresAt: { $lte: new Date() } },
        { verified: true }
      ]
    });
    return res.deletedCount;
  }
}

module.exports = DeviceAuthService;
