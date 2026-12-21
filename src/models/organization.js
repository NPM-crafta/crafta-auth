// src/models/organization.js
const mongoose = require('mongoose');

/**
 * Organization — multi-tenant orgs & teams (NEW in v2.8.0).
 *
 * A user (the owner) creates an organization; members and invites are kept
 * inline as sub-document arrays so that membership checks are a single
 * O(1) document load. The owner is always a member with role `owner` and
 * is additionally denormalized on `ownerId` for fast ownership queries.
 *
 * Invite tokens are opaque random hex strings that are returned once to
 * the inviter (who assembles the email/link) — mirrors the "raw key shown
 * once" pattern of the API-key feature.
 */

const memberSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  role: { type: String, enum: ['owner', 'admin', 'member'], default: 'member' },
  // Extra fine-grained permissions unioned onto the role's base set
  permissions: { type: [String], default: [] },
  joinedAt: { type: Date, default: Date.now }
}, { _id: false });

const inviteSchema = new mongoose.Schema({
  email: { type: String, required: true, lowercase: true, trim: true },
  role: { type: String, enum: ['admin', 'member'], default: 'member' }, // owner is reserved
  token: { type: String, required: true },
  invitedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  expiresAt: { type: Date },
  status: { type: String, enum: ['pending', 'accepted', 'revoked'], default: 'pending' },
  createdAt: { type: Date, default: Date.now }
}, { _id: false });

const organizationSchema = new mongoose.Schema({
  name: { type: String, required: true, trim: true },
  slug: { type: String, required: true, unique: true, lowercase: true },
  ownerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  members: { type: [memberSchema], default: [] },
  invites: { type: [inviteSchema], default: [] }
}, { timestamps: true });

// Fast "which orgs does this user belong to?" lookup
organizationSchema.index({ 'members.userId': 1 });
organizationSchema.index({ ownerId: 1 });

module.exports = mongoose.model('Organization', organizationSchema);
