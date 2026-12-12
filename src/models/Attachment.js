import mongoose from 'mongoose';

const HEX_64 = /^[0-9a-f]{64}$/i;

const attachmentSchema = new mongoose.Schema(
  {
    owner: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    clientUploadId: { type: String, trim: true, maxlength: 100 },
    recipient: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
    group: { type: mongoose.Schema.Types.ObjectId, ref: 'Group', index: true },
    filename: { type: String, required: true },
    mimetype: { type: String, required: true },
    size: { type: Number, required: true },
    // Ciphertext blob key (local relative path or Cloudinary public id).
    storagePath: { type: String, required: true },
    storageProvider: {
      type: String,
      enum: ['local', 'cloudinary', 'memory'],
      default: 'cloudinary',
    },
    // DM sealed-box fields (optional for group secretbox attachments)
    nonce: { type: String },
    ephemeralPublicKey: { type: String, match: HEX_64 },
    targetPublicKey: { type: String, match: HEX_64 },
    forSenderStoragePath: { type: String },
    forSenderNonce: { type: String },
    forSenderEphemeralPublicKey: { type: String, match: HEX_64 },
    forSenderTargetPublicKey: { type: String, match: HEX_64 },
    // group = secretbox ciphertext; key is only in sealed message envelopes
    encryption: {
      type: String,
      enum: ['sealed', 'secretbox'],
      default: 'sealed',
    },
    secretboxNonce: { type: String },
  },
  { timestamps: true }
);

attachmentSchema.pre('validate', function ensureShape() {
  if (this.group) {
    this.encryption = 'secretbox';
    this.recipient = undefined;
    return;
  }
  if (!this.recipient) {
    throw new Error('DM attachments require a recipient');
  }
  if (!this.nonce || !this.ephemeralPublicKey || !this.targetPublicKey) {
    throw new Error('DM attachments require sealed-box metadata');
  }
  this.encryption = 'sealed';
});

attachmentSchema.index(
  { owner: 1, clientUploadId: 1 },
  { unique: true, partialFilterExpression: { clientUploadId: { $type: 'string' } } },
);

export default mongoose.model('Attachment', attachmentSchema, 'attachments');
