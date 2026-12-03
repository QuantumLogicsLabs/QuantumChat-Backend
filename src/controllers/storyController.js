import crypto from 'crypto';
import mongoose from 'mongoose';
import path from 'path';
import { deleteStoredObject, getStorage, isSafeImageMime, newObjectName, readStoredObject, safeImageContentType } from '../middleware/upload.js';
import Story, { ALLOWED_STORY_REACTIONS } from '../models/Story.js';
import User from '../models/User.js';
import { sendStoryMentionMessages } from '../services/storyMentionMessages.js';
import { areUsersBlocked } from './userController.js';

const HEX_64 = /^[0-9a-f]{64}$/i;

function mediaTypeFromMime(mimetype = '') {
  if (mimetype.startsWith('image/')) return 'image';
  if (mimetype.startsWith('video/')) return 'video';
  if (mimetype.startsWith('audio/')) return 'audio';
  return null;
}
const MAX_MENTIONS = 10;

function parseMentions(raw) {
  let list = raw;
  if (typeof raw === 'string') {
    if (!raw.trim()) return [];
    try {
      list = JSON.parse(raw);
    } catch {
      return null;
    }
  }
  if (list == null) return [];
  if (!Array.isArray(list)) return null;
  if (list.length > MAX_MENTIONS) return null;

  const seen = new Set();
  const out = [];
  for (const item of list) {
    if (!item || !mongoose.isValidObjectId(item.user)) return null;
    const visibility = item.visibility === 'hidden' ? 'hidden' : 'public';
    const userId = String(item.user);
    if (seen.has(userId)) continue; // dedupe, keep first occurrence
    seen.add(userId);
    out.push({ user: userId, visibility });
  }
  return out;
}

async function assertMentionsAllowed(authorId, mentions) {
  if (!mentions.length) return null;
  const selfId = String(authorId);
  if (mentions.some((m) => m.user === selfId)) {
    return 'You cannot mention yourself';
  }
  const ids = mentions.map((m) => m.user);
  const users = await User.find({ _id: { $in: ids } }).select('_id blockedUsers');
  if (users.length !== ids.length) {
    return 'One or more mentioned users do not exist';
  }
  for (const u of users) {
    if (await areUsersBlocked(authorId, u._id)) {
      return 'You cannot mention a blocked user';
    }
  }
  return null;
}

/**
 * The ONLY code path allowed to turn story.mentions into anything a client
 * sees. viewerId === null means "no specific viewer" — used for the
 * io.emit broadcast, which reaches every connected socket with no way to
 * target just the owner, so it must always resolve to public-only,
 * regardless of who the story belongs to.
 */
function visibleMentions(story, viewerId) {
  const mentions = Array.isArray(story.mentions) ? story.mentions : [];
  if (!mentions.length) return [];
  const ownerId = String(story.user?._id || story.user);
  const isOwner = viewerId != null && String(viewerId) === ownerId;
  return mentions
    .filter((m) => isOwner || m.visibility === 'public')
    .map((m) => ({
      user: {
        id: m.user?._id || m.user,
        username: m.user?.username || 'User',
        hasAvatar: Boolean(m.user?.avatarPath),
      },
      visibility: m.visibility,
    }));
}

function parseSealedFlag(value) {
  if (value === true || value === 1) return true;
  const s = String(value || '').toLowerCase();
  return s === 'true' || s === '1' || s === 'yes';
}

// Dedicated secret preferred; falls back to JWT secret so this works out of the box.
// Set STORY_VIEW_HASH_SECRET in production for a value independent of your auth secret.
const STORY_VIEW_HASH_SECRET =
  process.env.STORY_VIEW_HASH_SECRET || process.env.JWT_SECRET || 'quantumchat-story-view-fallback';

function hashAnonymousViewer(storyId, viewerId) {
  return crypto
    .createHmac('sha256', STORY_VIEW_HASH_SECRET)
    .update(`${storyId}:${viewerId}`)
    .digest('hex');
}

/** True if this viewer has already viewed this story (named or anonymous). */
function hasViewerViewed(story, viewerId) {
  const vId = String(viewerId);
  if ((story.views || []).some((v) => String(v.user?._id || v.user) === vId)) {
    return true;
  }
  const hash = hashAnonymousViewer(story._id, viewerId);
  return (story.anonymousViewerHashes || []).includes(hash);
}

/** True if this viewer has already fully consumed a viewOnce story (named or anonymous). */
function hasViewerConsumed(story, viewerId) {
  const namedConsumed = (story.views || []).some(
    (v) => String(v.user?._id || v.user) === String(viewerId) && v.consumed
  );
  if (namedConsumed) return true;
  const hash = hashAnonymousViewer(story._id, viewerId);
  return (story.anonymousViewerHashes || []).includes(hash);
}

function parseCaptionMode(raw) {
  return String(raw || 'fixed').toLowerCase() === 'free' ? 'free' : 'fixed';
}

function parseCaptionStyle(raw) {
  let obj = raw;
  if (typeof raw === 'string') {
    try { obj = JSON.parse(raw); } catch { return null; }
  }
  if (!obj || typeof obj !== 'object') return null;
  const clamp = (n, min, max, fallback) => {
    const v = Number(n);
    return Number.isFinite(v) ? Math.min(Math.max(v, min), max) : fallback;
  };
  return {
    x: clamp(obj.x, 0, 100, 50),
    y: clamp(obj.y, 0, 100, 85),
    fontSize: clamp(obj.fontSize, 12, 48, 22),
    color: typeof obj.color === 'string' ? obj.color.slice(0, 20) : '#ffffff',
    background: typeof obj.background === 'string' ? obj.background.slice(0, 30) : 'rgba(0,0,0,0.35)',
    align: ['left', 'center', 'right'].includes(obj.align) ? obj.align : 'center',
  };
}

function parseStoryStatus(raw) {
  const s = String(raw || 'published').toLowerCase();
  if (s === 'draft' || s === 'scheduled' || s === 'published') return s;
  return null;
}

function clampTtlMs(raw) {
  let ttlMs = Number(raw || 0);
  const fallback = Story?.ttlMs || 24 * 60 * 60 * 1000;
  const min = Story?.minTtlMs || 15 * 60 * 1000;
  const max = Story?.maxTtlMs || 7 * 24 * 60 * 60 * 1000;
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) ttlMs = fallback;
  return Math.min(Math.max(ttlMs, min), max);
}

function parsePublishAt(raw) {
  if (raw == null || raw === '') return null;
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return null;
  return d;
}

function storyOwnerPayload(story, userDoc) {
  return {
    ...story.toPublicJSON(),
    mentions: visibleMentions(story, story.user?._id || story.user),
    viewed: true,
    user: {
      id: userDoc?._id || story.user,
      username: userDoc?.username || 'User',
      hasAvatar: Boolean(userDoc?.avatarPath),
    },
  };
}

function assertLiveOrOwner(story, viewerId) {
  const status = story.status || 'published';
  const ownerId = String(story.user?._id || story.user);
  if (status === 'published') return true;
  return ownerId === String(viewerId);
}

const PER_STATUS_AUDIENCE_MODES = ['friends', 'friends_except', 'selected'];

function parseAudienceInput(rawMode, rawUsers) {
  if (rawMode == null || rawMode === '') return null;
  const mode = String(rawMode).trim();
  if (!PER_STATUS_AUDIENCE_MODES.includes(mode)) {
    return { error: 'Invalid audience mode' };
  }
  let list = rawUsers;
  if (typeof rawUsers === 'string') {
    const trimmed = rawUsers.trim();
    if (!trimmed) {
      list = [];
    } else if (trimmed.startsWith('[')) {
      try {
        list = JSON.parse(trimmed);
      } catch {
        return { error: 'Invalid audience users payload' };
      }
    } else {
      list = trimmed.split(',').map((s) => s.trim()).filter(Boolean);
    }
  }
  if (list == null) list = [];
  if (!Array.isArray(list)) return { error: 'Invalid audience users payload' };

  const seen = new Set();
  const users = [];
  for (const item of list) {
    const id = String(item?._id || item?.id || item || '').trim();
    if (!id) continue;
    if (!mongoose.isValidObjectId(id)) return { error: 'Invalid user id in audience' };
    if (seen.has(id)) continue;
    seen.add(id);
    users.push(id);
  }
  return { mode, users };
}

function resolveStoryAudiencePolicy(owner, story) {
  if (story?.audience?.mode) {
    return {
      mode: story.audience.mode,
      users: (story.audience.users || []).map((id) => String(id?._id || id)),
      isPerStatus: true,
    };
  }
  const legacyMode = owner?.privacy?.story || 'everyone';
  const users =
    legacyMode === 'selected'
      ? (owner?.privacy?.storyViewers || []).map((id) => String(id?._id || id))
      : legacyMode === 'friends_except'
        ? (owner?.privacy?.storyExcludedViewers || []).map((id) => String(id?._id || id))
        : [];
  return { mode: legacyMode, users, isPerStatus: false };
}

export async function emitStoryNew(io, story, ownerDoc = null) {
  if (!io || !story) return;
  const id = String(story._id);
  const ownerId = String(story.user?._id || story.user);
  const owner =
    ownerDoc && Array.isArray(ownerDoc.friends)
      ? ownerDoc
      : await User.findById(ownerId).select('friends blockedUsers privacy');
  if (!owner) return;

  const { mode, users } = resolveStoryAudiencePolicy(owner, story);
  if (mode === 'everyone') {
    io.emit('story:new', { id });
    return;
  }

  io.to(ownerId).emit('story:new', { id });
  if (mode === 'nobody') return;

  const friendIds = (owner.friends || []).map((fid) => String(fid?._id || fid));
  const blockedSet = new Set((owner.blockedUsers || []).map((bid) => String(bid?._id || bid)));
  const audienceSet = new Set(users);

  let allowed = friendIds.filter((fid) => fid !== ownerId && !blockedSet.has(fid));
  if (mode === 'friends_except') {
    allowed = allowed.filter((fid) => !audienceSet.has(fid));
  } else if (mode === 'selected') {
    allowed = allowed.filter((fid) => audienceSet.has(fid));
  }

  if (story.sealed && Array.isArray(story.envelopes)) {
    const envSet = new Set(story.envelopes.map((e) => String(e.user?._id || e.user)));
    allowed = allowed.filter((fid) => envSet.has(fid));
  }

  if (!allowed.length) return;
  const nonBlocking = await User.find({
    _id: { $in: allowed },
    blockedUsers: { $ne: owner._id },
  }).select('_id');

  for (const recipient of nonBlocking) {
    io.to(String(recipient._id)).emit('story:new', { id });
  }
}

async function viewerCanAccessStory(story, viewerId) {
  const ownerId = String(story.user?._id || story.user);
  if (ownerId === String(viewerId)) return true;

  const populatedOwner =
    story.user && typeof story.user === 'object' && story.user.privacy
      ? story.user
      : null;
  const owner = populatedOwner || await User.findById(ownerId).select('friends privacy');
  if (!owner) return false;

  const { mode, users } = resolveStoryAudiencePolicy(owner, story);
  const friends = (owner.friends || []).map((id) => String(id?._id || id));
  const userSet = new Set(users);
  const isFriend = friends.includes(String(viewerId));

  if (mode === 'nobody') return false;
  if (mode === 'friends' && !isFriend) return false;
  if (mode === 'friends_except' && (!isFriend || userSet.has(String(viewerId)))) return false;
  if (mode === 'selected' && (!isFriend || !userSet.has(String(viewerId)))) return false;

  return true;
}

async function recordStoryView(req, story) {
  const ownerId = String(story.user?._id || story.user);
  const viewerId = String(req.user._id);
  const wantsAnonymous = Boolean(req.user.privacy?.viewStoriesAnonymously);
  let wasNewView = false;

  if (wantsAnonymous) {
    const hash = hashAnonymousViewer(story._id, req.user._id);
    const result = await Story.updateOne(
      { _id: story._id, anonymousViewerHashes: { $ne: hash } },
      { $push: { anonymousViewerHashes: hash }, $inc: { anonymousViewCount: 1 } },
    );
    wasNewView = result.modifiedCount === 1;
  } else {
    const result = await Story.updateOne(
      { _id: story._id, 'views.user': { $ne: req.user._id } },
      {
        $push: {
          views: {
            user: req.user._id,
            viewedAt: new Date(),
            consumed: Boolean(story.viewOnce),
          },
        },
      },
    );
    wasNewView = result.modifiedCount === 1;
  }

  if (wasNewView) {
    const io = req.app.get('io');
    if (io) {
      const [updated, owner] = await Promise.all([
        Story.findById(story._id).select('views anonymousViewCount'),
        User.findById(ownerId).select('privacy.viewStoriesAnonymously'),
      ]);
      const totalViewerCount =
        (updated?.views?.length || 0) + (updated?.anonymousViewCount || 0);
      const ownerHidesViewers = Boolean(owner?.privacy?.viewStoriesAnonymously);

      if (wantsAnonymous || ownerHidesViewers) {
        io.to(ownerId).emit('story:viewed', {
          storyId: String(story._id),
          anonymous: true,
          viewedAt: new Date().toISOString(),
          viewerCount: totalViewerCount,
        });
      } else {
        io.to(ownerId).emit('story:viewed', {
          storyId: String(story._id),
          viewer: {
            id: viewerId,
            username: req.user.username,
            hasAvatar: Boolean(req.user.avatarPath),
          },
          viewedAt: new Date().toISOString(),
          viewerCount: totalViewerCount,
        });
      }
    }
  }

  return wasNewView;
}

function parseEnvelopes(raw) {
  let list = raw;
  if (typeof raw === 'string') {
    try {
      list = JSON.parse(raw);
    } catch {
      return null;
    }
  }
  if (!Array.isArray(list) || !list.length) return null;
  const out = [];
  for (const item of list) {
    if (
      !item ||
      !mongoose.isValidObjectId(item.user) ||
      typeof item.ciphertext !== 'string' ||
      typeof item.nonce !== 'string' ||
      !HEX_64.test(item.ephemeralPublicKey || '') ||
      !HEX_64.test(item.targetPublicKey || '')
    ) {
      return null;
    }
    out.push({
      user: item.user,
      ciphertext: item.ciphertext,
      nonce: item.nonce,
      ephemeralPublicKey: String(item.ephemeralPublicKey).toLowerCase(),
      targetPublicKey: String(item.targetPublicKey).toLowerCase(),
    });
  }
  return out;
}

export async function listStoryAudienceKeys(req, res) {
  try {
    const rawLimit = Number.parseInt(req.query.limit, 10);
    const limit = Math.min(Math.max(rawLimit || 100, 1), 100);
    const cursor = req.query.cursor ? req.query.cursor : null;
    if (cursor && !mongoose.isValidObjectId(cursor)) {
      return res.status(400).json({ success: false, error: 'Invalid audience cursor' });
    }

    const owner = req.user;
    const perStatusAudience = parseAudienceInput(req.query.audienceMode, req.query.audienceUsers);
    if (perStatusAudience?.error) {
      return res.status(400).json({ success: false, error: perStatusAudience.error });
    }
    const privacy = perStatusAudience ? perStatusAudience.mode : (owner.privacy?.story || 'everyone');
    const blockedIds = (owner.blockedUsers || []).map((id) => String(id));
    const friendIds = (owner.friends || []).map((id) => String(id));
    const selectedIds = perStatusAudience
      ? perStatusAudience.users
      : (owner.privacy?.storyViewers || []).map((id) => String(id));
    const excludedIds = perStatusAudience
      ? perStatusAudience.users
      : (owner.privacy?.storyExcludedViewers || []).map((id) => String(id));
    const allowedIds =
      privacy === 'nobody'
        ? []
        : privacy === 'friends'
          ? friendIds
          : privacy === 'friends_except'
            ? friendIds.filter((id) => !excludedIds.includes(id))
            : privacy === 'selected'
              ? friendIds.filter((id) => selectedIds.includes(id))
              : null;

    const filter = {
      _id: { $ne: owner._id, ...(cursor ? { $gt: cursor } : {}) },
      blockedUsers: { $ne: owner._id },
    };
    if (blockedIds.length) filter._id.$nin = [owner._id, ...blockedIds];
    if (allowedIds) filter._id.$in = allowedIds;

    const recipients = await User.find(filter)
      .sort({ _id: 1 })
      .limit(limit + 1)
      .select('_id username publicKeys');
    const hasMore = recipients.length > limit;
    const page = hasMore ? recipients.slice(0, limit) : recipients;

    res.json({
      success: true,
      data: page.map((recipient) => ({
        id: String(recipient._id),
        username: recipient.username,
        publicKeys: (recipient.publicKeys || []).map((key) => String(key).toLowerCase()),
      })),
      meta: {
        hasMore,
        nextCursor: page.length ? String(page[page.length - 1]._id) : null,
      },
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

export async function createStory(req, res) {
  try {
    const rawClientStoryId = req.body.clientStoryId;
    const clientStoryId =
      typeof rawClientStoryId === 'string' && /^[a-zA-Z0-9_-]{8,100}$/.test(rawClientStoryId.trim())
        ? rawClientStoryId.trim()
        : null;
    if (rawClientStoryId != null && !clientStoryId) {
      return res.status(400).json({ success: false, error: 'Invalid client story id' });
    }
    if (clientStoryId) {
      const existing = await Story.findOne({ user: req.user._id, clientStoryId }).populate('user', 'username avatarPath');
      if (existing) return res.status(200).json({ success: true, data: existing.toPublicJSON() });
    }
    if (!req.file?.buffer) {
      return res.status(400).json({ success: false, error: 'Media file is required' });
    }

    const mentions = parseMentions(req.body.mentions);
    if (mentions === null) {
      return res.status(400).json({ success: false, error: 'Invalid mentions payload' });
    }
    const mentionError = await assertMentionsAllowed(req.user._id, mentions);
    if (mentionError) {
      return res.status(400).json({ success: false, error: mentionError });
    }

    const sealed = parseSealedFlag(req.body.sealed);
    if (!sealed) {
      return res.status(400).json({
        success: false,
        error: 'Stories must be encrypted before upload',
      });
    }
    const declaredMime = typeof req.body.mimetype === 'string' ? req.body.mimetype.trim() : '';
    const mimetype = sealed && declaredMime ? declaredMime : req.file.mimetype;
    const mediaType =
      mediaTypeFromMime(mimetype) ||
      (['image', 'video', 'audio', 'text'].includes(String(req.body.mediaType || ''))
        ? String(req.body.mediaType)
        : null);

    if (!mediaType) {
      return res.status(400).json({ success: false, error: 'Unsupported media type' });
    }

    let durationMs = Number(req.body.durationMs || 0);
    if (!Number.isFinite(durationMs) || durationMs < 0) durationMs = 0;
    if ((mediaType === 'video' || mediaType === 'audio') && durationMs > Story.maxDurationMs) {
      return res.status(400).json({
        success: false,
        error: `Stories must be ${Story.maxDurationMs / 1000} seconds or shorter`,
      });
    }
    if (mediaType === 'image') durationMs = 0;

    let ttlMs = clampTtlMs(req.body.ttlMs);

    const status = parseStoryStatus(req.body.status);
    if (!status) {
      return res.status(400).json({ success: false, error: 'Invalid status (draft, scheduled, or published)' });
    }

    let publishAt = null;
    if (status === 'scheduled') {
      publishAt = parsePublishAt(req.body.publishAt);
      if (!publishAt || publishAt.getTime() <= Date.now() + 30_000) {
        return res.status(400).json({
          success: false,
          error: 'Scheduled stories need a publishAt at least 30 seconds in the future',
        });
      }
    }

    const caption =
      sealed
        ? ''
        : typeof req.body.caption === 'string'
          ? req.body.caption.trim().slice(0, 200)
          : '';

    const captionMode = sealed ? 'fixed' : parseCaptionMode(req.body.captionMode);
    const captionStyle =
      !sealed && captionMode === 'free' ? parseCaptionStyle(req.body.captionStyle) || undefined : undefined;

    const allowReplies = parseSealedFlag(
      req.body.allowReplies === undefined ? true : req.body.allowReplies
    );
    const viewOnce = parseSealedFlag(req.body.viewOnce);
    const parsedAudience = parseAudienceInput(req.body.audienceMode, req.body.audienceUsers);
    if (parsedAudience?.error) {
      return res.status(400).json({ success: false, error: parsedAudience.error });
    }
    let envelopes;
    let contentIv;
    if (sealed) {
      envelopes = parseEnvelopes(req.body.envelopes);
      if (!envelopes) {
        return res.status(400).json({
          success: false,
          error: 'Sealed stories require per-viewer X5 envelopes',
        });
      }
      const selfIncluded = envelopes.some((e) => String(e.user) === String(req.user._id));
      if (!selfIncluded) {
        return res.status(400).json({
          success: false,
          error: 'Sealed stories must include an envelope for the author',
        });
      }

      const storyPrivacy = parsedAudience ? parsedAudience.mode : (req.user.privacy?.story || 'everyone');
      if (storyPrivacy !== 'everyone') {
        const authorId = String(req.user._id);
        const friendSet = new Set((req.user.friends || []).map((id) => String(id)));
        const selectedSet = new Set(
          parsedAudience
            ? parsedAudience.users
            : (req.user.privacy?.storyViewers || []).map((id) => String(id))
        );
        const excludedSet = new Set(
          parsedAudience
            ? parsedAudience.users
            : (req.user.privacy?.storyExcludedViewers || []).map((id) => String(id))
        );
        const disallowed = envelopes.find((e) => {
          const viewerId = String(e.user);
          if (viewerId === authorId) return false;
          if (storyPrivacy === 'nobody') return true;
          if (storyPrivacy === 'friends') return !friendSet.has(viewerId);
          if (storyPrivacy === 'friends_except') {
            return !friendSet.has(viewerId) || excludedSet.has(viewerId);
          }
          if (storyPrivacy === 'selected') {
            return !friendSet.has(viewerId) || !selectedSet.has(viewerId);
          }
          return false;
        });
        if (disallowed) {
          return res.status(400).json({
            success: false,
            error: 'Story envelopes include a viewer outside your story privacy audience',
          });
        }
      }
      contentIv = typeof req.body.contentIv === 'string' ? req.body.contentIv.slice(0, 128) : '';
      if (!contentIv) {
        return res.status(400).json({ success: false, error: 'contentIv is required for sealed stories' });
      }
    }

    const ext = path.extname(req.file.originalname || '').toLowerCase();
    // Sealed ciphertext must not keep image/video extensions — Cloudinary can
    // mis-route raw blobs that look like media by name. Use .enc (same as
    // chat attachments). Do NOT use .bin — Cloudinary rejects that extension.
    const safeExt = '.enc';
    const objectName = newObjectName('stories', safeExt);
    const stored = await getStorage().put(
      req.file.buffer,
      objectName,
      'application/octet-stream',
      String(req.user._id)
    );

    const now = Date.now();
    let expiresAt;
    if (status === 'draft') {
      expiresAt = new Date(now + Story.draftRetentionMs);
    } else if (status === 'scheduled') {
      expiresAt = new Date(publishAt.getTime() + ttlMs);
    } else {
      expiresAt = new Date(now + ttlMs);
    }

    const story = await Story.create({
      user: req.user._id,
      clientStoryId: clientStoryId || undefined,
      mediaType,
      filename: req.file.originalname || objectName,
      mimetype: mimetype || req.file.mimetype,
      size: req.file.size,
      storagePath: stored.key,
      storageProvider: stored.provider,
      mentions: mentions.length ? mentions : undefined,
      durationMs,
      caption,
      captionMode,
      captionStyle,
      ttlMs,
      status,
      publishAt: status === 'scheduled' ? publishAt : null,
      expiresAt,
      sealed,
      allowReplies,
      viewOnce,
      audience: parsedAudience ? { mode: parsedAudience.mode, users: parsedAudience.users } : undefined,
      contentIv,
      envelopes,
    });

    if (parsedAudience) {
      await User.updateOne(
        { _id: req.user._id },
        { $set: { lastStoryAudience: { mode: parsedAudience.mode, users: parsedAudience.users } } }
      );
    }

    if (story.mentions?.length) {
      await story.populate('mentions.user', 'username avatarPath');
    }
    const payload = storyOwnerPayload(story, req.user);

    if (status === 'published') {
      const io = req.app.get('io');
      await emitStoryNew(io, story, req.user);
      await sendStoryMentionMessages(io, story);
    }

    res.status(201).json({ success: true, data: payload });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

export async function listStories(req, res) {
  try {
    const now = new Date();
    const blocked = new Set((req.user.blockedUsers || []).map(String));
    const stories = await Story.find({
      status: { $nin: ['draft', 'scheduled'] },
      expiresAt: { $gt: now },
    })
      .sort({ createdAt: -1 })
      .populate('user', 'username avatarPath friends privacy')
      .populate('mentions.user', 'username avatarPath');

    const viewerId = String(req.user._id);
    const ownerIds = [
      ...new Set(
        stories
          .map((s) => String(s.user?._id || s.user || ''))
          .filter((id) => id && !blocked.has(id) && id !== viewerId),
      ),
    ];
    // One query for "who blocked me" instead of N areUsersBlocked round-trips.
    const reverseBlocked = new Set();
    if (ownerIds.length) {
      const blockers = await User.find({
        _id: { $in: ownerIds },
        blockedUsers: req.user._id,
      }).select('_id');
      for (const u of blockers) reverseBlocked.add(String(u._id));
    }

    const filtered = [];
    for (const story of stories) {
      const ownerId = String(story.user?._id || story.user);
      if (blocked.has(ownerId)) continue;
      if (reverseBlocked.has(ownerId)) continue;
      if (!(await viewerCanAccessStory(story, viewerId))) continue;
      if (
        story.sealed &&
        !(story.envelopes || []).some((envelope) => String(envelope.user) === viewerId)
      ) continue;
      if (story.viewOnce && ownerId !== viewerId && hasViewerConsumed(story, viewerId)) continue;
      filtered.push({
        ...(() => {
          const pub = story.toPublicJSON();
          if (pub.sealed && Array.isArray(pub.envelopes)) {
            pub.envelopes = pub.envelopes.filter((e) => String(e.user) === viewerId);
          }
          return pub;
        })(),
        mentions: visibleMentions(story, viewerId),
        viewed: ownerId === viewerId ? true : hasViewerViewed(story, viewerId),
        myReaction:
          ownerId === viewerId
            ? null
            : (story.reactions || []).find((r) => String(r.user?._id || r.user) === viewerId)?.emoji || null,
        user: {
          id: ownerId,
          username: story.user?.username || 'User',
          hasAvatar: Boolean(story.user?.avatarPath),
        },
      });
    }

    res.json({ success: true, data: filtered });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

/** Owner-only drafts + scheduled stories. */
export async function listMyDrafts(req, res) {
  try {
    const now = new Date();
    const stories = await Story.find({
      user: req.user._id,
      status: { $in: ['draft', 'scheduled'] },
      expiresAt: { $gt: now },
    }).sort({ updatedAt: -1 });

    res.json({
      success: true,
      data: stories.map((s) => storyOwnerPayload(s, req.user)),
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}
export async function getStoryById(req, res) {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({ success: false, error: 'Invalid story id' });
    }
    const story = await Story.findById(id)
      .populate('user', 'username avatarPath friends privacy')
      .populate('mentions.user', 'username avatarPath');
    const ownerId = story ? String(story.user?._id || story.user) : null;
    const viewerId = String(req.user._id);
    const viewerIsOwner = Boolean(story) && ownerId === viewerId;
    if (!story || (story.expiresAt <= new Date() && !viewerIsOwner)) {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }
    if (!assertLiveOrOwner(story, viewerId)) {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }
    if ((story.status || 'published') === 'published' && !(await viewerCanAccessStory(story, viewerId))) {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }
    if (await areUsersBlocked(req.user._id, ownerId)) {
      return res.status(403).json({ success: false, error: 'Not allowed' });
    }
    if (story.viewOnce && ownerId !== viewerId && hasViewerConsumed(story, viewerId)) {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }
    if ((story.status || 'published') === 'published' && story.sealed) {
      const envelopes = story.envelopes || [];
      const allowed = envelopes.some((e) => String(e.user) === viewerId);
      if (!allowed) {
        return res.status(404).json({ success: false, error: 'Story not found or expired' });
      }
    }
    const pub = story.toPublicJSON();
    if (pub.sealed && Array.isArray(pub.envelopes) && ownerId !== viewerId) {
      pub.envelopes = pub.envelopes.filter((e) => String(e.user) === viewerId);
    }
    res.json({
      success: true,
      data: {
        ...pub,
        mentions: visibleMentions(story, viewerId),
        viewed: ownerId === viewerId ? true : hasViewerViewed(story, viewerId),
        myReaction:
          ownerId === viewerId
            ? null
            : (story.reactions || []).find((r) => String(r.user?._id || r.user) === viewerId)?.emoji || null,
        user: {
          id: ownerId,
          username: story.user?.username || 'User',
          hasAvatar: Boolean(story.user?.avatarPath),
        },
      },
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}
/** Owner-only: published stories whose expiresAt has passed but the row/blob is still here. */
export async function listMyArchive(req, res) {
  try {
    const now = new Date();
    const stories = await Story.find({
      user: req.user._id,
      status: 'published',
      expiresAt: { $lte: now },
    }).sort({ expiresAt: -1 });

    res.json({
      success: true,
      data: stories.map((s) => storyOwnerPayload(s, req.user)),
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

/** Re-publish an expired story: bumps expiresAt forward from now, moves it back into Active. */
export async function reshareStory(req, res) {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({ success: false, error: 'Invalid story id' });
    }
    const story = await Story.findById(id);
    if (!story) return res.status(404).json({ success: false, error: 'Story not found' });
    if (String(story.user) !== String(req.user._id)) {
      return res.status(403).json({ success: false, error: 'Not authorized' });
    }
    if ((story.status || 'published') !== 'published') {
      return res.status(400).json({ success: false, error: 'Only published stories can be reshared' });
    }
    if (story.expiresAt > new Date()) {
      return res.status(400).json({ success: false, error: 'Story is still active' });
    }

    if (req.body?.ttlMs !== undefined) {
      story.ttlMs = clampTtlMs(req.body.ttlMs);
    }
    story.expiresAt = new Date(Date.now() + (story.ttlMs || Story.ttlMs || 24 * 60 * 60 * 1000));
    await story.save();

    const payload = storyOwnerPayload(story, req.user);
    const io = req.app.get('io');
    if (io) io.emit('story:new', { id: String(story._id) });

    res.json({ success: true, data: payload });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

export async function getStoryMedia(req, res) {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({ success: false, error: 'Invalid story id' });
    }
    const story = await Story.findById(id);
   const viewerIsOwner = story && String(story.user) === String(req.user._id);
   if (!story || (story.expiresAt <= new Date() && !viewerIsOwner)) {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }
    const viewerId = String(req.user._id);
    if (!assertLiveOrOwner(story, viewerId)) {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }
    if (await areUsersBlocked(req.user._id, story.user)) {
      return res.status(403).json({ success: false, error: 'Not allowed' });
    }
    if (!(await viewerCanAccessStory(story, viewerId))) {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }

    if (story.viewOnce && !viewerIsOwner && hasViewerConsumed(story, viewerId)) {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }

    if (story.sealed) {
      const envelopes = story.envelopes || [];
      const allowed = envelopes.some((e) => String(e.user) === viewerId);
      if (!allowed) {
        return res.status(403).json({
          success: false,
          error: 'Not in sealed story audience',
          sealed: true,
        });
      }
    }

    const bytes = await readStoredObject(story.storagePath, story.storageProvider);
    if (story.viewOnce && !viewerIsOwner) {
      const recorded = await recordStoryView(req, story);
      if (!recorded) {
        return res.status(404).json({ success: false, error: 'Story not found or expired' });
      }
    }
    if (story.sealed) {
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Content-Disposition', 'attachment');
      res.setHeader('X-QuantumChat-Sealed', '1');
    } else if (isSafeImageMime(story.mimetype)) {
      res.setHeader('Content-Type', safeImageContentType(story.mimetype));
      res.setHeader('Content-Disposition', 'inline');
    } else if (
      String(story.mimetype || '').startsWith('video/') ||
      String(story.mimetype || '').startsWith('audio/')
    ) {
      res.setHeader('Content-Type', story.mimetype);
      res.setHeader('Content-Disposition', 'inline');
    } else {
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Content-Disposition', 'attachment');
    }
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'private, max-age=300');
    res.send(bytes);
  } catch (err) {
    if (!res.headersSent) {
      const missing = err?.code === 'ENOENT' || /not found|missing/i.test(String(err?.message || ''));
      console.error('[stories/media]', {
        storyId: req.params?.id,
        code: err?.code,
        status: err?.status,
        message: err?.message,
      });
      res.status(missing ? 404 : 502).json({
        success: false,
        error: missing ? 'Media missing' : 'Failed to load story media',
      });
    }
  }
}
/** Records that the current user viewed a story. Called once per open. */
export async function markStoryViewed(req, res) {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({ success: false, error: 'Invalid story id' });
    }
    const story = await Story.findById(id);
    if (!story || story.expiresAt <= new Date() || (story.status || 'published') !== 'published') {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }
    const ownerId = String(story.user);
    const viewerId = String(req.user._id);

    if (viewerId === ownerId) {
      return res.json({ success: true, data: { recorded: false } });
    }
    if (await areUsersBlocked(req.user._id, ownerId)) {
      return res.status(403).json({ success: false, error: 'Not allowed' });
    }
    if (!(await viewerCanAccessStory(story, viewerId))) {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }
    if (
      story.sealed &&
      !(story.envelopes || []).some((envelope) => String(envelope.user) === viewerId)
    ) {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }

    // Server decides anonymity from the account setting, never a client flag.
    const wasNewView = await recordStoryView(req, story);

    res.json({ success: true, data: { recorded: wasNewView } });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

/** Records or replaces the current user's reaction on a story. */
export async function reactToStory(req, res) {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({ success: false, error: 'Invalid story id' });
    }
    const emoji = typeof req.body?.emoji === 'string' ? req.body.emoji.trim() : '';
    if (!ALLOWED_STORY_REACTIONS.includes(emoji)) {
      return res.status(400).json({ success: false, error: 'Invalid reaction emoji' });
    }

    const story = await Story.findById(id);
    if (!story || story.expiresAt <= new Date() || (story.status || 'published') !== 'published') {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }

    const ownerId = String(story.user);
    const viewerId = String(req.user._id);

    if (viewerId === ownerId) {
      return res.status(403).json({ success: false, error: 'Cannot react to your own status' });
    }
    if (await areUsersBlocked(req.user._id, ownerId)) {
      return res.status(403).json({ success: false, error: 'Not allowed' });
    }
    if (!(await viewerCanAccessStory(story, viewerId))) {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }
    if (
      story.sealed &&
      !(story.envelopes || []).some((envelope) => String(envelope.user) === viewerId)
    ) {
      return res.status(404).json({ success: false, error: 'Story not found or expired' });
    }

    const reactedAt = new Date();
    await Story.updateOne(
      { _id: story._id },
      { $pull: { reactions: { user: req.user._id } } }
    );
    await Story.updateOne(
      { _id: story._id },
      { $push: { reactions: { user: req.user._id, emoji, reactedAt } } }
    );

    const io = req.app.get('io');
    if (io) {
      io.to(ownerId).emit('story:reacted', {
        storyId: String(story._id),
        viewerId,
        emoji,
        reactedAt: reactedAt.toISOString(),
      });
    }

    res.json({ success: true, data: { emoji, reactedAt } });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

/** Returns the viewer list for a story. Owner-only. */

export async function getStoryViewers(req, res) {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({ success: false, error: 'Invalid story id' });
    }
    const story = await Story.findById(id).populate('views.user', 'username avatarPath');
    if (!story) {
      return res.status(404).json({ success: false, error: 'Story not found' });
    }
    if (String(story.user) !== String(req.user._id)) {
      return res.status(403).json({ success: false, error: 'Not authorized' });
    }

    const anonymousViewCount = story.anonymousViewCount || 0;
    const totalViewerCount = (story.views || []).length + anonymousViewCount;

    // Reciprocity rule: an account that views others' stories anonymously forfeits
    // the ability to see who viewed its own stories. Count only, identities withheld.
    if (req.user.privacy?.viewStoriesAnonymously) {
      return res.json({
        success: true,
        data: {
          viewerCount: totalViewerCount,
          viewers: [],
          anonymousViewCount,
          viewersHidden: true,
          viewersHiddenReason:
            'Turn off "View stories anonymously" in Settings to see who viewed your stories',
        },
      });
    }

    const reactionMap = new Map();
    for (const r of story.reactions || []) {
      if (r?.user && r?.emoji) {
        reactionMap.set(String(r.user?._id || r.user), r.emoji);
      }
    }

    const viewers = (story.views || [])
      .slice()
      .sort((a, b) => new Date(b.viewedAt) - new Date(a.viewedAt))
      .map((v) => {
        const vid = String(v.user?._id || v.user);
        return {
          id: vid,
          username: v.user?.username || 'User',
          hasAvatar: Boolean(v.user?.avatarPath),
          viewedAt: v.viewedAt,
          reaction: reactionMap.get(vid) || null,
        };
      });

    res.json({
      success: true,
      data: {
        viewerCount: totalViewerCount,
        viewers,
        anonymousViewCount,
        viewersHidden: false,
      },
    });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}
/** Update draft/scheduled settings (ttl, schedule, allowReplies, caption). */
export async function updateStory(req, res) {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({ success: false, error: 'Invalid story id' });
    }
    const story = await Story.findById(id);
    if (!story) return res.status(404).json({ success: false, error: 'Story not found' });
    if (String(story.user) !== String(req.user._id)) {
      return res.status(403).json({ success: false, error: 'Not authorized' });
    }
    if (!['draft', 'scheduled'].includes(story.status || '')) {
      return res.status(400).json({ success: false, error: 'Only drafts or scheduled stories can be edited' });
    }

    if (req.body?.ttlMs !== undefined) {
      story.ttlMs = clampTtlMs(req.body.ttlMs);
    }
    if (req.body?.allowReplies !== undefined) {
      story.allowReplies = parseSealedFlag(req.body.allowReplies);
    }
    if (!story.sealed && typeof req.body?.caption === 'string') {
      story.caption = req.body.caption.trim().slice(0, 200);
    }
    if (!story.sealed && typeof req.body?.captionMode === 'string') {
      story.captionMode = parseCaptionMode(req.body.captionMode);
    }
    if (!story.sealed && story.captionMode === 'free' && req.body?.captionStyle !== undefined) {
      const style = parseCaptionStyle(req.body.captionStyle);
      if (style) story.captionStyle = style;
    }

    const nextStatus = req.body?.status !== undefined ? parseStoryStatus(req.body.status) : story.status;
    if (!nextStatus || nextStatus === 'published') {
      // Publishing goes through publishStory
      if (req.body?.status === 'published') {
        return res.status(400).json({
          success: false,
          error: 'Use POST /stories/:id/publish to publish',
        });
      }
      if (!nextStatus) {
        return res.status(400).json({ success: false, error: 'Invalid status' });
      }
    }

    if (nextStatus === 'draft') {
      story.status = 'draft';
      story.publishAt = null;
      story.expiresAt = new Date(Date.now() + Story.draftRetentionMs);
    } else if (nextStatus === 'scheduled') {
      const publishAt =
        req.body?.publishAt !== undefined ? parsePublishAt(req.body.publishAt) : story.publishAt;
      if (!publishAt || publishAt.getTime() <= Date.now() + 30_000) {
        return res.status(400).json({
          success: false,
          error: 'Scheduled stories need a publishAt at least 30 seconds in the future',
        });
      }
      story.status = 'scheduled';
      story.publishAt = publishAt;
      story.expiresAt = new Date(publishAt.getTime() + (story.ttlMs || Story.ttlMs));
    }

    await story.save();
    res.json({ success: true, data: storyOwnerPayload(story, req.user) });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

/** Publish a draft or scheduled story immediately. */
export async function publishStory(req, res) {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({ success: false, error: 'Invalid story id' });
    }
    const story = await Story.findById(id);
    if (!story) return res.status(404).json({ success: false, error: 'Story not found' });
    if (String(story.user) !== String(req.user._id)) {
      return res.status(403).json({ success: false, error: 'Not authorized' });
    }
    if (!['draft', 'scheduled'].includes(story.status || '')) {
      return res.status(400).json({ success: false, error: 'Story is already published' });
    }

    if (req.body?.ttlMs !== undefined) {
      story.ttlMs = clampTtlMs(req.body.ttlMs);
    }
    if (req.body?.allowReplies !== undefined) {
      story.allowReplies = parseSealedFlag(req.body.allowReplies);
    }

    const now = Date.now();
    const ttl = story.ttlMs || Story.ttlMs || 24 * 60 * 60 * 1000;
    story.status = 'published';
    story.publishAt = new Date(now);
    story.expiresAt = new Date(now + ttl);
    await story.save();

    if (story.mentions?.length) {
      await story.populate('mentions.user', 'username avatarPath');
    }
    const payload = storyOwnerPayload(story, req.user);
    const io = req.app.get('io');
    if (io) io.emit('story:new', { id: String(story._id) });
    await sendStoryMentionMessages(io, story);

    res.json({ success: true, data: payload });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}

export async function deleteStory(req, res) {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({ success: false, error: 'Invalid story id' });
    }
    const story = await Story.findById(id);
    if (!story) return res.status(404).json({ success: false, error: 'Story not found' });
    if (story.user.toString() !== req.user._id.toString()) {
      return res.status(403).json({ success: false, error: 'Not authorized' });
    }
    try {
      if (story.storagePath) await deleteStoredObject(story.storagePath, story.storageProvider);
    } catch {
      // ignore
    }
    const wasPublished = (story.status || 'published') === 'published';
    await Story.deleteOne({ _id: story._id });
    const io = req.app.get('io');
    if (io && wasPublished) io.emit('story:deleted', { id });
    res.json({ success: true, data: { id } });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
}
