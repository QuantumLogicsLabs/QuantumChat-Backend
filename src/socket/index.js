import jwt from 'jsonwebtoken';
import CallSignal from '../models/CallSignal.js';
import DeviceSession from '../models/DeviceSession.js';
import Group from '../models/Group.js';
import Message from '../models/Message.js';
import User from '../models/User.js';
import { createNotification } from '../services/notificationService.js';
import { notifyUser } from '../services/pushService.js';
import { canUserInviteToCall, isSealedEnvelope } from '../utils/callEnvelope.js';
import { canRelayLiveSignal } from '../utils/liveAccess.js';
import { canViewerSeeUserOnline } from '../utils/presencePrivacy.js';
const onlineUsers = new Map(); // userId -> Set(socketId)
const chatCanvasSessions = new Map();
const CANVAS_SESSION_IDLE_MS = 5 * 60_000;
const CANVAS_MAX_STROKES = 250;
const CANVAS_MAX_POINTS = 30_000;
const CANVAS_MAX_POINTS_PER_STROKE = 1_600;
const CANVAS_MAX_POINTS_PER_BATCH = 64;

function validCanvasId(value) {
  return typeof value === 'string' && /^[\da-f]{24}$/i.test(value);
}

function canMessageBetween(sender, recipient) {
  const recipientFriends = recipient.friends || [];
  if (sender.moderation?.status === 'restricted' && !recipientFriends.some((id) => String(id) === String(sender._id))) {
    return false;
  }
  const policy = recipient.privacy?.whoCanMessage || 'everyone';
  if (policy === 'everyone') return true;
  if (recipientFriends.some((id) => String(id) === String(sender._id))) return true;
  if (policy !== 'friendsOfFriends') return false;
  const senderFriends = new Set((sender.friends || []).map(String));
  return recipientFriends.some((id) => senderFriends.has(String(id)));
}

async function authorizeChatCanvas(userId, conversationType, conversationId) {
  if (!validCanvasId(conversationId) || !['dm', 'group'].includes(conversationType)) return null;
  if (conversationType === 'group') {
    const group = await Group.findById(conversationId).select('members');
    if (!group?.isMember(userId)) return null;
    const groupId = String(group._id);
    return {
      key: `group:${groupId}`,
      room: `draw-together:group:${groupId}`,
      conversationType,
      conversationId: groupId,
      memberIds: group.members.map(String),
    };
  }

  const peerId = String(conversationId);
  const users = await User.find({ _id: { $in: [userId, peerId] } })
    .select('friends blockedUsers privacy moderation')
    .lean();
  const currentUser = users.find((entry) => String(entry._id) === String(userId));
  const peer = users.find((entry) => String(entry._id) === peerId);
  if (!currentUser || !peer) return null;
  if (
    (currentUser.blockedUsers || []).some((id) => String(id) === peerId) ||
    (peer.blockedUsers || []).some((id) => String(id) === String(userId))
  ) {
    return null;
  }

  const hasConversationHistory =
    peerId === String(userId) ||
    (await Message.exists({
      group: { $exists: false },
      $or: [
        { from: userId, to: peerId },
        { from: peerId, to: userId },
      ],
    }));
  if (
    !hasConversationHistory &&
    (!canMessageBetween(currentUser, peer) || !canMessageBetween(peer, currentUser))
  ) {
    return null;
  }
  const pair = [String(userId), peerId].sort().join(':');
  return {
    key: `dm:${pair}`,
    room: `draw-together:dm:${pair}`,
    conversationType,
    conversationId: peerId,
    memberIds: [String(userId), peerId],
  };
}

function emitCanvasActivity(io, session, update, memberIds = session.memberIds) {
  for (const recipientId of memberIds || []) {
    const conversationId =
      session.conversationType === 'group'
        ? session.conversationId
        : session.memberIds.find((id) => id !== String(recipientId)) || String(recipientId);
    io.to(String(recipientId)).emit('canvas:chat:activity', {
      conversationType: session.conversationType,
      conversationId,
      ...update,
    });
  }
}

function emitCanvasActivityState(io, session, memberIds = session.memberIds) {
  const participants = canvasParticipants(session);
  emitCanvasActivity(
    io,
    session,
    {
      kind: 'state',
      active: participants.length > 0,
      participants,
      ...(participants.length ? { strokes: session.strokes } : {}),
    },
    memberIds
  );
}

function canvasParticipants(session) {
  const participants = new Map();
  for (const [socketId, userId] of session.participants) {
    const participant = participants.get(userId) || { id: userId, name: session.names.get(userId) || 'Participant', isDrawing: false };
    participant.isDrawing ||= [...session.active.values()].some((stroke) => stroke.userId === userId && stroke.socketId === socketId);
    participants.set(userId, participant);
  }
  return [...participants.values()];
}

function emitCanvasParticipants(io, session) {
  const participants = canvasParticipants(session);
  io.to(session.room).emit('canvas:chat:participants', participants);
  emitCanvasActivity(io, session, {
    kind: 'participants',
    active: participants.length > 0,
    participants,
  });
}

function pruneInactiveCanvasSessions() {
  const now = Date.now();
  for (const [sessionKey, session] of chatCanvasSessions) {
    if (!session.participants.size && now - session.lastActive > CANVAS_SESSION_IDLE_MS) {
      chatCanvasSessions.delete(sessionKey);
    }
  }
}

const canvasSessionCleanup = setInterval(pruneInactiveCanvasSessions, 60_000);
canvasSessionCleanup.unref?.();

function getCanvasSession(access) {
  const now = Date.now();
  pruneInactiveCanvasSessions();
  let session = chatCanvasSessions.get(access.key);
  if (!session) {
    session = {
      key: access.key,
      room: access.room,
      conversationType: access.conversationType,
      conversationId: access.conversationId,
      memberIds: access.memberIds,
      strokes: [],
      active: new Map(),
      participants: new Map(),
      names: new Map(),
      undoStack: [],
      redoStack: [],
      sequence: 0,
      pointCount: 0,
      lastActive: now,
    };
    chatCanvasSessions.set(access.key, session);
  }
  session.memberIds = access.memberIds;
  session.lastActive = now;
  return session;
}

function finishCanvasStroke(io, session, strokeId) {
  const active = session.active.get(strokeId);
  if (!active) return null;
  session.active.delete(strokeId);
  if (active.stroke.points.length) {
    active.stroke.complete = true;
    session.undoStack.push(strokeId);
    session.redoStack = [];
  } else {
    session.strokes = session.strokes.filter((stroke) => stroke.id !== strokeId);
  }
  const event = { strokeId, userId: active.userId, operationId: ++session.sequence };
  const data = { ...event, senderSocketId: active.socketId };
  io.to(session.room).emit('canvas:chat:stroke:end', data);
  emitCanvasActivity(io, session, { kind: 'operation', operation: 'stroke:end', data });
  emitCanvasParticipants(io, session);
  return event;
}

function leaveCanvasSession(io, socket) {
  const key = socket.data?.chatCanvasKey;
  if (!key) return;
  const session = chatCanvasSessions.get(key);
  socket.data.chatCanvasKey = null;
  if (!session) return;
  for (const [strokeId, active] of session.active) {
    if (active.socketId === socket.id) finishCanvasStroke(io, session, strokeId);
  }
  session.participants.delete(socket.id);
  const stillConnected = [...session.participants.values()].some((id) => id === socket.userId);
  if (!stillConnected) session.names.delete(socket.userId);
  session.lastActive = Date.now();
  socket.leave(session.room);
  emitCanvasParticipants(io, session);
  if (!session.participants.size) emitCanvasActivityState(io, session);
}

export function revokeGroupCanvasAccess(io, groupId, userIds) {
  if (!io || !validCanvasId(String(groupId))) return;
  const removedIds = new Set((userIds || []).map(String));
  const session = chatCanvasSessions.get(`group:${String(groupId)}`);
  if (!session) return;
  session.memberIds = session.memberIds.filter((memberId) => !removedIds.has(memberId));
  for (const removedId of removedIds) {
    io.to(removedId).emit('canvas:chat:activity', {
      conversationType: 'group',
      conversationId: String(groupId),
      kind: 'state',
      active: false,
      participants: [],
    });
  }
  for (const [socketId, userId] of session.participants) {
    if (!removedIds.has(userId)) continue;
    const socket = io.sockets.sockets.get(socketId);
    if (!socket) continue;
    socket.emit('canvas:chat:revoked', { groupId: String(groupId) });
    leaveCanvasSession(io, socket);
  }
}

export function refreshGroupCanvasMembers(io, groupId, memberIds) {
  if (!io || !validCanvasId(String(groupId))) return;
  const session = chatCanvasSessions.get(`group:${String(groupId)}`);
  if (!session) return;
  session.memberIds = (memberIds || []).map(String);
  if (session.participants.size) emitCanvasActivityState(io, session);
}

function validCanvasPoint(point) {
  return (
    point &&
    Number.isFinite(point.x) &&
    Number.isFinite(point.y) &&
    point.x >= 0 &&
    point.x <= 1 &&
    point.y >= 0 &&
    point.y <= 1
  );
}

function canvasRateAllowed(socket) {
  const now = Date.now();
  const rate = socket.data.canvasRate;
  if (!rate || now - rate.startedAt >= 1000) {
    socket.data.canvasRate = { startedAt: now, count: 1 };
    return true;
  }
  rate.count += 1;
  return rate.count <= 100;
}

function setOnline(userId, socketId) {
  if (!onlineUsers.has(userId)) onlineUsers.set(userId, new Set());
  onlineUsers.get(userId).add(socketId);
}

function setOffline(userId, socketId) {
  const set = onlineUsers.get(userId);
  if (!set) return false;
  set.delete(socketId);
  if (set.size === 0) {
    onlineUsers.delete(userId);
    return true;
  }
  return false;
}

export function isUserOnline(userId) {
  return onlineUsers.has(String(userId));
}

export function getOnlineUserIds() {
  return [...onlineUsers.keys()];
}

export { canViewerSeeUserOnline } from '../utils/presencePrivacy.js';

async function broadcastPresence(io, userId, isOnline, lastLoginAtIso) {
  try {
    const user = await User.findById(userId).select('privacy friends');
    if (!user) return;

    const privacy = user.privacy || {};
    let setting = privacy.onlineStatus;
    if (!setting) {
      setting = privacy.online === 'nobody' ? 'selected' : (privacy.online || 'everyone');
    }

    if (setting === 'nobody') return;
    const friendIds = (user.friends || []).map((f) => String(f._id || f));
    const showLastSeenEveryone = (privacy.lastSeen || 'everyone') === 'everyone';

    if (setting === 'everyone') {
      const globalPayload = {
        userId,
        online: isOnline,
        ...(showLastSeenEveryone && lastLoginAtIso ? { lastLoginAt: lastLoginAtIso } : {}),
      };
      io.emit('presence:update', globalPayload);

      if (lastLoginAtIso && privacy.lastSeen === 'friends') {
        for (const fId of friendIds) {
          io.to(fId).emit('presence:update', { userId, online: isOnline, lastLoginAt: lastLoginAtIso });
        }
      }
      // Always tell the user's own devices their real last-seen, regardless of setting.
      if (lastLoginAtIso && !showLastSeenEveryone) {
        io.to(userId).emit('presence:update', { userId, online: isOnline, lastLoginAt: lastLoginAtIso });
      }
    } else if (setting === 'friends') {
      const targetIds = new Set([userId, ...friendIds]);
      for (const tId of targetIds) {
        const isSelf = tId === userId;
        const isFriend = friendIds.includes(tId);
        const showLastSeen = isSelf || privacy.lastSeen === 'everyone' || (privacy.lastSeen === 'friends' && isFriend);
        io.to(tId).emit('presence:update', {
          userId,
          online: isOnline,
          ...(showLastSeen && lastLoginAtIso ? { lastLoginAt: lastLoginAtIso } : {}),
        });
      }
    } else if (setting === 'selected') {
      const visibleTo = (privacy.onlineStatusVisibleTo || []).map((u) => String(u._id || u));
      const targetIds = new Set([userId, ...visibleTo]);
      for (const tId of targetIds) {
        const isSelf = tId === userId;
        const isFriend = friendIds.includes(tId);
        const showLastSeen = isSelf || privacy.lastSeen === 'everyone' || (privacy.lastSeen === 'friends' && isFriend);
        io.to(tId).emit('presence:update', {
          userId,
          online: isOnline,
          ...(showLastSeen && lastLoginAtIso ? { lastLoginAt: lastLoginAtIso } : {}),
        });
      }
    }
  } catch {
    // ignore
  }
}

export function attachSocket(io) {
  io.use(async (socket, next) => {
    try {
      const token = socket.handshake.auth?.token;
      if (!token) return next(new Error('Missing auth token'));

      const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
      if (payload.purpose === '2fa') return next(new Error('2FA verification required'));
      const user = await User.findById(payload.id);
      if (!user) return next(new Error('User not found'));

      if (payload.sessionId) {
        const session = await DeviceSession.findOne({
          user: user._id,
          sessionId: String(payload.sessionId),
          revokedAt: null,
        });
        if (!session) return next(new Error('Session revoked or invalid'));
        socket.sessionId = session.sessionId;
      }

      socket.userId = user._id.toString();
      socket.typingIndicatorEnabled = user.privacy?.typingIndicator !== false;
      next();
    } catch (err) {
      next(new Error('Invalid or expired token'));
    }
  });

  io.on('connection', (socket) => {
    const userId = socket.userId;
    socket.join(userId);
    setOnline(userId, socket.id);

    (async () => {
      try {
        await User.findByIdAndUpdate(userId, {
          lastLoginAt: new Date(),
          presenceAt: new Date(),
        });
      } catch {
        // ignore
      }
      await broadcastPresence(io, userId, true);

      const ids = getOnlineUserIds();
      if (ids.length) {
        const users = await User.find({ _id: { $in: ids } }).select('privacy friends');
        const visibleIds = users
          .filter((u) => canViewerSeeUserOnline(u, userId))
          .map((u) => String(u._id));
        socket.emit('presence:snapshot', { onlineUserIds: visibleIds });
      } else {
        socket.emit('presence:snapshot', { onlineUserIds: [] });
      }
    })();

    async function sendPresenceSnapshot() {
      const ids = getOnlineUserIds();
      if (!ids.length) {
        socket.emit('presence:snapshot', { onlineUserIds: [] });
        return;
      }
      try {
        const users = await User.find({ _id: { $in: ids } }).select('privacy friends');
        const visibleIds = users
          .filter((u) => canViewerSeeUserOnline(u, userId))
          .map((u) => String(u._id));
        socket.emit('presence:snapshot', { onlineUserIds: visibleIds });
      } catch {
        socket.emit('presence:snapshot', { onlineUserIds: [] });
      }
    }

    socket.on('presence:request', () => {
      sendPresenceSnapshot();
    });

    socket.on('typing:start', ({ to, groupId } = {}) => {
      if (socket.typingIndicatorEnabled === false) return;
      if (groupId) {
        io.to(`group:${String(groupId)}`).emit('typing:start', { from: userId, groupId: String(groupId) });
        return;
      }
      if (!to) return;
      io.to(String(to)).emit('typing:start', { from: userId });
    });

    socket.on('typing:stop', ({ to, groupId } = {}) => {
      if (socket.typingIndicatorEnabled === false) return;
      if (groupId) {
        io.to(`group:${String(groupId)}`).emit('typing:stop', { from: userId, groupId: String(groupId) });
        return;
      }
      if (!to) return;
      io.to(String(to)).emit('typing:stop', { from: userId });
    });

    function currentCanvasSession() {
      const session = chatCanvasSessions.get(socket.data?.chatCanvasKey);
      return session && session.participants.has(socket.id) ? session : null;
    }

    function rejectCanvasEvent(message, acknowledge) {
      socket.emit('canvas:chat:error', { message });
      acknowledge?.({ ok: false, error: message });
    }

    socket.on('canvas:chat:join', (payload = {}, acknowledge) => {
      (async () => {
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
          acknowledge?.({ ok: false, error: 'Invalid drawing conversation.' });
          return;
        }
        const access = await authorizeChatCanvas(userId, payload.conversationType, payload.conversationId);
        if (!access) {
          acknowledge?.({ ok: false, error: 'You are not allowed to use Draw Together in this conversation.' });
          return;
        }
        if (socket.data.chatCanvasKey !== access.key) leaveCanvasSession(io, socket);
        const session = getCanvasSession(access);
        const wasActive = session.participants.size > 0;
        if (!session.participants.has(socket.id)) {
          socket.join(session.room);
          session.participants.set(socket.id, userId);
        }
        const profile = await User.findById(userId).select('username').lean();
        session.names.set(userId, profile?.username || 'Participant');
        session.lastActive = Date.now();
        socket.data.chatCanvasKey = access.key;
        emitCanvasParticipants(io, session);
        if (!wasActive) emitCanvasActivityState(io, session);
        acknowledge?.({
          ok: true,
          strokes: session.strokes,
          undoStack: session.undoStack,
          redoStack: session.redoStack,
          participants: canvasParticipants(session),
        });
      })().catch((error) => {
        console.error('Draw Together join failed:', error.message);
        acknowledge?.({ ok: false, error: 'Could not join this drawing session.' });
      });
    });

    socket.on('canvas:chat:activity:request', (payload = {}, acknowledge) => {
      (async () => {
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
          acknowledge?.({ ok: false, error: 'Invalid drawing conversation.' });
          return;
        }
        const access = await authorizeChatCanvas(userId, payload.conversationType, payload.conversationId);
        if (!access) {
          acknowledge?.({ ok: false, error: 'You are not allowed to view activity in this conversation.' });
          return;
        }
        const session = chatCanvasSessions.get(access.key);
        if (session) session.memberIds = access.memberIds;
        const participants = session ? canvasParticipants(session) : [];
        acknowledge?.({
          ok: true,
          conversationType: access.conversationType,
          conversationId: access.conversationId,
          kind: 'state',
          active: participants.length > 0,
          participants,
          ...(participants.length ? { strokes: session.strokes } : {}),
        });
      })().catch((error) => {
        console.error('Draw Together activity request failed:', error.message);
        acknowledge?.({ ok: false, error: 'Could not load drawing activity.' });
      });
    });

    socket.on('canvas:chat:leave', () => leaveCanvasSession(io, socket));

    socket.on('canvas:chat:stroke:start', (payload = {}, acknowledge) => {
      const session = currentCanvasSession();
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        return rejectCanvasEvent('Invalid drawing stroke.', acknowledge);
      }
      const { strokeId, tool, color, size, point } = payload;
      if (!session) return rejectCanvasEvent('Join the conversation canvas before drawing.', acknowledge);
      if (!canvasRateAllowed(socket)) return rejectCanvasEvent('Drawing too quickly. Please slow down.', acknowledge);
      if (
        typeof strokeId !== 'string' ||
        !/^[\w:-]{8,100}$/.test(strokeId) ||
        !['pen', 'eraser'].includes(tool) ||
        typeof color !== 'string' ||
        !/^#[\da-f]{6}$/i.test(color) ||
        !Number.isFinite(size) ||
        size < 0.002 ||
        size > 0.06 ||
        !validCanvasPoint(point)
      ) {
        return rejectCanvasEvent('Invalid drawing stroke.', acknowledge);
      }
      if (
        session.strokes.length >= CANVAS_MAX_STROKES ||
        session.pointCount >= CANVAS_MAX_POINTS ||
        session.strokes.some((stroke) => stroke.id === strokeId) ||
        [...session.active.values()].filter((stroke) => stroke.socketId === socket.id).length >= 5
      ) {
        return rejectCanvasEvent('The canvas has reached its current drawing limit.', acknowledge);
      }
      const stroke = {
        id: strokeId,
        userId,
        tool,
        color: color.toLowerCase(),
        size,
        points: [point],
        complete: false,
        active: true,
        operationId: ++session.sequence,
      };
      session.strokes.push(stroke);
      session.active.set(strokeId, { socketId: socket.id, userId, stroke });
      session.pointCount += 1;
      session.redoStack = [];
      session.lastActive = Date.now();
      const data = {
        stroke: { ...stroke, points: [point] },
        senderSocketId: socket.id,
      };
      io.to(session.room).emit('canvas:chat:stroke:start', data);
      emitCanvasActivity(io, session, { kind: 'operation', operation: 'stroke:start', data });
      emitCanvasParticipants(io, session);
      acknowledge?.({ ok: true });
    });

    socket.on('canvas:chat:stroke:points', (payload = {}) => {
      const session = currentCanvasSession();
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        return rejectCanvasEvent('Invalid drawing points.');
      }
      const active = session?.active.get(payload.strokeId);
      if (!session || !active || active.socketId !== socket.id) {
        return rejectCanvasEvent('Drawing stroke is no longer active.');
      }
      if (!canvasRateAllowed(socket)) return rejectCanvasEvent('Drawing too quickly. Please slow down.');
      const { points } = payload;
      if (
        !Array.isArray(points) ||
        points.length < 1 ||
        points.length > CANVAS_MAX_POINTS_PER_BATCH ||
        points.some((point) => !validCanvasPoint(point)) ||
        active.stroke.points.length + points.length > CANVAS_MAX_POINTS_PER_STROKE ||
        session.pointCount + points.length > CANVAS_MAX_POINTS
      ) {
        return rejectCanvasEvent('Invalid drawing points.');
      }
      active.stroke.points.push(...points);
      active.stroke.operationId = ++session.sequence;
      session.pointCount += points.length;
      session.lastActive = Date.now();
      const data = {
        strokeId: active.stroke.id,
        points,
        operationId: active.stroke.operationId,
        senderSocketId: socket.id,
      };
      io.to(session.room).emit('canvas:chat:stroke:points', data);
      emitCanvasActivity(io, session, { kind: 'operation', operation: 'stroke:points', data });
    });

    socket.on('canvas:chat:stroke:end', (payload = {}) => {
      const session = currentCanvasSession();
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        return rejectCanvasEvent('Invalid drawing stroke.');
      }
      const active = session?.active.get(payload.strokeId);
      if (!session || !active || active.socketId !== socket.id) {
        return rejectCanvasEvent('Drawing stroke is no longer active.');
      }
      if (!canvasRateAllowed(socket)) return rejectCanvasEvent('Drawing too quickly. Please slow down.');
      session.lastActive = Date.now();
      finishCanvasStroke(io, session, payload.strokeId);
    });

    socket.on('canvas:chat:undo', () => {
      const session = currentCanvasSession();
      if (!session || !canvasRateAllowed(socket)) return;
      while (session.undoStack.length) {
        const strokeId = session.undoStack.pop();
        const stroke = session.strokes.find((entry) => entry.id === strokeId);
        if (!stroke?.active) continue;
        stroke.active = false;
        session.redoStack.push(strokeId);
        const operationId = ++session.sequence;
        session.lastActive = Date.now();
        const data = { strokeId, operationId };
        io.to(session.room).emit('canvas:chat:undo', data);
        emitCanvasActivity(io, session, { kind: 'operation', operation: 'undo', data });
        return;
      }
    });

    socket.on('canvas:chat:redo', () => {
      const session = currentCanvasSession();
      if (!session || !canvasRateAllowed(socket)) return;
      while (session.redoStack.length) {
        const strokeId = session.redoStack.pop();
        const stroke = session.strokes.find((entry) => entry.id === strokeId);
        if (!stroke || stroke.active) continue;
        stroke.active = true;
        session.undoStack.push(strokeId);
        const operationId = ++session.sequence;
        session.lastActive = Date.now();
        const data = { strokeId, operationId };
        io.to(session.room).emit('canvas:chat:redo', data);
        emitCanvasActivity(io, session, { kind: 'operation', operation: 'redo', data });
        return;
      }
    });

    socket.on('canvas:chat:clear', () => {
      const session = currentCanvasSession();
      if (!session || !canvasRateAllowed(socket)) return;
      session.active.clear();
      session.strokes = [];
      session.undoStack = [];
      session.redoStack = [];
      session.pointCount = 0;
      session.lastActive = Date.now();
      const data = { operationId: ++session.sequence };
      io.to(session.room).emit('canvas:chat:clear', data);
      emitCanvasActivity(io, session, { kind: 'operation', operation: 'clear', data });
      emitCanvasParticipants(io, session);
    });

    socket.on('privacy:typing-indicator', ({ enabled } = {}) => {
      if (typeof enabled === 'boolean') {
        socket.typingIndicatorEnabled = enabled;
      }
    });

    socket.on('group:join', ({ groupId } = {}) => {
      if (!groupId) return;
      socket.join(`group:${String(groupId)}`);
    });

    socket.on('group:leave', ({ groupId } = {}) => {
      if (!groupId) return;
      socket.leave(`group:${String(groupId)}`);
    });

    async function relaySealedEnvelope(eventName, payload = {}) {
      const { to, callId, envelope } = payload;
      if (!to || !callId) return;
      if (payload.sdp != null || payload.candidate != null) return;
      if (!isSealedEnvelope(envelope)) return;

      if (eventName === 'call:invite' || eventName === 'meeting:invite') {
        const allowed = await canUserInviteToCall(userId, to);
        if (!allowed) return;
      }
      if (eventName.startsWith('live:')) {
        const allowed = await canRelayLiveSignal(userId, to, callId).catch(() => false);
        if (!allowed) return;
      }

      io.to(String(to)).emit(eventName, {
        from: userId,
        callId: String(callId),
        envelope,
      });
      if (eventName === 'call:invite' || eventName === 'meeting:invite') {
        const isMeeting = eventName === 'meeting:invite';
        notifyUser(to, {
          title: 'QuantumChat',
          body: isMeeting ? 'Incoming meeting' : 'Incoming call',
          kind: 'call',
          tag: `${isMeeting ? 'meeting' : 'call'}:${callId}`,
          url: '/chat',
          requireInteraction: true,
        }).catch(() => {});
      }
      // Missed-call detection (1:1 calls only). Persist the few events that
      // matter, then at hangup check whether it was ever actually answered.
      if (['call:invite', 'call:accept', 'call:hangup'].includes(eventName)) {
        CallSignal.create({ from: userId, to, callId: String(callId), event: eventName, envelope }).catch(() => {});
      }
      if (eventName === 'call:hangup') {
        (async () => {
          try {
            const callIdStr = String(callId);
            const [wasInviter, hadAccept] = await Promise.all([
              CallSignal.exists({ callId: callIdStr, event: 'call:invite', from: userId }),
              CallSignal.exists({ callId: callIdStr, event: 'call:accept' }),
            ]);
            // Only the original caller giving up before any accept counts as
            // "missed" — the callee hanging up after answering doesn't.
            if (wasInviter && !hadAccept) {
              createNotification({
                recipient: to,
                actor: userId,
                type: 'MISSED_CALL',
                entityType: 'call',
                entityId: callIdStr,
                metadata: { callId: callIdStr },
                io,
              }).catch(() => {});
            }
          } catch {
            // Best-effort — never worth failing the actual hangup relay over.
          }
        })();
      }
    }

    socket.on('call:invite', (payload = {}) => relaySealedEnvelope('call:invite', payload));
    socket.on('call:accept', (payload = {}) => relaySealedEnvelope('call:accept', payload));
    socket.on('call:reject', (payload = {}) => relaySealedEnvelope('call:reject', payload));
    socket.on('call:hangup', (payload = {}) => relaySealedEnvelope('call:hangup', payload));
    socket.on('call:offer', (payload = {}) => relaySealedEnvelope('call:offer', payload));
    socket.on('call:answer', (payload = {}) => relaySealedEnvelope('call:answer', payload));
    socket.on('call:ice', (payload = {}) => relaySealedEnvelope('call:ice', payload));

    socket.on('meeting:invite', (payload = {}) => relaySealedEnvelope('meeting:invite', payload));
    socket.on('meeting:join', (payload = {}) => relaySealedEnvelope('meeting:join', payload));
    socket.on('meeting:leave', (payload = {}) => relaySealedEnvelope('meeting:leave', payload));
    socket.on('meeting:end', (payload = {}) => relaySealedEnvelope('meeting:end', payload));
    socket.on('meeting:offer', (payload = {}) => relaySealedEnvelope('meeting:offer', payload));
    socket.on('meeting:answer', (payload = {}) => relaySealedEnvelope('meeting:answer', payload));
    socket.on('meeting:ice', (payload = {}) => relaySealedEnvelope('meeting:ice', payload));

    // Live streams: host <-> admitted viewer only (enforced in relaySealedEnvelope).
    socket.on('live:offer', (payload = {}) => relaySealedEnvelope('live:offer', payload));
    socket.on('live:answer', (payload = {}) => relaySealedEnvelope('live:answer', payload));
    socket.on('live:ice', (payload = {}) => relaySealedEnvelope('live:ice', payload));
    socket.on('live:leave', (payload = {}) => relaySealedEnvelope('live:leave', payload));
    socket.on('live:end', (payload = {}) => relaySealedEnvelope('live:end', payload));
    socket.on('message:delivered', async ({ messageId } = {}) => {
      try {
        if (!messageId) return;
        const Message = (await import('../models/Message.js')).default;
        const msg = await Message.findById(messageId);
        if (!msg) return;

        if (msg.group) {
          if (String(msg.from) === userId) return;
          const already = (msg.deliveredTo || []).some((d) => String(d.user) === userId);
          if (already) return;
          const now = new Date();
          await Message.updateOne(
            { _id: msg._id, 'deliveredTo.user': { $ne: userId } },
            { $push: { deliveredTo: { user: userId, at: now } } }
          );
          io.to(`group:${String(msg.group)}`).emit('message:status', {
            groupId: String(msg.group),
            userId,
            messageIds: [String(msg._id)],
            deliveredAt: now,
          });
          return;
        }

        if (String(msg.to) !== userId) return;
        if (msg.deliveredAt) return;
        msg.deliveredAt = new Date();
        await msg.save();
        const payload = {
          id: msg._id.toString(),
          deliveredAt: msg.deliveredAt,
          readAt: msg.readAt || null,
        };
        io.to(String(msg.from)).emit('message:status', payload);
        io.to(userId).emit('message:status', payload);
      } catch {
        // ignore
      }
    });

    socket.on('message:read', async ({ messageId, groupId } = {}) => {
      try {
        const Message = (await import('../models/Message.js')).default;
        const now = new Date();

        if (groupId) {
          const Group = (await import('../models/Group.js')).default;
          const group = await Group.findById(groupId).select('members');
          if (!group || !group.isMember(userId)) return;

          const query = messageId
            ? { _id: messageId, group: groupId, from: { $ne: userId }, 'readBy.user': { $ne: userId } }
            : { group: groupId, from: { $ne: userId }, 'readBy.user': { $ne: userId } };

          const unread = await Message.find(query).select('_id');
          const unreadIds = unread.map((m) => m._id);
          if (!unreadIds.length) return;

          await Promise.all([
            Message.updateMany(
              { _id: { $in: unreadIds }, 'deliveredTo.user': { $ne: userId } },
              { $push: { deliveredTo: { user: userId, at: now } } }
            ),
            Message.updateMany(
              { _id: { $in: unreadIds }, 'readBy.user': { $ne: userId } },
              { $push: { readBy: { user: userId, at: now } } }
            ),
          ]);

          io.to(`group:${String(groupId)}`).emit('message:status', {
            groupId: String(groupId),
            userId,
            messageIds: unreadIds.map(String),
            deliveredAt: now,
            readAt: now,
          });
          return;
        }

        if (messageId) {
          const msg = await Message.findById(messageId);
          if (!msg) return;

          if (msg.group) {
            if (String(msg.from) === userId) return;
            const already = (msg.readBy || []).some((r) => String(r.user) === userId);
            if (already) return;
            await Promise.all([
              Message.updateOne(
                { _id: msg._id, 'deliveredTo.user': { $ne: userId } },
                { $push: { deliveredTo: { user: userId, at: now } } }
              ),
              Message.updateOne(
                { _id: msg._id, 'readBy.user': { $ne: userId } },
                { $push: { readBy: { user: userId, at: now } } }
              ),
            ]);
            io.to(`group:${String(msg.group)}`).emit('message:status', {
              groupId: String(msg.group),
              userId,
              messageIds: [String(msg._id)],
              deliveredAt: now,
              readAt: now,
            });
            return;
          }

          if (String(msg.to) !== userId) return;
          if (msg.readAt) return;
          msg.deliveredAt = msg.deliveredAt || now;
          msg.readAt = now;
          await msg.save();
          const payload = {
            id: msg._id.toString(),
            deliveredAt: msg.deliveredAt,
            readAt: msg.readAt,
          };
          io.to(String(msg.from)).emit('message:status', payload);
          io.to(userId).emit('message:status', payload);
        }
      } catch {
        // ignore
      }
    });

    socket.on('disconnect', async () => {
      leaveCanvasSession(io, socket);
      socket.leave(userId);
      const wentOffline = setOffline(userId, socket.id);
      if (wentOffline) {
        const lastLoginAt = new Date();
        try {
          await User.findByIdAndUpdate(userId, {
            lastLoginAt,
            presenceAt: lastLoginAt,
          });
        } catch {
          // ignore
        }
        await broadcastPresence(io, userId, false, lastLoginAt.toISOString());
      }
    });
  });
}
