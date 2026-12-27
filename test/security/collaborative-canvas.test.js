import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { io as ioClient } from 'socket.io-client';
import { authHeaders } from '../helpers/attacks.js';
import { createGroup, registerUser, startTestServer } from '../helpers/testServer.js';

let ctx;
let alice;
let bob;
let outsider;
let group;
const sockets = [];

function connect(token) {
  return new Promise((resolve, reject) => {
    const socket = ioClient(ctx.origin, {
      auth: { token },
      transports: ['websocket'],
      forceNew: true,
      reconnection: false,
    });
    sockets.push(socket);
    socket.once('connect', () => resolve(socket));
    socket.once('connect_error', reject);
  });
}

function join(socket, conversationType, conversationId) {
  return new Promise((resolve) => {
    socket.emit('canvas:chat:join', { conversationType, conversationId }, resolve);
  });
}

function eventOnce(socket, name) {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      socket.off(name, receive);
      reject(new Error(`Timed out waiting for ${name}`));
    }, 3000);
    function receive(payload) {
      clearTimeout(timeout);
      resolve(payload);
    }
    socket.once(name, receive);
  });
}

function eventMatching(socket, name, predicate) {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => {
      socket.off(name, receive);
      reject(new Error(`Timed out waiting for matching ${name}`));
    }, 3000);
    function receive(payload) {
      if (!predicate(payload)) return;
      clearTimeout(timeout);
      socket.off(name, receive);
      resolve(payload);
    }
    socket.on(name, receive);
  });
}

function requestActivity(socket, conversationType, conversationId) {
  return new Promise((resolve) => {
    socket.emit('canvas:chat:activity:request', { conversationType, conversationId }, resolve);
  });
}

before(async () => {
  ctx = await startTestServer({ withSockets: true });
  const suffix = Date.now();
  [alice, bob, outsider] = await Promise.all([
    registerUser(ctx.base, `draw_a_${suffix}`),
    registerUser(ctx.base, `draw_b_${suffix}`),
    registerUser(ctx.base, `draw_x_${suffix}`),
  ]);
  group = await createGroup(ctx.base, alice.token, {
    name: 'Drawing room',
    memberIds: [alice.user.id, bob.user.id],
  });
});

after(async () => {
  sockets.forEach((socket) => socket.close());
  await ctx.stop();
});

test('[SOCKET][AUTH] only group members can join a shared drawing canvas', async () => {
  const aliceSocket = await connect(alice.token);
  const outsiderSocket = await connect(outsider.token);
  const allowed = await join(aliceSocket, 'group', group.id);
  const denied = await join(outsiderSocket, 'group', group.id);

  assert.equal(allowed.ok, true);
  assert.equal(denied.ok, false);
  assert.match(denied.error, /not allowed/i);
});

test('[SOCKET][AUTH] direct canvases are scoped to the two users in that DM', async () => {
  const aliceSocket = await connect(alice.token);
  const bobSocket = await connect(bob.token);
  const outsiderSocket = await connect(outsider.token);
  assert.equal((await join(aliceSocket, 'dm', bob.user.id)).ok, true);
  assert.equal((await join(bobSocket, 'dm', alice.user.id)).ok, true);
  assert.equal((await join(outsiderSocket, 'dm', alice.user.id)).ok, true);

  const bobReceives = eventOnce(bobSocket, 'canvas:chat:stroke:start');
  const outsiderDoesNotReceive = eventOnce(outsiderSocket, 'canvas:chat:stroke:start');
  aliceSocket.emit('canvas:chat:stroke:start', {
    strokeId: `dm:${Date.now()}`,
    tool: 'pen',
    color: '#ffffff',
    size: 0.01,
    point: { x: 0.3, y: 0.4 },
  });
  assert.equal((await bobReceives).stroke.userId, alice.user.id);
  await assert.rejects(outsiderDoesNotReceive, /Timed out/);
});

test('[SOCKET][SYNC] authorized chat participants receive strokes and late-join canvas state', async () => {
  const aliceSocket = await connect(alice.token);
  const bobSocket = await connect(bob.token);
  assert.equal((await join(aliceSocket, 'group', group.id)).ok, true);
  assert.equal((await join(bobSocket, 'group', group.id)).ok, true);

  const startEvent = eventOnce(bobSocket, 'canvas:chat:stroke:start');
  const strokeId = `test:${Date.now()}`;
  aliceSocket.emit('canvas:chat:stroke:start', {
    strokeId,
    userId: outsider.user.id,
    tool: 'pen',
    color: '#a855f7',
    size: 0.01,
    point: { x: 0.1, y: 0.2 },
  });
  const started = await startEvent;
  assert.equal(started.stroke.id, strokeId);
  assert.equal(started.stroke.userId, alice.user.id);

  const pointsEvent = eventOnce(bobSocket, 'canvas:chat:stroke:points');
  aliceSocket.emit('canvas:chat:stroke:points', {
    strokeId,
    points: [{ x: 0.4, y: 0.6 }],
  });
  assert.deepEqual((await pointsEvent).points, [{ x: 0.4, y: 0.6 }]);

  const endEvent = eventOnce(bobSocket, 'canvas:chat:stroke:end');
  aliceSocket.emit('canvas:chat:stroke:end', { strokeId });
  await endEvent;

  const bobSecondDevice = await connect(bob.token);
  const snapshot = await join(bobSecondDevice, 'group', group.id);
  assert.equal(snapshot.ok, true);
  assert.equal(snapshot.strokes.length, 1);
  assert.deepEqual(snapshot.strokes[0].points, [{ x: 0.1, y: 0.2 }, { x: 0.4, y: 0.6 }]);

  const undoEvent = eventOnce(aliceSocket, 'canvas:chat:undo');
  bobSecondDevice.emit('canvas:chat:undo');
  const undone = await undoEvent;
  assert.equal(undone.strokeId, strokeId);

  const redoEvent = eventOnce(aliceSocket, 'canvas:chat:redo');
  bobSecondDevice.emit('canvas:chat:redo');
  assert.equal((await redoEvent).strokeId, strokeId);

  const clearEvent = eventOnce(aliceSocket, 'canvas:chat:clear');
  bobSecondDevice.emit('canvas:chat:clear');
  await clearEvent;
  const afterClear = await join(aliceSocket, 'group', group.id);
  assert.equal(afterClear.strokes.length, 0);
  assert.equal(afterClear.undoStack.length, 0);
});

test('[SOCKET][ACTIVITY] conversation members see live preview operations and activity ends when everyone leaves', async () => {
  const activityGroup = await createGroup(ctx.base, alice.token, {
    name: 'Activity drawing room',
    memberIds: [alice.user.id, bob.user.id],
  });
  const aliceSocket = await connect(alice.token);
  const bobWatcher = await connect(bob.token);
  const outsiderWatcher = await connect(outsider.token);

  const initial = await requestActivity(bobWatcher, 'group', activityGroup.id);
  assert.equal(initial.ok, true);
  assert.equal(initial.active, false);
  assert.equal((await requestActivity(outsiderWatcher, 'group', activityGroup.id)).ok, false);

  const activeState = eventMatching(
    bobWatcher,
    'canvas:chat:activity',
    (event) => event.kind === 'state' && event.active,
  );
  assert.equal((await join(aliceSocket, 'group', activityGroup.id)).ok, true);
  const firstState = await activeState;
  assert.deepEqual(firstState.participants.map((participant) => participant.id), [alice.user.id]);
  assert.equal(firstState.participants[0].name, alice.user.username);

  const previewStart = eventMatching(
    bobWatcher,
    'canvas:chat:activity',
    (event) => event.kind === 'operation' && event.operation === 'stroke:start',
  );
  const strokeId = `activity:${Date.now()}`;
  aliceSocket.emit('canvas:chat:stroke:start', {
    strokeId,
    tool: 'pen',
    color: '#3b82f6',
    size: 0.01,
    point: { x: 0.2, y: 0.3 },
  });
  assert.equal((await previewStart).data.stroke.id, strokeId);

  const previewPoints = eventMatching(
    bobWatcher,
    'canvas:chat:activity',
    (event) => event.kind === 'operation' && event.operation === 'stroke:points',
  );
  aliceSocket.emit('canvas:chat:stroke:points', {
    strokeId,
    points: [{ x: 0.4, y: 0.6 }],
  });
  assert.deepEqual((await previewPoints).data.points, [{ x: 0.4, y: 0.6 }]);
  aliceSocket.emit('canvas:chat:stroke:end', { strokeId });

  const previewUndo = eventMatching(
    bobWatcher,
    'canvas:chat:activity',
    (event) => event.kind === 'operation' && event.operation === 'undo',
  );
  aliceSocket.emit('canvas:chat:undo');
  assert.equal((await previewUndo).data.strokeId, strokeId);

  const previewRedo = eventMatching(
    bobWatcher,
    'canvas:chat:activity',
    (event) => event.kind === 'operation' && event.operation === 'redo',
  );
  aliceSocket.emit('canvas:chat:redo');
  assert.equal((await previewRedo).data.strokeId, strokeId);

  const newMemberState = eventMatching(
    outsiderWatcher,
    'canvas:chat:activity',
    (event) => event.kind === 'state' && event.active,
  );
  const addMemberResponse = await fetch(`${ctx.base}/groups/${activityGroup.id}/members`, {
    method: 'POST',
    headers: authHeaders(alice.token),
    body: JSON.stringify({ memberIds: [outsider.user.id] }),
  });
  assert.equal(addMemberResponse.status, 200);
  const refreshedState = await newMemberState;
  assert.equal(refreshedState.participants[0].name, alice.user.username);
  assert.equal(refreshedState.strokes.find((stroke) => stroke.id === strokeId).active, true);

  const previewClear = eventMatching(
    bobWatcher,
    'canvas:chat:activity',
    (event) => event.kind === 'operation' && event.operation === 'clear',
  );
  aliceSocket.emit('canvas:chat:clear');
  await previewClear;

  const inactive = eventMatching(
    bobWatcher,
    'canvas:chat:activity',
    (event) => event.kind === 'participants' && !event.active,
  );
  aliceSocket.emit('canvas:chat:leave');
  await inactive;

  const activeAgain = eventMatching(
    bobWatcher,
    'canvas:chat:activity',
    (event) => event.kind === 'state' && event.active,
  );
  const reconnectedAlice = await connect(alice.token);
  assert.equal((await join(reconnectedAlice, 'group', activityGroup.id)).ok, true);
  await activeAgain;

  const disconnected = eventMatching(
    bobWatcher,
    'canvas:chat:activity',
    (event) => event.kind === 'participants' && !event.active,
  );
  reconnectedAlice.disconnect();
  await disconnected;
  assert.equal((await requestActivity(bobWatcher, 'group', activityGroup.id)).active, false);
});

test('[SOCKET][VALIDATION] malformed canvas strokes are not broadcast', async () => {
  const aliceSocket = await connect(alice.token);
  const bobSocket = await connect(bob.token);
  await join(aliceSocket, 'group', group.id);
  await join(bobSocket, 'group', group.id);

  const invalid = eventOnce(aliceSocket, 'canvas:chat:error');
  const forbidden = eventOnce(bobSocket, 'canvas:chat:stroke:start');
  aliceSocket.emit('canvas:chat:stroke:start', {
    strokeId: `invalid:${Date.now()}`,
    tool: 'pen',
    color: '#abcdef',
    size: 0.01,
    point: { x: 5, y: 0.2 },
  });
  assert.match((await invalid).message, /invalid/i);
  await assert.rejects(forbidden, /Timed out/);
});

test('[SOCKET][AUTH] removing a group member revokes their active canvas access', async () => {
  const aliceSocket = await connect(alice.token);
  const bobSocket = await connect(bob.token);
  assert.equal((await join(aliceSocket, 'group', group.id)).ok, true);
  assert.equal((await join(bobSocket, 'group', group.id)).ok, true);

  const revoked = eventOnce(bobSocket, 'canvas:chat:revoked');
  const response = await fetch(`${ctx.base}/groups/${group.id}/members/${bob.user.id}`, {
    method: 'DELETE',
    headers: authHeaders(alice.token),
  });
  assert.equal(response.status, 200);
  assert.equal(String((await revoked).groupId), String(group.id));
  assert.equal((await join(bobSocket, 'group', group.id)).ok, false);
});

test('[SOCKET][ACTIVITY] deleting an account removes its active group canvas presence', async () => {
  const member = await registerUser(ctx.base, `draw_delete_${Date.now()}`);
  const deletionGroup = await createGroup(ctx.base, alice.token, {
    name: 'Account deletion canvas',
    memberIds: [alice.user.id, member.user.id],
  });
  const aliceSocket = await connect(alice.token);
  const memberSocket = await connect(member.token);
  const active = eventMatching(
    aliceSocket,
    'canvas:chat:activity',
    (event) => event.kind === 'state' && event.active,
  );
  assert.equal((await join(memberSocket, 'group', deletionGroup.id)).ok, true);
  await active;

  const inactive = eventMatching(
    aliceSocket,
    'canvas:chat:activity',
    (event) => event.kind === 'participants' && !event.active,
  );
  const response = await fetch(`${ctx.base}/users/me`, {
    method: 'DELETE',
    headers: authHeaders(member.token),
    body: JSON.stringify({ password: member.password }),
  });
  assert.equal(response.status, 200);
  await inactive;
});
