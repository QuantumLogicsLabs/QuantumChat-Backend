// [IDOR] Story references must not bypass story audience or sealed-envelope access.
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { startTestServer, registerUser, createGroup } from '../helpers/testServer.js';
import { authHeaders, fetchJson } from '../helpers/attacks.js';
import Story from '../../src/models/Story.js';
import User from '../../src/models/User.js';

let ctx;
let alice;
let bob;
let group;

before(async () => {
  ctx = await startTestServer();
  const stamp = Date.now();
  alice = await registerUser(ctx.base, `share_a_${stamp}`);
  bob = await registerUser(ctx.base, `share_b_${stamp}`);
  await User.findByIdAndUpdate(alice.user.id, { $addToSet: { friends: bob.user.id } });
  group = await createGroup(ctx.base, alice.token, {
    name: 'Story Share',
    memberIds: [bob.user.id],
  });
});

after(async () => {
  await ctx.stop();
});

function envelope(seed, targetPublicKey) {
  return {
    ciphertext: Buffer.alloc(32, seed).toString('base64'),
    nonce: Buffer.alloc(24, seed).toString('base64'),
    ephemeralPublicKey: String(seed).padStart(64, '0'),
    targetPublicKey,
  };
}

async function createStory(users, options = {}) {
  return Story.create({
    user: alice.user.id,
    mediaType: 'image',
    filename: 'story.jpg',
    mimetype: 'image/jpeg',
    size: 12,
    status: 'published',
    expiresAt: new Date(Date.now() + 60 * 60 * 1000),
    sealed: options.sealed || false,
    viewOnce: options.viewOnce || false,
    ...(options.envelopes ? { envelopes: options.envelopes } : {}),
    audience: { mode: 'selected', users },
  });
}

test('[PRIVACY] shared-story DM requires the recipient to be in the story audience', async () => {
  const story = await createStory([]);
  const { status, body } = await fetchJson(`${ctx.base}/messages`, {
    method: 'POST',
    headers: authHeaders(alice.token),
    body: JSON.stringify({
      to: bob.user.id,
      kind: 'shared_story',
      storyRef: story.id,
      forRecipient: envelope(1, bob.keySet[0].publicKey),
      forSender: envelope(3, alice.keySet[0].publicKey),
    }),
  });
  assert.equal(status, 403);
  assert.equal(body?.success, false);
  assert.ok(await Story.exists({ _id: story.id }));
});

test('[VALIDATION] story references reject MongoDB query operators before database lookup', async () => {
  const { status: dmStatus } = await fetchJson(`${ctx.base}/messages`, {
    method: 'POST',
    headers: authHeaders(alice.token),
    body: JSON.stringify({
      to: bob.user.id,
      kind: 'shared_story',
      storyRef: { $ne: null },
      forRecipient: envelope(25, bob.keySet[0].publicKey),
      forSender: envelope(27, alice.keySet[0].publicKey),
    }),
  });
  assert.equal(dmStatus, 400);

  const { status: groupStatus } = await fetchJson(`${ctx.base}/groups/${group.id}/messages`, {
    method: 'POST',
    headers: authHeaders(alice.token),
    body: JSON.stringify({
      kind: 'shared_story',
      storyRef: { $ne: null },
      envelopes: [
        { user: alice.user.id, ...envelope(29, alice.keySet[0].publicKey) },
        { user: bob.user.id, ...envelope(31, bob.keySet[0].publicKey) },
      ],
    }),
  });
  assert.equal(groupStatus, 400);
});

test('[PRIVACY] shared-story DM stores a reference and accepts an authorized recipient', async () => {
  const story = await createStory([bob.user.id]);
  const { status, body } = await fetchJson(`${ctx.base}/messages`, {
    method: 'POST',
    headers: authHeaders(alice.token),
    body: JSON.stringify({
      to: bob.user.id,
      kind: 'shared_story',
      storyRef: story.id,
      forRecipient: envelope(5, bob.keySet[0].publicKey),
      forSender: envelope(7, alice.keySet[0].publicKey),
    }),
  });
  assert.equal(status, 201);
  assert.equal(body.data.kind, 'shared_story');
  assert.equal(String(body.data.storyRef), String(story.id));
  assert.equal(body.data.content, undefined);
});

test('[PRIVACY] sharing requires a sealed-media envelope and rejects view-once stories', async () => {
  const noEnvelopeStory = await createStory([bob.user.id], { sealed: true });
  const sealedRequest = await fetchJson(`${ctx.base}/messages`, {
    method: 'POST',
    headers: authHeaders(alice.token),
    body: JSON.stringify({
      to: bob.user.id,
      kind: 'shared_story',
      storyRef: noEnvelopeStory.id,
      forRecipient: envelope(17, bob.keySet[0].publicKey),
      forSender: envelope(19, alice.keySet[0].publicKey),
    }),
  });
  assert.equal(sealedRequest.status, 403);

  const viewOnceStory = await createStory([bob.user.id], { viewOnce: true });
  const viewOnceRequest = await fetchJson(`${ctx.base}/messages`, {
    method: 'POST',
    headers: authHeaders(alice.token),
    body: JSON.stringify({
      to: bob.user.id,
      kind: 'shared_story',
      storyRef: viewOnceStory.id,
      forRecipient: envelope(21, bob.keySet[0].publicKey),
      forSender: envelope(23, alice.keySet[0].publicKey),
    }),
  });
  assert.equal(viewOnceRequest.status, 403);
});

test('[PRIVACY] shared-story group delivery is sealed and requires every member to have access', async () => {
  const deniedStory = await createStory([]);
  const denied = await fetchJson(`${ctx.base}/groups/${group.id}/messages`, {
    method: 'POST',
    headers: authHeaders(alice.token),
    body: JSON.stringify({
      kind: 'shared_story',
      storyRef: deniedStory.id,
      envelopes: [
        { user: alice.user.id, ...envelope(9, alice.keySet[0].publicKey) },
        { user: bob.user.id, ...envelope(11, bob.keySet[0].publicKey) },
      ],
    }),
  });
  assert.equal(denied.status, 403);

  const story = await createStory([bob.user.id]);
  const { status, body } = await fetchJson(`${ctx.base}/groups/${group.id}/messages`, {
    method: 'POST',
    headers: authHeaders(alice.token),
    body: JSON.stringify({
      kind: 'shared_story',
      storyRef: story.id,
      envelopes: [
        { user: alice.user.id, ...envelope(13, alice.keySet[0].publicKey) },
        { user: bob.user.id, ...envelope(15, bob.keySet[0].publicKey) },
      ],
    }),
  });
  assert.equal(status, 201);
  assert.equal(body.data.kind, 'shared_story');
  assert.equal(String(body.data.storyRef), String(story.id));
  assert.equal(body.data.content, undefined);
  assert.equal(body.data.envelopes.length, 2);
});
