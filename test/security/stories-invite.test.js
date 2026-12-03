// [IDOR] [ABUSE] Stories + invite-link abuse checks.
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import {
  startTestServer,
  registerUser,
  createGroup,
} from '../helpers/testServer.js';
import { authHeaders, fetchJson } from '../helpers/attacks.js';
import Story from '../../src/models/Story.js';
import User from '../../src/models/User.js';
import { getStorage } from '../../src/middleware/upload.js';

let ctx;
let alice;
let bob;
let group;

before(async () => {
  ctx = await startTestServer();
  const stamp = Date.now();
  alice = await registerUser(ctx.base, `story_a_${stamp}`);
  bob = await registerUser(ctx.base, `story_b_${stamp}`);
  group = await createGroup(ctx.base, alice.token, {
    name: 'Invite Abuse',
    memberIds: [bob.user.id],
  });
});

after(async () => {
  await ctx.stop();
});

test('[IDOR] non-admin cannot enable group invite link', async () => {
  const { status } = await fetchJson(`${ctx.base}/groups/${group.id}/invite`, {
    method: 'POST',
    headers: authHeaders(bob.token),
    body: JSON.stringify({ enabled: true }),
  });
  assert.equal(status, 403);
});

test('[ABUSE] guessing a random invite code does not leak group membership', async () => {
  const { status, body } = await fetchJson(`${ctx.base}/groups/invite/NOTAREALCODE99`, {
    headers: authHeaders(bob.token),
  });
  assert.ok([404, 400].includes(status));
  assert.equal(body?.success, false);
});

test('[IDOR] stories list requires auth', async () => {
  const { status } = await fetchJson(`${ctx.base}/stories`);
  assert.equal(status, 401);
});

test('[UPLOAD] story create without file is rejected', async () => {
  const { status } = await fetchJson(`${ctx.base}/stories`, {
    method: 'POST',
    headers: authHeaders(alice.token),
    body: JSON.stringify({ caption: 'no file' }),
  });
  assert.ok([400, 415].includes(status));
});

test('[PRIVACY] selected audience is checked on story, media, and view endpoints', async () => {
  const stored = await getStorage().put(Buffer.from('story media'), 'legacy.jpg', 'image/jpeg', alice.user.id);
  const story = await Story.create({
    user: alice.user.id,
    mediaType: 'image',
    filename: 'legacy.jpg',
    mimetype: 'image/jpeg',
    size: 10,
    storagePath: stored.key,
    storageProvider: stored.provider,
    status: 'published',
    viewOnce: true,
    expiresAt: new Date(Date.now() + 60_000),
  });
  await User.findByIdAndUpdate(alice.user.id, {
    $set: { 'privacy.story': 'selected', 'privacy.storyViewers': [] },
    $addToSet: { friends: bob.user.id },
  });

  const [list, detail, media, view] = await Promise.all([
    fetchJson(`${ctx.base}/stories`, { headers: authHeaders(bob.token) }),
    fetchJson(`${ctx.base}/stories/${story.id}`, { headers: authHeaders(bob.token) }),
    fetchJson(`${ctx.base}/stories/${story.id}/media`, { headers: authHeaders(bob.token) }),
    fetchJson(`${ctx.base}/stories/${story.id}/view`, {
      method: 'POST',
      headers: authHeaders(bob.token),
    }),
  ]);
  assert.equal(list.status, 200);
  assert.equal(list.body.data.some((item) => String(item.id) === String(story.id)), false);
  assert.equal(detail.status, 404);
  assert.equal(media.status, 404);
  assert.equal(view.status, 404);
  assert.equal((await Story.findById(story.id)).views.length, 0);

  await User.findByIdAndUpdate(alice.user.id, {
    $addToSet: { 'privacy.storyViewers': bob.user.id },
  });
  const allowedMedia = await fetch(`${ctx.base}/stories/${story.id}/media`, {
    headers: { Authorization: `Bearer ${bob.token}` },
  });
  assert.equal(allowedMedia.status, 200);
  assert.equal((await Story.findById(story.id)).views[0].consumed, true);

  const consumedMedia = await fetch(`${ctx.base}/stories/${story.id}/media`, {
    headers: { Authorization: `Bearer ${bob.token}` },
  });
  assert.equal(consumedMedia.status, 404);

  const allowedView = await fetchJson(`${ctx.base}/stories/${story.id}/view`, {
    method: 'POST',
    headers: authHeaders(bob.token),
  });
  assert.equal(allowedView.status, 200);
  assert.equal(allowedView.body.data.recorded, false);

  const consumedDetail = await fetchJson(`${ctx.base}/stories/${story.id}`, {
    headers: authHeaders(bob.token),
  });
  assert.equal(consumedDetail.status, 404);
});

test('[PRIVACY] sealed stories cannot record views without a viewer envelope', async () => {
  await User.findByIdAndUpdate(alice.user.id, {
    $set: { 'privacy.story': 'everyone' },
  });
  const story = await Story.create({
    user: alice.user.id,
    mediaType: 'image',
    filename: 'sealed.enc',
    mimetype: 'image/jpeg',
    size: 10,
    storagePath: 'test/sealed.enc',
    storageProvider: 'memory',
    status: 'published',
    sealed: true,
    contentIv: 'aW5pdGlhbGl6YXRpb24=',
    envelopes: [{
      user: alice.user.id,
      ciphertext: 'ciphertext',
      nonce: 'nonce',
      ephemeralPublicKey: 'a'.repeat(64),
      targetPublicKey: 'b'.repeat(64),
    }],
    expiresAt: new Date(Date.now() + 60_000),
  });

  const view = await fetchJson(`${ctx.base}/stories/${story.id}/view`, {
    method: 'POST',
    headers: authHeaders(bob.token),
  });
  assert.equal(view.status, 404);
  assert.equal((await Story.findById(story.id)).views.length, 0);
});

test('[PRIVACY] story audience keys match selected and friends settings', async () => {
  await User.findByIdAndUpdate(alice.user.id, {
    $addToSet: { friends: bob.user.id },
    $set: {
      'privacy.story': 'selected',
      'privacy.storyViewers': [bob.user.id],
    },
  });

  const selected = await fetchJson(`${ctx.base}/stories/audience-keys`, {
    headers: authHeaders(alice.token),
  });
  assert.equal(selected.status, 200);
  assert.deepEqual(selected.body.data.map((recipient) => recipient.id), [bob.user.id]);
  assert.equal(selected.body.data[0].publicKeys.length > 0, true);

  await User.findByIdAndUpdate(alice.user.id, { $set: { 'privacy.story': 'nobody' } });
  const nobody = await fetchJson(`${ctx.base}/stories/audience-keys`, {
    headers: authHeaders(alice.token),
  });
  assert.equal(nobody.status, 200);
  assert.deepEqual(nobody.body.data, []);
});

test('[UPLOAD] plaintext story uploads are rejected', async () => {
  const form = new FormData();
  form.append('file', new Blob(['not encrypted'], { type: 'image/jpeg' }), 'story.jpg');
  const response = await fetch(`${ctx.base}/stories`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${alice.token}` },
    body: form,
  });
  const body = await response.json();
  assert.equal(response.status, 400);
  assert.match(body.error, /encrypted/i);
});

test('[CRON] scheduled story publisher accepts Vercel bearer authorization', async () => {
  const oldSecret = process.env.CRON_SECRET;
  process.env.CRON_SECRET = 'story-cron-test-secret';
  try {
    const scheduled = await Story.create({
      user: alice.user.id,
      mediaType: 'image',
      filename: 'scheduled.enc',
      mimetype: 'image/jpeg',
      size: 10,
      storagePath: 'test/scheduled.enc',
      storageProvider: 'memory',
      status: 'scheduled',
      publishAt: new Date(Date.now() - 1_000),
      expiresAt: new Date(Date.now() + 60_000),
      sealed: true,
      contentIv: 'aW5pdGlhbGl6YXRpb24=',
      envelopes: [{
        user: alice.user.id,
        ciphertext: 'ciphertext',
        nonce: 'nonce',
        ephemeralPublicKey: 'a'.repeat(64),
        targetPublicKey: 'b'.repeat(64),
      }],
    });
    const response = await fetch(`${ctx.base}/cron/stories-publish`, {
      headers: { Authorization: `Bearer ${process.env.CRON_SECRET}` },
    });
    const body = await response.json();
    assert.equal(response.status, 200);
    assert.equal(body.success, true);
    assert.equal(body.data.publishedCount, 1);
    assert.equal((await Story.findById(scheduled.id)).status, 'published');
  } finally {
    if (oldSecret === undefined) delete process.env.CRON_SECRET;
    else process.env.CRON_SECRET = oldSecret;
  }
});

test('[PRIVACY] friends_except excludes selected friends from stories and audience keys', async () => {
  const stored = await getStorage().put(Buffer.from('except media'), 'except.jpg', 'image/jpeg', alice.user.id);
  const story = await Story.create({
    user: alice.user.id,
    mediaType: 'image',
    filename: 'except.jpg',
    mimetype: 'image/jpeg',
    size: 12,
    storagePath: stored.key,
    storageProvider: stored.provider,
    status: 'published',
    expiresAt: new Date(Date.now() + 60_000),
  });

  const privRes = await fetchJson(`${ctx.base}/users/me/privacy`, {
    method: 'PATCH',
    headers: authHeaders(alice.token),
    body: JSON.stringify({
      story: 'friends_except',
      storyExcludedViewers: [bob.user.id],
    }),
  });
  assert.equal(privRes.status, 200);
  assert.equal(privRes.body.data.story, 'friends_except');
  assert.deepEqual(privRes.body.data.storyExcludedViewers, [bob.user.id]);

  const audience = await fetchJson(`${ctx.base}/stories/audience-keys`, {
    headers: authHeaders(alice.token),
  });
  assert.equal(audience.status, 200);
  assert.equal(audience.body.data.some((u) => u.id === bob.user.id), false);

  const list = await fetchJson(`${ctx.base}/stories`, {
    headers: authHeaders(bob.token),
  });
  assert.equal(list.status, 200);
  assert.equal(list.body.data.some((item) => String(item.id) === String(story.id)), false);

  // Remove bob from excluded list -> bob sees story with viewed: false, then true after /view
  await fetchJson(`${ctx.base}/users/me/privacy`, {
    method: 'PATCH',
    headers: authHeaders(alice.token),
    body: JSON.stringify({ story: 'friends_except', storyExcludedViewers: [] }),
  });

  const beforeView = await fetchJson(`${ctx.base}/stories`, {
    headers: authHeaders(bob.token),
  });
  const foundBefore = beforeView.body.data.find((item) => String(item.id) === String(story.id));
  assert.ok(foundBefore);
  assert.equal(foundBefore.viewed, false);

  await fetchJson(`${ctx.base}/stories/${story.id}/view`, {
    method: 'POST',
    headers: authHeaders(bob.token),
  });

  const afterView = await fetchJson(`${ctx.base}/stories`, {
    headers: authHeaders(bob.token),
  });
  const foundAfter = afterView.body.data.find((item) => String(item.id) === String(story.id));
  assert.ok(foundAfter);
  assert.equal(foundAfter.viewed, true);
});

test('[STATUS] mute and unmute status user endpoints update mutedStatusUsers', async () => {
  const muteRes = await fetchJson(`${ctx.base}/users/me/muted-statuses`, {
    method: 'POST',
    headers: authHeaders(alice.token),
    body: JSON.stringify({ userId: bob.user.id }),
  });
  assert.equal(muteRes.status, 200);
  assert.equal(muteRes.body.data.mutedStatusUsers.includes(bob.user.id), true);

  const unmuteRes = await fetchJson(`${ctx.base}/users/me/muted-statuses/${bob.user.id}`, {
    method: 'DELETE',
    headers: authHeaders(alice.token),
  });
  assert.equal(unmuteRes.status, 200);
  assert.equal(unmuteRes.body.data.mutedStatusUsers.includes(bob.user.id), false);
});

test('[STATUS] reactions validate 8 emojis, replace existing, appear in owner viewers list, and block non-owners', async () => {
  await User.findByIdAndUpdate(alice.user.id, {
    $addToSet: { friends: bob.user.id },
    'privacy.story': 'friends',
  });
  await User.findByIdAndUpdate(bob.user.id, {
    $addToSet: { friends: alice.user.id },
  });

  const stored = await getStorage().put(Buffer.from('cipher-react'), 'stories/react-test.enc', 'application/octet-stream', alice.user.id);
  const story = await Story.create({
    user: alice.user.id,
    mediaType: 'image',
    filename: 'react-test.enc',
    mimetype: 'image/png',
    size: 12,
    storagePath: stored.key,
    storageProvider: stored.provider,
    expiresAt: new Date(Date.now() + 60 * 60 * 1000),
    sealed: true,
    audience: { mode: 'friends', users: [] },
    contentIv: 'test-iv',
    envelopes: [
      {
        user: alice.user.id,
        ciphertext: 'a',
        nonce: 'b',
        ephemeralPublicKey: '1'.repeat(64),
        targetPublicKey: alice.user.publicKeys[0].toLowerCase(),
      },
      {
        user: bob.user.id,
        ciphertext: 'a',
        nonce: 'b',
        ephemeralPublicKey: '2'.repeat(64),
        targetPublicKey: bob.user.publicKeys[0].toLowerCase(),
      },
    ],
  });

  // Owner cannot react to own status
  const selfReact = await fetchJson(`${ctx.base}/stories/${story.id}/react`, {
    method: 'POST',
    headers: authHeaders(alice.token),
    body: JSON.stringify({ emoji: '😍' }),
  });
  assert.equal(selfReact.status, 403);

  // Invalid emoji rejected
  const badEmoji = await fetchJson(`${ctx.base}/stories/${story.id}/react`, {
    method: 'POST',
    headers: authHeaders(bob.token),
    body: JSON.stringify({ emoji: '💩' }),
  });
  assert.equal(badEmoji.status, 400);

  // Bob views and reacts, then replaces reaction
  await fetchJson(`${ctx.base}/stories/${story.id}/view`, {
    method: 'POST',
    headers: authHeaders(bob.token),
  });
  const firstReact = await fetchJson(`${ctx.base}/stories/${story.id}/react`, {
    method: 'POST',
    headers: authHeaders(bob.token),
    body: JSON.stringify({ emoji: '😍' }),
  });
  assert.equal(firstReact.status, 200);
  assert.equal(firstReact.body.data.emoji, '😍');

  const secondReact = await fetchJson(`${ctx.base}/stories/${story.id}/react`, {
    method: 'POST',
    headers: authHeaders(bob.token),
    body: JSON.stringify({ emoji: '💯' }),
  });
  assert.equal(secondReact.status, 200);
  assert.equal(secondReact.body.data.emoji, '💯');

  // Non-owner gets 403 on viewers list
  const nonOwnerViewers = await fetchJson(`${ctx.base}/stories/${story.id}/viewers`, {
    headers: authHeaders(bob.token),
  });
  assert.equal(nonOwnerViewers.status, 403);

  // Owner sees Bob's single replaced reaction in viewers list
  const ownerViewers = await fetchJson(`${ctx.base}/stories/${story.id}/viewers`, {
    headers: authHeaders(alice.token),
  });
  assert.equal(ownerViewers.status, 200);
  assert.equal(ownerViewers.body.data.viewers.length, 1);
  assert.equal(ownerViewers.body.data.viewers[0].reaction, '💯');
});

test('[STATUS] per-status audience friends_except excludes user on list, getById, and react', async () => {
  const stored = await getStorage().put(Buffer.from('cipher-aud'), 'stories/aud-test.enc', 'application/octet-stream', alice.user.id);
  const story = await Story.create({
    user: alice.user.id,
    mediaType: 'image',
    filename: 'aud-test.enc',
    mimetype: 'image/png',
    size: 10,
    storagePath: stored.key,
    storageProvider: stored.provider,
    expiresAt: new Date(Date.now() + 60 * 60 * 1000),
    sealed: true,
    audience: { mode: 'friends_except', users: [bob.user.id] },
    contentIv: 'test-iv',
    envelopes: [
      {
        user: alice.user.id,
        ciphertext: 'a',
        nonce: 'b',
        ephemeralPublicKey: '1'.repeat(64),
        targetPublicKey: alice.user.publicKeys[0].toLowerCase(),
      },
    ],
  });

  const listRes = await fetchJson(`${ctx.base}/stories`, {
    headers: authHeaders(bob.token),
  });
  assert.equal(listRes.status, 200);
  assert.equal(listRes.body.data.some((s) => String(s.id) === String(story.id)), false);

  const getRes = await fetchJson(`${ctx.base}/stories/${story.id}`, {
    headers: authHeaders(bob.token),
  });
  assert.equal(getRes.status, 404);

  const reactRes = await fetchJson(`${ctx.base}/stories/${story.id}/react`, {
    method: 'POST',
    headers: authHeaders(bob.token),
    body: JSON.stringify({ emoji: '🎉' }),
  });
  assert.equal(reactRes.status, 404);
});
