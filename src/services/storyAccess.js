import User from '../models/User.js';

export function resolveStoryAudiencePolicy(owner, story) {
  if (story?.audience?.mode) {
    return {
      mode: story.audience.mode,
      users: (story.audience.users || []).map((id) => String(id?._id || id)),
    };
  }
  const mode = owner?.privacy?.story || 'everyone';
  const users =
    mode === 'selected'
      ? (owner?.privacy?.storyViewers || []).map((id) => String(id?._id || id))
      : mode === 'friends_except'
        ? (owner?.privacy?.storyExcludedViewers || []).map((id) => String(id?._id || id))
        : [];
  return { mode, users };
}

export async function viewerCanAccessStory(story, viewerId, ownerDoc = null) {
  const ownerId = String(story.user?._id || story.user);
  if (ownerId === String(viewerId)) return true;

  const owner =
    ownerDoc ||
    (story.user && typeof story.user === 'object' && story.user.privacy
      ? story.user
      : await User.findById(ownerId).select('friends privacy'));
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

export function storyHasViewerEnvelope(story, viewerId) {
  if (!story.sealed) return true;
  return (story.envelopes || []).some((envelope) => String(envelope.user?._id || envelope.user) === String(viewerId));
}
