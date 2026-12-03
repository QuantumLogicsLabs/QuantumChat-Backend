import Story from '../models/Story.js';
import { emitStoryNew } from '../controllers/storyController.js';
import { sendStoryMentionMessages } from '../services/storyMentionMessages.js';

/**
 * Publish scheduled stories whose publishAt has arrived.
 * Emits story:new for each newly published story.
 */
export async function publishDueStories(io) {
  const now = new Date();
  const due = await Story.find({
    status: 'scheduled',
    publishAt: { $lte: now },
  })
    .limit(50)
    .populate('user', 'username avatarPath')
    .populate('mentions.user', 'username avatarPath');

  if (!due.length) return 0;

  let published = 0;
  for (const story of due) {
    const ttl = story.ttlMs || Story.ttlMs;
    const claimed = await Story.findOneAndUpdate(
      {
        _id: story._id,
        status: 'scheduled',
        publishAt: { $lte: now },
      },
      {
        $set: {
          status: 'published',
          publishAt: story.publishAt || now,
          expiresAt: new Date(now.getTime() + ttl),
        },
      },
      { new: true },
    );
    if (!claimed) continue;
    published += 1;

    if (io) {
      await emitStoryNew(io, claimed);
    }

    await sendStoryMentionMessages(io, story);
  }

  return published;
}

export async function runStoryPublishJobs(io) {
  try {
    return await publishDueStories(io);
  } catch (err) {
    console.error('publishDueStories failed:', err.message);
    return 0;
  }
}