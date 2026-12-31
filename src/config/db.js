import { attachDatabasePool } from '@vercel/functions';
import mongoose from 'mongoose';
import { ensureQuantumAIUser } from '../services/quantumAIUser.js';
import { ensureQuantumLogicsSystemUser } from '../services/quantumLogicsSystemUser.js';

// Serverless platforms (Vercel) reuse warm containers across invocations and
// call this on every request — cache the connection promise so we don't
// reconnect (or race concurrent connects) each time.
let connectionPromise;

// Every warm Vercel instance holds its own pool, and the driver's default of
// 100 sockets each can exhaust the Atlas free tier's 500-connection limit.
// Once that happens the primary refuses all clients and the API returns 503.
const CONNECT_OPTIONS = {
  maxPoolSize: Number(process.env.MONGODB_MAX_POOL_SIZE) || 5,
  maxIdleTimeMS: 5_000,
  // Fail well before the driver's 30s default so clients can retry.
  serverSelectionTimeoutMS: 8_000,
};

export function buildMongoUri() {
  if (process.env.MONGODB_URI) return process.env.MONGODB_URI;

  const { MONGODB_USER, MONGODB_PASSWORD, MONGODB_CLUSTER, MONGODB_DB } = process.env;
  if (!MONGODB_USER || !MONGODB_PASSWORD || !MONGODB_CLUSTER) {
    throw new Error('Set MONGODB_URI, or MONGODB_USER + MONGODB_PASSWORD + MONGODB_CLUSTER');
  }
  const user = encodeURIComponent(MONGODB_USER);
  const password = encodeURIComponent(MONGODB_PASSWORD);
  return `mongodb+srv://${user}:${password}@${MONGODB_CLUSTER}/${MONGODB_DB || ''}?retryWrites=true&w=majority&appName=Cluster0`;
}

export function resetConnectionPromise() {
  connectionPromise = undefined;
}

export function connectDB() {
  if (mongoose.connection.readyState === 0) {
    connectionPromise = undefined;
  }
  if (!connectionPromise) {
    const uri = buildMongoUri();
    connectionPromise = mongoose
      .connect(uri, CONNECT_OPTIONS)
      .then(async () => {
        // Closes idle sockets before Vercel suspends the instance; a suspended
        // instance would otherwise keep them open on the database.
        if (process.env.VERCEL) attachDatabasePool(mongoose.connection.getClient());
        await Promise.all([ensureQuantumAIUser(), ensureQuantumLogicsSystemUser()]);
        console.log(`MongoDB connected: ${mongoose.connection.host}/${mongoose.connection.name}`);
      })
      .catch((err) => {
        connectionPromise = undefined; // allow retry on next invocation
        throw err;
      });
  }
  return connectionPromise;
}
