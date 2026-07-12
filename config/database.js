import mongoose from 'mongoose';
import 'dotenv/config';

// ---------------------------------------------------------------------------
// connectDB
// ---------------------------------------------------------------------------

/**
 * Establishes a connection to MongoDB Atlas using the URI stored in the
 * `MONGODB_URI` environment variable.
 *
 * Call this once at startup (in server.js) before `app.listen()`.
 * The function exits the process with code 1 on any fatal connection error so
 * that the host process manager (PM2, Docker, etc.) can restart the service.
 *
 * @async
 * @returns {Promise<void>}
 *
 * @example
 * // server.js
 * import connectDB from './config/database.js';
 * await connectDB();
 */
const connectDB = async () => {
  try {
    // -----------------------------------------------------------------------
    // Mongoose 9 / MongoDB driver 6 removed the legacy connection options
    // (useNewUrlParser, useUnifiedTopology) — the unified topology is the only
    // engine available now, so no options object is needed.
    // -----------------------------------------------------------------------
    const conn = await mongoose.connect(process.env.MONGODB_URI);

    // Log the host so it's clear which cluster / replica-set we're talking to.
    console.log(`✅  MongoDB Atlas Connected: ${conn.connection.host}`);
  } catch (error) {
    // Log the full error object for debugging, then terminate immediately.
    // Continuing without a DB connection would leave every request broken.
    console.error('❌  MongoDB connection failed:', error);
    process.exit(1);
  }
};

export default connectDB;
