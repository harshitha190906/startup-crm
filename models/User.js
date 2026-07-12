import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';

const { Schema, model } = mongoose;

// ---------------------------------------------------------------------------
// Email validation regex — RFC-5321 compatible, pragmatic subset
// ---------------------------------------------------------------------------
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * @typedef {Object} UserSchemaFields
 *
 * Mongoose schema that represents an authenticated user of the CRM.
 * Passwords are NEVER stored as plain text — the pre-save hook below
 * hashes them automatically with bcryptjs before every write.
 */
const userSchema = new Schema(
  {
    /**
     * Full display name of the user.
     * @type {String}
     * @required
     * @minlength 2
     * @maxlength 50
     */
    name: {
      type: String,
      required: [true, 'Name is required'],
      trim: true,
      minlength: [2, 'Name must be at least 2 characters long'],
      maxlength: [50, 'Name must not exceed 50 characters'],
    },

    /**
     * Unique email address used for authentication and identification.
     * Stored in lowercase to prevent duplicate accounts that differ only
     * in casing (e.g. "User@Example.com" vs "user@example.com").
     * @type {String}
     * @required
     * @unique
     */
    email: {
      type: String,
      required: [true, 'Email address is required'],
      unique: true,
      lowercase: true,
      trim: true,
      validate: {
        validator: (value) => EMAIL_REGEX.test(value),
        message: 'Email must be a valid email address (e.g. user@example.com)',
      },
    },

    /**
     * Bcrypt-hashed password for the user.
     * The pre-save middleware handles hashing automatically — callers
     * should always set this field to the *plain-text* password and let
     * Mongoose handle the rest.
     * @type {String}
     * @required
     * @minlength 6
     */
    password: {
      type: String,
      required: [true, 'Password is required'],
      minlength: [6, 'Password must be at least 6 characters long'],
      // Excluded from all query results by default — opt-in with .select('+password')
      // so the hash is never accidentally leaked in API responses.
      select: false,
    },

    /**
     * Access-control role assigned to the user.
     *  - 'admin' : full access to all resources across all users.
     *  - 'user'  : restricted to their own leads and profile data.
     * @type {String}
     * @default 'user'
     */
    role: {
      type: String,
      enum: {
        values: ['admin', 'user'],
        message: "Role must be either 'admin' or 'user'",
      },
      default: 'user',
    },

    /**
     * Soft-delete / suspension flag.
     * When set to false the user cannot log in even if credentials are valid.
     * Defaults to true so every newly registered user is immediately active.
     * @type {Boolean}
     * @default true
     */
    isActive: {
      type: Boolean,
      default: true,
    },

    // NOTE: createdAt and updatedAt are injected automatically by the
    //       { timestamps: true } option below — no manual field needed.
  },
  {
    /**
     * Automatically adds `createdAt` and `updatedAt` Date fields that
     * Mongoose manages on every insert / update operation.
     */
    timestamps: true,
  }
);

// ---------------------------------------------------------------------------
// Pre-save middleware — hash password if it was modified
// ---------------------------------------------------------------------------

/**
 * Mongoose pre-save hook that transparently hashes the `password` field
 * before any insert or update that touches it.
 *
 * Using 10 salt rounds gives a good balance between security and performance
 * on commodity hardware (≈ 100 ms per hash), making brute-force impractical.
 *
 * @this {import('mongoose').Document & UserSchemaFields}
 */
userSchema.pre('save', async function hashPasswordIfModified() {
  // Only re-hash when the password field has actually changed.
  // This prevents unnecessary work on unrelated saves (e.g. updating name).
  if (!this.isModified('password')) return;

  const SALT_ROUNDS = 10;
  this.password = await bcrypt.hash(this.password, SALT_ROUNDS);
});

// ---------------------------------------------------------------------------
// Instance methods
// ---------------------------------------------------------------------------

/**
 * Compares a plain-text candidate password against the stored bcrypt hash.
 *
 * @param {string} candidatePassword - The plain-text password to verify.
 * @returns {Promise<boolean>} Resolves to `true` if the passwords match,
 *   `false` otherwise.
 *
 * @example
 * const isMatch = await user.comparePassword('mySecret123');
 * if (!isMatch) throw new Error('Invalid credentials');
 */
userSchema.methods.comparePassword = async function comparePassword(
  candidatePassword
) {
  return bcrypt.compare(candidatePassword, this.password);
};

// ---------------------------------------------------------------------------
// toJSON transform — strip sensitive fields from serialised output
// ---------------------------------------------------------------------------

/**
 * Override the default `toJSON` serialiser so that the `password` hash is
 * never included when a User document is sent over the wire (e.g. in an API
 * response or `JSON.stringify` call).
 *
 * @returns {Object} A plain object representation of the document without
 *   the `password` field.
 */
userSchema.methods.toJSON = function sanitiseForJson() {
  const userObject = this.toObject();
  delete userObject.password;
  return userObject;
};

// ---------------------------------------------------------------------------
// Model & named schema export
// ---------------------------------------------------------------------------

/** Compiled Mongoose model for the `users` collection. */
const User = model('User', userSchema);

export { userSchema };
export default User;
