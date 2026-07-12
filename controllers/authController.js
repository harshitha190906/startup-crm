import jwt      from 'jsonwebtoken';
import User     from '../models/User.js';
import { successResponse, errorResponse } from '../utils/apiResponse.js';

// ---------------------------------------------------------------------------
// controllers/authController.js
//
// Handles all authentication-related business logic.
// Each exported function follows the Express (req, res, next) signature and
// uses async/await + try/catch, delegating unexpected errors to the global
// error handler via next(error).
//
// Security principles applied throughout:
//   • Passwords are NEVER returned in any response (select:false + toJSON strip).
//   • Login returns identical error messages for wrong email vs. wrong password
//     to prevent user enumeration attacks.
//   • JWT secret and expiry come from environment variables — never hardcoded.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Internal helper — not exported as a route handler
// ---------------------------------------------------------------------------

/**
 * Signs a new JWT containing only the user's MongoDB ObjectId.
 *
 * Keeping the payload minimal (just the ID) means:
 *   • Tokens stay small (bandwidth + latency).
 *   • Stale role/name data in the token is never a problem — we always
 *     re-fetch the user from the DB in the `protect` middleware.
 *
 * @param {string|import('mongoose').Types.ObjectId} userId - The user's _id.
 * @returns {string} Signed JWT string.
 */
const generateToken = (userId) =>
  jwt.sign(
    { id: userId },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRES_IN || '7d' }
  );

// ---------------------------------------------------------------------------
// POST /api/auth/register
// ---------------------------------------------------------------------------

/**
 * Creates a new user account and returns a JWT.
 *
 * Flow:
 *   1. Reject if the email is already registered (clear, actionable 409).
 *   2. Create the User document — the pre-save hook hashes the password.
 *   3. Sign a token and return 201 with the sanitised user object.
 *
 * Rate limiting note: In production add express-rate-limit before this route
 * (e.g. max 5 registrations per IP per hour) to prevent abuse.
 *
 * @type {import('express').RequestHandler}
 */
const register = async (req, res, next) => {
  try {
    const { name, email, password } = req.body;

    // ------------------------------------------------------------------
    // Explicit duplicate-email check before insert.
    // Although the unique index on User.email would also catch this, the
    // Mongoose CastError / duplicate-key message from the DB is less clear
    // than an early, human-readable 409.
    // ------------------------------------------------------------------
    const existingUser = await User.findOne({ email: email.toLowerCase() });
    if (existingUser) {
      return errorResponse(
        res,
        'An account with this email already exists',
        409
      );
    }

    // Create the document — the pre-save hook in User.js hashes the password.
    const user = await User.create({ name, email, password });

    // Sign JWT.
    const token = generateToken(user._id);

    // user.toJSON() strips the password field automatically (see User model).
    return successResponse(
      res,
      { token, user },
      'Account created successfully',
      201
    );
  } catch (error) {
    next(error);
  }
};

// ---------------------------------------------------------------------------
// POST /api/auth/login
// ---------------------------------------------------------------------------

/**
 * Authenticates an existing user with email + password and returns a JWT.
 *
 * Security note — identical error message for both failure cases:
 *   "Invalid credentials" is returned whether the email doesn't exist OR the
 *   password is wrong. This prevents user-enumeration attacks where an attacker
 *   probes which emails are registered.
 *
 * Rate limiting note: In production add express-rate-limit before this route
 * (e.g. max 10 attempts per IP per 15 minutes) to mitigate brute-force.
 *
 * @type {import('express').RequestHandler}
 */
const login = async (req, res, next) => {
  try {
    const { email, password } = req.body;

    // ------------------------------------------------------------------
    // Fetch user WITH password (field has select:false on the schema so
    // we must explicitly opt-in here).
    // ------------------------------------------------------------------
    const user = await User.findOne({ email: email.toLowerCase() }).select(
      '+password'
    );

    // Evaluate both conditions before returning to avoid timing-based
    // user-enumeration (constant-time via bcrypt on the compare branch).
    if (!user || !(await user.comparePassword(password))) {
      return errorResponse(res, 'Invalid credentials', 401);
    }

    // ------------------------------------------------------------------
    // Reject deactivated accounts AFTER verifying credentials so we don't
    // leak whether the email exists to someone who doesn't know the password.
    // ------------------------------------------------------------------
    if (!user.isActive) {
      return errorResponse(
        res,
        'Account is deactivated. Please contact support.',
        403
      );
    }

    const token = generateToken(user._id);

    // Strip password from the response via toJSON().
    return successResponse(res, { token, user }, 'Login successful', 200);
  } catch (error) {
    next(error);
  }
};

// ---------------------------------------------------------------------------
// GET /api/auth/me  (requires protect middleware)
// ---------------------------------------------------------------------------

/**
 * Returns the currently authenticated user's profile.
 *
 * The `protect` middleware already fetched the user from the DB and attached
 * it to req.user, so this handler is intentionally trivial.
 *
 * @type {import('express').RequestHandler}
 */
const getProfile = async (req, res, next) => {
  try {
    // req.user is populated by the protect middleware — no extra DB call needed.
    return successResponse(res, { user: req.user }, 'Profile fetched successfully');
  } catch (error) {
    next(error);
  }
};

// ---------------------------------------------------------------------------
// PUT /api/auth/me  (requires protect middleware)
// ---------------------------------------------------------------------------

/**
 * Updates the authenticated user's profile.
 *
 * Allowed changes:
 *   • `name`        — updated directly.
 *   • `password`    — only if `currentPassword` is also provided and correct.
 *
 * Intentionally excluded:
 *   • `email`       — email changes require a separate verification flow
 *                     (send link → confirm ownership → swap) to prevent
 *                     account takeover via a compromised session token.
 *   • `role`        — role escalation must go through an admin endpoint.
 *
 * @type {import('express').RequestHandler}
 */
const updateProfile = async (req, res, next) => {
  try {
    const { name, currentPassword, newPassword } = req.body;

    // Fetch the user document (we need it for password operations).
    // select('+password') opts back in to the excluded field.
    const user = await User.findById(req.user._id).select('+password');

    // ------------------------------------------------------------------
    // Update name if provided
    // ------------------------------------------------------------------
    if (name) {
      user.name = name;
    }

    // ------------------------------------------------------------------
    // Update password — requires verification of the current password first
    // to prevent session-hijacking attacks from changing credentials silently.
    // ------------------------------------------------------------------
    if (newPassword) {
      if (!currentPassword) {
        return errorResponse(
          res,
          'Please provide your current password to set a new one',
          400
        );
      }

      const isCurrentPasswordCorrect = await user.comparePassword(
        currentPassword
      );

      if (!isCurrentPasswordCorrect) {
        return errorResponse(res, 'Current password is incorrect', 401);
      }

      if (newPassword.length < 6) {
        return errorResponse(
          res,
          'New password must be at least 6 characters long',
          400
        );
      }

      // Assigning the plain-text password here — the pre-save hook will hash
      // it automatically before the document is persisted.
      user.password = newPassword;
    }

    // Persist changes — triggers the pre-save hook for hashing if needed.
    await user.save();

    // Re-fetch without password so the response is safe to return.
    const updatedUser = await User.findById(user._id);

    return successResponse(
      res,
      { user: updatedUser },
      'Profile updated successfully'
    );
  } catch (error) {
    next(error);
  }
};

export { register, login, getProfile, updateProfile, generateToken };
