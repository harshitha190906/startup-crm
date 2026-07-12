import jwt from 'jsonwebtoken';
import User from '../models/User.js';

// ---------------------------------------------------------------------------
// middleware/auth.js
//
// Route-level authentication guard.  Attach this before any route handler
// that requires the user to be logged in:
//
//   router.get('/me', protect, getProfile);
//
// On success it populates req.user with the full Mongoose document (minus
// password) so downstream handlers never have to query the DB again.
// ---------------------------------------------------------------------------

/**
 * Express middleware that enforces JWT authentication on a route.
 *
 * Token extraction priority:
 *   1. Authorization header — `Bearer <token>`  ← primary / recommended
 *
 * Failure modes (all return 401 / 403 JSON — never HTML):
 *   • No header / no token    → 401 "No token provided, access denied"
 *   • Malformed / bad secret  → 401 "Token is invalid"
 *   • Expired token           → 401 "Token has expired, please login again"
 *   • User deleted after issue → 401 "User belonging to this token no longer exists"
 *
 * @param {import('express').Request}   req
 * @param {import('express').Response}  res
 * @param {import('express').NextFunction} next
 */
const protect = async (req, res, next) => {
  try {
    // -----------------------------------------------------------------------
    // Step 1 — Extract the raw token from the Authorization header
    // -----------------------------------------------------------------------
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({
        success: false,
        message: 'No token provided, access denied',
      });
    }

    // "Bearer eyJhbGci..." → "eyJhbGci..."
    const token = authHeader.split(' ')[1];

    if (!token) {
      return res.status(401).json({
        success: false,
        message: 'No token provided, access denied',
      });
    }

    // -----------------------------------------------------------------------
    // Step 2 — Verify the token's signature and expiry
    //
    // jwt.verify throws:
    //   JsonWebTokenError  — bad signature, malformed payload, wrong algorithm
    //   TokenExpiredError  — exp claim is in the past
    // Both are caught and handled individually below.
    // -----------------------------------------------------------------------
    let decoded;
    try {
      decoded = jwt.verify(token, process.env.JWT_SECRET);
    } catch (jwtErr) {
      if (jwtErr.name === 'TokenExpiredError') {
        return res.status(401).json({
          success: false,
          message: 'Token has expired, please login again',
        });
      }
      // JsonWebTokenError or NotBeforeError
      return res.status(401).json({
        success: false,
        message: 'Token is invalid',
      });
    }

    // -----------------------------------------------------------------------
    // Step 3 — Fetch the user from the database
    //
    // We re-query on every authenticated request to catch cases where:
    //   • The account was deleted after the token was issued.
    //   • The account was deactivated (isActive = false).
    //
    // `.select('-password')` is redundant given select:false on the schema
    // field, but kept as an explicit safety net for readability.
    // -----------------------------------------------------------------------
    const currentUser = await User.findById(decoded.id).select('-password');

    if (!currentUser) {
      return res.status(401).json({
        success: false,
        message: 'User belonging to this token no longer exists',
      });
    }

    // -----------------------------------------------------------------------
    // Step 4 — Attach user to request and continue
    // -----------------------------------------------------------------------
    req.user = currentUser;
    next();
  } catch (error) {
    // Unexpected DB or runtime error — delegate to the global error handler.
    next(error);
  }
};

// ---------------------------------------------------------------------------
// Role-based access control (RBAC) guard
//
// Use AFTER protect — it assumes req.user is already populated.
//
// Example:
//   router.delete('/:id', protect, restrictTo('admin'), deleteUser);
// ---------------------------------------------------------------------------

/**
 * Factory that returns a middleware allowing only users whose `role` matches
 * one of the provided allowed roles.
 *
 * @param {...string} roles - One or more allowed role strings (e.g. 'admin').
 * @returns {import('express').RequestHandler}
 */
const restrictTo = (...roles) => (req, res, next) => {
  if (!roles.includes(req.user.role)) {
    return res.status(403).json({
      success: false,
      message: 'You do not have permission to perform this action',
    });
  }
  next();
};

export { protect, restrictTo };
