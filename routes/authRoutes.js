import { Router }                                       from 'express';
import { body }                                          from 'express-validator';
import { register, login, getProfile, updateProfile }   from '../controllers/authController.js';
import { protect }                                       from '../middleware/auth.js';
import { validate }                                      from '../middleware/validate.js';

// ---------------------------------------------------------------------------
// routes/authRoutes.js
//
// All authentication endpoints are grouped under the /api/auth prefix
// (mounted in server.js).
//
// Public routes  (no token required):
//   POST /api/auth/register
//   POST /api/auth/login
//
// Protected routes  (valid JWT required via `protect` middleware):
//   GET  /api/auth/me
//   PUT  /api/auth/me
//
// Rate limiting note: In production, wrap the Router with express-rate-limit
// before mounting it in server.js, or add it per-route for finer control.
// Example:
//
//   import rateLimit from 'express-rate-limit';
//   const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20 });
//   router.use(authLimiter);           // applies to all auth routes
//   // or:
//   router.post('/login', authLimiter, validate(loginRules), login);
// ---------------------------------------------------------------------------

const router = Router();

// ---------------------------------------------------------------------------
// Validation rule sets
// ---------------------------------------------------------------------------

/**
 * Validation rules applied to POST /register.
 *
 * Rules:
 *   • name     — required, string, 2–50 chars after trimming
 *   • email    — required, normalised to lowercase, valid email format
 *   • password — required, minimum 6 characters
 */
const registerRules = [
  body('name')
    .trim()
    .notEmpty()
    .withMessage('Name is required')
    .isLength({ min: 2, max: 50 })
    .withMessage('Name must be between 2 and 50 characters'),

  body('email')
    .trim()
    .notEmpty()
    .withMessage('Email is required')
    .isEmail()
    .withMessage('Email must be a valid email address')
    .normalizeEmail({ gmail_remove_dots: false }), // lowercase + canonical form

  body('password')
    .notEmpty()
    .withMessage('Password is required')
    .isLength({ min: 6 })
    .withMessage('Password must be at least 6 characters long'),
];

/**
 * Validation rules applied to POST /login.
 *
 * Intentionally lighter than register — we don't enforce complexity here
 * because we never want to expose *why* a login failed (user enumeration).
 * The controller sends the same generic "Invalid credentials" regardless.
 */
const loginRules = [
  body('email')
    .trim()
    .notEmpty()
    .withMessage('Email is required')
    .isEmail()
    .withMessage('Email must be a valid email address')
    .normalizeEmail({ gmail_remove_dots: false }),

  body('password')
    .notEmpty()
    .withMessage('Password is required'),
];

/**
 * Validation rules applied to PUT /me (profile update).
 *
 * All fields are optional — the controller only processes what is provided.
 */
const updateProfileRules = [
  body('name')
    .optional()
    .trim()
    .isLength({ min: 2, max: 50 })
    .withMessage('Name must be between 2 and 50 characters'),

  body('newPassword')
    .optional()
    .isLength({ min: 6 })
    .withMessage('New password must be at least 6 characters long'),

  body('currentPassword')
    .if(body('newPassword').exists())  // only required when changing password
    .notEmpty()
    .withMessage('Current password is required when setting a new password'),
];

// ---------------------------------------------------------------------------
// Route definitions
// ---------------------------------------------------------------------------

/**
 * @route   POST /api/auth/register
 * @desc    Create a new user account
 * @access  Public
 */
router.post('/register', validate(registerRules), register);

/**
 * @route   POST /api/auth/login
 * @desc    Authenticate user and return JWT
 * @access  Public
 */
router.post('/login', validate(loginRules), login);

/**
 * @route   GET /api/auth/me
 * @desc    Get the currently authenticated user's profile
 * @access  Private (requires valid JWT)
 */
router.get('/me', protect, getProfile);
router.get('/profile', protect, getProfile);

/**
 * @route   PUT /api/auth/me
 * @desc    Update name and/or password for the authenticated user
 * @access  Private (requires valid JWT)
 */
router.put('/me', protect, validate(updateProfileRules), updateProfile);
router.put('/profile', protect, validate(updateProfileRules), updateProfile);

export default router;
