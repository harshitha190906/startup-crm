import { Router } from 'express';
import { body, param } from 'express-validator';
import {
  getLeads,
  createLead,
  getLeadById,
  updateLead,
  updateLeadStatus,
  deleteLead,
  getLeadStats,
  getMonthlyStats,
  searchLeads,
} from '../controllers/leadController.js';
import { protect }   from '../middleware/auth.js';
import { validate }  from '../middleware/validate.js';

// ---------------------------------------------------------------------------
// routes/leadRoutes.js
//
// All routes in this file are private — the router-level protect middleware
// below enforces authentication before any handler runs.
//
// Mounted in server.js as:  app.use('/api/leads', leadRoutes)
//
// Full route map:
//   GET    /api/leads                → getLeads         (paginated + filtered list)
//   POST   /api/leads                → createLead
//   GET    /api/leads/stats          → getLeadStats     (dashboard stats)
//   GET    /api/leads/monthly-stats  → getMonthlyStats  (analytics chart)
//   GET    /api/leads/:id            → getLeadById
//   PUT    /api/leads/:id            → updateLead       (full update)
//   PATCH  /api/leads/:id/status     → updateLeadStatus (status only)
//   DELETE /api/leads/:id            → deleteLead
//
// Rate limiting note: In production, apply express-rate-limit at the router
// level (or per sensitive route) before deploying:
//
//   import rateLimit from 'express-rate-limit';
//   const leadsLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 200 });
//   router.use(leadsLimiter);
// ---------------------------------------------------------------------------

const router = Router();

// ---------------------------------------------------------------------------
// 🔒  Apply protect middleware to ALL routes in this router
//     Any request without a valid JWT is rejected here, before reaching
//     any controller or validation logic.
// ---------------------------------------------------------------------------
router.use(protect);

// ---------------------------------------------------------------------------
// Shared enum constants (mirror Lead.js schema — keep in sync)
// ---------------------------------------------------------------------------
const VALID_STATUSES = ['New', 'Contacted', 'Meeting Scheduled', 'Proposal Sent', 'Won', 'Lost'];
const VALID_SOURCES  = ['Website', 'Referral', 'LinkedIn', 'Cold Call', 'Email Campaign', 'Other'];

// ---------------------------------------------------------------------------
// Validation rule sets
// ---------------------------------------------------------------------------

/**
 * Rules for POST /api/leads  — all required fields present and valid.
 */
const createLeadRules = [
  body('name')
    .trim()
    .notEmpty()
    .withMessage('Lead name is required')
    .isLength({ min: 2, max: 100 })
    .withMessage('Name must be between 2 and 100 characters'),

  body('company')
    .trim()
    .notEmpty()
    .withMessage('Company name is required'),

  body('email')
    .trim()
    .notEmpty()
    .withMessage('Email is required')
    .isEmail()
    .withMessage('Email must be a valid email address')
    .normalizeEmail({ gmail_remove_dots: false }),

  body('phone')
    .optional({ nullable: true, checkFalsy: true })
    .trim(),

  body('status')
    .optional()
    .isIn(VALID_STATUSES)
    .withMessage(`Status must be one of: ${VALID_STATUSES.join(', ')}`),

  body('source')
    .optional()
    .isIn(VALID_SOURCES)
    .withMessage(`Source must be one of: ${VALID_SOURCES.join(', ')}`),

  body('notes')
    .optional({ nullable: true, checkFalsy: true })
    .trim()
    .isLength({ max: 1000 })
    .withMessage('Notes must not exceed 1000 characters'),
];

/**
 * Rules for PUT /api/leads/:id — same fields, all optional (partial update allowed).
 */
const updateLeadRules = [
  body('name')
    .optional()
    .trim()
    .isLength({ min: 2, max: 100 })
    .withMessage('Name must be between 2 and 100 characters'),

  body('company')
    .optional()
    .trim()
    .notEmpty()
    .withMessage('Company name cannot be empty'),

  body('email')
    .optional()
    .trim()
    .isEmail()
    .withMessage('Email must be a valid email address')
    .normalizeEmail({ gmail_remove_dots: false }),

  body('phone')
    .optional({ nullable: true, checkFalsy: true })
    .trim(),

  body('status')
    .optional()
    .isIn(VALID_STATUSES)
    .withMessage(`Status must be one of: ${VALID_STATUSES.join(', ')}`),

  body('source')
    .optional()
    .isIn(VALID_SOURCES)
    .withMessage(`Source must be one of: ${VALID_SOURCES.join(', ')}`),

  body('notes')
    .optional({ nullable: true, checkFalsy: true })
    .trim()
    .isLength({ max: 1000 })
    .withMessage('Notes must not exceed 1000 characters'),

  // Prevent client from re-assigning the owner via a PUT body
  body('owner')
    .not()
    .exists()
    .withMessage('Owner field cannot be changed'),
];

/**
 * Rules for PATCH /api/leads/:id/status — only status is accepted.
 */
const updateStatusRules = [
  body('status')
    .notEmpty()
    .withMessage('Status is required')
    .isIn(VALID_STATUSES)
    .withMessage(`Status must be one of: ${VALID_STATUSES.join(', ')}`),
];

/**
 * Param validation — reusable ObjectId format check for :id routes.
 * Catches malformed IDs before they hit the DB and trigger a CastError.
 */
const idParamRule = [
  param('id')
    .isMongoId()
    .withMessage('Invalid lead ID format'),
];

// ---------------------------------------------------------------------------
// Static routes — must be declared BEFORE /:id routes to avoid Express
// matching 'stats' or 'monthly-stats' as an ObjectId param.
// ---------------------------------------------------------------------------

/**
 * @route   GET /api/leads/search
 * @desc    Autocomplete / quick search for leads
 * @access  Private
 * @query   q, limit
 */
router.get('/search', searchLeads);

/**
 * @route   GET /api/leads/stats
 * @desc    Aggregated statistics for the Dashboard StatsCards
 * @access  Private
 */
router.get('/stats', getLeadStats);
router.get('/stats/summary', getLeadStats);

/**
 * @route   GET /api/leads/monthly-stats
 * @desc    Monthly lead + won counts for the last 6 months (Analytics chart)
 * @access  Private
 */
router.get('/monthly-stats', getMonthlyStats);
router.get('/stats/monthly', getMonthlyStats);

// ---------------------------------------------------------------------------
// Collection routes
// ---------------------------------------------------------------------------

/**
 * @route   GET  /api/leads
 * @desc    Paginated, filterable, sortable list of the user's leads
 * @access  Private
 * @query   status, search, page, limit, sortBy, sortOrder
 */
router.get('/', getLeads);

/**
 * @route   POST /api/leads
 * @desc    Create a new lead (owner set to authenticated user)
 * @access  Private
 */
router.post('/', validate(createLeadRules), createLead);

// ---------------------------------------------------------------------------
// Resource routes  (:id)
// ---------------------------------------------------------------------------

/**
 * @route   GET /api/leads/:id
 * @desc    Fetch a single lead by ID (owner-scoped)
 * @access  Private
 */
router.get('/:id', validate(idParamRule), getLeadById);

/**
 * @route   PUT /api/leads/:id
 * @desc    Full/partial update of a lead (owner cannot be changed)
 * @access  Private
 */
router.put('/:id', validate([...idParamRule, ...updateLeadRules]), updateLead);

/**
 * @route   PATCH /api/leads/:id/status
 * @desc    Update only the pipeline status (Kanban drag-and-drop)
 * @access  Private
 */
router.patch('/:id/status', validate([...idParamRule, ...updateStatusRules]), updateLeadStatus);

/**
 * @route   DELETE /api/leads/:id
 * @desc    Permanently delete a lead (irreversible)
 * @access  Private
 */
router.delete('/:id', validate(idParamRule), deleteLead);

export default router;
