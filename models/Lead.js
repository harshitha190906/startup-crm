import mongoose from 'mongoose';

const { Schema, model } = mongoose;

// ---------------------------------------------------------------------------
// Email validation regex — same pragmatic subset used in User.js
// ---------------------------------------------------------------------------
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * @typedef {Object} LeadSchemaFields
 *
 * Mongoose schema that represents a sales lead tracked inside the CRM.
 * Every lead must belong to exactly one User (the `owner`) who created it.
 *
 * Status lifecycle (typical happy path):
 *   New → Contacted → Meeting Scheduled → Proposal Sent → Won
 *                                                        ↘ Lost
 */
const leadSchema = new Schema(
  {
    /**
     * Full name of the lead / prospect person.
     * @type {String}
     * @required
     * @minlength 2
     * @maxlength 100
     */
    name: {
      type: String,
      required: [true, 'Lead name is required'],
      trim: true,
      minlength: [2, 'Lead name must be at least 2 characters long'],
      maxlength: [100, 'Lead name must not exceed 100 characters'],
    },

    /**
     * Name of the company or organisation the lead is associated with.
     * @type {String}
     * @required
     */
    company: {
      type: String,
      required: [true, 'Company name is required'],
      trim: true,
    },

    /**
     * Primary email address used to contact this lead.
     * Indexed separately (see bottom of file) for fast single-field lookups.
     * @type {String}
     * @required
     */
    email: {
      type: String,
      required: [true, 'Lead email address is required'],
      trim: true,
      validate: {
        validator: (value) => EMAIL_REGEX.test(value),
        message: 'Email must be a valid email address (e.g. contact@company.com)',
      },
    },

    /**
     * Optional phone number for voice / SMS outreach.
     * Stored as a string to preserve formatting (e.g. "+1-800-555-0100"),
     * country codes, and leading zeros that would be lost with a Number type.
     * @type {String}
     * @optional
     */
    phone: {
      type: String,
      trim: true,
      default: null,
    },

    /**
     * Current stage of this lead in the sales pipeline.
     * Must match exactly one of the six values understood by the frontend
     * Kanban / list views — do NOT change these strings without a coordinated
     * frontend update.
     *
     * Allowed values:
     *  - 'New'               : Lead captured, no action taken yet.
     *  - 'Contacted'         : First outreach email / call completed.
     *  - 'Meeting Scheduled' : A discovery / demo call is booked.
     *  - 'Proposal Sent'     : A formal proposal/quote has been delivered.
     *  - 'Won'               : Deal closed successfully. 🎉
     *  - 'Lost'              : Lead went cold or chose a competitor.
     *
     * @type {String}
     * @default 'New'
     */
    status: {
      type: String,
      enum: {
        values: [
          'New',
          'Contacted',
          'Meeting Scheduled',
          'Proposal Sent',
          'Won',
          'Lost',
        ],
        message:
          "Status must be one of: 'New', 'Contacted', 'Meeting Scheduled', 'Proposal Sent', 'Won', 'Lost'",
      },
      default: 'New',
    },

    /**
     * Marketing channel or origin through which this lead was acquired.
     * Must match exactly one of the six values known to the frontend filter
     * dropdowns.
     *
     * Allowed values:
     *  - 'Website'        : Organic inbound from the company website.
     *  - 'Referral'       : Recommended by an existing customer or partner.
     *  - 'LinkedIn'       : Outbound or inbound via LinkedIn.
     *  - 'Cold Call'      : SDR cold-call outreach.
     *  - 'Email Campaign' : Marketing email sequence / newsletter.
     *  - 'Other'          : Any channel not covered above.
     *
     * @type {String}
     * @default 'Website'
     */
    source: {
      type: String,
      enum: {
        values: [
          'Website',
          'Referral',
          'LinkedIn',
          'Cold Call',
          'Email Campaign',
          'Other',
        ],
        message:
          "Source must be one of: 'Website', 'Referral', 'LinkedIn', 'Cold Call', 'Email Campaign', 'Other'",
      },
      default: 'Website',
    },

    /**
     * Free-form notes about the lead — call summaries, context, next steps, etc.
     * Capped at 1 000 characters to keep documents lean; encourage users to
     * link to external docs for longer content.
     * @type {String}
     * @optional
     * @maxlength 1000
     */
    notes: {
      type: String,
      trim: true,
      maxlength: [1000, 'Notes must not exceed 1 000 characters'],
      default: '',
    },

    /**
     * Reference to the User who owns / created this lead.
     * Used to scope all lead queries so that users only see their own leads
     * (unless they are admins).  The compound index on (owner, status) at
     * the bottom of this file makes these filtered fetches extremely fast.
     * @type {mongoose.Schema.Types.ObjectId}
     * @ref 'User'
     * @required
     */
    owner: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      required: [true, 'Lead must be associated with an owner (User)'],
    },

    // NOTE: createdAt and updatedAt are injected by { timestamps: true } below.
  },
  {
    /**
     * Automatically maintains `createdAt` and `updatedAt` Date fields.
     * `createdAt` is also used by the `age` virtual (see below).
     */
    timestamps: true,

    /**
     * Ensure virtual fields (like `age`) are included when the document is
     * serialised to JSON or a plain object — e.g. for API responses.
     */
    toJSON: { virtuals: true },
    toObject: { virtuals: true },
  }
);

// ---------------------------------------------------------------------------
// Virtual fields
// ---------------------------------------------------------------------------

/**
 * Computed number of whole days that have elapsed since the lead was created.
 *
 * Useful for analytics dashboards (e.g. "leads > 30 days old") and
 * calculating average time-to-close without storing a redundant field.
 *
 * Returns `null` if `createdAt` is somehow absent (edge case during
 * in-memory test construction before first save).
 *
 * @returns {number | null} Age of the lead in full days, or `null`.
 *
 * @example
 * const lead = await Lead.findById(id);
 * console.log(`Lead is ${lead.age} day(s) old`);
 */
leadSchema.virtual('age').get(function computeAgeDays() {
  if (!this.createdAt) return null;
  const MS_PER_DAY = 1000 * 60 * 60 * 24;
  return Math.floor((Date.now() - this.createdAt.getTime()) / MS_PER_DAY);
});

// ---------------------------------------------------------------------------
// Indexes
// ---------------------------------------------------------------------------

/**
 * Compound index on `owner` + `status`.
 *
 * The most common query pattern in the CRM is:
 *   Lead.find({ owner: userId, status: 'New' })
 *
 * A compound index where `owner` is the leading key means MongoDB can satisfy
 * both equality predicates in a single IXSCAN, avoiding a full collection scan
 * even as the leads collection grows to millions of documents.
 *
 * `background: true` builds the index without blocking reads/writes on an
 * already-populated collection (relevant for migrations / first deploy).
 */
leadSchema.index({ owner: 1, status: 1 }, { background: true });

/**
 * Compound index on `owner` + `createdAt`.
 *
 * Essential for monthly/statistics queries and default paginated leads fetch
 * sorted by createdAt desc with owner isolation.
 */
leadSchema.index({ owner: 1, createdAt: -1 }, { background: true });

/**
 * Compound index on `owner` + `source`.
 *
 * Supports fast source-filtered queries combined with owner isolation.
 */
leadSchema.index({ owner: 1, source: 1 }, { background: true });

/**
 * Single-field index on `email`.
 *
 * Enables O(log n) lookups when deduplicating leads or performing a
 * "find by email" search, which are frequent operations in lead-import flows.
 */
leadSchema.index({ email: 1 }, { background: true });

// ---------------------------------------------------------------------------
// Model & named schema export
// ---------------------------------------------------------------------------

/** Compiled Mongoose model for the `leads` collection. */
const Lead = model('Lead', leadSchema);

export { leadSchema };
export default Lead;
