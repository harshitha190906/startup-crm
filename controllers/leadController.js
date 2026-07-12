import mongoose                                         from 'mongoose';
import Lead                                              from '../models/Lead.js';
import { successResponse, errorResponse, paginatedResponse } from '../utils/apiResponse.js';

// ---------------------------------------------------------------------------
// controllers/leadController.js
//
// Business logic for all Lead endpoints.
// Owner isolation is enforced on EVERY database operation by always including
// { owner: req.user._id } in the query filter — a user can never read, mutate,
// or delete another user's leads, regardless of URL params.
// ---------------------------------------------------------------------------

// Enum constants mirror Lead.js schema — single source used for validation here too
const VALID_STATUSES = ['New', 'Contacted', 'Meeting Scheduled', 'Proposal Sent', 'Won', 'Lost'];

// ---------------------------------------------------------------------------
// GET /api/leads
// ---------------------------------------------------------------------------

/**
 * Retrieves a paginated, filtered, and sorted list of leads for the
 * authenticated user.
 *
 * @query {string}  [status]    - Filter by pipeline status (must be a valid enum value or 'All').
 * @query {string}  [search]    - Case-insensitive substring match on name, company, or email.
 * @query {number}  [page=1]    - 1-based page number.
 * @query {number}  [limit=20]  - Documents per page (capped internally at 100).
 * @query {string}  [sortBy=createdAt]   - Field to sort by.
 * @query {string}  [sortOrder=desc]     - Sort direction: 'asc' | 'desc'.
 *
 * @returns {paginatedResponse} Array of Lead documents + pagination metadata.
 *
 * Side effects: none (read-only).
 */
const getLeads = async (req, res, next) => {
  try {
    const {
      page = 1,
      limit = 20,
      sortBy = 'createdAt',
      sortOrder = 'desc',
      status,
      search,
      source,
      dateFrom,
      dateTo,
    } = req.query;

    // Coerce to numbers and guard against invalid values
    const pageNum = Math.max(1, parseInt(page, 10) || 1);
    const limitNum = Math.min(100, Math.max(1, parseInt(limit, 10) || 20));
    const skip = (pageNum - 1) * limitNum;

    // ------------------------------------------------------------------
    // Build dynamic filter — owner isolation is mandatory
    // ------------------------------------------------------------------
    const filter = { owner: req.user._id };

    if (status && status !== 'All') {
      filter.status = status;
    }

    if (source && source !== 'All') {
      filter.source = source;
    }

    if (search && search.trim()) {
      const searchRegex = { $regex: search.trim(), $options: 'i' };
      filter.$or = [
        { name: searchRegex },
        { company: searchRegex },
        { email: searchRegex },
      ];
    }

    if (dateFrom) {
      const fromDate = new Date(dateFrom);
      if (!isNaN(fromDate.getTime())) {
        filter.createdAt = filter.createdAt || {};
        filter.createdAt.$gte = fromDate;
      }
    }

    if (dateTo) {
      const toDate = new Date(dateTo);
      if (!isNaN(toDate.getTime())) {
        filter.createdAt = filter.createdAt || {};
        filter.createdAt.$lte = toDate;
      }
    }

    // ------------------------------------------------------------------
    // Sort direction
    // ------------------------------------------------------------------
    const sortDirection = sortOrder === 'asc' ? 1 : -1;
    const sortObj = { [sortBy]: sortDirection };

    if (process.env.NODE_ENV === 'development') {
      console.log('[getLeads] filter:', JSON.stringify(filter), '| sort:', sortObj, '| skip:', skip, '| limit:', limitNum);
    }

    // ------------------------------------------------------------------
    // Execute query + count in parallel
    // ------------------------------------------------------------------
    const [leads, total] = await Promise.all([
      Lead.find(filter)
        .sort(sortObj)
        .skip(skip)
        .limit(limitNum)
        .populate('owner', 'name email'),
      Lead.countDocuments(filter),
    ]);

    const pages = Math.ceil(total / limitNum);
    const hasNext = pageNum < pages;
    const hasPrev = pageNum > 1;

    return res.status(200).json({
      success: true,
      data: leads,
      pagination: {
        total,
        page: pageNum,
        limit: limitNum,
        pages,
        hasNext,
        hasPrev,
      },
    });
  } catch (error) {
    next(error);
  }
};

// ---------------------------------------------------------------------------
// POST /api/leads
// ---------------------------------------------------------------------------

/**
 * Creates a new lead and assigns ownership to the authenticated user.
 *
 * @body {string} name    - Lead's full name (required, 2–100 chars).
 * @body {string} company - Company name (required).
 * @body {string} email   - Contact email (required, valid format).
 * @body {string} [phone] - Optional phone number.
 * @body {string} [status='New']     - Pipeline status enum.
 * @body {string} [source='Website'] - Acquisition channel enum.
 * @body {string} [notes]            - Free-form notes (max 1000 chars).
 *
 * @returns {201} Newly created Lead document.
 *
 * Side effects: inserts one document into the `leads` collection.
 */
const createLead = async (req, res, next) => {
  try {
    const { name, company, email, phone, status, source, notes } = req.body;

    if (process.env.NODE_ENV === 'development') {
      console.log(`[createLead] user=${req.user._id} | email=${email}`);
    }

    // The owner field is explicitly set from the authenticated session —
    // never trust a client-supplied owner value.
    const lead = await Lead.create({
      name,
      company,
      email,
      phone,
      status,
      source,
      notes,
      owner: req.user._id,
    });

    return successResponse(res, { lead }, 'Lead created successfully', 201);
  } catch (error) {
    next(error);
  }
};

// ---------------------------------------------------------------------------
// GET /api/leads/:id
// ---------------------------------------------------------------------------

/**
 * Retrieves a single lead by its MongoDB ObjectId.
 * Owner isolation: the query includes { owner: req.user._id } so a user
 * cannot fetch another user's lead even if they know its _id.
 *
 * @param {string} req.params.id - Lead ObjectId (validated by Mongoose CastError if malformed).
 *
 * @returns {200} Lead document.
 * @returns {404} If lead does not exist or does not belong to this user.
 *
 * Side effects: none (read-only).
 */
const getLeadById = async (req, res, next) => {
  try {
    if (process.env.NODE_ENV === 'development') {
      console.log(`[getLeadById] id=${req.params.id} user=${req.user._id}`);
    }

    const lead = await Lead.findOne({
      _id:   req.params.id,
      owner: req.user._id,
    }).populate('owner', 'name email');

    if (!lead) {
      return errorResponse(res, 'Lead not found', 404);
    }

    return successResponse(res, { lead }, 'Lead fetched successfully');
  } catch (error) {
    next(error);
  }
};

// ---------------------------------------------------------------------------
// PUT /api/leads/:id
// ---------------------------------------------------------------------------

/**
 * Updates any combination of fields on an existing lead.
 * The `owner` field is stripped from the update payload before the DB call
 * to prevent privilege escalation / lead hijacking.
 *
 * @param {string} req.params.id - Lead ObjectId.
 * @body   {Object} - Partial or full set of lead fields (owner is ignored).
 *
 * @returns {200} Updated Lead document (with validators re-run).
 * @returns {404} If lead does not exist or does not belong to this user.
 *
 * Side effects: updates one document; triggers Mongoose validators.
 */
const updateLead = async (req, res, next) => {
  try {
    if (process.env.NODE_ENV === 'development') {
      console.log(`[updateLead] id=${req.params.id} user=${req.user._id}`);
    }

    // Confirm the lead exists AND belongs to this user before touching it.
    const exists = await Lead.findOne({ _id: req.params.id, owner: req.user._id });
    if (!exists) {
      return errorResponse(res, 'Lead not found', 404);
    }

    // Strip owner from the payload — ownership cannot be transferred via this endpoint.
    const { owner: _ignored, ...updateFields } = req.body; // eslint-disable-line no-unused-vars

    const lead = await Lead.findOneAndUpdate(
      { _id: req.params.id, owner: req.user._id },
      { $set: updateFields },
      {
        new:            true,  // return the updated document
        runValidators:  true,  // re-run schema validators on the changed fields
      }
    );

    return successResponse(res, { lead }, 'Lead updated successfully');
  } catch (error) {
    next(error);
  }
};

// ---------------------------------------------------------------------------
// PATCH /api/leads/:id/status
// ---------------------------------------------------------------------------

/**
 * Targeted status-only update — a lightweight alternative to PUT for the
 * Kanban drag-and-drop flow where only the pipeline stage changes.
 *
 * Accepts only `{ status }` from the body; everything else is ignored.
 * Validates the status value against the enum before writing to the DB.
 *
 * @param {string} req.params.id - Lead ObjectId.
 * @body  {string} status        - One of the 6 valid pipeline stages.
 *
 * @returns {200} Updated Lead document.
 * @returns {400} If status is missing or not a valid enum value.
 * @returns {404} If lead does not exist or does not belong to this user.
 *
 * Side effects: updates the `status` field and `updatedAt` timestamp.
 */
const updateLeadStatus = async (req, res, next) => {
  try {
    const { status } = req.body;

    // Guard — status is required for this endpoint
    if (!status) {
      return errorResponse(res, 'Status is required', 400);
    }

    // Validate against the allowed enum values (mirrors Lead schema)
    if (!VALID_STATUSES.includes(status)) {
      return errorResponse(
        res,
        `Invalid status. Must be one of: ${VALID_STATUSES.join(', ')}`,
        400
      );
    }

    if (process.env.NODE_ENV === 'development') {
      console.log(`[updateLeadStatus] id=${req.params.id} → status=${status}`);
    }

    // Single-round-trip findOneAndUpdate — no separate existence check needed
    // because a null return already signals "not found or not owned".
    const lead = await Lead.findOneAndUpdate(
      { _id: req.params.id, owner: req.user._id },
      { $set: { status } },
      { new: true, runValidators: true }
    );

    if (!lead) {
      return errorResponse(res, 'Lead not found', 404);
    }

    return successResponse(res, { lead }, `Lead status updated to '${status}'`);
  } catch (error) {
    next(error);
  }
};

// ---------------------------------------------------------------------------
// DELETE /api/leads/:id
// ---------------------------------------------------------------------------

/**
 * Permanently deletes a lead.
 * Owner isolation is enforced in the query filter — a user cannot delete
 * another user's lead even with a valid ObjectId.
 *
 * @param {string} req.params.id - Lead ObjectId.
 *
 * @returns {200} Confirmation message.
 * @returns {404} If lead does not exist or does not belong to this user.
 *
 * Side effects: removes one document from the `leads` collection (irreversible).
 */
const deleteLead = async (req, res, next) => {
  try {
    if (process.env.NODE_ENV === 'development') {
      console.log(`[deleteLead] id=${req.params.id} user=${req.user._id}`);
    }

    const lead = await Lead.findOne({ _id: req.params.id, owner: req.user._id });

    if (!lead) {
      return errorResponse(res, 'Lead not found', 404);
    }

    // Instance-level delete so any pre/post 'deleteOne' hooks on the schema fire.
    await lead.deleteOne();

    return successResponse(res, null, 'Lead deleted successfully');
  } catch (error) {
    next(error);
  }
};

// ---------------------------------------------------------------------------
// GET /api/leads/stats
// ---------------------------------------------------------------------------

/**
 * Returns aggregated statistics for the authenticated user's leads.
 * Designed to power the Dashboard StatsCard components.
 *
 * Response shape:
 * ```json
 * {
 *   "totalLeads": 42,
 *   "wonLeads": 10,
 *   "lostLeads": 5,
 *   "activeLeads": 27,
 *   "conversionRate": "23.81",
 *   "byStatus": {
 *     "New": 8,
 *     "Contacted": 9,
 *     "Meeting Scheduled": 5,
 *     "Proposal Sent": 5,
 *     "Won": 10,
 *     "Lost": 5
 *   }
 * }
 * ```
 *
 * @returns {200} Stats object.
 *
 * Side effects: none (aggregation read-only).
 */
const getLeadStats = async (req, res, next) => {
  try {
    if (process.env.NODE_ENV === 'development') {
      console.log(`[getLeadStats] user=${req.user._id}`);
    }

    const now = new Date();
    // Boundaries for this calendar month in server's timezone
    const startOfThisMonth = new Date(now.getFullYear(), now.getMonth(), 1);
    const endOfThisMonth = new Date(now.getFullYear(), now.getMonth() + 1, 0, 23, 59, 59, 999);
    // Boundaries for last calendar month
    const startOfLastMonth = new Date(now.getFullYear(), now.getMonth() - 1, 1);
    const endOfLastMonth = new Date(now.getFullYear(), now.getMonth(), 0, 23, 59, 59, 999);

    const ownerId = new mongoose.Types.ObjectId(req.user._id);

    const statsResult = await Lead.aggregate([
      // Stage 1: restrict to owner's leads
      {
        $match: { owner: ownerId },
      },
      // Stage 2: Facet to run parallel aggregation pipelines
      {
        $facet: {
          totalCount: [
            { $count: 'count' },
          ],
          statusCounts: [
            { $group: { _id: '$status', count: { $sum: 1 } } },
          ],
          sourceCounts: [
            { $group: { _id: '$source', count: { $sum: 1 } } },
          ],
          thisMonthCount: [
            {
              $match: {
                createdAt: { $gte: startOfThisMonth, $lte: endOfThisMonth },
              },
            },
            { $count: 'count' },
          ],
          lastMonthCount: [
            {
              $match: {
                createdAt: { $gte: startOfLastMonth, $lte: endOfLastMonth },
              },
            },
            { $count: 'count' },
          ],
        },
      },
    ]);

    const rawStats = statsResult[0] || {};
    const totalLeads = rawStats.totalCount?.[0]?.count || 0;
    const thisMonthLeads = rawStats.thisMonthCount?.[0]?.count || 0;
    const lastMonthLeads = rawStats.lastMonthCount?.[0]?.count || 0;

    // Build zero-filled status breakdown map
    const statusBreakdown = VALID_STATUSES.reduce((acc, s) => {
      acc[s] = 0;
      return acc;
    }, {});
    if (rawStats.statusCounts) {
      rawStats.statusCounts.forEach(({ _id, count }) => {
        if (_id) statusBreakdown[_id] = count;
      });
    }

    // Build zero-filled source breakdown map
    const VALID_SOURCES = ['Website', 'Referral', 'LinkedIn', 'Cold Call', 'Email Campaign', 'Other'];
    const sourceBreakdown = VALID_SOURCES.reduce((acc, s) => {
      acc[s] = 0;
      return acc;
    }, {});
    if (rawStats.sourceCounts) {
      rawStats.sourceCounts.forEach(({ _id, count }) => {
        if (_id) sourceBreakdown[_id] = count;
      });
    }

    // Calculate conversionRate = (Won / Total) * 100 (rounded to 1 decimal place, handle division by zero)
    const wonLeads = statusBreakdown['Won'] || 0;
    const conversionRate = totalLeads > 0
      ? parseFloat(((wonLeads / totalLeads) * 100).toFixed(1))
      : 0.0;

    // Calculate growthRate = ((thisMonth - lastMonth) / lastMonth) * 100 (handle division by zero)
    let growthRate = 0.0;
    if (lastMonthLeads > 0) {
      growthRate = parseFloat((((thisMonthLeads - lastMonthLeads) / lastMonthLeads) * 100).toFixed(1));
    } else if (thisMonthLeads > 0) {
      growthRate = 100.0;
    } else {
      growthRate = 0.0;
    }

    const stats = {
      totalLeads,
      statusBreakdown,
      conversionRate,
      sourceBreakdown,
      thisMonthLeads,
      lastMonthLeads,
      growthRate,
    };

    return successResponse(res, { stats }, 'Lead stats fetched successfully');
  } catch (error) {
    next(error);
  }
};

// ---------------------------------------------------------------------------
// GET /api/leads/monthly-stats
// ---------------------------------------------------------------------------

/**
 * Returns a per-month breakdown of leads created in the last 6 months,
 * split by 'total' and 'won'.  Used by the Analytics bar chart.
 *
 * Response shape:
 * ```json
 * {
 *   "monthlyStats": [
 *     { "month": "Feb", "total": 12, "won": 3 },
 *     { "month": "Mar", "total": 8,  "won": 2 },
 *     ...
 *     { "month": "Jul", "total": 5,  "won": 1 }
 *   ]
 * }
 * ```
 *
 * Months with zero leads are included as { total: 0, won: 0 } so the chart
 * always renders 6 bars (no gaps in the x-axis).
 *
 * @returns {200} Array of 6 monthly stat objects, oldest → newest.
 *
 * Side effects: none (aggregation read-only).
 */
const getMonthlyStats = async (req, res, next) => {
  try {
    if (process.env.NODE_ENV === 'development') {
      console.log(`[getMonthlyStats] user=${req.user._id}`);
    }

    // Calculate the start of the window (6 months ago, beginning of that month)
    const now = new Date();
    const sixMonthsAgo = new Date(now.getFullYear(), now.getMonth() - 5, 1);

    const pipeline = [
      // Stage 1: owner isolation & date filtering
      {
        $match: {
          owner: new mongoose.Types.ObjectId(req.user._id),
          createdAt: { $gte: sixMonthsAgo },
        },
      },
      // Stage 2: group by year + month
      {
        $group: {
          _id: {
            year: { $year: '$createdAt' },
            month: { $month: '$createdAt' },
          },
          total: { $sum: 1 },
          won: {
            $sum: {
              $cond: [{ $eq: ['$status', 'Won'] }, 1, 0],
            },
          },
          lost: {
            $sum: {
              $cond: [{ $eq: ['$status', 'Lost'] }, 1, 0],
            },
          },
        },
      },
      // Stage 3: sort chronologically
      {
        $sort: { '_id.year': 1, '_id.month': 1 },
      },
    ];

    const rawResults = await Lead.aggregate(pipeline);

    // Build a keyed map from aggregation results: "2026-2" → { total, won, lost }
    const resultMap = {};
    rawResults.forEach(({ _id, total, won, lost }) => {
      resultMap[`${_id.year}-${_id.month}`] = { total, won, lost };
    });

    const MONTH_NAMES = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

    // Generate exactly 6 entries from sixMonthsAgo → now, filling gaps with zeros
    const monthlyStats = [];
    for (let i = 0; i < 6; i++) {
      const d = new Date(now.getFullYear(), now.getMonth() - 5 + i, 1);
      const key = `${d.getFullYear()}-${d.getMonth() + 1}`;
      const entry = resultMap[key] ?? { total: 0, won: 0, lost: 0 };

      const total = entry.total;
      const won = entry.won;
      const lost = entry.lost;

      // Handle division by zero for conversion rate
      const conversionRate = total > 0
        ? parseFloat(((won / total) * 100).toFixed(1))
        : 0.0;

      monthlyStats.push({
        month: `${MONTH_NAMES[d.getMonth()]} ${d.getFullYear()}`,
        total,
        won,
        lost,
        conversionRate,
      });
    }

    return successResponse(res, { monthlyStats }, 'Monthly stats fetched successfully');
  } catch (error) {
    next(error);
  }
};

// ---------------------------------------------------------------------------
// GET /api/leads/search
// ---------------------------------------------------------------------------

/**
 * Autocomplete / quick search endpoint for leads.
 * Performs owner-scoped search on name, company, or email, limiting results to 5.
 *
 * @param {import('express').Request} req - Express request object.
 * @param {import('express').Response} res - Express response object.
 * @param {import('express').NextFunction} next - Express next middleware function.
 * 
 * @query {string} q - Quick search term.
 * @query {number} [limit=5] - Maximum number of results to return (capped internally at 20).
 * 
 * @returns {Promise<import('express').Response>} Success JSON containing matching leads with fields:
 *   - _id, name, company, email, status
 */
const searchLeads = async (req, res, next) => {
  try {
    const { q, limit = 5 } = req.query;

    const limitNum = Math.min(20, Math.max(1, parseInt(limit, 10) || 5));

    // Owner isolation filter
    const filter = { owner: req.user._id };

    if (q && q.trim()) {
      const searchRegex = { $regex: q.trim(), $options: 'i' };
      filter.$or = [
        { name: searchRegex },
        { company: searchRegex },
        { email: searchRegex },
      ];
    }

    const leads = await Lead.find(filter)
      .select('_id name company email status')
      .limit(limitNum);

    return successResponse(res, { leads }, 'Search autocomplete results fetched successfully');
  } catch (error) {
    next(error);
  }
};

// ---------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------

export {
  getLeads,
  createLead,
  getLeadById,
  updateLead,
  updateLeadStatus,
  deleteLead,
  getLeadStats,
  getMonthlyStats,
  searchLeads,
};
