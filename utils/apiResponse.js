// ---------------------------------------------------------------------------
// utils/apiResponse.js
//
// Centralised response helpers that enforce a single, consistent JSON
// envelope shape across every controller in the API.  Using these helpers
// instead of raw res.json() calls means:
//   • clients always know where to find data vs. errors
//   • status codes are never accidentally mis-typed inside controllers
//   • changing the envelope shape is a one-file change
// ---------------------------------------------------------------------------

/**
 * Send a successful response with optional data payload.
 *
 * Shape:
 * ```json
 * {
 *   "success": true,
 *   "message": "...",
 *   "data": { ... }
 * }
 * ```
 *
 * @param {import('express').Response} res        - Express response object.
 * @param {*}                          data        - Payload to send (object, array, null…).
 * @param {string}                     [message=''] - Human-readable success message.
 * @param {number}                     [statusCode=200] - HTTP status code (2xx).
 * @returns {import('express').Response}
 *
 * @example
 * // In a controller:
 * return successResponse(res, { user }, 'Login successful', 200);
 */
const successResponse = (res, data, message = '', statusCode = 200) =>
  res.status(statusCode).json({
    success: true,
    message,
    data,
  });

// ---------------------------------------------------------------------------

/**
 * Send a standardised error response.
 *
 * Shape:
 * ```json
 * {
 *   "success": false,
 *   "message": "...",
 *   "errors": null | { ... }
 * }
 * ```
 *
 * Pass `errors` when you have field-level validation details to surface
 * (e.g. from express-validator), otherwise leave it null.
 *
 * @param {import('express').Response} res            - Express response object.
 * @param {string}                     [message='An error occurred'] - Human-readable error summary.
 * @param {number}                     [statusCode=500] - HTTP status code (4xx / 5xx).
 * @param {Object|null}                [errors=null]   - Optional field-level error map.
 * @returns {import('express').Response}
 *
 * @example
 * // Validation failure:
 * return errorResponse(res, 'Validation failed', 422, { email: 'Invalid format' });
 *
 * // Generic server error:
 * return errorResponse(res, 'Something went wrong', 500);
 */
const errorResponse = (
  res,
  message = 'An error occurred',
  statusCode = 500,
  errors = null
) =>
  res.status(statusCode).json({
    success: false,
    message,
    errors,
  });

// ---------------------------------------------------------------------------

/**
 * Send a paginated list response.
 *
 * Shape:
 * ```json
 * {
 *   "success": true,
 *   "data": [ ... ],
 *   "pagination": {
 *     "total": 150,
 *     "page": 2,
 *     "limit": 10,
 *     "pages": 15
 *   }
 * }
 * ```
 *
 * `pages` is derived automatically as `Math.ceil(total / limit)` so callers
 * never have to compute it themselves.
 *
 * @param {import('express').Response} res   - Express response object.
 * @param {Array}                      data  - The page of records to return.
 * @param {number}                     total - Total number of records in the collection.
 * @param {number}                     page  - Current page number (1-based).
 * @param {number}                     limit - Number of records per page.
 * @returns {import('express').Response}
 *
 * @example
 * const [leads, total] = await Promise.all([
 *   Lead.find(filter).skip(skip).limit(limit),
 *   Lead.countDocuments(filter),
 * ]);
 * return paginatedResponse(res, leads, total, page, limit);
 */
const paginatedResponse = (res, data, total, page, limit) =>
  res.status(200).json({
    success: true,
    data,
    pagination: {
      total,
      page,
      limit,
      pages: Math.ceil(total / limit),
    },
  });

// ---------------------------------------------------------------------------

export { successResponse, errorResponse, paginatedResponse };
