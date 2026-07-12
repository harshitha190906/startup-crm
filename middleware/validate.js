import { validationResult } from 'express-validator';

// ---------------------------------------------------------------------------
// middleware/validate.js
//
// Thin wrapper around express-validator that:
//   1. Runs every validation chain in `validations` against the request.
//   2. Collects any errors with validationResult().
//   3. If errors exist → short-circuits with HTTP 400 and a structured body.
//   4. If clean → calls next() so the controller executes.
//
// Usage in a route file:
//
//   import { validate } from '../middleware/validate.js';
//   import { body } from 'express-validator';
//
//   const registerRules = [
//     body('email').isEmail().withMessage('Must be a valid email'),
//     body('password').isLength({ min: 6 }),
//   ];
//
//   router.post('/register', validate(registerRules), register);
// ---------------------------------------------------------------------------

/**
 * Builds an Express middleware that executes an array of express-validator
 * chains and returns a 400 error if any rule is violated.
 *
 * Error response shape:
 * ```json
 * {
 *   "success": false,
 *   "message": "Validation failed",
 *   "errors": [
 *     { "field": "email",    "message": "Must be a valid email address" },
 *     { "field": "password", "message": "Must be at least 6 characters" }
 *   ]
 * }
 * ```
 *
 * @param {import('express-validator').ValidationChain[]} validations
 *   Array of express-validator chain objects to run (created with `body()`,
 *   `param()`, `query()`, etc.).
 * @returns {import('express').RequestHandler} Composed middleware function.
 */
const validate = (validations) => async (req, res, next) => {
  // Run every validation chain in sequence.
  // Using Promise.all would run them in parallel but sequential is safer
  // when chains share state (e.g. bail() stops on first error per field).
  for (const validation of validations) {
    // Each chain is itself a middleware — calling it returns a promise.
    await validation.run(req);
  }

  // Collect all accumulated errors from this request.
  const result = validationResult(req);

  // If no errors, hand off to the next middleware / controller.
  if (result.isEmpty()) {
    return next();
  }

  // Map express-validator's internal error objects to a clean, consistent
  // shape that clients can use to highlight specific form fields.
  const errors = result.array().map((err) => ({
    field:   err.path ?? err.param, // express-validator v7 uses `path`
    message: err.msg,
  }));

  return res.status(400).json({
    success: false,
    message: 'Validation failed',
    errors,
  });
};

export { validate };
