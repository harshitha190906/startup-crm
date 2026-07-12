// ---------------------------------------------------------------------------
// middleware/errorHandler.js
//
// Single global error-handling middleware registered LAST in server.js.
// Express identifies it as an error handler because it accepts four params:
//   (err, req, res, next)
//
// All unhandled errors thrown inside controllers / other middleware bubble up
// here automatically when you call next(err) or throw inside an async handler.
// ---------------------------------------------------------------------------

/**
 * Normalises any known Mongoose / JWT error types into clear HTTP responses
 * and falls back to a generic 500 for everything else.
 *
 * In development the raw stack trace is appended to every error response so
 * engineers can debug quickly without opening logs.  In production the stack
 * is suppressed to prevent leaking implementation details to clients.
 *
 * @param {Error}                       err  - The error object passed to next(err).
 * @param {import('express').Request}   req  - Express request object.
 * @param {import('express').Response}  res  - Express response object.
 * @param {import('express').NextFunction} next - Express next function (required for 4-arg signature).
 */
const errorHandler = (err, req, res, next) => { // eslint-disable-line no-unused-vars
  // Include the raw stack in development so engineers can trace errors fast.
  const isDev = process.env.NODE_ENV === 'development';

  // Default values — overridden by each specific error branch below.
  let statusCode = err.statusCode || 500;
  let message    = err.message    || 'Server error';
  let errors     = null;

  // -------------------------------------------------------------------------
  // 1. Mongoose ValidationError
  //    Thrown when a document fails schema-level validators (required, enum,
  //    minlength, custom validate(), …).
  //    → HTTP 400 Bad Request with a field-keyed error map.
  // -------------------------------------------------------------------------
  if (err.name === 'ValidationError') {
    statusCode = 400;
    message    = 'Validation failed';

    // Build a plain object: { fieldName: 'Human-readable message', … }
    errors = Object.values(err.errors).reduce((acc, fieldError) => {
      acc[fieldError.path] = fieldError.message;
      return acc;
    }, {});
  }

  // -------------------------------------------------------------------------
  // 2. Mongoose CastError
  //    Thrown when an invalid ObjectId string is passed to findById() etc.
  //    (e.g. GET /api/leads/not-a-valid-id)
  //    → HTTP 404 Resource not found (the ID simply doesn't exist/is malformed).
  // -------------------------------------------------------------------------
  else if (err.name === 'CastError') {
    statusCode = 404;
    message    = `Resource not found — invalid ${err.path}: ${err.value}`;
  }

  // -------------------------------------------------------------------------
  // 3. MongoDB duplicate-key error (code 11000)
  //    Thrown when an insert/update violates a unique index.
  //    The `err.keyValue` object tells us which field(s) caused the conflict.
  //    → HTTP 409 Conflict.
  // -------------------------------------------------------------------------
  else if (err.code === 11000) {
    statusCode = 409;

    // Extract the duplicated field name for a helpful message.
    const duplicatedField = Object.keys(err.keyValue || {})[0] || 'field';
    const duplicatedValue = err.keyValue?.[duplicatedField];

    message =
      duplicatedField === 'email'
        ? `Email already exists: ${duplicatedValue}`
        : `Duplicate value for ${duplicatedField}: ${duplicatedValue}`;
  }

  // -------------------------------------------------------------------------
  // 4. JWT — invalid token (tampered, malformed, wrong secret)
  //    → HTTP 401 Unauthorized.
  // -------------------------------------------------------------------------
  else if (err.name === 'JsonWebTokenError') {
    statusCode = 401;
    message    = 'Invalid token — please log in again';
  }

  // -------------------------------------------------------------------------
  // 5. JWT — token has expired
  //    → HTTP 401 Unauthorized.
  // -------------------------------------------------------------------------
  else if (err.name === 'TokenExpiredError') {
    statusCode = 401;
    message    = 'Token expired — please log in again';
  }

  // -------------------------------------------------------------------------
  // Always log the full error internally for observability.
  // -------------------------------------------------------------------------
  console.error(
    `[ErrorHandler] ${req.method} ${req.originalUrl} — ${statusCode}: ${message}`,
    isDev ? err.stack : ''
  );

  // -------------------------------------------------------------------------
  // Build the final JSON response.
  // In development: attach the stack trace so engineers don't need to
  //                 switch to server logs for common bugs.
  // In production:  never expose internal stack traces to clients.
  // -------------------------------------------------------------------------
  const responsePayload = {
    success:    false,
    message,
    errors,
    ...(isDev && { stack: err.stack }),
  };

  return res.status(statusCode).json(responsePayload);
};

export default errorHandler;
