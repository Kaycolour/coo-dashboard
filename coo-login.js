const crypto = require("crypto");

const allowedOrigin = "https://coodashboardspextre.netlify.app";
const headers = {
  "Content-Type": "application/json",
  "Access-Control-Allow-Origin": allowedOrigin,
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Cache-Control": "no-store",
  "Vary": "Origin"
};

function matchesCode(provided, expected) {
  if (typeof provided !== "string" || !expected) {
    return false;
  }

  const providedBuffer = Buffer.from(provided);
  const expectedBuffer = Buffer.from(expected);
  return providedBuffer.length === expectedBuffer.length &&
    crypto.timingSafeEqual(providedBuffer, expectedBuffer);
}

function response(statusCode, body) {
  return {
    statusCode,
    headers,
    body: JSON.stringify(body)
  };
}

exports.handler = async function handler(event) {
  const origin = event.headers && (event.headers.origin || event.headers.Origin);
  if (origin && origin !== allowedOrigin) {
    return response(403, { success: false, message: "Origin is not allowed." });
  }

  if (event.httpMethod === "OPTIONS") {
    return { statusCode: 204, headers, body: "" };
  }

  if (event.httpMethod !== "POST") {
    return response(405, { success: false, message: "Method not allowed." });
  }

  let payload;
  try {
    payload = JSON.parse(event.body || "{}");
  } catch (error) {
    return response(400, { success: false, message: "Invalid request body." });
  }

  if (!process.env.COO_SECURITY_CODE) {
    return response(503, { success: false, message: "COO sign-in is not configured on Netlify." });
  }

  const fullName = typeof payload.fullName === "string" ? payload.fullName.trim() : "";
  const email = typeof payload.email === "string" ? payload.email.trim() : "";
  if (
    !fullName ||
    !email ||
    payload.role !== "COO" ||
    !matchesCode(payload.securityCode, process.env.COO_SECURITY_CODE)
  ) {
    return response(401, { success: false, message: "Invalid COO Code" });
  }

  return response(200, {
    success: true,
    user: { fullName, role: "COO", email }
  });
};
