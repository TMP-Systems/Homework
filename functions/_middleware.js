/**
 * Compares two strings in constant time to prevent timing attacks.
 */
function timingSafeEqual(a, b) {
  const encoder = new TextEncoder();
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);

  if (aBytes.byteLength !== bBytes.byteLength) {
    return false;
  }

  return crypto.subtle.timingSafeEqual(aBytes, bBytes);
}

/**
 * Returns a 401 response that triggers the browser's native login prompt.
 */
function requireAuth() {
  return new Response("Unauthorized", {
    status: 401,
    headers: {
      "WWW-Authenticate": 'Basic realm="Protected Area", charset="UTF-8"',
      "Cache-Control": "no-store",
    },
  });
}

/**
 * Middleware handler to intercept requests and verify credentials.
 */
export async function onRequest(context) {
  const { request, env } = context;

  // Fail closed if environment variables are not configured
  if (!env.BASIC_USER || !env.BASIC_PASS) {
    return new Response("Authentication not configured on server.", {
      status: 500,
    });
  }

  const authHeader = request.headers.get("Authorization");
  if (!authHeader) {
    return requireAuth();
  }

  const [scheme, encoded] = authHeader.split(" ");
  if (scheme !== "Basic" || !encoded) {
    return requireAuth();
  }

  let decoded = "";
  try {
    // Decode Base64 and handle UTF-8 characters properly
    const binaryString = atob(encoded);
    const bytes = Uint8Array.from(binaryString, (char) => char.charCodeAt(0));
    decoded = new TextDecoder().decode(bytes);
  } catch {
    return requireAuth();
  }

  // Split on the first colon in case the password contains colons
  const separatorIndex = decoded.indexOf(":");
  if (separatorIndex === -1) {
    return requireAuth();
  }

  const user = decoded.slice(0, separatorIndex);
  const pass = decoded.slice(separatorIndex + 1);

  const isUserValid = timingSafeEqual(user, env.BASIC_USER);
  const isPassValid = timingSafeEqual(pass, env.BASIC_PASS);

  if (!isUserValid || !isPassValid) {
    return requireAuth();
  }

  // Credentials are valid; proceed to serve the page or asset
  return await context.next();
}
