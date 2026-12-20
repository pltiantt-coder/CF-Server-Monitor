function parseAllowedOrigins(corsAllowedOrigins) {
  if (!corsAllowedOrigins || corsAllowedOrigins.trim() === '') {
    return [];
  }
  return corsAllowedOrigins
    .split(',')
    .map(o => o.trim())
    .filter(o => o !== '');
}

export function getCorsAllowedOrigins(env) {
  return parseAllowedOrigins(env.CORS_ALLOWED_ORIGINS);
}

export function isOriginAllowed(origin, allowedOrigins) {
  if (!origin || allowedOrigins.length === 0) {
    return false;
  }
  return allowedOrigins.includes(origin);
}

export function createCorsHeaders(origin, allowedOrigins) {
  const headers = new Headers();
  
  if (isOriginAllowed(origin, allowedOrigins)) {
    headers.set('Access-Control-Allow-Origin', origin);
    headers.set('Access-Control-Allow-Credentials', 'true');
    headers.set('Vary', 'Origin');
  }
  
  return headers;
}

export function createOptionsResponse(request, allowedOrigins) {
  const origin = request.headers.get('Origin');
  const headers = createCorsHeaders(origin, allowedOrigins);
  
  const requestMethod = request.headers.get('Access-Control-Request-Method');
  if (requestMethod) {
    headers.set('Access-Control-Allow-Methods', requestMethod);
  }
  
  const requestHeaders = request.headers.get('Access-Control-Request-Headers');
  if (requestHeaders) {
    headers.set('Access-Control-Allow-Headers', requestHeaders);
  }
  
  headers.set('Access-Control-Max-Age', '86400');
  headers.set('Content-Length', '0');
  
  return new Response(null, {
    status: 204,
    headers
  });
}

export function applySecurityHeaders(response, request) {
  if (!response || response.status === 101) return response;
  const headers = new Headers(response.headers);
  if (!headers.has('Strict-Transport-Security')) headers.set('Strict-Transport-Security', 'max-age=15552000; includeSubDomains');
  if (!headers.has('Referrer-Policy')) headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  if (!headers.has('Permissions-Policy')) headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  if (!headers.has('X-Content-Type-Options')) headers.set('X-Content-Type-Options', 'nosniff');
  if (!headers.has('X-Frame-Options')) headers.set('X-Frame-Options', 'DENY');
  let path = '';
  try { path = new URL(request.url).pathname; } catch (_) { path = ''; }
  const isApi = path.startsWith('/api/') || path.startsWith('/admin/api') || path === '/update' || path === '/clearHistory' || path.startsWith('/updateDatabase');
  if (isApi && !headers.has('Cache-Control')) headers.set('Cache-Control', 'no-store');
  // 自托管字体文件名带版本且不常变，长缓存
  if (path.startsWith('/fonts/') && response.ok) {
    headers.set('Cache-Control', 'public, max-age=31536000, immutable');
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

export function applyCors(response, request, allowedOrigins) {
  if (!response || response.status === 101) return response;
  const origin = request.headers.get('Origin');
  if (!isOriginAllowed(origin, allowedOrigins)) {
    return applySecurityHeaders(response, request);
  }
  const newHeaders = new Headers(response.headers);
  newHeaders.set('Access-Control-Allow-Origin', origin);
  newHeaders.set('Access-Control-Allow-Credentials', 'true');

  const vary = newHeaders.get('Vary') || '';
  if (!vary.includes('Origin')) {
    newHeaders.set('Vary', vary ? `${vary}, Origin` : 'Origin');
  }

  return applySecurityHeaders(new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: newHeaders
  }), request);
}