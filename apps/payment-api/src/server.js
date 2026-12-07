import http from 'node:http';
import { URL } from 'node:url';
import { createRateLimiterFromEnv } from '@youpi/common';

/** Security headers applied to every response emitted by the gateway. */
const BASE_SECURITY_HEADERS = Object.freeze({
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-Frame-Options': 'SAMEORIGIN'
});

function configuredOrigins() {
  return new Set(String(process.env.YOUPI_ALLOWED_ORIGINS || '').split(/[\s,]+/).map(value => {
    try { return new URL(value).origin; } catch { return ''; }
  }).filter(Boolean));
}

/**
 * Lightweight, high-performance HTTP router and server with native SSE and CORS.
 */
export class HttpServer {
  constructor(options = {}) {
    this.routes = [];
    this.guards = [];
    this.sseClients = new Map(); // sessionId -> Set of res objects
    this.options = options;
    this.rateLimiter = options.disableRateLimit
      ? null
      : createRateLimiterFromEnv({
          ...options,
          rateLimiter: options.rateLimiter
        });
  }

  /**
   * Registers a route.
   * @param {'GET'|'POST'|'PUT'|'DELETE'} method
   * @param {string} pattern E.g. "/api/v1/checkout/:id/state"
   * @param {(req: any, res: any, params: Record<string, string>) => void} handler
   */
  register(method, pattern, handler) {
    const paramNames = [];
    const regexPattern = pattern.replace(/:([a-zA-Z0-9_]+)/g, (_, name) => {
      paramNames.push(name);
      return '([^/]+)';
    });

    this.routes.push({
      method: method.toUpperCase(),
      regex: new RegExp(`^${regexPattern}$`),
      paramNames,
      handler
    });
  }

  /**
   * Registers a guard that runs before routing. Return true when the guard has
   * already answered the request (e.g. 401), so no route handler runs.
   * @param {(req: any, res: any, pathname: string, url: URL) => boolean|Promise<boolean>} guard
   */
  use(guard) {
    this.guards.push(guard);
  }

  get(pattern, handler) {
    this.register('GET', pattern, handler);
  }

  post(pattern, handler) {
    this.register('POST', pattern, handler);
  }

  put(pattern, handler) {
    this.register('PUT', pattern, handler);
  }

  patch(pattern, handler) {
    this.register('PATCH', pattern, handler);
  }

  delete(pattern, handler) {
    this.register('DELETE', pattern, handler);
  }

  /**
   * Dispatches SSE event to all connected clients listening on a specific topic/key.
   * @param {string} topic
   * @param {string} event
   * @param {any} data
   */
  broadcastSse(topic, event, data) {
    const clients = this.sseClients.get(topic);
    if (!clients || clients.size === 0) return;

    const safeJson = (obj) => JSON.stringify(obj, (k, v) => typeof v === 'bigint' ? v.toString() : v);
    const namedPayload = `event: ${event}\ndata: ${safeJson(data)}\n\n`;
    const defaultPayload = `data: ${safeJson({ type: event, ...data, event })}\n\n`;
    const combinedPayload = namedPayload + defaultPayload;
    for (const res of clients) {
      try {
        res.write(combinedPayload);
      } catch {
        clients.delete(res);
      }
    }
  }

  /**
   * Sets up SSE connection for a client response.
   * @param {string} topic
   * @param {http.ServerResponse} res
   */
  initSse(topic, res) {
    const corsOrigin = res.corsOrigin;
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection': 'keep-alive',
      ...(corsOrigin ? { 'Access-Control-Allow-Origin': corsOrigin, 'Vary': 'Origin' } : {}),
      ...BASE_SECURITY_HEADERS
    });

    res.write('event: connected\ndata: {"status":"connected"}\n\n');

    if (!this.sseClients.has(topic)) {
      this.sseClients.set(topic, new Set());
    }
    const set = this.sseClients.get(topic);
    set.add(res);

    const pingInterval = setInterval(() => {
      try {
        res.write(': keepalive\n\n');
      } catch {
        clearInterval(pingInterval);
      }
    }, 15000);
    if (pingInterval.unref) pingInterval.unref();

    res.on('close', () => {
      clearInterval(pingInterval);
      set.delete(res);
      if (set.size === 0) {
        this.sseClients.delete(topic);
      }
    });
  }

  /**
   * Helper to send JSON responses with standard headers.
   */
  static json(res, statusCode, data) {
    const jsonStr = JSON.stringify(data, (key, value) =>
      typeof value === 'bigint' ? value.toString() : value
    );
    res.writeHead(statusCode, {
      'Content-Type': 'application/json',
      ...(res.corsOrigin ? { 'Access-Control-Allow-Origin': res.corsOrigin, 'Vary': 'Origin' } : {}),
      'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, Idempotency-Key, X-Merchant-Id, X-Merchant-Key, X-Client-Channel, X-Status-Token, X-Student-Id, X-Device-Id, X-Device-Token, X-Device-Signature, X-Device-Payload, X-Customer-Token, X-Timestamp, X-Signature, X-YouPI-Signature, X-YouPI-Timestamp, X-YouPI-Merchant-Id, X-YouPI-Delivery',
      ...BASE_SECURITY_HEADERS
    });
    res.end(jsonStr);
  }

  /**
   * Parses JSON body from request.
   */
  static async parseBody(req) {
    if (req.rawBody !== undefined && Buffer.isBuffer(req.rawBody)) {
      req.rawBody = req.rawBody.toString('utf8');
    }
    if (req.parsedBody !== undefined) {
      if (req.rawBody === undefined && !req._rawBodyMissing) {
        req._rawBodyMissing = true;
      }
      return req.parsedBody;
    }
    if (req.readableEnded) {
      if (typeof req.body === 'string' || Buffer.isBuffer(req.body)) {
        const rawStr = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : req.body;
        req.rawBody = rawStr;
        if (!rawStr.trim()) {
          req.parsedBody = {};
          return req.parsedBody;
        }
        try {
          req.parsedBody = JSON.parse(rawStr);
          return req.parsedBody;
        } catch {
          throw new Error('Malformed JSON body');
        }
      }
      if (req.body && typeof req.body === 'object') {
        req.parsedBody = req.body;
        if (typeof req.rawBody !== 'string') {
          req._rawBodyMissing = true;
        }
        return req.parsedBody;
      }
      if (typeof req.rawBody !== 'string') {
        req.rawBody = '';
      }
      if (!req.rawBody.trim()) {
        req.parsedBody = {};
        return req.parsedBody;
      }
      try {
        req.parsedBody = JSON.parse(req.rawBody);
        return req.parsedBody;
      } catch {
        throw new Error('Malformed JSON body');
      }
    }
    return new Promise((resolve, reject) => {
      const chunks = [];
      let totalBytes = 0;
      let tooLarge = false;
      req.on('data', chunk => {
        if (tooLarge) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.length;
        if (totalBytes > 2 * 1024 * 1024) { // 2MB limit
          tooLarge = true;
          chunks.length = 0;
          reject(new Error('Payload Too Large'));
          return;
        }
        chunks.push(buf);
      });
      req.on('end', () => {
        if (tooLarge) return;
        const body = Buffer.concat(chunks).toString('utf8');
        req.rawBody = body;
        if (!body.trim()) {
          req.parsedBody = {};
          resolve(req.parsedBody);
          return;
        }
        try {
          req.parsedBody = JSON.parse(body);
          resolve(req.parsedBody);
        } catch {
          reject(new Error('Malformed JSON body'));
        }
      });
      req.on('error', reject);
    });
  }

  /**
   * Creates native HTTP server.
   */
  createServer() {
    return http.createServer(async (req, res) => {
      const origin = req.headers.origin;
      const origins = configuredOrigins();
      if (origin && !origins.has(origin)) {
        HttpServer.json(res, 403, { error: 'Origin is not allowed.' });
        return;
      }
      if (origin) res.corsOrigin = origin;
      // Handle CORS preflight
      if (req.method === 'OPTIONS') {
        if (!origin || !res.corsOrigin) {
          HttpServer.json(res, 403, { error: 'Origin is not allowed.' });
          return;
        }
        res.writeHead(204, {
          'Access-Control-Allow-Origin': res.corsOrigin,
          'Vary': 'Origin',
          'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Authorization, Idempotency-Key, X-Merchant-Id, X-Merchant-Key, X-Client-Channel, X-Status-Token, X-Student-Id, X-Device-Id, X-Device-Token, X-Device-Signature, X-Device-Payload, X-Customer-Token, X-Timestamp, X-Signature, X-YouPI-Signature, X-YouPI-Timestamp, X-YouPI-Merchant-Id, X-YouPI-Delivery',
          ...BASE_SECURITY_HEADERS
        });
        res.end();
        return;
      }

      let parsedUrl;
      try {
        // Fixed base: the Host header is attacker-controlled and can make URL parsing throw.
        parsedUrl = new URL(req.url, 'http://localhost');
      } catch {
        HttpServer.json(res, 400, { error: 'Malformed request URL' });
        return;
      }
      const pathname = parsedUrl.pathname;
      const method = req.method.toUpperCase();

      if (this.rateLimiter && !this.options.disableRateLimit) {
        const rl = await this.rateLimiter.checkRequest(req, pathname);
        if (!rl.allowed) {
          res.setHeader('Retry-After', String(rl.retryAfterSeconds || 60));
          if (rl.providerUnavailable) {
            HttpServer.json(res, rl.statusCode || 503, {
              error: 'Rate-limit coordination backend temporarily unavailable. Please retry shortly.',
              code: rl.code || 'RATE_LIMIT_BACKEND_UNAVAILABLE',
              retryAfterSeconds: rl.retryAfterSeconds || 5
            });
            return;
          }
          HttpServer.json(res, 429, {
            error: 'Too many requests. Please retry shortly.',
            code: 'TOO_MANY_REQUESTS',
            group: rl.group,
            retryAfterSeconds: rl.retryAfterSeconds || 60
          });
          return;
        }
      }

      try {
        for (const guard of this.guards) {
          if (await guard(req, res, pathname, parsedUrl)) return;
        }
      } catch (err) {
        console.error(`Guard Error [${method} ${pathname}]:`, err);
        HttpServer.json(res, 500, { error: 'Internal Server Error' });
        return;
      }

      for (const route of this.routes) {
        if (route.method === method) {
          const match = pathname.match(route.regex);
          if (match) {
            const params = {};
            route.paramNames.forEach((name, index) => {
              params[name] = match[index + 1];
            });

            req.query = Object.fromEntries(parsedUrl.searchParams.entries());

            try {
              await route.handler(req, res, params);
            } catch (err) {
              // Log the detail server-side; never echo stack/SQL text to an anonymous caller.
              console.error(`Route Error [${method} ${pathname}]:`, {
                name: err?.name || 'Error',
                code: typeof err?.code === 'string' ? err.code : 'unclassified'
              });
              HttpServer.json(res, 500, { error: 'Internal Server Error' });
            }
            return;
          }
        }
      }

      // Not found
      HttpServer.json(res, 404, { error: `Route not found: ${method} ${pathname}` });
    });
  }
}
