import { createPgPaymentApp } from './src/pg-app.js';
import { createPaymentApp } from './src/index.js';

// Production & PostgreSQL deployments use the stateless PostgreSQL gateway (`createPgPaymentApp`)
// with zero SQLite fallback. Local non-production callers without DATABASE_URL can only opt into
// explicit legacy mode outside NODE_ENV=production.
const isProduction = String(process.env.NODE_ENV || '').toLowerCase() === 'production';
const requirePostgres = process.env.VERCEL === '1' || process.env.YOUPI_REQUIRE_POSTGRES === 'true';
const hasPostgresDsn = Boolean(process.env.DATABASE_URL || process.env.POSTGRES_URL);

const app = (isProduction || requirePostgres || hasPostgresDsn)
  ? createPgPaymentApp()
  : createPaymentApp();

export default function handler(req, res) {
  return app.rawServer.emit('request', req, res);
}
