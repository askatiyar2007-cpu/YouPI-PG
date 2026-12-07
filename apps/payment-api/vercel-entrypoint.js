import { createPgPaymentApp } from './src/pg-app.js';

// Production & PostgreSQL deployments use the stateless PostgreSQL gateway (`createPgPaymentApp`)
// with zero SQLite fallback. Local non-production callers without DATABASE_URL can only opt into
// explicit legacy mode outside NODE_ENV=production and VERCEL.
const isProduction = String(process.env.NODE_ENV || '').toLowerCase() === 'production';
const requirePostgres = process.env.VERCEL === '1' || process.env.YOUPI_REQUIRE_POSTGRES === 'true';
const hasPostgresDsn = Boolean(process.env.DATABASE_URL || process.env.POSTGRES_URL);

let app;
if (isProduction || requirePostgres || hasPostgresDsn) {
  app = createPgPaymentApp();
} else {
  const legacyEntry = './src/' + 'index.js';
  const { createPaymentApp } = await import(legacyEntry);
  app = createPaymentApp();
}

export default function handler(req, res) {
  return app.rawServer.emit('request', req, res);
}
