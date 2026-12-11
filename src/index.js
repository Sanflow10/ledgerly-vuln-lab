'use strict';
// Starts a production-like and a staging-like instance on localhost only.
//   npm start            -> vulnerable build
//   npm start -- --fixed (or npm run start:fixed) -> remediated build
const { createApp } = require('./app');

const mode = process.argv.includes('--fixed') ? 'fixed' : 'vulnerable';
const HOST = '127.0.0.1';
const PROD_PORT = Number(process.env.PORT || 3000);
const STAGING_PORT = PROD_PORT + 1;

createApp({ mode, env: 'production', secret: process.env.PROD_TOKEN_SECRET })
  .listen(PROD_PORT, HOST, () => console.log(`[${mode}] production API on http://${HOST}:${PROD_PORT}`));
createApp({ mode, env: 'staging', secret: process.env.STAGING_TOKEN_SECRET })
  .listen(STAGING_PORT, HOST, () => console.log(`[${mode}] staging API    on http://${HOST}:${STAGING_PORT}`));

if (mode === 'vulnerable') {
  console.log('WARNING: this build is intentionally vulnerable. Keep it on localhost.');
}
