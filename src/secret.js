// DEMO ONLY. Used when JWT_SECRET is not set so the app runs with zero configuration.
// Anyone who can read this repo can forge login tokens (including Admin) for a deployment using this fallback.
// For anything real, set JWT_SECRET to a random string of at least 32 characters.
const DEMO_FALLBACK = 'demo-only-insecure-fallback-secret-5f1c9e0b7a2d4c88b3e6a91d0f47c25e';

const configured = process.env.JWT_SECRET && process.env.JWT_SECRET.length >= 32;
if (!configured) console.warn('WARNING: JWT_SECRET not set (or < 32 chars). Using insecure built-in demo secret.');

module.exports = () => (configured ? process.env.JWT_SECRET : DEMO_FALLBACK);
