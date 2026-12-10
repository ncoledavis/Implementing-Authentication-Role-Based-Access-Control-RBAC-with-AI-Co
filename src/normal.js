// Hardcoded demo standard user (role User). Like the admin, it lives in code, not the database.
// Can reach /public and /profile only. Password is stored only as a bcrypt hash.
module.exports = {
  id: -1,
  email: 'normal',
  role: 'User',
  password_hash: '$2b$12$4lxSIGahO1Kc7jhIdlIkYOHxUJdisHPOCPJqsvXbbY/aFF.29uU46',
};
