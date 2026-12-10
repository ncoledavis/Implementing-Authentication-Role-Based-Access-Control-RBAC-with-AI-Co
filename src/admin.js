// Hardcoded demo admin. Lives in code, not the database, so it works in every environment
// (including serverless hosts with no persistent disk). Password is stored only as a bcrypt hash of the demo password.
module.exports = {
  id: 0,
  email: 'admin@yahoo.com',
  role: 'Admin',
  password_hash: '$2b$12$GnJC9mUXhxfrkfm0CjExPONjzCA9Hhn4aoa5YrxTZAUFHgNSFG7SK',
};
