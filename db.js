const { Pool } = require("pg");

const pool = new Pool({
  user: "postgres",
  host: "localhost",
  database: "kaizen_app",
  password: "Sathwik07",
  port: 5432,
});

module.exports = pool;