const { Pool } = require("pg");

const pool = new Pool();

async function query(text, params) {
  const result = await pool.query(text, params);
  return result.rows;
}

module.exports = { query };
