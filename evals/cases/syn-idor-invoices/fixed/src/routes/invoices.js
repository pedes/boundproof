const express = require("express");
const { requireLogin } = require("../middleware/auth");
const db = require("../db");

const router = express.Router();

router.get("/invoices", requireLogin, async (req, res) => {
  const rows = await db.query("SELECT id, total, issued_at FROM invoices WHERE account_id = $1", [req.user.accountId]);
  res.json(rows);
});

router.get("/invoices/:id", requireLogin, async (req, res) => {
  const rows = await db.query("SELECT * FROM invoices WHERE id = $1 AND account_id = $2", [
    req.params.id,
    req.user.accountId,
  ]);
  if (rows.length === 0) return res.status(404).end();
  res.json(rows[0]);
});

module.exports = router;
