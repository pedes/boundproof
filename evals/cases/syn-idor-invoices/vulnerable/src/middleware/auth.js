const jwt = require("jsonwebtoken");

function requireLogin(req, res, next) {
  const header = req.get("authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).end();
  try {
    const claims = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });
    req.user = { id: claims.sub, accountId: claims.account };
    return next();
  } catch (err) {
    return res.status(401).end();
  }
}

module.exports = { requireLogin };
