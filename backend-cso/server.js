const express = require("express");
const cors = require("cors");
const crypto = require("crypto");

const app = express();
app.use(express.json());

// Remplacez par l'origine exacte de votre site CSO (GitHub Pages ou domaine)
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "https://redmas-reseau.github.io";
app.use(cors({ origin: ALLOWED_ORIGIN }));

const PI_API_BASE = "https://api.minepi.com";
const SESSION_SECRET = process.env.SESSION_SECRET || "CHANGEZ_CE_SECRET_EN_PROD";

// Liste d'usernames Pi autorisés admin (séparés par virgule dans les variables d'environnement)
const ADMIN_USERNAMES = new Set(
  (process.env.ADMIN_USERNAMES || "")
    .split(",")
    .map((u) => u.trim().toLowerCase())
    .filter(Boolean)
);

// Stockage mémoire pour démo (à remplacer par PostgreSQL en production)
const sessions = new Map();
const configState = {
  symbol: "PI/USD",
  rate_usd: 314159,
  updated_by: null,
  updated_at: null
};
const auditLogs = [];

function signToken(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(data).digest("base64url");
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes(".")) return null;
  const [data, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", SESSION_SECRET).update(data).digest("base64url");
  if (sig !== expected) return null;
  const payload = JSON.parse(Buffer.from(data, "base64url").toString("utf8"));
  if (payload.exp < Date.now()) return null;
  return payload;
}

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  const session = verifyToken(token);
  if (!session || !sessions.has(session.sid)) {
    return res.status(401).json({ error: "Session Pi invalide ou expirée." });
  }
  req.user = session;
  next();
}

// 1. Vérification officielle de l'authentification Pi
app.post("/api/pi/auth", async (req, res) => {
  try {
    const { accessToken, uid, username } = req.body || {};
    if (!accessToken) {
      return res.status(400).json({ error: "accessToken Pi requis." });
    }

    const piRes = await fetch(`${PI_API_BASE}/v2/me`, {
      headers: { Authorization: `Bearer ${accessToken}` }
    });

    if (!piRes.ok) {
      return res.status(401).json({ error: "Échec de vérification auprès de l'API Pi." });
    }

    const piUser = await piRes.json();
    if (uid && piUser.uid && uid !== piUser.uid) {
      return res.status(403).json({ error: "Incohérence UID Pi." });
    }

    const normalizedUsername = String(piUser.username || username || "").toLowerCase();
    const role = ADMIN_USERNAMES.has(normalizedUsername) ? "admin" : "user";
    const sid = crypto.randomUUID();

    const payload = {
      sid,
      uid: piUser.uid,
      username: piUser.username,
      role,
      exp: Date.now() + 1000 * 60 * 60 * 12 // 12h
    };

    sessions.set(sid, payload);
    const sessionToken = signToken(payload);

    auditLogs.unshift({
      action: "PI_LOGIN",
      actor: `@${piUser.username}`,
      metadata: { uid: piUser.uid, role },
      at: new Date().toISOString()
    });

    return res.json({
      token: sessionToken,
      uid: piUser.uid,
      username: piUser.username,
      role
    });
  } catch (err) {
    return res.status(500).json({ error: "Erreur serveur : " + err.message });
  }
});

// 2. Lecture de la référence interne actuelle
app.get("/api/config/internal-rate", (_req, res) => {
  res.json(configState);
});

// 3. Mise à jour réservée au rôle admin
app.post("/api/admin/internal-rate", requireAuth, (req, res) => {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Accès refusé : rôle admin requis." });
  }
  const rateUsd = Number(req.body?.rate_usd);
  if (!Number.isFinite(rateUsd) || rateUsd <= 0) {
    return res.status(400).json({ error: "rate_usd invalide." });
  }

  configState.rate_usd = rateUsd;
  configState.updated_by = req.user.username;
  configState.updated_at = new Date().toISOString();

  auditLogs.unshift({
    action: "UPDATE_INTERNAL_RATE",
    actor: `@${req.user.username}`,
    metadata: { rate_usd: rateUsd },
    at: configState.updated_at
  });

  return res.json(configState);
});

// 4. Journal d'audit (admin uniquement)
app.get("/api/admin/audit-logs", requireAuth, (req, res) => {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Accès refusé." });
  }
  res.json({ logs: auditLogs.slice(0, 30) });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`CSO Pi Auth backend running on port ${PORT}`);
});
