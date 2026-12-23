const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
app.use(express.json());

// Origines autorisées (séparées par virgule dans ALLOWED_ORIGIN, sans slash final)
const allowedOrigins = (
  process.env.ALLOWED_ORIGIN || "https://redmas-reseau.github.io"
)
  .split(",")
  .map((o) => o.trim().replace(/\/+$/, ""))
  .filter(Boolean);

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error(`Origine CORS non autorisée : ${origin}`));
    }
  })
);

const PI_API_BASE = process.env.PI_API_BASE || "https://api.minepi.com";
const PI_SERVER_API_KEY = process.env.PI_SERVER_API_KEY || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "CHANGEZ_CE_SECRET_EN_PROD";
const DATA_FILE =
  process.env.CSO_DATA_FILE || path.join(__dirname, "data", "cso-state.json");

// Liste d'usernames Pi autorisés admin (séparés par virgule dans les variables d'environnement)
const ADMIN_USERNAMES = new Set(
  (process.env.ADMIN_USERNAMES || "")
    .split(",")
    .map((u) => u.trim().toLowerCase())
    .filter(Boolean)
);

const DEFAULT_STATE = {
  architecture: "non-custodial",
  configState: {
    symbol: "PI/USD",
    rate_usd: 314159,
    updated_by: null,
    updated_at: null
  },
  sessions: [],
  payments: [],
  auditLogs: []
};

function loadPersistentState() {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const raw = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
      return {
        architecture: "non-custodial",
        configState: { ...DEFAULT_STATE.configState, ...(raw.configState || {}) },
        sessions: Array.isArray(raw.sessions) ? raw.sessions : [],
        payments: Array.isArray(raw.payments) ? raw.payments : [],
        auditLogs: Array.isArray(raw.auditLogs) ? raw.auditLogs : []
      };
    }
  } catch (err) {
    console.warn(
      "Impossible de charger l'état persistant, démarrage par défaut :",
      err.message
    );
  }
  return structuredClone(DEFAULT_STATE);
}

const persisted = loadPersistentState();
const sessions = new Map(persisted.sessions.map((s) => [s.sid, s]));
const configState = persisted.configState;
const paymentsByRef = new Map(persisted.payments.map((p) => [p.reference, p]));
const usedPaymentIds = new Set(
  persisted.payments.map((p) => p.paymentId).filter(Boolean)
);
const usedTxIds = new Set(
  persisted.payments.map((p) => p.txid).filter(Boolean)
);
const auditLogs = persisted.auditLogs;

function savePersistentState() {
  try {
    fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
    const now = Date.now();
    const activeSessions = Array.from(sessions.values()).filter(
      (s) => s.exp > now
    );
    const snapshot = {
      architecture: "non-custodial",
      configState,
      sessions: activeSessions.slice(0, 500),
      payments: Array.from(paymentsByRef.values()).slice(0, 1000),
      auditLogs: auditLogs.slice(0, 500)
    };
    const tmpFile = `${DATA_FILE}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(snapshot, null, 2), "utf8");
    fs.renameSync(tmpFile, DATA_FILE);
  } catch (err) {
    console.error("Erreur sauvegarde persistante :", err.message);
  }
}

function addAuditLog(action, actor, metadata = {}) {
  auditLogs.unshift({
    id: crypto.randomUUID(),
    action,
    actor,
    metadata,
    at: new Date().toISOString()
  });
  if (auditLogs.length > 500) auditLogs.length = 500;
}

function signToken(payload) {
  const data = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(data)
    .digest("base64url");
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes(".")) return null;
  const [data, sig] = token.split(".");
  const expected = crypto
    .createHmac("sha256", SESSION_SECRET)
    .update(data)
    .digest("base64url");
  if (sig !== expected) return null;
  try {
    const payload = JSON.parse(Buffer.from(data, "base64url").toString("utf8"));
    if (!payload.exp || payload.exp < Date.now()) return null;
    return payload;
  } catch (_) {
    return null;
  }
}

function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  const session = verifyToken(token);
  const stored = session ? sessions.get(session.sid) : null;
  if (!session || !stored || stored.exp < Date.now()) {
    return res.status(401).json({ error: "Session Pi invalide ou expirée." });
  }
  req.user = stored;
  next();
}

async function verifyPiPaymentOnNetwork(paymentId) {
  if (!paymentId) {
    return { ok: false, reason: "paymentId manquant." };
  }
  if (!PI_SERVER_API_KEY) {
    return {
      ok: false,
      configured: false,
      reason:
        "PI_SERVER_API_KEY non configurée côté serveur : vérification réseau Pi impossible."
    };
  }

  const piRes = await fetch(
    `${PI_API_BASE}/v2/payments/${encodeURIComponent(paymentId)}`,
    {
      headers: { Authorization: `Key ${PI_SERVER_API_KEY}` }
    }
  );
  if (!piRes.ok) {
    return { ok: false, reason: `API Pi a répondu ${piRes.status}.` };
  }
  const payment = await piRes.json();
  return { ok: true, payment };
}

function computeNonCustodialBuckets(payments, username) {
  const userPayments = payments.filter((p) => p.created_by === username);
  let pending = 0;
  let reserved = 0;
  let reconciled = 0;
  let failed = 0;

  for (const p of userPayments) {
    const amt = Number(p.amount_pi) || 0;
    if (p.status === "created" || p.status === "approved") {
      pending += amt;
      reserved += amt;
    } else if (p.status === "completed" && !p.reconciled) {
      pending += amt;
    } else if (p.status === "completed" && p.reconciled) {
      reconciled += amt;
    } else if (p.status === "failed") {
      failed += amt;
    }
  }

  return {
    architecture: "non-custodial",
    custody_note:
      "Soldes on-chain détenus dans le wallet Pi de l'utilisateur ; compteurs CSO indicatifs uniquement.",
    available_pi: null,
    pending_pi: Number(pending.toFixed(6)),
    blocked_pi: 0,
    reserved_pi: Number(reserved.toFixed(6)),
    reconciled_pi: Number(reconciled.toFixed(6)),
    failed_pi: Number(failed.toFixed(6))
  };
}

// Santé / état rapide
app.get("/api/health", (_req, res) => {
  res.json({
    ok: true,
    architecture: "non-custodial",
    persistence_file: DATA_FILE,
    allowed_origins: allowedOrigins
  });
});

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
      return res
        .status(401)
        .json({ error: "Échec de vérification auprès de l'API Pi." });
    }

    const piUser = await piRes.json();
    if (uid && piUser.uid && uid !== piUser.uid) {
      return res.status(403).json({ error: "Incohérence UID Pi." });
    }

    const normalizedUsername = String(
      piUser.username || username || ""
    ).toLowerCase();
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

    addAuditLog("PI_LOGIN", `@${piUser.username}`, { uid: piUser.uid, role });
    savePersistentState();

    return res.json({
      token: sessionToken,
      uid: piUser.uid,
      username: piUser.username,
      role,
      rate_usd: configState.rate_usd
    });
  } catch (err) {
    return res.status(500).json({ error: "Erreur serveur : " + err.message });
  }
});

// 2. Lecture de la référence interne actuelle (publique)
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

  addAuditLog("UPDATE_INTERNAL_RATE", `@${req.user.username}`, {
    rate_usd: rateUsd
  });
  savePersistentState();

  return res.json(configState);
});

// 4. Journal d'audit (admin uniquement)
app.get("/api/admin/audit-logs", requireAuth, (req, res) => {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Accès refusé." });
  }
  res.json({ logs: auditLogs.slice(0, 30) });
});

// 5. Création d'une demande de paiement (non-custodial, idempotente)
app.post("/api/payments/intents", requireAuth, (req, res) => {
  const { amount_pi, recipient, memo, idempotency_key } = req.body || {};
  const amountPi = Number(amount_pi);
  const cleanRecipient = String(recipient || "").trim();
  const cleanMemo = String(memo || "").trim();
  const idemKey = String(idempotency_key || "").trim();

  if (!Number.isFinite(amountPi) || amountPi <= 0) {
    return res.status(400).json({ error: "amount_pi invalide." });
  }
  if (!cleanRecipient) {
    return res.status(400).json({ error: "Destinataire requis." });
  }
  if (!cleanMemo) {
    return res.status(400).json({ error: "Objet (memo) requis." });
  }

  if (idemKey) {
    const existing = Array.from(paymentsByRef.values()).find(
      (p) => p.created_by === req.user.username && p.idempotency_key === idemKey
    );
    if (existing) {
      return res.status(200).json({ intent: existing, deduplicated: true });
    }
  }

  const reference = `CSO-${Date.now()}-${crypto
    .randomBytes(3)
    .toString("hex")
    .toUpperCase()}`;
  const intent = {
    reference,
    idempotency_key: idemKey || reference,
    architecture: "non-custodial",
    amount_pi: Number(amountPi.toFixed(6)),
    recipient: cleanRecipient,
    memo: cleanMemo,
    status: "created",
    paymentId: null,
    txid: null,
    reconciled: false,
    error_reason: null,
    created_by: req.user.username,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString()
  };

  paymentsByRef.set(reference, intent);
  addAuditLog("PAYMENT_INTENT_CREATED", `@${req.user.username}`, {
    reference,
    amount_pi: intent.amount_pi,
    recipient: cleanRecipient
  });
  savePersistentState();

  return res.status(201).json({ intent });
});

// 6. Approbation côté serveur + anti-rejeu paymentId
app.post("/api/payments/:reference/approve", requireAuth, (req, res) => {
  const intent = paymentsByRef.get(req.params.reference);
  if (!intent) {
    return res.status(404).json({ error: "Référence de paiement introuvable." });
  }
  if (intent.created_by !== req.user.username && req.user.role !== "admin") {
    return res
      .status(403)
      .json({ error: "Accès refusé à cette demande de paiement." });
  }

  const paymentId = String(req.body?.paymentId || "").trim();
  if (!paymentId) {
    return res.status(400).json({ error: "paymentId Pi requis." });
  }
  if (usedPaymentIds.has(paymentId) && intent.paymentId !== paymentId) {
    return res
      .status(409)
      .json({ error: "Rejeu détecté : paymentId déjà utilisé." });
  }

  usedPaymentIds.add(paymentId);
  intent.paymentId = paymentId;
  intent.status = "approved";
  intent.updated_at = new Date().toISOString();

  addAuditLog("PAYMENT_APPROVED", `@${req.user.username}`, {
    reference: intent.reference,
    paymentId
  });
  savePersistentState();

  return res.json({ intent });
});

// 7. Confirmation réseau + rapprochement + anti-rejeu txid
app.post("/api/payments/:reference/complete", requireAuth, async (req, res) => {
  const intent = paymentsByRef.get(req.params.reference);
  if (!intent) {
    return res.status(404).json({ error: "Référence de paiement introuvable." });
  }
  if (intent.created_by !== req.user.username && req.user.role !== "admin") {
    return res
      .status(403)
      .json({ error: "Accès refusé à cette demande de paiement." });
  }

  const paymentId = String(req.body?.paymentId || intent.paymentId || "").trim();
  const txid = String(req.body?.txid || "").trim();
  if (!paymentId || !txid) {
    return res.status(400).json({
      error: "paymentId et txid réseau requis (capture d'écran refusée)."
    });
  }
  if (intent.status === "completed" && intent.txid === txid) {
    return res.status(200).json({ intent, deduplicated: true });
  }
  if (usedTxIds.has(txid) && intent.txid !== txid) {
    return res
      .status(409)
      .json({ error: "Rejeu détecté : txid déjà enregistré." });
  }

  const check = await verifyPiPaymentOnNetwork(paymentId);
  if (!check.ok) {
    intent.status = "failed";
    intent.error_reason = check.reason;
    intent.updated_at = new Date().toISOString();
    addAuditLog("PAYMENT_VERIFICATION_FAILED", `@${req.user.username}`, {
      reference: intent.reference,
      paymentId,
      txid,
      reason: check.reason
    });
    savePersistentState();
    return res.status(422).json({
      error: check.reason,
      intent
    });
  }

  const netTxid = check.payment?.transaction?.txid;
  if (netTxid && netTxid !== txid) {
    intent.status = "failed";
    intent.error_reason = "txid différent de la preuve réseau Pi.";
    intent.updated_at = new Date().toISOString();
    savePersistentState();
    return res.status(409).json({ error: intent.error_reason, intent });
  }

  usedPaymentIds.add(paymentId);
  usedTxIds.add(txid);
  intent.paymentId = paymentId;
  intent.txid = txid;
  intent.status = "completed";
  intent.reconciled = true;
  intent.error_reason = null;
  intent.updated_at = new Date().toISOString();

  addAuditLog("PAYMENT_COMPLETED_RECONCILED", `@${req.user.username}`, {
    reference: intent.reference,
    paymentId,
    txid
  });
  savePersistentState();

  return res.json({ intent });
});

// 8. Historique & soldes indicatifs non-custodial
app.get("/api/payments", requireAuth, (req, res) => {
  const all = Array.from(paymentsByRef.values());
  const visible =
    req.user.role === "admin"
      ? all
      : all.filter((p) => p.created_by === req.user.username);
  res.json({ payments: visible.slice(0, 100) });
});

app.get("/api/payments/ledger", requireAuth, (req, res) => {
  const all = Array.from(paymentsByRef.values());
  const buckets = computeNonCustodialBuckets(all, req.user.username);
  res.json({ ledger: buckets });
});

// 9. Proxy public (lecture seule) pour le carnet d'ordres CEX (avec repli)
app.get("/api/market/orderbook", async (req, res) => {
  try {
    const rawPair = String(req.query.pair || "BTC/USDT")
      .toUpperCase()
      .trim();
    const symbol = rawPair.replace(/[^A-Z0-9]/g, "");

    if (!symbol || symbol.length > 20) {
      return res.status(400).json({ error: "Paire invalide." });
    }

    if (symbol.startsWith("PI")) {
      return res.status(404).json({
        error: "Paire PI hors connecteur CEX externe."
      });
    }

    // 1) Tentative Binance
    const binanceUrl = `https://api.binance.com/api/v3/depth?symbol=${encodeURIComponent(
      symbol
    )}&limit=10`;
    const binanceRes = await fetch(binanceUrl);
    if (binanceRes.ok) {
      const data = await binanceRes.json();
      return res.json({
        source: "binance",
        pair: rawPair,
        symbol,
        bids: Array.isArray(data.bids) ? data.bids.slice(0, 5) : [],
        asks: Array.isArray(data.asks) ? data.asks.slice(0, 5) : [],
        updatedAt: new Date().toISOString()
      });
    }

    // 2) Repli Coinbase Exchange (ex: BTC/USDT -> BTC-USD)
    const parts = rawPair.split("/").map((p) => p.trim());
    if (parts.length === 2) {
      const base = parts[0];
      const quote = parts[1] === "USDT" ? "USD" : parts[1];
      const cbProduct = `${base}-${quote}`;
      const cbUrl = `https://api.exchange.coinbase.com/products/${encodeURIComponent(
        cbProduct
      )}/book?level=2`;

      const cbRes = await fetch(cbUrl, {
        headers: { "User-Agent": "CSO-App/1.0" }
      });

      if (cbRes.ok) {
        const cbData = await cbRes.json();
        return res.json({
          source: "coinbase",
          pair: rawPair,
          symbol: cbProduct,
          bids: Array.isArray(cbData.bids)
            ? cbData.bids.slice(0, 5).map(([p, s]) => [String(p), String(s)])
            : [],
          asks: Array.isArray(cbData.asks)
            ? cbData.asks.slice(0, 5).map(([p, s]) => [String(p), String(s)])
            : [],
          updatedAt: new Date().toISOString()
        });
      }
    }

    return res.status(502).json({ error: "Source CEX indisponible." });
  } catch (err) {
    return res
      .status(500)
      .json({ error: "Erreur serveur carnet d'ordres : " + err.message });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`CSO Pi backend (non-custodial) running on port ${PORT}`);
});
