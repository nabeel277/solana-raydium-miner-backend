require('dotenv').config();
const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { nanoid } = require('nanoid');
const axios = require('axios');
const { Pool } = require('pg');

const app = express();
app.use(cors());
app.use(bodyParser.json());

const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || 'change_this';
const GAS_FEE_USDT = parseFloat(process.env.GAS_FEE_USDT || '1.0');
const WALLET_ADDRESS = process.env.WALLET_ADDRESS || 'TBBJG6TmaHa32rbjXpjk3WE6HmZiCfPo5Z';
const TRONGRID_API_KEY = process.env.TRONGRID_API_KEY || '';

if (!process.env.DATABASE_URL) {
  console.error('ERROR: DATABASE_URL not set in env');
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

async function initDb() {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        name TEXT,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        balance_ray NUMERIC DEFAULT 0,
        gas_paid BOOLEAN DEFAULT FALSE,
        pending_verification BOOLEAN DEFAULT FALSE,
        gas_txid TEXT,
        last_mine_at BIGINT,
        created_at BIGINT DEFAULT (extract(epoch from now())::bigint)
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS conversions (
        id TEXT PRIMARY KEY,
        user_id TEXT REFERENCES users(id),
        amount_ray NUMERIC,
        amount_usdt NUMERIC,
        status TEXT DEFAULT 'pending',
        created_at BIGINT DEFAULT (extract(epoch from now())::bigint)
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS mining_records (
        id TEXT PRIMARY KEY,
        user_id TEXT REFERENCES users(id),
        mined_at BIGINT,
        amount_ray NUMERIC
      );
    `);

    console.log('DB initialized');
  } finally {
    client.release();
  }
}

function generateToken(user) {
  return jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}

async function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ error: 'No token' });
  const token = auth.split(' ')[1];
  try {
    const data = jwt.verify(token, JWT_SECRET);
    req.userId = data.id;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

async function getUserById(id) {
  const { rows } = await pool.query('SELECT * FROM users WHERE id=$1', [id]);
  return rows[0];
}
async function getUserByEmail(email) {
  const { rows } = await pool.query('SELECT * FROM users WHERE email=$1', [email]);
  return rows[0];
}

async function verifyTronTx(txid) {
  try {
    const tronscanUrl = `https://apilist.tronscan.org/api/transaction-info?hash=${txid}`;
    const res = await axios.get(tronscanUrl, { timeout: 10000 });
    const data = res.data;

    if (data && data.token_transfers && Array.isArray(data.token_transfers)) {
      for (const t of data.token_transfers) {
        const toAddress = t.to || t.to_address || t.toAddress || '';
        const tokenSymbol = (t.tokenName || t.tokenAbbr || t.token_name || '').toLowerCase();
        let amount = null;
        if (t.amount !== undefined && t.amount !== null) amount = Number(t.amount);
        if (!amount && t.value !== undefined) amount = Number(t.value);
        if (!amount && t.quant !== undefined) amount = Number(t.quant);
        if (amount && t.decimals) {
          amount = amount / Math.pow(10, t.decimals);
        }

        if (toAddress && tokenSymbol && (tokenSymbol.includes('usdt') || (t.tokenName && t.tokenName.toLowerCase().includes('tether')))) {
          const eps = 0.000001;
          if (Math.abs((amount || 0) - GAS_FEE_USDT) <= eps) {
            if (toAddress.toLowerCase() === WALLET_ADDRESS.toLowerCase()) {
              return { ok: true, source: 'tronscan', detail: t };
            }
          }
        }
      }
    }
  } catch (err) {
    console.warn('Tronscan API error or no token transfers', err.message || err.toString());
  }

  try {
    const url = `https://api.trongrid.io/wallet/gettransactionbyid`;
    const res = await axios.post(url, { value: txid }, {
      headers: TRONGRID_API_KEY ? { 'TRON-PRO-API-KEY': TRONGRID_API_KEY } : {}
    });
    const data = res.data;
    try {
      const t2 = await axios.get(`https://apilist.tronscan.org/api/token_transfers?transaction=${txid}`);
      if (t2.data && t2.data.token_transfers && t2.data.token_transfers.length) {
        for (const t of t2.data.token_transfers) {
          const to = (t.to || t.to_address || '').toLowerCase();
          const symbol = (t.tokenName || t.tokenAbbr || '').toLowerCase();
          let amount = t.amount || t.value || 0;
          if (t.decimals) amount = amount / Math.pow(10, t.decimals);
          const eps = 0.000001;
          if ((symbol.includes('usdt') || (t.tokenName && t.tokenName.toLowerCase().includes('tether'))) &&
              to === WALLET_ADDRESS.toLowerCase() &&
              Math.abs(amount - GAS_FEE_USDT) <= eps) {
            return { ok: true, source: 'tronscan_v2', detail: t };
          }
        }
      }
    } catch (e2) {
    }
    return { ok: false, reason: 'not_found_or_mismatch' };
  } catch (err) {
    console.warn('TronGrid fallback error', err.message || err.toString());
    return { ok: false, reason: 'api_error' };
  }
}

app.post('/api/signup', async (req, res) => {
  const { name, email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'email & password required' });
  try {
    const existing = await getUserByEmail(email);
    if (existing) return res.status(400).json({ error: 'email exists' });
    const hash = await bcrypt.hash(password, 10);
    const id = nanoid();
    await pool.query(
      'INSERT INTO users(id, name, email, password) VALUES($1,$2,$3,$4)',
      [id, name || '', email, hash]
    );
    const user = { id, email, name };
    const token = generateToken(user);
    res.json({ token, user });
  } catch (err) {
    console.error('signup error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  try {
    const user = await getUserByEmail(email);
    if (!user) return res.status(400).json({ error: 'invalid' });
    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(400).json({ error: 'invalid' });
    const token = generateToken(user);
    res.json({
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        gas_paid: user.gas_paid,
        balance_ray: Number(user.balance_ray || 0)
      }
    });
  } catch (err) {
    console.error('login error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.get('/api/me', authMiddleware, async (req, res) => {
  try {
    const user = await getUserById(req.userId);
    if (!user) return res.status(404).json({ error: 'no user' });
    res.json({
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        gasPaid: user.gas_paid,
        balanceRay: Number(user.balance_ray || 0),
        lastMineAt: user.last_mine_at
      }
    });
  } catch (err) {
    console.error('me error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.get('/api/info', (req, res) => {
  res.json({ gasFeeUSDT: GAS_FEE_USDT, walletAddress: WALLET_ADDRESS });
});

app.post('/api/verify-gas', authMiddleware, async (req, res) => {
  const { txid } = req.body;
  if (!txid) return res.status(400).json({ error: 'txid required' });
  try {
    const result = await verifyTronTx(txid);
    if (result.ok) {
      await pool.query('UPDATE users SET gas_paid = TRUE, pending_verification = FALSE, gas_txid = $1 WHERE id = $2', [txid, req.userId]);
      return res.json({ ok: true, verified: true, source: result.source });
    } else {
      await pool.query('UPDATE users SET pending_verification = TRUE, gas_txid = $1 WHERE id = $2', [txid, req.userId]);
      return res.json({ ok: true, verified: false, message: 'txid saved, pending verification' });
    }
  } catch (err) {
    console.error('verify-gas error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/api/admin/confirm-gas', async (req, res) => {
  try {
    const { userId } = req.body;
    if (!userId) return res.status(400).json({ error: 'userId required' });
    await pool.query('UPDATE users SET gas_paid = TRUE, pending_verification = FALSE WHERE id = $1', [userId]);
    res.json({ ok: true });
  } catch (err) {
    console.error('admin confirm error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/api/mine', authMiddleware, async (req, res) => {
  try {
    const user = await getUserById(req.userId);
    if (!user) return res.status(404).json({ error: 'no user' });
    if (!user.gas_paid) return res.status(403).json({ error: 'gas not paid' });

    const now = Date.now();
    const last = user.last_mine_at || 0;
    const hourMs = 1000 * 60 * 60;
    if (last && (now - last) < hourMs) {
      const remain = hourMs - (now - last);
      return res.status(429).json({ error: 'too_soon', retryAfterMs: remain });
    }

    const newBalance = (Number(user.balance_ray || 0) + 1);
    await pool.query('UPDATE users SET balance_ray = $1, last_mine_at = $2 WHERE id = $3', [newBalance, now, req.userId]);
    const recId = nanoid();
    await pool.query('INSERT INTO mining_records(id, user_id, mined_at, amount_ray) VALUES($1,$2,$3,$4)', [recId, req.userId, now, 1]);

    res.json({ ok: true, balanceRay: newBalance, lastMineAt: now });
  } catch (err) {
    console.error('mine error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/api/convert', authMiddleware, async (req, res) => {
  try {
    const amount = Number(req.body.amount || 0);
    const min = 500;
    if (!amount || amount < min) return res.status(400).json({ error: 'min_convert', min });

    const user = await getUserById(req.userId);
    if ((Number(user.balance_ray || 0)) < amount) return res.status(400).json({ error: 'insufficient' });

    const newBalance = Number(user.balance_ray) - amount;
    await pool.query('UPDATE users SET balance_ray = $1 WHERE id = $2', [newBalance, req.userId]);

    const convId = nanoid();
    await pool.query('INSERT INTO conversions(id, user_id, amount_ray, amount_usdt, status) VALUES($1,$2,$3,$4,$5)',
      [convId, req.userId, amount, amount, 'pending']);

    res.json({ ok: true, convertedUSDT: amount, convId });
  } catch (err) {
    console.error('convert error', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/api/withdraw', authMiddleware, async (req, res) => {
  res.status(501).json({ error: 'withdraw_disabled' });
});

app.listen(PORT, async () => {
  await initDb();
  console.log('Backend running on port', PORT);
});
