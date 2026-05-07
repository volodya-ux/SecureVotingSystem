/**
 * registrar.ts — RFC 9474 Compliant Blind RSA Registrar
 *
 * Replaces the Flask app2.py registrar entirely.
 * All signing is delegated to @cloudflare/blindrsa-ts (RSABSSA-SHA384-PSS-Randomized).
 * The raw-modpow math that existed in app2.py is completely gone.
 *
 * Endpoints (backward-compatible with the rest of the system):
 *   POST /register_voting     — generate / ensure keys exist for a voting
 *   GET  /registrar_public_key?voting_id=N  — {n, e} for Python + {jwk} for JS
 *   POST /sign_ballot         — RFC 9474 BlindSign
 *   POST /store_share         — Shamir share storage (for election_agency/app.py)
 *   GET  /get_share           — Shamir share retrieval
 *   GET  /health
 *
 * Port: 5001, HTTPS (same cert paths as app2.py)
 * Node.js ≥ 20 required (globalThis.crypto available natively)
 */

// ── WebCrypto compatibility shim for Node.js < 20 ────────────────────────────
// Must happen synchronously before any library that touches globalThis.crypto.
if (typeof (globalThis as any).crypto === 'undefined') {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const { webcrypto } = require('node:crypto');
    (globalThis as any).crypto = webcrypto;
}

import express, { Request, Response } from 'express';
import cors from 'cors';
import https from 'https';
import fs from 'fs';
import path from 'path';
import { RSABSSA } from '@cloudflare/blindrsa-ts';
import { open, Database } from 'sqlite';
import sqlite3 from 'sqlite3';

// ── Types ─────────────────────────────────────────────────────────────────────

interface VotingKeyRow {
    voting_id:       number;
    public_key_jwk:  string;   // serialised JWK (public)
    private_key_jwk: string;   // serialised JWK (private)
    n_decimal:       string;   // RSA modulus as decimal — for Python compat
    e_int:           number;   // RSA public exponent    — for Python compat
    created_at:      string;
}

interface KeyShareRow {
    voting_id:       number;
    share:           string;
    prime_mod:       string;
    required_shares: number;
}

// ── Global singletons ─────────────────────────────────────────────────────────

const app = express();

// RFC 9474 — RSABSSA-SHA384-PSS-Randomized
// Single suite instance; it is stateless (state lives in {blindedMsg, inv} pairs)
const suite = RSABSSA.SHA384.PSS.Randomized();

let db: Database;

// ── Express middleware ────────────────────────────────────────────────────────

app.use(cors({
    origin: [
        'https://localhost:5000', 'https://127.0.0.1:5000',
        'https://localhost:5002', 'https://127.0.0.1:5002',
    ],
    credentials: true,
}));
app.use(express.json({ limit: '10mb' }));

// ── Database ──────────────────────────────────────────────────────────────────

async function initDb(): Promise<void> {
    db = await open({ filename: './registrar.db', driver: sqlite3.Database });

    await db.exec(`
        CREATE TABLE IF NOT EXISTS voting_keys (
            voting_id        INTEGER PRIMARY KEY,
            public_key_jwk   TEXT    NOT NULL,
            private_key_jwk  TEXT    NOT NULL,
            n_decimal        TEXT    NOT NULL,
            e_int            INTEGER NOT NULL,
            created_at       DATETIME DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS voter_registrations (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            voting_id   INTEGER NOT NULL,
            voter_hash  TEXT    NOT NULL,
            timestamp   DATETIME DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(voting_id, voter_hash)
        );

        -- Shamir secret shares forwarded from election_agency/app.py
        CREATE TABLE IF NOT EXISTS key_shares (
            voting_id       INTEGER PRIMARY KEY,
            share           TEXT    NOT NULL,
            prime_mod       TEXT    NOT NULL,
            required_shares INTEGER NOT NULL
        );
    `);

    console.log('Database initialised');
}

// ── Key-management helpers ────────────────────────────────────────────────────

/**
 * Convert a Base64URL-encoded big-endian byte string (as found in JWK's "n")
 * to a decimal string suitable for Python's rsa.RSAPublicNumbers(n=...).
 */
function b64urlToBigIntDecStr(b64url: string): string {
    const padding = '='.repeat((4 - (b64url.length % 4)) % 4);
    const b64     = b64url.replace(/-/g, '+').replace(/_/g, '/') + padding;
    const bytes   = Buffer.from(b64, 'base64');
    if (bytes.length === 0) return '0';
    return BigInt('0x' + bytes.toString('hex')).toString(10);
}

/**
 * Convert a Base64URL-encoded short integer (JWK's "e", typically 3 bytes for
 * 65537) to a plain JavaScript number.
 */
function b64urlToSmallInt(b64url: string): number {
    const padding = '='.repeat((4 - (b64url.length % 4)) % 4);
    const b64     = b64url.replace(/-/g, '+').replace(/_/g, '/') + padding;
    const bytes   = Buffer.from(b64, 'base64');
    let val = 0;
    for (const byte of bytes) val = val * 256 + byte;
    return val;
}

/**
 * Return existing keys for a voting, or generate + persist new ones.
 */
async function getOrCreateKeys(votingId: number): Promise<{
    publicKey:  CryptoKey;
    privateKey: CryptoKey;
    nDecimal:   string;
    eInt:       number;
}> {
    const row = await db.get<VotingKeyRow>(
        'SELECT * FROM voting_keys WHERE voting_id = ?',
        [votingId],
    );

    if (row) {
        // Re-import from stored JWK
        const pubJwk  = JSON.parse(row.public_key_jwk)  as JsonWebKey;
        const privJwk = JSON.parse(row.private_key_jwk) as JsonWebKey;

        const publicKey = await crypto.subtle.importKey(
            'jwk', pubJwk,
            { name: 'RSA-PSS', hash: 'SHA-384' },
            true, ['verify'],
        );
        const privateKey = await crypto.subtle.importKey(
            'jwk', privJwk,
            { name: 'RSA-PSS', hash: 'SHA-384' },
            true, ['sign'],
        );
        return { publicKey, privateKey, nDecimal: row.n_decimal, eInt: row.e_int };
    }

    // Generate fresh RFC 9474-compliant 2048-bit key pair
    console.log(`Generating RFC 9474 key pair for voting ${votingId}…`);
    const { privateKey, publicKey } = await suite.generateKey({
        publicExponent: new Uint8Array([0x01, 0x00, 0x01]), // 65537
        modulusLength:  2048,
    });

    const pubJwk  = await crypto.subtle.exportKey('jwk', publicKey)  as JsonWebKey;
    const privJwk = await crypto.subtle.exportKey('jwk', privateKey) as JsonWebKey;

    // Extract n and e for Python-compatible endpoint
    const nDecimal = b64urlToBigIntDecStr(pubJwk.n!);
    const eInt     = b64urlToSmallInt(pubJwk.e!);

    await db.run(
        `INSERT INTO voting_keys
            (voting_id, public_key_jwk, private_key_jwk, n_decimal, e_int)
         VALUES (?, ?, ?, ?, ?)`,
        [votingId, JSON.stringify(pubJwk), JSON.stringify(privJwk), nDecimal, eInt],
    );

    console.log(`Keys stored for voting ${votingId} — n length: ${nDecimal.length} decimal digits`);
    return { publicKey, privateKey, nDecimal, eInt };
}

// ── Base64URL codec ───────────────────────────────────────────────────────────

function base64urlToUint8Array(b64url: string): Uint8Array {
    const padding = '='.repeat((4 - (b64url.length % 4)) % 4);
    const b64     = b64url.replace(/-/g, '+').replace(/_/g, '/') + padding;
    return new Uint8Array(Buffer.from(b64, 'base64'));
}

function uint8ArrayToBase64url(bytes: Uint8Array): string {
    return Buffer.from(bytes)
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
}

// ── Routes ────────────────────────────────────────────────────────────────────

/**
 * POST /register_voting
 * Body: { voting_id: number }
 * Idempotent — safe to call multiple times.
 */
app.post('/register_voting', async (req: Request, res: Response) => {
    const { voting_id } = req.body as { voting_id?: number };
    if (!voting_id) return res.status(400).json({ error: 'Missing voting_id' });

    try {
        await getOrCreateKeys(voting_id);
        return res.status(200).json({ status: 'success', message: 'Voting registered' });
    } catch (err: any) {
        console.error('/register_voting error:', err);
        return res.status(500).json({ error: err.message });
    }
});

/**
 * GET /registrar_public_key?voting_id=N
 *
 * Returns:
 *   { n: string, e: number }   — for Python's rsa.RSAPublicNumbers(e=..., n=int(...))
 *   { jwk: JsonWebKey }        — raw JWK for JS clients (already importable)
 *
 * Keys are auto-created if they don't exist yet.
 */
app.get('/registrar_public_key', async (req: Request, res: Response) => {
    const votingId = parseInt(req.query.voting_id as string, 10);
    if (!votingId || isNaN(votingId)) {
        return res.status(400).json({ error: 'Missing or invalid voting_id' });
    }

    try {
        const { publicKey, nDecimal, eInt } = await getOrCreateKeys(votingId);
        const jwk = await crypto.subtle.exportKey('jwk', publicKey) as JsonWebKey;
        return res.json({ n: nDecimal, e: eInt, jwk });
    } catch (err: any) {
        console.error('/registrar_public_key error:', err);
        return res.status(500).json({ error: err.message });
    }
});

/**
 * POST /sign_ballot — RFC 9474 BlindSign operation
 *
 * Body:
 *   blinded_ballot  : string  — Base64URL of the blinded message bytes
 *   voting_id       : number
 *   voter_id_hash   : string  — SHA-256 of voter's ID (for one-ballot enforcement)
 *
 * Returns:
 *   { status: 'success', signature: string }  — Base64URL of blind signature bytes
 *
 * The client then calls suite.finalize(pk, preparedMsg, signature, inv) to
 * obtain a standard RSASSA-PSS signature verifiable by any PSS-aware library.
 */
app.post('/sign_ballot', async (req: Request, res: Response) => {
    const { blinded_ballot, voting_id, voter_id_hash } = req.body as {
        blinded_ballot?: string;
        voting_id?:      number;
        voter_id_hash?:  string;
    };

    if (!blinded_ballot || !voting_id) {
        return res.status(400).json({ error: 'Missing blinded_ballot or voting_id' });
    }

    try {
        // ── One-ballot-per-voter enforcement ─────────────────────────────────
        if (voter_id_hash) {
            const existing = await db.get(
                'SELECT id FROM voter_registrations WHERE voting_id = ? AND voter_hash = ?',
                [voting_id, voter_id_hash],
            );
            if (existing) {
                return res.status(403).json({
                    error: 'Voter has already requested a ballot for this voting',
                });
            }
        }

        // ── Decode blinded message ────────────────────────────────────────────
        let blindedMsgBytes: Uint8Array;
        try {
            blindedMsgBytes = base64urlToUint8Array(blinded_ballot);
        } catch {
            return res.status(400).json({ error: 'Invalid base64url in blinded_ballot' });
        }

        // ── RFC 9474 BlindSign ────────────────────────────────────────────────
        const { privateKey } = await getOrCreateKeys(voting_id);

        console.log(
            `BlindSign: voting=${voting_id}, ` +
            `blinded_msg_len=${blindedMsgBytes.length} bytes`,
        );

        const blindSignature = await suite.blindSign(privateKey, blindedMsgBytes);

        // ── Record voter (after successful signing) ───────────────────────────
        if (voter_id_hash) {
            // INSERT OR IGNORE is safe if the unique constraint fires on a retry
            await db.run(
                'INSERT OR IGNORE INTO voter_registrations (voting_id, voter_hash) VALUES (?, ?)',
                [voting_id, voter_id_hash],
            );
        }

        return res.json({
            status:    'success',
            signature: uint8ArrayToBase64url(blindSignature),
        });

    } catch (err: any) {
        console.error('/sign_ballot error:', err);
        return res.status(500).json({ error: err.message || 'Signing failed' });
    }
});

/**
 * POST /store_share
 * Receives a Shamir secret share from election_agency/app.py.
 * Body: { voting_id, share, prime_mod, required_shares }
 */
app.post('/store_share', async (req: Request, res: Response) => {
    const { voting_id, share, prime_mod, required_shares } = req.body as {
        voting_id?:       number;
        share?:           string;
        prime_mod?:       string;
        required_shares?: number;
    };

    if (!voting_id || share === undefined || !prime_mod || required_shares === undefined) {
        return res.status(400).json({ error: 'Missing required field(s): voting_id, share, prime_mod, required_shares' });
    }

    try {
        await db.run(
            `INSERT OR REPLACE INTO key_shares
                (voting_id, share, prime_mod, required_shares)
             VALUES (?, ?, ?, ?)`,
            [voting_id, share, prime_mod, required_shares],
        );
        return res.json({ status: 'ok' });
    } catch (err: any) {
        console.error('/store_share error:', err);
        return res.status(500).json({ error: err.message });
    }
});

/**
 * GET /get_share?voting_id=N
 * Returns the Shamir share stored for this voting.
 */
app.get('/get_share', async (req: Request, res: Response) => {
    const votingId = parseInt(req.query.voting_id as string, 10);
    if (!votingId || isNaN(votingId)) {
        return res.status(400).json({ error: 'Missing or invalid voting_id' });
    }

    try {
        const row = await db.get<KeyShareRow>(
            'SELECT * FROM key_shares WHERE voting_id = ?',
            [votingId],
        );
        if (!row) return res.status(404).json({ error: 'Share not found' });

        return res.json({
            share:           row.share,
            prime_mod:       row.prime_mod,
            required_shares: row.required_shares,
        });
    } catch (err: any) {
        console.error('/get_share error:', err);
        return res.status(500).json({ error: err.message });
    }
});

/** GET /health */
app.get('/health', (_req: Request, res: Response) => {
    res.json({
        status:   'ok',
        service:  'registrar',
        protocol: 'RFC 9474 — RSABSSA-SHA384-PSS-Randomized',
    });
});

// ── HTTPS server ──────────────────────────────────────────────────────────────

async function start(): Promise<void> {
    await initDb();

    // Certificate paths mirror those used by the old app2.py
    const PROJECT_ROOT = path.join(__dirname, '..', '..');
    const certDir      = path.join(PROJECT_ROOT, 'certs', 'registrar');

    const httpsOptions = {
        key:  fs.readFileSync(path.join(certDir, 'server.key')),
        cert: fs.readFileSync(path.join(certDir, 'server.crt')),
    };

    https.createServer(httpsOptions, app).listen(5001, () => {
        console.log('='.repeat(60));
        console.log('🔏  Registrar Server — RFC 9474 Blind RSA');
        console.log('    https://localhost:5001');
        console.log('    Protocol : RSABSSA-SHA384-PSS-Randomized');
        console.log('    Replaces : registrar/app2.py (no raw modpow)');
        console.log('='.repeat(60));
    });
}

start().catch(err => {
    console.error('Fatal startup error:', err);
    process.exit(1);
});
