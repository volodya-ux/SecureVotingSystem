/**
 * elgamal_crypto.js
 *
 * Exponential ElGamal на кривій P-256 (SECP256R1) + RFC 9474 Blind RSA.
 * Залежності (через importmap у vote.html):
 *   @noble/curves/p256          — EC-операції для ElGamal + ZKP
 *   @cloudflare/blindrsa-ts     — RFC 9474 RSABSSA-SHA384-PSS-Randomized
 *
 * ─────────────────────────────────────────────────────────────────────────────
 *  ЩО ЗМІНИЛОСЯ (порівняно з попередньою версією):
 *
 *  ВИДАЛЕНО:
 *    • modpow() — ручна модульна операція (вразлива)
 *    • modInverse() — ручне обернення (вразливе до timing-атак)
 *    • blindBallot() — стара реалізація blindBallot() з SHA-256 + r^e mod n
 *    • unblindSignature() — ручне зняття маскування
 *    • verifySignature() — сирий RSA (sig^e mod n == hash)
 *
 *  ДОДАНО:
 *    • _importRSAPublicKeyFromNE() — WebCrypto-імпорт ключа з {n (decimal), e}
 *    • _bytesToBase64Url() / _base64UrlToBytes() — заміна старих hex-хелперів
 *    • SecureVoting.blindBallot()     — RFC 9474: prepare() + blind()
 *    • SecureVoting.finalizeSignature() — RFC 9474: finalize()
 *    • SecureVoting.verifyBlindSignature() — RFC 9474: verify()
 *
 *  БЕЗ ЗМІН:
 *    • Весь ElGamal + ZKP-код (sha384challenge, generateDisjunctiveZKP,
 *      generateSumZKP, encryptBallot, computeTrackingCode, …)
 *    • fetchEncryptionPublicKey(), generateBallot()
 *    • requestBallotSignature() — тіло запиту те саме, лише вміст поля
 *      blinded_ballot тепер є RFC 9474-засліпленим повідомленням
 *
 * ─────────────────────────────────────────────────────────────────────────────
 *  Формат бюлетеня (без змін):
 * {
 *   "candidate_ids": [1, 2, 3],
 *   "votes": [
 *     { "C1": "…", "C2": "…", "zkp": { "c0", "c1", "s0", "s1" } }, …
 *   ],
 *   "sum_zkp": { "c": "…", "s": "…" }
 * }
 */

import { p256 }     from '@noble/curves/p256';
import { RSABSSA }  from '@cloudflare/blindrsa-ts';

// ─────────────────────────────────────────────────────────────────────────────
//  Константи кривої
// ─────────────────────────────────────────────────────────────────────────────

const G = p256.ProjectivePoint.BASE;
const N = p256.CURVE.n; // BigInt, порядок групи

// ─────────────────────────────────────────────────────────────────────────────
//  Утиліти BigInt / модульна арифметика (тільки для ZKP на EC; RSA-рутин немає)
// ─────────────────────────────────────────────────────────────────────────────

/** Завжди-невід'ємне приведення за модулем N (порядок кривої P-256) */
const modN = (x) => ((x % N) + N) % N;

/** Криптографічно випадковий BigInt у діапазоні [1, N-1] */
function randomScalar() {
    return p256.utils.normPrivateKeyToScalar(p256.utils.randomPrivateKey());
}

// ─────────────────────────────────────────────────────────────────────────────
//  Базові кодеки — використовуються і ElGamal-кодом, і RFC 9474-кодом
// ─────────────────────────────────────────────────────────────────────────────

/** SHA-256 рядка → hex */
async function sha256hex(str) {
    const data = new TextEncoder().encode(str);
    const buf  = await crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(buf))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
}

/** SHA-384 рядка → повний hex (96 байт = 192 hex-символи) */
async function sha384hex(str) {
    const data = new TextEncoder().encode(str);
    const buf  = await crypto.subtle.digest('SHA-384', data);
    return Array.from(new Uint8Array(buf))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
}

/** Uint8Array → base64url (без символів = / +) */
function _bytesToBase64Url(bytes) {
    let binary = '';
    // loop замість spread — уникає stack overflow на великих масивах
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary)
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');
}

/** base64url рядок → Uint8Array */
function _base64UrlToBytes(b64url) {
    const pad = (4 - (b64url.length % 4)) % 4;
    const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(pad);
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

// ─────────────────────────────────────────────────────────────────────────────
//  Серіалізація для ZKP-хешування (НЕЗМІННА — синхронізація з Python)
//  Python: f"{x:064x}{y:064x}" → 128 lowercase hex, без "04"-префіксу
// ─────────────────────────────────────────────────────────────────────────────

function pointToHex128(point) {
    const h = point.toHex(false); // "04" + 64-byte-x + 64-byte-y = 130 chars
    return h.slice(2).toLowerCase();
}

function scalarToHex64(n) {
    return n.toString(16).padStart(64, '0');
}

// ─────────────────────────────────────────────────────────────────────────────
//  SHA-384 challenge (BigInt mod N) — для ZKP
// ─────────────────────────────────────────────────────────────────────────────

async function sha384challenge(fields) {
    const str  = fields.join('|');
    const data = new TextEncoder().encode(str);
    const buf  = await crypto.subtle.digest('SHA-384', data);
    const hex  = Array.from(new Uint8Array(buf))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('');
    return BigInt('0x' + hex) % N;
}

// ─────────────────────────────────────────────────────────────────────────────
//  RFC 9474 — helper: WebCrypto import RSA public key з {n (decimal), e}
//
//  Сервер (registrar.ts) повертає { n: string, e: number } для зворотної
//  сумісності з Python. Тут ми перетворюємо їх у JWK і імпортуємо як CryptoKey
//  з алгоритмом RSA-PSS / SHA-384, який очікує @cloudflare/blindrsa-ts.
// ─────────────────────────────────────────────────────────────────────────────

async function _importRSAPublicKeyFromNE(nDecStr, eInt) {
    // n: decimal → BigInt → hex → bytes → base64url
    const nBigInt   = BigInt(nDecStr);
    let   nHex      = nBigInt.toString(16);
    if (nHex.length % 2 !== 0) nHex = '0' + nHex;
    const nBytes    = new Uint8Array(nHex.match(/.{2}/g).map(b => parseInt(b, 16)));
    const nB64url   = _bytesToBase64Url(nBytes);

    // e: integer → hex → bytes → base64url
    let eHex = eInt.toString(16);
    if (eHex.length % 2 !== 0) eHex = '0' + eHex;
    const eBytes  = new Uint8Array(eHex.match(/.{2}/g).map(b => parseInt(b, 16)));
    const eB64url = _bytesToBase64Url(eBytes);

    const jwk = {
        kty:      'RSA',
        n:        nB64url,
        e:        eB64url,
        alg:      'PS384',
        key_ops:  ['verify'],
        ext:      true,
    };

    return await crypto.subtle.importKey(
        'jwk',
        jwk,
        { name: 'RSA-PSS', hash: 'SHA-384' },
        true,       // extractable=true дозволяє бібліотеці зчитати n, e для blinding
        ['verify'],
    );
}

// ─────────────────────────────────────────────────────────────────────────────
//  ElGamal: парсинг публічного ключа (НЕЗМІННИЙ)
// ─────────────────────────────────────────────────────────────────────────────

function parsePublicKey(keyData) {
    return p256.ProjectivePoint.fromAffine({
        x: BigInt(keyData.x),
        y: BigInt(keyData.y),
    });
}

// ─────────────────────────────────────────────────────────────────────────────
//  Диз'юнктивний доказ Чаума–Педерсена (OR-proof) — НЕЗМІННИЙ
// ─────────────────────────────────────────────────────────────────────────────

async function generateDisjunctiveZKP(pubPoint, C1, C2, r, v) {
    const Y = pubPoint;
    const C2_minus_G = C2.add(G.negate());

    if (v === 0) {
        const w  = randomScalar();
        const a0 = G.multiply(w);
        const b0 = Y.multiply(w);

        const c1_sim = randomScalar();
        const s1_sim = randomScalar();
        const a1 = G.multiply(s1_sim).add(C1.multiply(c1_sim));
        const b1 = Y.multiply(s1_sim).add(C2_minus_G.multiply(c1_sim));

        const c = await sha384challenge([
            'DISJUNCTIVE_ZKP',
            pointToHex128(Y),  pointToHex128(C1), pointToHex128(C2),
            pointToHex128(a0), pointToHex128(b0),
            pointToHex128(a1), pointToHex128(b1),
        ]);

        const c0 = modN(c - c1_sim);
        const s0 = modN(w - c0 * r);
        return {
            c0: scalarToHex64(c0), c1: scalarToHex64(c1_sim),
            s0: scalarToHex64(s0), s1: scalarToHex64(s1_sim),
        };
    } else {
        const c0_sim = randomScalar();
        const s0_sim = randomScalar();
        const a0 = G.multiply(s0_sim).add(C1.multiply(c0_sim));
        const b0 = Y.multiply(s0_sim).add(C2.multiply(c0_sim));

        const w  = randomScalar();
        const a1 = G.multiply(w);
        const b1 = Y.multiply(w);

        const c = await sha384challenge([
            'DISJUNCTIVE_ZKP',
            pointToHex128(Y),  pointToHex128(C1), pointToHex128(C2),
            pointToHex128(a0), pointToHex128(b0),
            pointToHex128(a1), pointToHex128(b1),
        ]);

        const c1 = modN(c - c0_sim);
        const s1 = modN(w - c1 * r);
        return {
            c0: scalarToHex64(c0_sim), c1: scalarToHex64(c1),
            s0: scalarToHex64(s0_sim), s1: scalarToHex64(s1),
        };
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  Доказ суми (Sum Proof) — НЕЗМІННИЙ
// ─────────────────────────────────────────────────────────────────────────────

async function generateSumZKP(pubPoint, sumC1, sumC2, R) {
    const Y = pubPoint;
    const w = randomScalar();
    const a = G.multiply(w);
    const b = Y.multiply(w);

    const c = await sha384challenge([
        'SUM_ZKP',
        pointToHex128(Y), pointToHex128(sumC1), pointToHex128(sumC2),
        pointToHex128(a), pointToHex128(b),
    ]);

    const s = modN(w - c * R);
    return { c: scalarToHex64(c), s: scalarToHex64(s) };
}

// ─────────────────────────────────────────────────────────────────────────────
//  Клас SecureVoting
// ─────────────────────────────────────────────────────────────────────────────

export class SecureVoting {
    /**
     * @param {number}   votingId     — ID поточного голосування
     * @param {number[]} candidateIds — впорядкований список ID кандидатів
     */
    constructor(votingId, candidateIds) {
        this.votingId      = votingId;
        this.candidateIds  = candidateIds;

        // RFC 9474: RSABSSA-SHA384-PSS-Randomized suite (stateless object)
        this._suite = RSABSSA.SHA384.PSS.Randomized();

        // Стан сліпого підпису: встановлюються в blindBallot(), читаються в
        // finalizeSignature() і verifyBlindSignature()
        this._registrarPublicKey = null; // CryptoKey (RSA-PSS, extractable)
        this._preparedMsg        = null; // Uint8Array: 32_random_bytes || msg_bytes
        this._inv                = null; // blind inverse (бібліотечний об'єкт)
    }

    // ── Публічні ключі ─────────────────────────────────────────────────────

    /**
     * Завантажує публічний ключ реєстратора і зберігає як CryptoKey.
     * Сервер повертає { n, e } для зворотної сумісності з Python.
     */
    async fetchRegistrarPublicKey() {
        const resp = await fetch(
            `https://127.0.0.1:5001/registrar_public_key?voting_id=${this.votingId}`
        );
        if (!resp.ok) throw new Error(`Помилка отримання ключа реєстратора: ${resp.status}`);
        const { n, e } = await resp.json();
        this._registrarPublicKey = await _importRSAPublicKeyFromNE(n, e);
        console.log('RFC 9474 ключ реєстратора імпортовано (RSA-PSS / SHA-384)');
    }

    async fetchEncryptionPublicKey() {
        const resp = await fetch(
            `https://127.0.0.1:5002/encryption_public_key?voting_id=${this.votingId}`
        );
        if (!resp.ok) {
            const err = await resp.json().catch(() => ({}));
            throw new Error(err.error || `Помилка отримання ключа шифрування: ${resp.status}`);
        }
        const keyData = await resp.json();
        this.encryptionKey = keyData;
        console.log('ElGamal публічний ключ отримано');
        return keyData;
    }

    // ── Формування бюлетеня (НЕЗМІННИЙ) ───────────────────────────────────

    generateBallot(selectedCandidateId) {
        const selected = String(selectedCandidateId);
        const votes = this.candidateIds.map(id => (String(id) === selected ? 1 : 0));
        if (!votes.includes(1)) {
            throw new Error(`Кандидат ${selectedCandidateId} не знайдений у списку`);
        }
        return { votingId: this.votingId, candidateIds: this.candidateIds, votes };
    }

    // ── Шифрування + ZKP (НЕЗМІННИЙ) ──────────────────────────────────────

    async encryptBallot(ballot, publicKeyData) {
        const pubPoint = parsePublicKey(publicKeyData);

        let sumR  = 0n;
        let sumC1 = null;
        let sumC2 = null;
        const encVotes = [];

        for (let i = 0; i < ballot.votes.length; i++) {
            const v  = ballot.votes[i];
            const r  = randomScalar();
            const C1 = G.multiply(r);
            const rY = pubPoint.multiply(r);
            const C2 = v === 0 ? rY : rY.add(G.multiply(BigInt(v)));

            const zkp = await generateDisjunctiveZKP(pubPoint, C1, C2, r, v);

            sumR  = modN(sumR + r);
            sumC1 = sumC1 === null ? C1 : sumC1.add(C1);
            sumC2 = sumC2 === null ? C2 : sumC2.add(C2);

            encVotes.push({ C1: C1.toHex(false), C2: C2.toHex(false), zkp });
        }

        if (sumC1 === null || sumC2 === null) {
            throw new Error('Бюлетень не містить жодного голосу.');
        }
        const sumZkp = await generateSumZKP(pubPoint, sumC1, sumC2, sumR);

        return { candidate_ids: ballot.candidateIds, votes: encVotes, sum_zkp: sumZkp };
    }

    // ── RFC 9474 Blind Signature — НОВА РЕАЛІЗАЦІЯ ─────────────────────────

    /**
     * blindBallot(ballotStr)
     *
     * Реалізує кроки Prepare + Blind зі специфікації RFC 9474.
     *
     * RFC 9474, §4.1 PrepareRandomize:
     *   input_msg = random(32) || msg
     *
     * RFC 9474, §4.2 Blind:
     *   Виконує EMSA-PSS-ENCODE(input_msg) та множить на маскувальний множник r.
     *
     * ВАЖЛИВО: prepared_message зберігається як this._preparedMsg.
     * Воно ОБОВ'ЯЗКОВО передається разом із голосом на агентство,
     * бо підпис верифікується саме відносно prepared_message, а не оригінального msg.
     *
     * @param {string} ballotStr — JSON-рядок зашифрованого бюлетеня
     * @returns {{ blindedB64url: string, preparedMsgB64: string }}
     *   blindedB64url — засліплене повідомлення для відправки на /sign_ballot
     *   preparedMsgB64 — base64 prepared_message для відправки на /cast_vote
     */
    async blindBallot(ballotStr) {
        if (!this._registrarPublicKey) {
            throw new Error('Спочатку викличте fetchRegistrarPublicKey()');
        }

        const msgBytes = new TextEncoder().encode(ballotStr);

        // RFC 9474 §4.1: Prepare — додає 32 випадкових байти як префікс
        this._preparedMsg = this._suite.prepare(msgBytes);

        // RFC 9474 §4.2: Blind — PSS-кодування + маскування множником r
        // Специфікація рекомендує повторити при 'blinding error' (вкрай рідко)
        let blindResult;
        for (let attempt = 1; attempt <= 3; attempt++) {
            try {
                blindResult = await this._suite.blind(
                    this._registrarPublicKey,
                    this._preparedMsg,
                );
                break;
            } catch (err) {
                if (attempt === 3) throw err;
                console.warn(`blind() blinding error, спроба ${attempt}/3, повтор…`);
            }
        }

        this._inv = blindResult.inv;

        // Серіалізуємо для передачі
        const blindedB64url  = _bytesToBase64Url(blindResult.blindedMsg);
        // preparedMsgB64: стандартний base64 (не base64url), бо Python base64.b64decode
        let   preparedBinary = '';
        for (let i = 0; i < this._preparedMsg.length; i++) {
            preparedBinary += String.fromCharCode(this._preparedMsg[i]);
        }
        const preparedMsgB64 = btoa(preparedBinary);

        return { blindedB64url, preparedMsgB64 };
    }

    /**
     * finalizeSignature(blindSigB64url)
     *
     * RFC 9474 §4.4 Finalize:
     *   sig = blind_sig * inv mod n
     *   Перевіряє via RSASSA-PSS-VERIFY(pk, prepared_msg, sig)
     *   Викидає 'invalid signature', якщо перевірка не пройшла.
     *
     * @param {string} blindSigB64url — base64url сліпого підпису від реєстратора
     * @returns {{ signatureB64url: string }} — фінальний RSA-PSS підпис
     */
    async finalizeSignature(blindSigB64url) {
        if (!this._registrarPublicKey || !this._preparedMsg || !this._inv) {
            throw new Error('Відсутній стан засліплення. Спочатку викличте blindBallot()');
        }

        const blindSigBytes = _base64UrlToBytes(blindSigB64url);

        // RFC 9474 §4.4: знімаємо маскування і верифікуємо підпис локально
        const signatureBytes = await this._suite.finalize(
            this._registrarPublicKey,
            this._preparedMsg,
            blindSigBytes,
            this._inv,
        );

        // Зберігаємо для verifyBlindSignature()
        this._signature = signatureBytes;

        return { signatureB64url: _bytesToBase64Url(signatureBytes) };
    }

    /**
     * verifyBlindSignature(signatureB64url)
     *
     * RFC 9474 §4.5 Verify: RSASSA-PSS-VERIFY(pk, prepared_msg, sig)
     * Локальна незалежна перевірка — опціональна, але рекомендована.
     *
     * @param {string} signatureB64url — base64url підпис, отриманий від finalizeSignature()
     * @returns {boolean}
     */
    async verifyBlindSignature(signatureB64url) {
        if (!this._registrarPublicKey || !this._preparedMsg) {
            throw new Error('Відсутній стан для верифікації');
        }
        const sigBytes = _base64UrlToBytes(signatureB64url);
        const isValid  = await this._suite.verify(
            this._registrarPublicKey,
            sigBytes,
            this._preparedMsg,
        );
        console.log('RFC 9474 локальна верифікація підпису:', isValid ? '✓ дійсний' : '✗ недійсний');
        return isValid;
    }

    // ── Tracking Code (Individual Verifiability) — НЕЗМІННИЙ ───────────────

    async computeTrackingCode(cipherJson) {
        return sha384hex(cipherJson);
    }

    // ── Хеш ID-картки — НЕЗМІННИЙ ──────────────────────────────────────────

    async hashIdCard(idCardNumber) {
        return sha256hex(idCardNumber);
    }

    // ── Мережевий запит до реєстратора ─────────────────────────────────────
    //
    // Формат запиту — той самий (blinded_ballot, voting_id, voter_id_hash).
    // Лише вміст blinded_ballot тепер є RFC 9474-засліпленим повідомленням
    // замість (hash * r^e mod n).

    async requestBallotSignature(blindedMsgB64url, voterIdHash) {
        const response = await fetch('https://localhost:5001/sign_ballot', {
            method:  'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                blinded_ballot: blindedMsgB64url,
                voting_id:      this.votingId,
                voter_id_hash:  voterIdHash,
            }),
        });
        if (!response.ok) {
            const err = await response.json().catch(() => ({}));
            throw new Error(err.error || 'Помилка запиту підпису реєстратора');
        }
        return response.json();
    }
}
