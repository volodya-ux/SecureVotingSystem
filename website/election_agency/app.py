# election_agency/app.py
#
# ── Що змінилося (RFC 9474) ──────────────────────────────────────────────────
#
#  ВИДАЛЕНО в /cast_vote:
#    • Сира RSA-перевірка: pow(sig^e, e, n) == hash(ballot)
#      Це не PSS і не відповідало RFC 9474.
#
#  ДОДАНО в /cast_vote:
#    • Обов'язкове поле prepared_message (base64).
#      Клієнт надсилає prepared_message = 32_random_bytes || UTF8(cipherJson),
#      що було підписано реєстратором через RSABSSA.
#    • Перевірка цілісності:
#        prepared_message[32:] == UTF8(encrypted_ballot)
#      Захищає від підміни бюлетеня при передачі prepared_message клієнтом.
#    • Стандартна PSS-верифікація:
#        public_key.verify(sig, prepared_message, PSS(MGF1(SHA384), salt=48), SHA384)
#      Параметри: SHA-384, salt_length=48 — точно відповідають RFC 9474,
#      розділ 5 (RSABSSA-SHA384-PSS-Randomized).
#
#  ВИПРАВЛЕНО порівняно з планом користувача:
#    • salt_length=0 → salt_length=48  (PSS-Randomized вимагає sLen=48)
#    • verify(sig, encrypted_ballot)   → verify(sig, prepared_message)
#      (підпис покриває prepared_message, а не голий бюлетень)
#
#  Решта коду (ElGamal ZKP, ключі шифрування, Shamir, Bulletin Board,
#  get_results, Vault) — без змін.
# ─────────────────────────────────────────────────────────────────────────────

from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature
import os
import base64
import datetime
import json
import ssl
import requests
from website.ElGamalCypher import ElGamalEncryption, point_to_hex, hex_to_point, point_mul, _G, _INF
from Crypto.Util.number import bytes_to_long, long_to_bytes
from sslib import shamir
from website.election_agency.vault_utils import create_enccryption_key, import_key_to_vault, get_key_from_vault, import_results_key_to_vault, get_results_key_from_vault
from cryptography.fernet import Fernet
from flask_cors import cross_origin


PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
ROOT_CA   = os.path.join(PROJECT_ROOT, 'certs', 'ca', 'rootCA.crt')
CERT_DIR  = os.path.join(PROJECT_ROOT, "certs", "agency")


app = Flask(__name__)
CORS(app, resources={
  r"/encryption_public_key": {"origins": "https://127.0.0.1:5000"},
  r"/cast_vote":             {"origins": "https://127.0.0.1:5000"},
  r"/bulletin_board/*":      {"origins": "*"},
  r"/get_results/*":         {"origins": "*"},
})



app.config['SECRET_KEY'] = os.urandom(24).hex()
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///election_agency.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False


db = SQLAlchemy(app)




class EncryptionKeys(db.Model):
    id          = db.Column(db.Integer, primary_key=True)
    voting_id   = db.Column(db.Integer, nullable=False, unique=True)
    public_key  = db.Column(db.Text,    nullable=False)
    share_index = db.Column(db.Integer, nullable=False)
    share_b64   = db.Column(db.Text,    nullable=False)
    created_at  = db.Column(db.DateTime, default=datetime.datetime.utcnow)


class Vote(db.Model):
    id                 = db.Column(db.Integer, primary_key=True)
    voting_id          = db.Column(db.Integer, nullable=False)
    encrypted_ballot   = db.Column(db.Text,    nullable=False)
    signature          = db.Column(db.Text,    nullable=False)
    ballot_fingerprint = db.Column(db.String(128), nullable=False, unique=True)
    timestamp          = db.Column(db.DateTime, default=datetime.datetime.utcnow)


class VotingResult(db.Model):
    id            = db.Column(db.Integer, primary_key=True)
    voting_id     = db.Column(db.Integer, nullable=False, unique=True)
    results       = db.Column(db.Text,    nullable=False)
    calculated_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)




class EncryptionService:
    def __init__(self):
        self.encryptor = ElGamalEncryption()

    def generate_keys_for_voting(self, voting_id):
        existing = EncryptionKeys.query.filter_by(voting_id=voting_id).first()
        if existing:
            return self.get_public_key(voting_id)

        private_scalar, public_point = self.encryptor.generate_keypair()
        pub_data = self.encryptor.serialize_public_key(public_point)
        priv_pem = self.encryptor.serialize_private_key(private_scalar)

        raw = shamir.split_secret(priv_pem, 2, 3)
        b64 = shamir.to_base64(raw)
        enc_key = create_enccryption_key()
        import_key_to_vault(voting_id, enc_key)
        f = Fernet(enc_key)

        encrypted_shares = [f.encrypt(s.encode()).decode() for s in b64["shares"]]

        idx0, _ = b64["shares"][0].split("-", 1)
        record = EncryptionKeys(
            voting_id   = voting_id,
            public_key  = json.dumps(pub_data),
            share_index = int(idx0),
            share_b64   = encrypted_shares[0],
        )
        db.session.add(record)
        db.session.commit()

        for host, port, enc_share in [
            ("localhost", 5001, encrypted_shares[1]),
            ("localhost", 5000, encrypted_shares[2]),
        ]:
            requests.post(
                f"https://{host}:{port}/store_share",
                json={
                    "voting_id":       voting_id,
                    "share":           enc_share,
                    "prime_mod":       b64["prime_mod"],
                    "required_shares": b64["required_shares"],
                },
                verify=ROOT_CA,
            )

        return pub_data

    def get_public_key(self, voting_id):
        keys = EncryptionKeys.query.filter_by(voting_id=voting_id).first()
        if not keys:
            return None
        return json.loads(keys.public_key)

    def reconstruct_private_key(self, voting_id) -> int:
        rec = EncryptionKeys.query.filter_by(voting_id=voting_id).first()
        if not rec:
            raise RuntimeError(f"Ключі для голосування {voting_id} не знайдені")

        enc_key = get_key_from_vault(voting_id)
        if not enc_key:
            raise RuntimeError(f"Vault key для голосування {voting_id} не знайдено")
        f = Fernet(enc_key)

        part0 = f.decrypt(rec.share_b64.encode()).decode()

        r = requests.get(
            f"https://localhost:5001/get_share?voting_id={voting_id}",
            verify=ROOT_CA,
        )
        data = r.json()
        part1 = f.decrypt(data["share"].encode()).decode()

        combined = {
            "required_shares": data["required_shares"],
            "prime_mod":       data["prime_mod"],
            "shares":          [part0, part1],
        }
        pem_bytes = shamir.recover_secret(shamir.from_base64(combined))
        if isinstance(pem_bytes, str):
            pem_bytes = pem_bytes.encode("utf-8")

        return self.encryptor.deserialize_private_key(pem_bytes)


# ── Кеш публічних ключів реєстратора (один ключ на голосування) ───────────────
registrar_public_keys = {}


def base64url_to_bytes(base64url_str: str) -> bytes:
    """base64url → bytes (додає паддінг, замінює символи)."""
    pad = 4 - (len(base64url_str) % 4)
    if pad < 4:
        base64url_str += '=' * pad
    return base64.b64decode(base64url_str.replace('-', '+').replace('_', '/'))


def bytes_to_base64url(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii') \
        .replace('+', '-').replace('/', '_').rstrip('=')


def standard_b64_to_bytes(b64_str: str) -> bytes:
    """Стандартний base64 (btoa/atob) → bytes."""
    try:
        return base64.b64decode(b64_str)
    except Exception as e:
        raise ValueError(f"Invalid base64 format: {e}")


def get_registrar_public_key(voting_id: int):
    """
    Завантажує публічний ключ реєстратора для заданого голосування.

    Зберігає у локальному кеші.
    Сервер registrar.ts повертає { n: string, e: number } — той самий формат,
    що й колишній app2.py, тому цей код не змінився.
    """
    if voting_id in registrar_public_keys:
        return registrar_public_keys[voting_id]

    try:
        response = requests.get(
            f'https://localhost:5001/registrar_public_key?voting_id={voting_id}',
            verify=ROOT_CA,
        )
        if not response.ok:
            raise Exception(f"Failed to get key: {response.status_code} - {response.text}")

        key_data = response.json()

        public_numbers = rsa.RSAPublicNumbers(
            e=key_data['e'],
            n=int(key_data['n']),
        )
        public_key = public_numbers.public_key(default_backend())
        registrar_public_keys[voting_id] = public_key
        print(f"Публічний ключ реєстратора для voting ID {voting_id} завантажено")
        return public_key

    except Exception as e:
        print(f"Помилка завантаження ключа реєстратора для voting ID {voting_id}: {e}")
        return None


encryption_service = EncryptionService()


@app.route('/encryption_public_key', methods=['GET'])
def get_encryption_public_key():
    voting_id = request.args.get('voting_id', type=int)
    if not voting_id:
        return jsonify({'error': 'Missing voting_id parameter'}), 400

    public_key = encryption_service.get_public_key(voting_id)
    if not public_key:
        public_key = encryption_service.generate_keys_for_voting(voting_id)

    return jsonify(public_key)


@app.route('/cast_vote', methods=['POST'])
def cast_vote():
    data = request.json or {}

    # ── Обов'язкові поля ──────────────────────────────────────────────────────
    # prepared_message — НОВЕ обов'язкове поле (RFC 9474).
    # Клієнт надсилає base64(prepare(ballot)) = base64(32_random_bytes || ballot_utf8).
    required = ['encrypted_ballot', 'signature', 'prepared_message', 'voting_id']
    missing  = [f for f in required if f not in data]
    if missing:
        return jsonify({'error': f'Missing required fields: {missing}'}), 400

    signature_b64url     = data['signature']
    external_voting_id   = data['voting_id']
    encrypted_ballot     = data['encrypted_ballot']
    prepared_message_b64 = data['prepared_message']

    # ── 1. Верифікація RFC 9474 підпису реєстратора ───────────────────────────
    #
    # RFC 9474 §4.4 Finalize / §4.5 Verify:
    #   Підпис є стандартним RSASSA-PSS підписом над prepared_message.
    #   prepared_message = PrepareRandomize(msg) = random(32) || msg  [§4.1]
    #
    # Параметри PSS:
    #   Hash = SHA-384
    #   MGF  = MGF1(SHA-384)
    #   sLen = 48   ← RFC 9474 §5, RSABSSA-SHA384-PSS-Randomized
    #
    # УВАГА: sLen ≠ 0 і верифікація відбувається відносно prepared_message,
    # а НЕ відносно encrypted_ballot окремо.

    try:
        signature_bytes = base64url_to_bytes(signature_b64url)
    except ValueError as e:
        return jsonify({'error': f'Invalid signature format: {e}'}), 400

    try:
        prepared_message_bytes = standard_b64_to_bytes(prepared_message_b64)
    except ValueError as e:
        return jsonify({'error': f'Invalid prepared_message format: {e}'}), 400

    # ── Перевірка цілісності (захист від підміни бюлетеня) ───────────────────
    #
    # prepared_message = 32_random_bytes || UTF8(encrypted_ballot)
    #
    # Якщо зловмисник підміняє encrypted_ballot у тілі запиту, ця перевірка
    # виявить невідповідність і відхилить голос до PSS-верифікації.
    ballot_bytes = encrypted_ballot.encode('utf-8')
    expected_len = 32 + len(ballot_bytes)

    if len(prepared_message_bytes) != expected_len:
        return jsonify({
            'error': (
                f'prepared_message length mismatch: '
                f'expected {expected_len}, got {len(prepared_message_bytes)}'
            )
        }), 400

    if prepared_message_bytes[32:] != ballot_bytes:
        return jsonify({
            'error': 'Integrity check failed: prepared_message does not match encrypted_ballot'
        }), 403

    # ── RSA-PSS верифікація (RFC 9474 compliant) ──────────────────────────────
    registrar_key = get_registrar_public_key(external_voting_id)
    if not registrar_key:
        return jsonify({'error': 'Registrar public key not found'}), 500

    try:
        registrar_key.verify(
            signature_bytes,
            prepared_message_bytes,           # ← повне prepared_message (32 rand + ballot)
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA384()),
                salt_length=48,               # ← RFC 9474 §5: sLen = 48 для PSS-Randomized
            ),
            hashes.SHA384(),
        )
        # verify() повертає None при успіху — виняток не виник, підпис валідний
    except InvalidSignature:
        return jsonify({'error': 'Invalid registrar signature (PSS verification failed)'}), 403
    except Exception as e:
        return jsonify({'error': f'Signature verification error: {e}'}), 403

    # ── 2. Обчислення та перевірка унікальності Tracking Code ────────────────
    digest_fp = hashes.Hash(hashes.SHA384())
    digest_fp.update(encrypted_ballot.encode('utf-8'))
    tracking_code = digest_fp.finalize().hex()

    if Vote.query.filter_by(ballot_fingerprint=tracking_code).first():
        return jsonify({'error': 'This ballot has already been used'}), 403

    # ── 3. ZKP-верифікація (без змін) ────────────────────────────────────────
    try:
        ballot_data = json.loads(encrypted_ballot)
    except json.JSONDecodeError:
        return jsonify({'error': 'Некоректний JSON бюлетеня'}), 400

    votes_list    = ballot_data.get('votes', [])
    candidate_ids = ballot_data.get('candidate_ids', [])
    sum_zkp       = ballot_data.get('sum_zkp')

    if not isinstance(votes_list, list) or len(votes_list) == 0:
        return jsonify({'error': 'Бюлетень не містить голосів'}), 400
    if not isinstance(candidate_ids, list) or len(candidate_ids) != len(votes_list):
        return jsonify({'error': 'Кількість кандидатів не відповідає кількості голосів'}), 400
    if not isinstance(sum_zkp, dict) or 'c' not in sum_zkp or 's' not in sum_zkp:
        return jsonify({'error': 'Відсутній або некоректний sum_zkp'}), 400

    public_key_data = encryption_service.get_public_key(external_voting_id)
    if not public_key_data:
        return jsonify({'error': 'Публічний ключ для цього голосування не знайдено'}), 500

    encryptor = encryption_service.encryptor

    for i, vote_entry in enumerate(votes_list):
        if not isinstance(vote_entry, dict):
            return jsonify({'error': f'Некоректний формат голосу {i}'}), 400
        if 'C1' not in vote_entry or 'C2' not in vote_entry:
            return jsonify({'error': f'Відсутні C1/C2 у голосі {i}'}), 400
        zkp = vote_entry.get('zkp')
        if not isinstance(zkp, dict):
            return jsonify({'error': f'Відсутній ZKP у голосі {i}'}), 400
        if not {'c0', 'c1', 's0', 's1'}.issubset(zkp.keys()):
            return jsonify({'error': f'Неповний ZKP у голосі {i}'}), 400
        if not encryptor.verify_disjunctive_zkp(public_key_data, vote_entry, zkp):
            return jsonify({'error': f'Недійсний OR-доказ для голосу {i}'}), 400

    try:
        sum_ct = votes_list[0]
        for vote_entry in votes_list[1:]:
            sum_ct = encryptor.add_ciphertexts(sum_ct, vote_entry)
    except Exception as e:
        return jsonify({'error': f'Помилка обчислення суми шифротекстів: {e}'}), 400

    if not encryptor.verify_sum_zkp(public_key_data, sum_ct['C1'], sum_ct['C2'], sum_zkp):
        return jsonify({'error': 'Недійсний доказ суми: виборець мусить обрати рівно одного кандидата'}), 400

    # ── 4. Збереження верифікованого бюлетеня ────────────────────────────────
    new_vote = Vote(
        voting_id          = external_voting_id,
        encrypted_ballot   = encrypted_ballot,
        signature          = signature_b64url,
        ballot_fingerprint = tracking_code,
    )
    db.session.add(new_vote)
    db.session.commit()

    return jsonify({
        'status':        'success',
        'message':       'Vote accepted',
        'tracking_code': tracking_code,
    })


@app.route('/get_results/<int:voting_id>', methods=['GET'])
def get_results(voting_id):
    existing_result = VotingResult.query.filter_by(voting_id=voting_id).first()
    if existing_result:
        key = get_results_key_from_vault(voting_id)
        if key is None:
            return jsonify({'error': 'Decryption key not found'}), 500
        try:
            plain      = Fernet(key).decrypt(existing_result.results.encode()).decode()
            cache_data = json.loads(plain)
        except Exception as e:
            return jsonify({'error': f'Error decrypting results: {e}'}), 500

        if "results" in cache_data and isinstance(cache_data.get("results"), dict):
            results           = cache_data["results"]
            decryption_proofs = cache_data.get("decryption_proofs", {})
        else:
            results           = cache_data
            decryption_proofs = {}

        return jsonify({
            'voting_id':         voting_id,
            'results':           results,
            'decryption_proofs': decryption_proofs,
            'calculated_at':     existing_result.calculated_at.isoformat(),
        })

    votes = Vote.query.filter_by(voting_id=voting_id).all()
    if not votes:
        return jsonify({'voting_id': voting_id, 'results': {}, 'decryption_proofs': {}}), 200

    try:
        first_ballot   = json.loads(votes[0].encrypted_ballot)
        candidate_ids  = first_ballot['candidate_ids']
        num_candidates = len(candidate_ids)
    except (json.JSONDecodeError, KeyError) as e:
        return jsonify({'error': f'Некоректний формат бюлетеня: {e}'}), 500

    aggregated = [None] * num_candidates

    for vote in votes:
        try:
            ballot_data = json.loads(vote.encrypted_ballot)
            enc_votes   = ballot_data['votes']
        except (json.JSONDecodeError, KeyError):
            continue

        if len(enc_votes) != num_candidates:
            continue

        for i in range(num_candidates):
            ct = enc_votes[i]
            if aggregated[i] is None:
                aggregated[i] = ct
            else:
                aggregated[i] = encryption_service.encryptor.add_ciphertexts(
                    aggregated[i], ct
                )

    private_scalar  = encryption_service.reconstruct_private_key(voting_id)
    public_key_data = encryption_service.get_public_key(voting_id)

    results           = {}
    decryption_proofs = {}
    total_votes       = len(votes)

    for i, candidate_id in enumerate(candidate_ids):
        cand_key = str(candidate_id)

        if aggregated[i] is None:
            results[cand_key]           = 0
            decryption_proofs[cand_key] = None
            continue

        M_point = encryption_service.encryptor.decrypt_to_point(
            private_scalar, aggregated[i]
        )
        count = encryption_service.encryptor.decrypt(
            private_scalar, aggregated[i], max_val=total_votes,
        )
        results[cand_key] = count

        try:
            proof = encryption_service.encryptor.generate_decryption_proof(
                aggregated_ct  = aggregated[i],
                M_point        = M_point,
                private_scalar = private_scalar,
                public_key     = public_key_data,
            )
            decryption_proofs[cand_key] = {
                "aggregated_C1": aggregated[i]["C1"],
                "aggregated_C2": aggregated[i]["C2"],
                "M_point":       point_to_hex(M_point),
                "proof":         proof,
            }
        except Exception as e:
            print(f"Помилка генерації decryption proof для кандидата {candidate_id}: {e}")
            decryption_proofs[cand_key] = None

    cache_data  = {"results": results, "decryption_proofs": decryption_proofs}
    res_key     = create_enccryption_key()
    import_results_key_to_vault(voting_id, res_key)
    enc_results = Fernet(res_key).encrypt(json.dumps(cache_data).encode()).decode()
    new_result  = VotingResult(voting_id=voting_id, results=enc_results)
    db.session.add(new_result)
    db.session.commit()

    return jsonify({
        'voting_id':         voting_id,
        'results':           results,
        'decryption_proofs': decryption_proofs,
        'calculated_at':     new_result.calculated_at.isoformat(),
    })


@app.route('/bulletin_board/<int:voting_id>', methods=['GET'])
def bulletin_board(voting_id):
    votes = Vote.query.filter_by(voting_id=voting_id).order_by(Vote.timestamp.asc()).all()

    ballots = []
    for vote in votes:
        try:
            ballot_data = json.loads(vote.encrypted_ballot)
        except (json.JSONDecodeError, TypeError):
            ballot_data = vote.encrypted_ballot

        ballots.append({
            "tracking_code":    vote.ballot_fingerprint,
            "encrypted_ballot": ballot_data,
            "timestamp":        vote.timestamp.isoformat(),
        })

    return jsonify({
        'voting_id': voting_id,
        'count':     len(ballots),
        'ballots':   ballots,
    })


@app.route('/health', methods=['GET'])
def health_check():
    return jsonify({'status': 'ok', 'service': 'electoral_agency'})


if __name__ == '__main__':
    with app.app_context():
        db.create_all()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        certfile=os.path.join(CERT_DIR, "server.crt"),
        keyfile =os.path.join(CERT_DIR, "server.key"),
    )
    app.run(host='0.0.0.0', port=5002, debug=True, ssl_context=context)
