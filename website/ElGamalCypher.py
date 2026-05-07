# ElGamalCypher.py
"""
Exponential ElGamal на SECP256R1 (P-256).

Схема:
  Генерація ключів: x <- rand, Y = x*G
  Шифрування цілого m:  r <- rand
                        C1 = r*G
                        C2 = r*Y + m*G
  Дешифрування:   m*G = C2 - x*C1   (знаходимо m через BSGS)
  Гомоморфне додавання: (C1+C1', C2+C2') шифрує (m+m')

ZKP:
  verify_disjunctive_zkp — OR-доказ Чаума–Педерсена:
      доводить що шифротекст містить 0 або 1.
  verify_sum_zkp — доказ суми:
      доводить що сума всіх шифротекстів бюлетеня = Enc(1).
  generate_decryption_proof — доказ правильного дешифрування (Чаума–Педерсена):
      доводить що агрегований шифротекст було розшифровано правильним приватним ключем.
  verify_decryption_proof — верифікація доказу дешифрування (для аудиторів).

Формат хешування ZKP (повинен збігатися з elgamal_crypto.js):
  рядок = поля, з'єднані "|"
  точки = 128-символьний lowercase hex (x zero-pad 64 || y zero-pad 64)
  скаляри = 64-символьний lowercase hex
  алгоритм = SHA-384, результат mod N
"""

import os
import math
import json
import hashlib

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

# ─────────────────────────────────────────────────────────────────
#  SECP256R1 параметри кривої
# ─────────────────────────────────────────────────────────────────
_P  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC  # -3 mod p
_B  = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_N  = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

_G   = (_GX, _GY)
_INF = None


# ─────────────────────────────────────────────────────────────────
#  Базова арифметика точок еліптичної кривої
# ─────────────────────────────────────────────────────────────────

def point_add(P1, P2):
    """Математичне додавання двох точок на кривій SECP256R1."""
    if P1 is _INF:
        return P2
    if P2 is _INF:
        return P1

    x1, y1 = P1
    x2, y2 = P2

    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return _INF
        lam = (3 * x1 * x1 + _A) * pow(2 * y1, _P - 2, _P) % _P
    else:
        lam = (y2 - y1) * pow(x2 - x1, _P - 2, _P) % _P

    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def point_mul(k: int, point):
    """Скалярне множення k * point (метод подвоєння-і-додавання)."""
    if point is _INF or k % _N == 0:
        return _INF
    result = _INF
    addend = point
    k = k % _N
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def point_neg(point):
    """Від'ємна точка: -P = (x, -y mod p)."""
    if point is _INF:
        return _INF
    x, y = point
    return (x, (-y) % _P)


# ─────────────────────────────────────────────────────────────────
#  Baby-Step Giant-Step (BSGS)
# ─────────────────────────────────────────────────────────────────

def bsgs(target_point, max_val: int) -> int:
    """
    Розв'язує рівняння  target_point = m * G  для  m ∈ [0, max_val].
    Складність: O(sqrt(max_val)).
    """
    if target_point is _INF:
        return 0

    step = int(math.isqrt(max_val)) + 1

    baby: dict = {}
    cur = _INF
    for j in range(step + 1):
        baby[cur] = j
        cur = point_add(cur, _G)

    neg_step_G = point_neg(point_mul(step, _G))

    giant = target_point
    for i in range(step + 1):
        if giant in baby:
            result = i * step + baby[giant]
            if 0 <= result <= max_val:
                return result
        giant = point_add(giant, neg_step_G)

    raise ValueError(
        f"BSGS: дискретний логарифм не знайдено в діапазоні [0, {max_val}]. "
        "Перевірте правильність ключа або збільшіть max_val."
    )


# ─────────────────────────────────────────────────────────────────
#  Серіалізація точок
# ─────────────────────────────────────────────────────────────────

def point_to_hex(point) -> str:
    """
    Точку кривої → 128-символьний lowercase hex рядок (x||y, без префіксу).
    Цей формат використовується для ZKP-хешування — повинен збігатися з JS.
    Точка в нескінченності → рядок "infinity".
    """
    if point is _INF:
        return "infinity"
    x, y = point
    return f"{x:064x}{y:064x}"


def hex_to_point(hex_str: str):
    """
    128- або 130-символьний hex рядок → точка кривої.
    130-символьний формат: "04" + x + y (uncompressed, з noble/curves).
    128-символьний формат: x + y (без префіксу).
    "infinity" → точка в нескінченності.
    """
    if hex_str == "infinity":
        return _INF
    if len(hex_str) == 130 and hex_str.startswith("04"):
        hex_str = hex_str[2:]
    if len(hex_str) != 128:
        raise ValueError(
            f"Некоректний hex точки: очікується 128 символів, отримано {len(hex_str)}"
        )
    x = int(hex_str[:64], 16)
    y = int(hex_str[64:], 16)
    return (x, y)


# ─────────────────────────────────────────────────────────────────
#  ZKP: SHA-384 challenge
# ─────────────────────────────────────────────────────────────────

def _zkp_challenge(fields: list) -> int:
    """
    Обчислює challenge для ZKP-доказу:
      1. Конкатенує поля через "|"
      2. Хешує SHA-384
      3. Повертає int mod N

    КРИТИЧНО: формат повинен бути байт-ідентичним реалізації в elgamal_crypto.js.
    Точки — 128-hex lowercase, скаляри — 64-hex lowercase, роздільник — "|".
    """
    data = "|".join(fields).encode("utf-8")
    digest = hashlib.sha384(data).digest()
    return int.from_bytes(digest, "big") % _N


def _point_to_hex_safe(point) -> str:
    """
    Конвертує точку в 128-hex; якщо точка у нескінченності — викидає помилку,
    бо така ситуація в коректному доказі неможлива.
    """
    if point is _INF:
        raise ValueError("Точка у нескінченності у ZKP-доказі — некоректні параметри.")
    return point_to_hex(point)


# ─────────────────────────────────────────────────────────────────
#  Клас ElGamalEncryption
# ─────────────────────────────────────────────────────────────────

class ElGamalEncryption:
    """
    Exponential ElGamal на SECP256R1.

    Включає:
      – generate_keypair / encrypt / decrypt (основна функціональність)
      – add_ciphertexts (гомоморфне додавання)
      – verify_disjunctive_zkp (OR-доказ для одного голосу)
      – verify_sum_zkp (доказ суми для всього бюлетеня)
      – generate_decryption_proof (Chaum-Pedersen доказ правильного дешифрування)
      – verify_decryption_proof (верифікація доказу дешифрування)
    """

    # ── Генерація ключів ──────────────────────────────────────────

    def generate_keypair(self):
        ec_key = ec.generate_private_key(ec.SECP256R1())
        x = ec_key.private_numbers().private_value
        pub = ec_key.public_key().public_numbers()
        return x, (pub.x, pub.y)

    # ── Серіалізація ──────────────────────────────────────────────

    def serialize_public_key(self, public_point: tuple) -> dict:
        px, py = public_point
        return {"curve": "SECP256R1", "x": hex(px), "y": hex(py)}

    def deserialize_public_key(self, key_data) -> tuple:
        if isinstance(key_data, dict):
            return (int(key_data["x"], 16), int(key_data["y"], 16))
        return key_data

    def serialize_private_key(self, private_scalar: int) -> bytes:
        pub_point = point_mul(private_scalar, _G)
        if pub_point is _INF:
            raise ValueError("Приватний скаляр дає нульову точку")
        px, py = pub_point
        pub_nums = ec.EllipticCurvePublicNumbers(x=px, y=py, curve=ec.SECP256R1())
        priv_nums = ec.EllipticCurvePrivateNumbers(
            private_value=private_scalar, public_numbers=pub_nums
        )
        ec_key = priv_nums.private_key()
        return ec_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def deserialize_private_key(self, pem_bytes) -> int:
        if isinstance(pem_bytes, str):
            pem_bytes = pem_bytes.encode("utf-8")
        ec_key = serialization.load_pem_private_key(pem_bytes, password=None)
        return ec_key.private_numbers().private_value

    # ── Шифрування ────────────────────────────────────────────────

    def encrypt(self, public_key, m: int) -> dict:
        if isinstance(public_key, dict):
            public_key = self.deserialize_public_key(public_key)
        r = int.from_bytes(os.urandom(32), "big") % (_N - 1) + 1
        C1 = point_mul(r, _G)
        rY = point_mul(r, public_key)
        C2 = rY if m == 0 else point_add(rY, point_mul(m, _G))
        return {"C1": point_to_hex(C1), "C2": point_to_hex(C2)}

    # ── Гомоморфне додавання ──────────────────────────────────────

    def add_ciphertexts(self, ct1: dict, ct2: dict) -> dict:
        return {
            "C1": point_to_hex(point_add(hex_to_point(ct1["C1"]), hex_to_point(ct2["C1"]))),
            "C2": point_to_hex(point_add(hex_to_point(ct1["C2"]), hex_to_point(ct2["C2"]))),
        }

    # ── Дешифрування ──────────────────────────────────────────────

    def decrypt_to_point(self, private_scalar: int, ciphertext: dict):
        """
        Дешифрує шифротекст до точки m*G (без розв'язання BSGS).
        Використовується при генерації доказу дешифрування.
        """
        if isinstance(ciphertext, str):
            ciphertext = json.loads(ciphertext)
        C1 = hex_to_point(ciphertext["C1"])
        C2 = hex_to_point(ciphertext["C2"])
        xC1 = point_mul(private_scalar, C1)
        return point_add(C2, point_neg(xC1))

    def decrypt(self, private_scalar: int, ciphertext: dict, max_val: int = 100_000) -> int:
        mG = self.decrypt_to_point(private_scalar, ciphertext)
        return bsgs(mG, max_val)

    # ─────────────────────────────────────────────────────────────
    #  ZKP: Верифікація диз'юнктивного доказу Чаума–Педерсена
    # ─────────────────────────────────────────────────────────────

    def verify_disjunctive_zkp(
        self,
        public_key,
        ciphertext: dict,
        proof: dict,
    ) -> bool:
        """
        Верифікує OR-доказ для одного зашифрованого голосу.

        Доводить: (C1, C2) шифрує 0 або 1.
        Протокол (неінтерактивний Фіат-Шамір, SHA-384).

        Параметри:
            public_key  — dict {curve, x, y} або tuple (x, y)
            ciphertext  — dict {"C1": hex, "C2": hex}
            proof       — dict {"c0": hex64, "c1": hex64, "s0": hex64, "s1": hex64}

        Алгоритм верифікації:
            a0' = s0·G + c0·C1
            b0' = s0·Y + c0·C2
            a1' = s1·G + c1·C1
            b1' = s1·Y + c1·(C2 – G)
            c   = SHA-384("DISJUNCTIVE_ZKP"|Y|C1|C2|a0'|b0'|a1'|b1') mod N
            Перевірка: (c0 + c1) mod N == c

        Повертає True якщо доказ коректний, False інакше.
        """
        try:
            Y  = self.deserialize_public_key(public_key)
            C1 = hex_to_point(ciphertext["C1"])
            C2 = hex_to_point(ciphertext["C2"])

            c0 = int(proof["c0"], 16)
            c1 = int(proof["c1"], 16)
            s0 = int(proof["s0"], 16)
            s1 = int(proof["s1"], 16)

            # Реконструкція зобов'язань для гілки v=0:
            #   a0' = s0·G + c0·C1  (доводить C1 = r·G)
            #   b0' = s0·Y + c0·C2  (доводить C2 = r·Y, тобто v=0)
            a0 = point_add(point_mul(s0, _G), point_mul(c0, C1))
            b0 = point_add(point_mul(s0, Y),  point_mul(c0, C2))

            # Реконструкція зобов'язань для гілки v=1:
            #   C2_minus_G = C2 – G  (якщо v=1, то C2–G = r·Y)
            #   a1' = s1·G + c1·C1
            #   b1' = s1·Y + c1·(C2–G)
            C2_minus_G = point_add(C2, point_neg(_G))
            a1 = point_add(point_mul(s1, _G), point_mul(c1, C1))
            b1 = point_add(point_mul(s1, Y),  point_mul(c1, C2_minus_G))

            # Challenge: повинен збігатися з тим, що обчислив клієнт
            c_computed = _zkp_challenge([
                "DISJUNCTIVE_ZKP",
                _point_to_hex_safe(Y),
                _point_to_hex_safe(C1),
                _point_to_hex_safe(C2),
                _point_to_hex_safe(a0),
                _point_to_hex_safe(b0),
                _point_to_hex_safe(a1),
                _point_to_hex_safe(b1),
            ])

            # Перевірка: c0 + c1 ≡ c (mod N)
            return (c0 + c1) % _N == c_computed

        except Exception:
            return False

    # ─────────────────────────────────────────────────────────────
    #  ZKP: Верифікація доказу суми
    # ─────────────────────────────────────────────────────────────

    def verify_sum_zkp(
        self,
        public_key,
        sum_C1_hex: str,
        sum_C2_hex: str,
        proof: dict,
    ) -> bool:
        """
        Верифікує доказ суми для всього бюлетеня.

        Доводить: homomorphic_sum(всіх шифротекстів) = Enc(1),
        тобто виборець проголосував рівно за одного кандидата.

        Параметри:
            public_key  — dict {curve, x, y} або tuple (x, y)
            sum_C1_hex  — hex рядок суми всіх C1 (128 або 130 символів)
            sum_C2_hex  — hex рядок суми всіх C2 (128 або 130 символів)
            proof       — dict {"c": hex64, "s": hex64}

        Алгоритм верифікації (Chaum-Pedersen для двох баз G і Y):
            D   = sumC2 – G   (якщо сума = Enc(1), то D = R·Y)
            a'  = s·G + c·sumC1
            b'  = s·Y + c·D
            c'  = SHA-384("SUM_ZKP"|Y|sumC1|sumC2|a'|b') mod N
            Перевірка: c' == c

        Повертає True якщо доказ коректний, False інакше.
        """
        try:
            Y     = self.deserialize_public_key(public_key)
            sumC1 = hex_to_point(sum_C1_hex)
            sumC2 = hex_to_point(sum_C2_hex)

            c = int(proof["c"], 16)
            s = int(proof["s"], 16)

            # D = sumC2 – G: якщо сума голосів = 1, то D = R·Y
            D = point_add(sumC2, point_neg(_G))

            # Реконструкція зобов'язань
            #   a' = s·G + c·sumC1
            #   b' = s·Y + c·D
            a_r = point_add(point_mul(s, _G), point_mul(c, sumC1))
            b_r = point_add(point_mul(s, Y),  point_mul(c, D))

            # Challenge: повинен збігатися з тим, що обчислив клієнт
            # Хешуємо sumC2 (не D), щоб включити повний контекст шифротексту
            c_computed = _zkp_challenge([
                "SUM_ZKP",
                _point_to_hex_safe(Y),
                _point_to_hex_safe(sumC1),
                _point_to_hex_safe(sumC2),
                _point_to_hex_safe(a_r),
                _point_to_hex_safe(b_r),
            ])

            return c_computed == c

        except Exception:
            return False

    # ─────────────────────────────────────────────────────────────
    #  ZKP: Генерація доказу правильного дешифрування
    #       (Доказ рівності дискретних логарифмів Чаума–Педерсена)
    # ─────────────────────────────────────────────────────────────

    def generate_decryption_proof(
        self,
        aggregated_ct: dict,
        M_point,
        private_scalar: int,
        public_key,
    ) -> dict:
        """
        Генерує Chaum-Pedersen доказ правильного дешифрування.

        Математична постановка:
            Y = x·G       (публічний ключ виборів)
            D = C2 - M    (де M = count·G — результат дешифрування)
            Доводимо: D = x·C1  АБО ЕКВІВАЛЕНТНО
                      log_G(Y) = log_{C1}(D) = x

        Це підтверджує, що той самий секретний ключ x, з якого утворено Y,
        використано для розшифрування агрегованого шифротексту.

        Параметри:
            aggregated_ct   — dict {"C1": hex128, "C2": hex128} — агрегований шифротекст
            M_point         — tuple (x, y) або None (_INF) — точка результату (count·G)
            private_scalar  — int — приватний ключ x
            public_key      — dict або tuple — публічний ключ Y

        Протокол (Fiat-Shamir, SHA-384):
            D = C2_agg - M_point
            w ← rand ∈ [1, N-1]      (криптографічно випадковий nonce)
            a = w·G                   (зобов'язання для бази G)
            b = w·C1_agg              (зобов'язання для бази C1_agg)
            c = SHA-384("DECRYPTION_PROOF"|Y|C1_agg|C2_agg|M_point|a|b) mod N
            s = (w - c·x) mod N

        Верифікація (публічна, для будь-якого аудитора):
            D   = C2_agg - M_point
            a'  = s·G + c·Y     → має дорівнювати a
            b'  = s·C1_agg + c·D → має дорівнювати b
            c'  = SHA-384(...) == c

        Повертає dict {"c": hex64, "s": hex64}.

        Raises:
            ValueError — якщо C1_agg є точкою в нескінченності (немає голосів)
        """
        Y      = self.deserialize_public_key(public_key)
        C1_agg = hex_to_point(aggregated_ct["C1"])
        C2_agg = hex_to_point(aggregated_ct["C2"])

        if C1_agg is _INF:
            raise ValueError(
                "Агрегований C1 є точкою в нескінченності — "
                "неможливо згенерувати доказ для порожнього агрегату."
            )

        # D = C2_agg - M_point
        # Якщо M_point = _INF (count = 0), то D = C2_agg (коректно: D = x·C1_agg)
        if M_point is _INF:
            D = C2_agg
        else:
            D = point_add(C2_agg, point_neg(M_point))

        # Криптографічно випадковий nonce w ∈ [1, N-1]
        # Беремо 48 байт щоб уникнути bias при взятті по модулю N (N ≈ 2^256)
        w = int.from_bytes(os.urandom(48), "big") % (_N - 1) + 1

        # Зобов'язання
        a = point_mul(w, _G)
        b = point_mul(w, C1_agg)

        # M_point може бути _INF (count=0) → представляємо як "infinity"
        M_hex = point_to_hex(M_point)  # point_to_hex повертає "infinity" для _INF

        # Challenge (Fiat-Shamir)
        c = _zkp_challenge([
            "DECRYPTION_PROOF",
            _point_to_hex_safe(Y),
            _point_to_hex_safe(C1_agg),
            _point_to_hex_safe(C2_agg),
            M_hex,
            _point_to_hex_safe(a),
            _point_to_hex_safe(b),
        ])

        # Відповідь: s = w - c·x mod N
        s = (w - c * private_scalar) % _N

        return {
            "c": f"{c:064x}",
            "s": f"{s:064x}",
        }

    # ─────────────────────────────────────────────────────────────
    #  ZKP: Верифікація доказу правильного дешифрування
    #       (публічна функція для незалежних аудиторів)
    # ─────────────────────────────────────────────────────────────

    def verify_decryption_proof(
        self,
        aggregated_ct: dict,
        M_point_hex: str,
        proof: dict,
        public_key,
    ) -> bool:
        """
        Верифікує Chaum-Pedersen доказ правильного дешифрування.

        Будь-який незалежний аудитор може викликати цю функцію, маючи лише:
          – агрегований шифротекст (з Public Bulletin Board)
          – заявлений результат M_point (з результатів виборів)
          – доказ {c, s} (з результатів виборів)
          – публічний ключ виборів Y

        Параметри:
            aggregated_ct  — dict {"C1": hex128, "C2": hex128}
            M_point_hex    — hex128 або "infinity" — заявлена точка результату
            proof          — dict {"c": hex64, "s": hex64}
            public_key     — dict або tuple — публічний ключ Y

        Алгоритм:
            D   = C2_agg - M_point
            a'  = s·G + c·Y
            b'  = s·C1_agg + c·D
            c'  = SHA-384("DECRYPTION_PROOF"|Y|C1_agg|C2_agg|M_point|a'|b') mod N
            Перевірка: c' == c

        Повертає True якщо доказ коректний, False інакше.
        """
        try:
            Y      = self.deserialize_public_key(public_key)
            C1_agg = hex_to_point(aggregated_ct["C1"])
            C2_agg = hex_to_point(aggregated_ct["C2"])
            M_point = hex_to_point(M_point_hex)  # підтримує "infinity"

            c = int(proof["c"], 16)
            s = int(proof["s"], 16)

            # D = C2_agg - M_point
            if M_point is _INF:
                D = C2_agg
            else:
                D = point_add(C2_agg, point_neg(M_point))

            # Реконструкція зобов'язань
            # a' = s·G + c·Y  (якби a = w·G і s = w - c·x, то a' = (w-cx)G + cxG = wG = a)
            a_r = point_add(point_mul(s, _G),      point_mul(c, Y))
            # b' = s·C1 + c·D (якби b = w·C1 і D = x·C1, то b' = (w-cx)C1 + cxC1 = wC1 = b)
            b_r = point_add(point_mul(s, C1_agg),  point_mul(c, D))

            # Перерахунок challenge
            c_computed = _zkp_challenge([
                "DECRYPTION_PROOF",
                _point_to_hex_safe(Y),
                _point_to_hex_safe(C1_agg),
                _point_to_hex_safe(C2_agg),
                M_point_hex,
                _point_to_hex_safe(a_r),
                _point_to_hex_safe(b_r),
            ])

            return c_computed == c

        except Exception:
            return False
