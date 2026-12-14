import hashlib
import hmac
import secrets
import struct
import time

class DodecafoniaError(Exception):
    """Eccezione sollevata in caso di violazione crittografica, contrappuntistica o di audit."""
    pass

# ==============================================================================
# 1. CURVA ELLITTICA SECP256K1 IN PURO PYTHON + TABELLE PRECALCOLATE
# ==============================================================================
P_EC = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
Q_EC = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G_EC = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
BITS_RANGE = 32  # Valori v_i garantiti in [0, 2^32 - 1] tramite ZK Range Proof

def is_valid_point(P):
    if not isinstance(P, tuple) or len(P) != 2:
        return False
    x, y = P
    return 0 <= x < P_EC and 0 <= y < P_EC and (y * y - (x * x * x + 7)) % P_EC == 0

def point_to_bytes(P):
    if P is None:
        return b"\x00" * 33
    prefix = b"\x02" if (P[1] & 1) == 0 else b"\x03"
    return prefix + P[0].to_bytes(32, "big")

def ec_neg(P):
    if P is None:
        return None
    return (P[0], (-P[1]) % P_EC)

def jac_double(J):
    if J is None:
        return None
    X1, Y1, Z1 = J
    if Y1 == 0:
        return None
    XX = (X1 * X1) % P_EC
    YY = (Y1 * Y1) % P_EC
    YYYY = (YY * YY) % P_EC
    ZZ = (Z1 * Z1) % P_EC
    S = (2 * ((X1 + YY) ** 2 - XX - YYYY)) % P_EC
    M = (3 * XX) % P_EC
    T = (M * M - 2 * S) % P_EC
    Y3 = (M * (S - T) - 8 * YYYY) % P_EC
    Z3 = ((Y1 + Z1) ** 2 - YY - ZZ) % P_EC
    return (T, Y3, Z3)

def jac_add(J1, J2):
    if J1 is None:
        return J2
    if J2 is None:
        return J1
    X1, Y1, Z1 = J1
    X2, Y2, Z2 = J2
    Z1Z1 = (Z1 * Z1) % P_EC
    Z2Z2 = (Z2 * Z2) % P_EC
    U1 = (X1 * Z2Z2) % P_EC
    U2 = (X2 * Z1Z1) % P_EC
    S1 = (Y1 * Z2 * Z2Z2) % P_EC
    S2 = (Y2 * Z1 * Z1Z1) % P_EC
    if U1 == U2:
        if S1 != S2:
            return None
        return jac_double(J1)
    H = (U2 - U1) % P_EC
    I = (4 * H * H) % P_EC
    J = (H * I) % P_EC
    r = (2 * (S2 - S1)) % P_EC
    V = (U1 * I) % P_EC
    X3 = (r * r - J - 2 * V) % P_EC
    Y3 = (r * (V - X3) - 2 * S1 * J) % P_EC
    Z3 = (((Z1 + Z2) ** 2 - Z1Z1 - Z2Z2) * H) % P_EC
    return (X3, Y3, Z3)

def to_aff(J):
    if J is None:
        return None
    X, Y, Z = J
    if Z == 0:
        return None
    z_inv = pow(Z, -1, P_EC)
    z_inv2 = (z_inv * z_inv) % P_EC
    z_inv3 = (z_inv2 * z_inv) % P_EC
    return ((X * z_inv2) % P_EC, (Y * z_inv3) % P_EC)

def ec_add(P1, P2):
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    return to_aff(jac_add((P1[0], P1[1], 1), (P2[0], P2[1], 1)))

def ec_sub(P1, P2):
    return ec_add(P1, ec_neg(P2))

def ec_sum(points):
    acc = None
    for pt in points:
        if pt is not None:
            acc = jac_add(acc, (pt[0], pt[1], 1))
    return to_aff(acc)

def ec_mul(k, P):
    k %= Q_EC
    if k == 0 or P is None:
        return None
    R = None
    Q_jac = (P[0], P[1], 1)
    while k:
        if k & 1:
            R = jac_add(R, Q_jac)
        Q_jac = jac_double(Q_jac)
        k >>= 1
    return to_aff(R)

def _derive_nums_H():
    """Genera un secondo generatore H Nothing-Up-My-Sleeve (log_G(H) ignoto)."""
    ctr = 0
    while True:
        digest = hashlib.sha256(b"ENIGMA_V7_NUMS_H" + struct.pack(">I", ctr)).digest()
        x = int.from_bytes(digest, "big") % P_EC
        rhs = (pow(x, 3, P_EC) + 7) % P_EC
        y = pow(rhs, (P_EC + 1) // 4, P_EC)
        if (y * y) % P_EC == rhs:
            if y & 1:
                y = P_EC - y
            return (x, y)
        ctr += 1

H_EC = _derive_nums_H()

def _build_fixed_base_table(P):
    table = []
    curr = (P[0], P[1], 1)
    for _ in range(64):
        win = [None] * 16
        win[1] = curr
        for j in range(2, 16):
            win[j] = jac_add(win[j - 1], curr)
        table.append(win)
        for _ in range(4):
            curr = jac_double(curr)
    return table

TABLE_G = _build_fixed_base_table(G_EC)
TABLE_H = _build_fixed_base_table(H_EC)

def _ec_mul_table_jac(k, table):
    k %= Q_EC
    if k == 0:
        return None
    acc = None
    for w in range(64):
        nibble = (k >> (4 * w)) & 0xF
        if nibble:
            acc = jac_add(acc, table[w][nibble])
    return acc

def ec_mul_G(k):
    return to_aff(_ec_mul_table_jac(k, TABLE_G))

def ec_mul_H(k):
    return to_aff(_ec_mul_table_jac(k, TABLE_H))

def pedersen_commit(v, r):
    return to_aff(jac_add(_ec_mul_table_jac(v, TABLE_G), _ec_mul_table_jac(r, TABLE_H)))

# ==============================================================================
# 2. FIRME SCHNORR E ZERO-KNOWLEDGE RANGE PROOF (SIGMA OR-PROTOCOL)
# ==============================================================================
def schnorr_sign(sk, msg_bytes):
    pk = ec_mul_G(sk)
    k = (
        int.from_bytes(
            hmac.new(sk.to_bytes(32, "big"), b"ENIGMA_V7_SCHNORR_K" + msg_bytes, hashlib.sha256).digest(),
            "big",
        )
        % (Q_EC - 1)
    ) + 1
    R = ec_mul_G(k)
    e = (
        int.from_bytes(
            hashlib.sha256(b"ENIGMA_V7_SCHNORR_E" + point_to_bytes(R) + point_to_bytes(pk) + msg_bytes).digest(),
            "big",
        )
        % Q_EC
    )
    s = (k + e * sk) % Q_EC
    return (R, s)

def schnorr_verify(pk, msg_bytes, sig):
    if not is_valid_point(pk) or not isinstance(sig, tuple) or len(sig) != 2:
        return False
    R, s = sig
    if not is_valid_point(R) or not (0 <= s < Q_EC):
        return False
    e = (
        int.from_bytes(
            hashlib.sha256(b"ENIGMA_V7_SCHNORR_E" + point_to_bytes(R) + point_to_bytes(pk) + msg_bytes).digest(),
            "big",
        )
        % Q_EC
    )
    return ec_mul_G(s) == ec_add(R, ec_mul(e, pk))

def zk_range_proof_prove(v, r, ctx_bytes):
    """Dimostra in Zero-Knowledge che C = v*G + r*H contiene v in [0, 2^BITS_RANGE - 1]."""
    if not (0 <= v < (1 << BITS_RANGE)):
        raise ValueError(f"v fuori range per ZK Range Proof: {v}")
    r_bits = [secrets.randbelow(Q_EC) for _ in range(BITS_RANGE - 1)]
    sum_w = sum((r_bits[k] << k) for k in range(BITS_RANGE - 1)) % Q_EC
    inv_last = pow(1 << (BITS_RANGE - 1), -1, Q_EC)
    r_last = ((r - sum_w) * inv_last) % Q_EC
    r_bits.append(r_last)

    proof_bits = []
    for k in range(BITS_RANGE):
        b = (v >> k) & 1
        rk = r_bits[k]
        C_k = pedersen_commit(b, rk)
        P0 = C_k
        P1 = ec_sub(C_k, G_EC)
        P_sim = P1 if b == 0 else P0

        w = secrets.randbelow(Q_EC - 1) + 1
        e_sim = secrets.randbelow(Q_EC)
        s_sim = secrets.randbelow(Q_EC)

        A_real = ec_mul_H(w)
        A_sim = ec_sub(ec_mul_H(s_sim), ec_mul(e_sim, P_sim))
        A0, A1 = (A_real, A_sim) if b == 0 else (A_sim, A_real)

        e = (
            int.from_bytes(
                hashlib.sha256(
                    b"ENIGMA_V7_BITPROOF"
                    + ctx_bytes
                    + struct.pack(">I", k)
                    + point_to_bytes(C_k)
                    + point_to_bytes(A0)
                    + point_to_bytes(A1)
                ).digest(),
                "big",
            )
            % Q_EC
        )
        e_real = (e - e_sim) % Q_EC
        s_real = (w + e_real * rk) % Q_EC
        e0, e1, s0, s1 = (e_real, e_sim, s_real, s_sim) if b == 0 else (e_sim, e_real, s_sim, s_real)
        proof_bits.append((C_k, e0, e1, s0, s1))
    return proof_bits

def zk_range_proof_verify(C_total, proof_bits, ctx_bytes):
    if not is_valid_point(C_total) or len(proof_bits) != BITS_RANGE:
        return False
    acc = None
    for k in range(BITS_RANGE - 1, -1, -1):
        C_k, e0, e1, s0, s1 = proof_bits[k]
        if not is_valid_point(C_k):
            return False
        if not (0 <= e0 < Q_EC and 0 <= e1 < Q_EC and 0 <= s0 < Q_EC and 0 <= s1 < Q_EC):
            return False
        P0 = C_k
        P1 = ec_sub(C_k, G_EC)
        A0 = ec_sub(ec_mul_H(s0), ec_mul(e0, P0))
        A1 = ec_sub(ec_mul_H(s1), ec_mul(e1, P1))
        if A0 is None or A1 is None:
            return False
        e = (
            int.from_bytes(
                hashlib.sha256(
                    b"ENIGMA_V7_BITPROOF"
                    + ctx_bytes
                    + struct.pack(">I", k)
                    + point_to_bytes(C_k)
                    + point_to_bytes(A0)
                    + point_to_bytes(A1)
                ).digest(),
                "big",
            )
            % Q_EC
        )
        if (e0 + e1) % Q_EC != e:
            return False
        acc = jac_double(acc)
        acc = jac_add(acc, (C_k[0], C_k[1], 1))
    return to_aff(acc) == C_total

# ==============================================================================
# 3. PRIMITIVE POLIFONICHE FWHT E PRF SU CAMPO FINITO F_p
# ==============================================================================
def fwht_campo_finito(vettore, p):
    M = len(vettore)
    if M < 2 or (M & (M - 1)) != 0:
        raise ValueError("M deve essere una potenza di 2 con M >= 2")
    res = list(vettore)
    h = 1
    while h < M:
        for i in range(0, M, h * 2):
            for j in range(i, i + h):
                x = res[j]
                y = res[j + h]
                res[j] = (x + y) % p
                res[j + h] = (x - y) % p
        h *= 2
    return res

def prf_campo_finito(chiave_bytes, domain_sep, battuta, armatura, indice, p, non_zero=True):
    byte_len = (p.bit_length() + 7) // 8
    msg = (
        domain_sep.encode("utf-8")
        + struct.pack(">Q", battuta)
        + armatura.to_bytes(byte_len, "big")
        + struct.pack(">I", indice)
    )
    digest = hmac.new(chiave_bytes, msg, hashlib.sha256).digest()
    val = int.from_bytes(digest, "big")
    if non_zero:
        return (val % (p - 1)) + 1
    return val % p

# ==============================================================================
# 4. ATTORI V7.0: CLIENT, AUDITOR ZERO-TRUST E REGISTRO VALIDATORE STATELESS
# ==============================================================================
class ClientStrumentoV7:
    def __init__(self, id_strumento, idx, chiave_simmetrica, p, M, sk_ec=None):
        if M < 2 or (M & (M - 1)) != 0:
            raise ValueError("M deve essere una potenza di 2 >= 2")
        if not (0 <= idx < M):
            raise ValueError("Indice fuori range")
        self.id = id_strumento
        self.idx = idx
        self.chiave_bytes = chiave_simmetrica.encode("utf-8")
        self.p = p
        self.byte_len = (p.bit_length() + 7) // 8
        self.M = M
        self.sk = sk_ec if sk_ec is not None else (secrets.randbelow(Q_EC - 1) + 1)
        self.pk = ec_mul_G(self.sk)

    def prepara_contributo(self, valore_nota, numero_battuta, armatura_chiave, peer_pks, gruppi_audit=None):
        """
        Prepara localmente:
        1. Nota cifrata affine (v_i * mu + pad) mod p -> Occulta anche v_i = 0 dopo FWHT^-1!
        2. Pedersen Commitment C_i = v_i*G + r_i*H + ZK Range Proof [0, 2^32 - 1]
        3. Voce d'Ombra HMAC che lega valore_nota e C_i
        4. Quote accecate a somma nulla (zero-sum ECDH) per ciascun gruppo di audit senza TTP
        5. Firma Schnorr sull'intero contributo
        """
        if not isinstance(valore_nota, int) or not (0 <= valore_nota < (1 << BITS_RANGE)) or valore_nota >= self.p:
            raise ValueError(f"valore_nota deve essere intero in [0, min(p-1, 2^{BITS_RANGE}-1)]")
        if numero_battuta < 1:
            raise ValueError("numero_battuta deve essere >= 1")

        arm_bytes = armatura_chiave.to_bytes(self.byte_len, "big")
        ctx_bytes = struct.pack(">QI", numero_battuta, self.idx) + arm_bytes

        # 1. Cifratura affine di slot (immune a leakage v_i = 0)
        mu = prf_campo_finito(self.chiave_bytes, "ENIGMA_V7_MOD", numero_battuta, armatura_chiave, self.idx, self.p, True)
        pad = prf_campo_finito(self.chiave_bytes, "ENIGMA_V7_PAD", numero_battuta, armatura_chiave, self.idx, self.p, False)
        nota_cifrata = (valore_nota * mu + pad) % self.p

        # 2. Pedersen Commitment + ZK Range Proof
        r_i = secrets.randbelow(Q_EC - 1) + 1
        C_i = pedersen_commit(valore_nota, r_i)
        range_proof = zk_range_proof_prove(valore_nota, r_i, ctx_bytes)

        # 3. Voce d'Ombra HMAC-SHA256 legata a C_i
        msg_ombra = (
            b"ENIGMA_V7_OMBRA"
            + ctx_bytes
            + valore_nota.to_bytes(self.byte_len, "big")
            + point_to_bytes(C_i)
        )
        voce_ombra_mac = hmac.new(self.chiave_bytes, msg_ombra, hashlib.sha256).hexdigest()

        # 4. Contributi Audit Privacy-Preserving (Zero-Sum ECDH)
        audit_payload = {}
        if gruppi_audit:
            for gid, cfg in gruppi_audit.items():
                membri = cfg["membri"]
                if self.idx not in membri:
                    continue
                peso = cfg["pesi"][self.idx]  # +1 oppure -1
                pk_aud = cfg["pk_auditor"]

                delta_v = 0
                delta_r = 0
                p_map = {}
                d_points = []
                for j in membri:
                    if j == self.idx:
                        continue
                    shared_pt = ec_mul(self.sk, peer_pks[j])
                    i_min, i_max = (self.idx, j) if self.idx < j else (j, self.idx)
                    pair_ctx = gid.encode("utf-8") + struct.pack(">QII", numero_battuta, i_min, i_max) + arm_bytes
                    sv = int.from_bytes(hmac.new(point_to_bytes(shared_pt), b"AUD_V" + pair_ctx, hashlib.sha256).digest(), "big") % Q_EC
                    sr = int.from_bytes(hmac.new(point_to_bytes(shared_pt), b"AUD_R" + pair_ctx, hashlib.sha256).digest(), "big") % Q_EC
                    P_ij = pedersen_commit(sv, sr)
                    p_map[j] = P_ij
                    if self.idx < j:
                        delta_v = (delta_v + sv) % Q_EC
                        delta_r = (delta_r + sr) % Q_EC
                        d_points.append(P_ij)
                    else:
                        delta_v = (delta_v - sv) % Q_EC
                        delta_r = (delta_r - sr) % Q_EC
                        d_points.append(ec_neg(P_ij))

                D_i = ec_sum(d_points)
                v_tilde = (peso * valore_nota + delta_v) % Q_EC
                r_tilde = (peso * r_i + delta_r) % Q_EC

                # Cifratura autenticata verso il solo Auditor (ECDH -> SHA-512 pad + HMAC)
                aud_shared = ec_mul(self.sk, pk_aud)
                km = hmac.new(
                    point_to_bytes(aud_shared),
                    b"ENIGMA_V7_TO_AUD" + gid.encode("utf-8") + ctx_bytes,
                    hashlib.sha512,
                ).digest()
                plain = v_tilde.to_bytes(32, "big") + r_tilde.to_bytes(32, "big")
                ct = bytes(a ^ b for a, b in zip(plain, km))
                mac_key = hashlib.sha256(km + b"MAC").digest()
                tag = hmac.new(mac_key, ct, hashlib.sha256).digest()

                audit_payload[gid] = {
                    "p_map": p_map,
                    "D_i": D_i,
                    "ct_auditor": ct,
                    "tag_auditor": tag,
                }

        # 5. Firma Schnorr del client sul contributo
        sig_msg = self._serializza_per_firma(numero_battuta, arm_bytes, self.idx, nota_cifrata, voce_ombra_mac, C_i)
        sig = schnorr_sign(self.sk, sig_msg)

        return {
            "id_strumento": self.id,
            "idx": self.idx,
            "nota_cifrata": nota_cifrata,
            "voce_ombra_mac": voce_ombra_mac,
            "C_i": C_i,
            "range_proof": range_proof,
            "audit_payload": audit_payload,
            "sig": sig,
        }

    @staticmethod
    def _serializza_per_firma(battuta, arm_bytes, idx, nota_cifrata, voce_ombra_mac, C_i):
        byte_len = len(arm_bytes)
        return (
            b"ENIGMA_V7_CONTRIB"
            + struct.pack(">QI", battuta, idx)
            + arm_bytes
            + nota_cifrata.to_bytes(byte_len, "big")
            + bytes.fromhex(voce_ombra_mac)
            + point_to_bytes(C_i)
        )

    def estrai_e_verifica_nota(self, pacchetto_battuta):
        if not RegistroValidatoreStatelessV7.verifica_pubblica_battuta(pacchetto_battuta, self.p, self.M):
            raise DodecafoniaError("Pacchetto battuta invalido al controllo pubblico!")

        bat = pacchetto_battuta["battuta"]
        arm = pacchetto_battuta["armatura_usata"]
        campo = pacchetto_battuta["campo_polifonico"]

        spettro = fwht_campo_finito(campo, self.p)
        inv_M = pow(self.M, -1, self.p)
        nota_cifrata_estratta = (spettro[self.idx] * inv_M) % self.p

        mu = prf_campo_finito(self.chiave_bytes, "ENIGMA_V7_MOD", bat, arm, self.idx, self.p, True)
        pad = prf_campo_finito(self.chiave_bytes, "ENIGMA_V7_PAD", bat, arm, self.idx, self.p, False)
        valore_reale = ((nota_cifrata_estratta - pad) * pow(mu, -1, self.p)) % self.p

        arm_bytes = arm.to_bytes(self.byte_len, "big")
        ctx_bytes = struct.pack(">QI", bat, self.idx) + arm_bytes
        C_pub = pacchetto_battuta["commitments_C"][self.idx]

        msg_ombra = (
            b"ENIGMA_V7_OMBRA"
            + ctx_bytes
            + valore_reale.to_bytes(self.byte_len, "big")
            + point_to_bytes(C_pub)
        )
        mac_atteso = hmac.new(self.chiave_bytes, msg_ombra, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac_atteso, pacchetto_battuta["voci_ombra_mac"][self.idx]):
            raise DodecafoniaError(f"HMAC fallito per {self.id}: chiave errata o manomissione!")

        return valore_reale


class AuditorZeroTrustV7:
    """
    Auditor esterno indipendente:
    - NON conosce le chiavi simmetriche ne' i segreti EC dei client.
    - NON puo' conoscere i singoli valori v_i ne' distinguere le pause v_i = 0.
    - Verifica la validita' per-client contro C_i + D_i e ricava SOLO la somma pesata V_S.
    """
    def __init__(self, id_auditor, sk_aud=None):
        self.id = id_auditor
        self.sk = sk_aud if sk_aud is not None else (secrets.randbelow(Q_EC - 1) + 1)
        self.pk = ec_mul_G(self.sk)

    def verifica_e_calcola_audit(self, gid, pacchetto_battuta, peer_pks, pesi, p, M):
        if not RegistroValidatoreStatelessV7.verifica_pubblica_battuta(pacchetto_battuta, p, M):
            raise DodecafoniaError("Pacchetto battuta non valido!")

        bat = pacchetto_battuta["battuta"]
        arm = pacchetto_battuta["armatura_usata"]
        byte_len = (p.bit_length() + 7) // 8
        arm_bytes = arm.to_bytes(byte_len, "big")

        audit_group = pacchetto_battuta["audit_groups"][gid]
        membri = sorted(pesi.keys())

        V_tot = 0
        R_tot = 0
        weighted_Cs = []

        for idx in membri:
            entry = audit_group[idx]
            C_i = pacchetto_battuta["commitments_C"][idx]
            D_i = entry["D_i"]
            ct = entry["ct_auditor"]
            tag = entry["tag_auditor"]

            ctx_bytes = struct.pack(">QI", bat, idx) + arm_bytes
            aud_shared = ec_mul(self.sk, peer_pks[idx])
            km = hmac.new(
                point_to_bytes(aud_shared),
                b"ENIGMA_V7_TO_AUD" + gid.encode("utf-8") + ctx_bytes,
                hashlib.sha512,
            ).digest()
            mac_key = hashlib.sha256(km + b"MAC").digest()
            expected_tag = hmac.new(mac_key, ct, hashlib.sha256).digest()
            if not hmac.compare_digest(expected_tag, tag):
                raise DodecafoniaError(f"Tag AEAD invalido dal client {idx}")

            plain = bytes(a ^ b for a, b in zip(ct, km))
            v_tilde = int.from_bytes(plain[:32], "big")
            r_tilde = int.from_bytes(plain[32:], "big")

            w = pesi[idx]
            C_weighted = C_i if w == 1 else ec_neg(C_i)
            weighted_Cs.append(C_weighted)

            # Controllo individuale anti-frode: v_tilde*G + r_tilde*H == w*C_i + D_i
            lhs = pedersen_commit(v_tilde, r_tilde)
            rhs = ec_add(C_weighted, D_i)
            if lhs != rhs:
                raise DodecafoniaError(f"Frode rilevata sull'audit del client slot {idx}!")

            V_tot = (V_tot + v_tilde) % Q_EC
            R_tot = (R_tot + r_tilde) % Q_EC

        # Controllo omomorfico globale: V_tot*G + R_tot*H == sum(w_i * C_i)
        if pedersen_commit(V_tot, R_tot) != ec_sum(weighted_Cs):
            raise DodecafoniaError("Fallimento consistenza omomorfica globale dell'audit!")

        # Se la somma pesata rappresenta una differenza negativa (in test/conservazione), normalizza:
        if V_tot > Q_EC // 2:
            return V_tot - Q_EC
        return V_tot


class RegistroValidatoreStatelessV7:
    def __init__(self, M=8, p=2**127 - 1):
        if M < 2 or (M & (M - 1)) != 0:
            raise ValueError("M deve essere una potenza di 2 >= 2")
        self.M = M
        self.p = p
        self.byte_len = (p.bit_length() + 7) // 8
        self.numero_battuta = 0
        self.armatura_chiave = 1
        self.registro_slot = {}  # idx -> (id_strumento, pk_ec)

    def registra_slot(self, id_strumento, idx, pk_ec):
        if not (0 <= idx < self.M):
            raise ValueError("Slot fuori range")
        if idx in self.registro_slot:
            raise DodecafoniaError(f"Slot {idx} gia' occupato")
        if not is_valid_point(pk_ec):
            raise DodecafoniaError("Chiave pubblica EC non valida")
        self.registro_slot[idx] = (id_strumento, pk_ec)

    def chiudi_battuta_stateless(self, contributi_client, gruppi_audit=None):
        if len(self.registro_slot) != self.M or len(contributi_client) != self.M:
            raise DodecafoniaError(f"Tutti gli {self.M} slot registrati devono partecipare")

        next_bat = self.numero_battuta + 1
        arm_usata = self.armatura_chiave
        arm_bytes = arm_usata.to_bytes(self.byte_len, "big")

        vettore_cifrato = [0] * self.M
        voci_ombra_mac = [""] * self.M
        commitments_C = [None] * self.M
        range_proofs = [None] * self.M
        by_idx = {}

        for c in contributi_client:
            idx = c["idx"]
            if idx in by_idx or idx not in self.registro_slot:
                raise DodecafoniaError("Slot duplicato o non registrato")
            id_reg, pk_reg = self.registro_slot[idx]
            if c["id_strumento"] != id_reg:
                raise DodecafoniaError(f"ID strumento errato su slot {idx}")

            n_cif = c["nota_cifrata"]
            if not isinstance(n_cif, int) or not (0 <= n_cif < self.p):
                raise DodecafoniaError("nota_cifrata fuori campo F_p")

            # 1. Verifica firma Schnorr del mittente
            sig_msg = ClientStrumentoV7._serializza_per_firma(
                next_bat, arm_bytes, idx, n_cif, c["voce_ombra_mac"], c["C_i"]
            )
            if not schnorr_verify(pk_reg, sig_msg, c["sig"]):
                raise DodecafoniaError(f"Firma Schnorr non valida per slot {idx}")

            # 2. Verifica ZK Range Proof pubblica [0, 2^32 - 1]
            ctx_bytes = struct.pack(">QI", next_bat, idx) + arm_bytes
            if not zk_range_proof_verify(c["C_i"], c["range_proof"], ctx_bytes):
                raise DodecafoniaError(f"ZK Range Proof fallita per slot {idx}")

            by_idx[idx] = c
            vettore_cifrato[idx] = n_cif
            voci_ombra_mac[idx] = c["voce_ombra_mac"]
            commitments_C[idx] = c["C_i"]
            range_proofs[idx] = c["range_proof"]

        # 3. Verifica coerenza pairwise P_ij nei gruppi di audit
        audit_groups_pub = {}
        if gruppi_audit:
            for gid, cfg in gruppi_audit.items():
                membri = sorted(cfg["membri"])
                grp_out = {}
                for i in membri:
                    if gid not in by_idx[i]["audit_payload"]:
                        raise DodecafoniaError(f"Manca payload audit {gid} per slot {i}")
                    d_points = []
                    for j in membri:
                        if i == j:
                            continue
                        p_ij = by_idx[i]["audit_payload"][gid]["p_map"].get(j)
                        p_ji = by_idx[j]["audit_payload"][gid]["p_map"].get(i)
                        if not is_valid_point(p_ij) or p_ij != p_ji:
                            raise DodecafoniaError(f"Disallineamento pairwise P_{{{i},{j}}} in {gid}")
                        d_points.append(p_ij if i < j else ec_neg(p_ij))
                    D_i_atteso = ec_sum(d_points)
                    if D_i_atteso != by_idx[i]["audit_payload"][gid]["D_i"]:
                        raise DodecafoniaError(f"D_i incoerente per slot {i} in {gid}")
                    grp_out[i] = {
                        "D_i": D_i_atteso,
                        "ct_auditor": by_idx[i]["audit_payload"][gid]["ct_auditor"],
                        "tag_auditor": by_idx[i]["audit_payload"][gid]["tag_auditor"],
                    }
                audit_groups_pub[gid] = grp_out

        # 4. FWHT + Sigillo Contrappunto
        campo_polifonico = fwht_campo_finito(vettore_cifrato, self.p)
        sigillo = self._calcola_sigillo(next_bat, arm_usata, campo_polifonico, voci_ombra_mac, commitments_C, self.p)

        self.numero_battuta = next_bat
        self.armatura_chiave = (int.from_bytes(bytes.fromhex(sigillo), "big") % (self.p - 1)) + 1

        return {
            "battuta": next_bat,
            "armatura_usata": arm_usata,
            "campo_polifonico": campo_polifonico,
            "voci_ombra_mac": voci_ombra_mac,
            "commitments_C": commitments_C,
            "range_proofs": range_proofs,
            "audit_groups": audit_groups_pub,
            "sigillo_contrappunto": sigillo,
            "prossima_armatura": self.armatura_chiave,
        }

    @staticmethod
    def _calcola_sigillo(battuta, armatura, campo_polifonico, voci_ombra_mac, commitments_C, p):
        byte_len = (p.bit_length() + 7) // 8
        h = hashlib.sha256()
        h.update(b"ENIGMA_V7_CONTRAPPUNTO_SIGILLO")
        h.update(struct.pack(">Q", battuta))
        h.update(armatura.to_bytes(byte_len, "big"))
        for val in campo_polifonico:
            h.update(val.to_bytes(byte_len, "big"))
        for mac in voci_ombra_mac:
            h.update(bytes.fromhex(mac))
        for C_i in commitments_C:
            h.update(point_to_bytes(C_i))
        return h.hexdigest()

    @staticmethod
    def verifica_pubblica_battuta(pacchetto, p, M, battuta_attesa=None, armatura_attesa=None, verifica_zk=False):
        bat = pacchetto.get("battuta", 0)
        arm = pacchetto.get("armatura_usata", 0)
        campo = pacchetto.get("campo_polifonico", [])
        macs = pacchetto.get("voci_ombra_mac", [])
        cs = pacchetto.get("commitments_C", [])
        rproofs = pacchetto.get("range_proofs", [])

        if not isinstance(bat, int) or bat < 1:
            return False
        if battuta_attesa is not None and bat != battuta_attesa:
            return False
        if armatura_attesa is not None and arm != armatura_attesa:
            return False
        if not (isinstance(arm, int) and 1 <= arm < p):
            return False
        if len(campo) != M or len(macs) != M or len(cs) != M or len(rproofs) != M:
            return False
        for val in campo:
            if not isinstance(val, int) or not (0 <= val < p):
                return False
        for mac in macs:
            if not isinstance(mac, str) or len(mac) != 64:
                return False
            try:
                bytes.fromhex(mac)
            except ValueError:
                return False
        for C_i in cs:
            if not is_valid_point(C_i):
                return False

        sig_calc = RegistroValidatoreStatelessV7._calcola_sigillo(bat, arm, campo, macs, cs, p)
        if not hmac.compare_digest(sig_calc, pacchetto.get("sigillo_contrappunto", "")):
            return False
        arm_next = (int.from_bytes(bytes.fromhex(sig_calc), "big") % (p - 1)) + 1
        if arm_next != pacchetto.get("prossima_armatura"):
            return False

        if verifica_zk:
            byte_len = (p.bit_length() + 7) // 8
            arm_bytes = arm.to_bytes(byte_len, "big")
            for idx in range(M):
                ctx_bytes = struct.pack(">QI", bat, idx) + arm_bytes
                if not zk_range_proof_verify(cs[idx], rproofs[idx], ctx_bytes):
                    return False
        return True

# ==============================================================================
# SUITE DI TEST AVVERSARIALI V7.0
# ==============================================================================
if __name__ == "__main__":
    t_start = time.perf_counter()
    M = 8
    p = 2**127 - 1
    registro = RegistroValidatoreStatelessV7(M=M, p=p)
    auditor = AuditorZeroTrustV7("Consorzio_Audit_DOP")

    nomi = [
        "Produttore_A", "Produttore_B", "Trasportatore", "Confezionatore",
        "Magazzino_1", "Magazzino_2", "Dogana", "Retailer",
    ]
    clients = []
    peer_pks = {}
    for i, nome in enumerate(nomi):
        cli = ClientStrumentoV7(nome, i, f"SECRET_KEY_{i}", p, M)
        clients.append(cli)
        peer_pks[i] = cli.pk
        registro.registra_slot(nome, i, cli.pk)

    gruppi_audit = {
        "SOMMA_PRODUTTORI": {"membri": [0, 1], "pesi": {0: 1, 1: 1}, "pk_auditor": auditor.pk},
        "CONSERVAZIONE_ECO": {"membri": [0, 1, 2], "pesi": {0: 1, 1: 1, 2: -1}, "pk_auditor": auditor.pk},
    }

    # --- BATTUTA 1: Prod_A=1200, Prod_B=850, Trasportatore=2050, altri con pause=0 ---
    valori_b1 = [1200, 850, 2050, 0, 500, 0, 0, 42]
    arm_b1 = registro.armatura_chiave
    contribs_b1 = [
        clients[i].prepara_contributo(valori_b1[i], 1, arm_b1, peer_pks, gruppi_audit)
        for i in range(M)
    ]
    pac_b1 = registro.chiudi_battuta_stateless(contribs_b1, gruppi_audit)

    # TEST 1: Verifica pubblica completa (incluse tutte le 8 ZK Range Proofs + catena)
    assert RegistroValidatoreStatelessV7.verifica_pubblica_battuta(
        pac_b1, p, M, battuta_attesa=1, armatura_attesa=arm_b1, verifica_zk=True
    )
    assert not RegistroValidatoreStatelessV7.verifica_pubblica_battuta(
        pac_b1, p, M, battuta_attesa=99, armatura_attesa=arm_b1
    )

    # TEST 2: Occultamento TOTALE delle pause v_i=0 anche contro FWHT^-1(campo_polifonico)!
    inv_M = pow(M, -1, p)
    vettore_demixato = [(x * inv_M) % p for x in fwht_campo_finito(pac_b1["campo_polifonico"], p)]
    for idx_pausa in [3, 5, 6]:
        assert vettore_demixato[idx_pausa] != 0, f"FALLA: Pausa su slot {idx_pausa} visibile via FWHT^-1!"
    assert vettore_demixato[3] != vettore_demixato[5], "Due pause devono essere indistinguibili e distinte"

    # Tutti i client estraggono correttamente i propri valori (incluse le pause = 0)
    for i in range(M):
        assert clients[i].estrai_e_verifica_nota(pac_b1) == valori_b1[i]

    # TEST 3: Audit Zero-Trust (Somma Produttori = 2050, Conservazione Eco = 0)
    somma_b1 = auditor.verifica_e_calcola_audit("SOMMA_PRODUTTORI", pac_b1, peer_pks, {0: 1, 1: 1}, p, M)
    cons_b1 = auditor.verifica_e_calcola_audit("CONSERVAZIONE_ECO", pac_b1, peer_pks, {0: 1, 1: 1, 2: -1}, p, M)
    assert somma_b1 == 2050, f"Atteso 2050, ottenuto {somma_b1}"
    assert cons_b1 == 0, f"Conservazione fallita: {cons_b1}"

    # --- BATTUTA 2: Prod_B in pausa (v_1 = 0), Prod_A = 500, Trasportatore = 500 ---
    valori_b2 = [500, 0, 500, 0, 0, 300, 0, 0]
    arm_b2 = registro.armatura_chiave
    contribs_b2 = [
        clients[i].prepara_contributo(valori_b2[i], 2, arm_b2, peer_pks, gruppi_audit)
        for i in range(M)
    ]
    pac_b2 = registro.chiudi_battuta_stateless(contribs_b2, gruppi_audit)
    somma_b2 = auditor.verifica_e_calcola_audit("SOMMA_PRODUTTORI", pac_b2, peer_pks, {0: 1, 1: 1}, p, M)
    cons_b2 = auditor.verifica_e_calcola_audit("CONSERVAZIONE_ECO", pac_b2, peer_pks, {0: 1, 1: 1, 2: -1}, p, M)
    assert somma_b2 == 500
    assert cons_b2 == 0

    # TEST 4: Blocco frode audit (un client altera il ciphertext verso Auditor senza alterare C_i)
    pac_frode = dict(pac_b2)
    pac_frode["audit_groups"] = {k: dict(v) for k, v in pac_b2["audit_groups"].items()}
    pac_frode["audit_groups"]["SOMMA_PRODUTTORI"][0] = dict(pac_b2["audit_groups"]["SOMMA_PRODUTTORI"][0])
    # Manomettiamo un byte del ciphertext
    ct_bad = bytearray(pac_frode["audit_groups"]["SOMMA_PRODUTTORI"][0]["ct_auditor"])
    ct_bad[0] ^= 0x01
    pac_frode["audit_groups"]["SOMMA_PRODUTTORI"][0]["ct_auditor"] = bytes(ct_bad)
    try:
        auditor.verifica_e_calcola_audit("SOMMA_PRODUTTORI", pac_frode, peer_pks, {0: 1, 1: 1}, p, M)
        raise AssertionError("FALLA: Frode audit non rilevata!")
    except DodecafoniaError:
        pass

    # TEST 5: Blocco Spoofing Schnorr (attaccante prova a inviare contributo su slot 0 con chiave altrui)
    attaccante = ClientStrumentoV7("Produttore_A", 0, "SECRET_KEY_0", p, M)  # sk_ec diversa!
    c_spoof = attaccante.prepara_contributo(999, 3, registro.armatura_chiave, peer_pks, gruppi_audit)
    contribs_bad = [clients[i].prepara_contributo(0, 3, registro.armatura_chiave, peer_pks, gruppi_audit) for i in range(M)]
    contribs_bad[0] = c_spoof
    try:
        registro.chiudi_battuta_stateless(contribs_bad, gruppi_audit)
        raise AssertionError("FALLA: Spoofing Schnorr su slot 0 non bloccato!")
    except DodecafoniaError:
        pass

    t_end = time.perf_counter()
    print("=== REPORT VERIFICA PROTOCOLLO ENIGMA V7.0 ===")
    print(f"Tempo totale esecuzione + ZK Range Proofs + Test Avversariali: {(t_end - t_start)*1000:.2f} ms")
    print("TEST 1 - Verifica Pubblica + ZK Range Proofs [0, 2^32-1] + Catena: SUPERATO")
    print("TEST 2 - Occultamento Pause (v_i=0) contro FWHT^-1: SUPERATO")
    print(f"TEST 3 - Audit Zero-Trust senza TTP (B1={somma_b1}, Cons={cons_b1}; B2={somma_b2}, Cons={cons_b2}): SUPERATO")
    print("TEST 4 - Rilevamento Frode Audit: SUPERATO")
    print("TEST 5 - Blocco Spoofing Schnorr su Slot: SUPERATO")