import hashlib
import hmac
import secrets
import struct
import time

class DodecafoniaError(Exception):
    """Eccezione base per violazioni crittografiche, contrappuntistiche, di freschezza o audit."""
    pass

class PairwiseDisputeError(DodecafoniaError):
    """Sollevata quando due firme valide dichiarano P_{i,j} discordanti: abilita risoluzione DLEQ."""
    def __init__(self, gid, i, j, msg):
        super().__init__(msg)
        self.gid = gid
        self.i = i
        self.j = j

# ==============================================================================
# 1. CURVA ELLITTICA SECP256K1 CON VALIDAZIONE STRETTA E BSGS 16-BIT
# ==============================================================================
P_EC = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
Q_EC = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G_EC = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
BITS_RANGE = 32  # v_i in [0, 2^32 - 1], diviso in due chunk da 16 bit

def _is_strict_int(val):
    return isinstance(val, int) and not isinstance(val, bool)

def is_valid_point(P):
    """Valida che P sia una tupla di due interi canonici sulla curva secp256k1 (esclude None)."""
    if not isinstance(P, tuple) or len(P) != 2:
        return False
    x, y = P
    if not _is_strict_int(x) or not _is_strict_int(y):
        return False
    return 0 <= x < P_EC and 0 <= y < P_EC and (y * y - (x * x * x + 7)) % P_EC == 0

def point_to_bytes(P, allow_infinity=False):
    if P is None:
        if allow_infinity:
            return b"\x00" * 33
        raise DodecafoniaError("Serializzazione punto all'infinito non consentita in questo contesto")
    if not is_valid_point(P):
        raise DodecafoniaError("Tentativo di serializzare un punto non valido su secp256k1")
    prefix = b"\x02" if (P[1] & 1) == 0 else b"\x03"
    return prefix + P[0].to_bytes(32, "big")

def ec_neg(P):
    if P is None:
        return None
    if not is_valid_point(P):
        raise DodecafoniaError("Punto non valido in ec_neg")
    return (P[0], (-P[1]) % P_EC)

def jac_neg(J):
    if J is None:
        return None
    return (J[0], (-J[1]) % P_EC, J[2])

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
        if P2 is not None and not is_valid_point(P2):
            raise DodecafoniaError("Punto P2 non valido in ec_add")
        return P2
    if P2 is None:
        if not is_valid_point(P1):
            raise DodecafoniaError("Punto P1 non valido in ec_add")
        return P1
    if not is_valid_point(P1) or not is_valid_point(P2):
        raise DodecafoniaError("Punto non valido in ec_add")
    return to_aff(jac_add((P1[0], P1[1], 1), (P2[0], P2[1], 1)))

def ec_sub(P1, P2):
    return ec_add(P1, ec_neg(P2))

def ec_sum(points):
    acc = None
    for pt in points:
        if pt is not None:
            if not is_valid_point(pt):
                raise DodecafoniaError("Punto non valido in ec_sum")
            acc = jac_add(acc, (pt[0], pt[1], 1))
    return to_aff(acc)

def ec_mul(k, P):
    """Moltiplicazione scalare con validazione preventiva obbligatoria di k e P."""
    if not _is_strict_int(k):
        raise DodecafoniaError("Scalare non intero in ec_mul")
    if P is None:
        return None
    if not is_valid_point(P):
        raise DodecafoniaError("Punto fuori curva o malformato rifiutato da ec_mul")
    k %= Q_EC
    if k == 0:
        return None
    R = None
    Q_jac = (P[0], P[1], 1)
    while k:
        if k & 1:
            R = jac_add(R, Q_jac)
        Q_jac = jac_double(Q_jac)
        k >>= 1
    return to_aff(R)

def ecdh_shared_point(sk, pk):
    """ECDH blindato: rifiuta chiavi segrete nulle, punti nulli e punti fuori curva."""
    if not _is_strict_int(sk) or not (1 <= sk < Q_EC):
        raise DodecafoniaError("Chiave segreta ECDH fuori range [1, Q_EC - 1]")
    if not is_valid_point(pk):
        raise DodecafoniaError("Chiave pubblica ECDH non valida o punto all'infinito")
    shared = ec_mul(sk, pk)
    if not is_valid_point(shared):
        raise DodecafoniaError("Segreto condiviso ECDH nullo o non valido")
    return shared

def _derive_nums_H():
    ctr = 0
    while True:
        digest = hashlib.sha256(b"ENIGMA_V8_NUMS_H" + struct.pack(">I", ctr)).digest()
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
    if not _is_strict_int(k):
        raise DodecafoniaError("Scalare non intero")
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

# Tabella Baby-Step Giant-Step per decifratura ElGamal 16-bit (< 0.1 ms)
BABY_M = 256
BABY_STEPS = {b"\x00" * 33: 0}
_curr_bs = (G_EC[0], G_EC[1], 1)
for _j in range(1, BABY_M):
    BABY_STEPS[point_to_bytes(to_aff(_curr_bs))] = _j
    _curr_bs = jac_add(_curr_bs, (G_EC[0], G_EC[1], 1))
GIANT_STEP_NEG = ec_neg(to_aff(_curr_bs))

def bsgs_solve_16bit(pt):
    if pt is None:
        return 0
    if not is_valid_point(pt):
        raise DodecafoniaError("Punto non valido per BSGS")
    curr = (pt[0], pt[1], 1)
    giant_jac = (GIANT_STEP_NEG[0], GIANT_STEP_NEG[1], 1)
    for i in range(BABY_M):
        aff = to_aff(curr)
        key = b"\x00" * 33 if aff is None else point_to_bytes(aff)
        if key in BABY_STEPS:
            val = i * BABY_M + BABY_STEPS[key]
            if val < 65536:
                return val
        curr = jac_add(curr, giant_jac)
    raise DodecafoniaError("Decifratura BSGS fallita: valore fuori intervallo [0, 65535]")

# ==============================================================================
# 2. SCHNORR, DLEQ, ZK RANGE PROOF E ZK ELGAMAL-PEDERSEN LINK PROOF
# ==============================================================================
def schnorr_sign(sk, msg_bytes, instance_id):
    if not _is_strict_int(sk) or not (1 <= sk < Q_EC):
        raise DodecafoniaError("Chiave segreta Schnorr non valida")
    pk = ec_mul_G(sk)
    k = (
        int.from_bytes(
            hmac.new(
                sk.to_bytes(32, "big"),
                b"ENIGMA_V8_SCHNORR_K" + instance_id + msg_bytes,
                hashlib.sha256,
            ).digest(),
            "big",
        )
        % (Q_EC - 1)
    ) + 1
    R = ec_mul_G(k)
    e = (
        int.from_bytes(
            hashlib.sha256(
                b"ENIGMA_V8_SCHNORR_E"
                + instance_id
                + point_to_bytes(R)
                + point_to_bytes(pk)
                + msg_bytes
            ).digest(),
            "big",
        )
        % Q_EC
    )
    s = (k + e * sk) % Q_EC
    return (R, s)

def schnorr_verify(pk, msg_bytes, sig, instance_id):
    if not is_valid_point(pk) or not isinstance(sig, tuple) or len(sig) != 2:
        return False
    R, s = sig
    if not is_valid_point(R) or not _is_strict_int(s) or not (0 <= s < Q_EC):
        return False
    e = (
        int.from_bytes(
            hashlib.sha256(
                b"ENIGMA_V8_SCHNORR_E"
                + instance_id
                + point_to_bytes(R)
                + point_to_bytes(pk)
                + msg_bytes
            ).digest(),
            "big",
        )
        % Q_EC
    )
    return ec_mul_G(s) == ec_add(R, ec_mul(e, pk))

def dleq_prove(sk, pk_peer, K_shared, instance_id):
    """Prova Chaum-Pedersen DLEQ: log_G(PK) == log_{pk_peer}(K_shared)."""
    pk = ec_mul_G(sk)
    w = secrets.randbelow(Q_EC - 1) + 1
    A1 = ec_mul_G(w)
    A2 = ec_mul(w, pk_peer)
    e = (
        int.from_bytes(
            hashlib.sha256(
                b"ENIGMA_V8_DLEQ"
                + instance_id
                + point_to_bytes(pk)
                + point_to_bytes(pk_peer)
                + point_to_bytes(K_shared)
                + point_to_bytes(A1)
                + point_to_bytes(A2)
            ).digest(),
            "big",
        )
        % Q_EC
    )
    s = (w + e * sk) % Q_EC
    return (e, s)

def dleq_verify(pk, pk_peer, K_shared, proof, instance_id):
    if not (is_valid_point(pk) and is_valid_point(pk_peer) and is_valid_point(K_shared)):
        return False
    if not isinstance(proof, tuple) or len(proof) != 2:
        return False
    e, s = proof
    if not (_is_strict_int(e) and _is_strict_int(s) and 0 <= e < Q_EC and 0 <= s < Q_EC):
        return False
    A1 = ec_sub(ec_mul_G(s), ec_mul(e, pk))
    A2 = ec_sub(ec_mul(s, pk_peer), ec_mul(e, K_shared))
    if not is_valid_point(A1) or not is_valid_point(A2):
        return False
    e_calc = (
        int.from_bytes(
            hashlib.sha256(
                b"ENIGMA_V8_DLEQ"
                + instance_id
                + point_to_bytes(pk)
                + point_to_bytes(pk_peer)
                + point_to_bytes(K_shared)
                + point_to_bytes(A1)
                + point_to_bytes(A2)
            ).digest(),
            "big",
        )
        % Q_EC
    )
    return e_calc == e

def zk_range_proof_prove(v, r, instance_id, ctx_bytes):
    """
    Range Proof 32 bit su (v_lo, v_hi) in [0, 65535]^2.
    Restituisce (proof_bits, r_lo, r_hi) per il collegamento successivo con ElGamal.
    """
    if not _is_strict_int(v) or not (0 <= v < (1 << BITS_RANGE)):
        raise ValueError("v fuori intervallo [0, 2^32 - 1]")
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
                    b"ENIGMA_V8_BITPROOF"
                    + instance_id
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

    r_lo = sum((r_bits[k] << k) for k in range(16)) % Q_EC
    r_hi = sum((r_bits[16 + k] << k) for k in range(16)) % Q_EC
    return proof_bits, r_lo, r_hi

def zk_range_proof_verify(C_total, proof_bits, instance_id, ctx_bytes):
    """Verifica i 32 bit e ricostruisce (C_lo, C_hi) con C_lo + 2^16 * C_hi == C_total."""
    if not is_valid_point(C_total) or not isinstance(proof_bits, list) or len(proof_bits) != BITS_RANGE:
        return False, None, None

    acc_lo = None
    acc_hi = None
    for k in range(BITS_RANGE - 1, -1, -1):
        item = proof_bits[k]
        if not isinstance(item, tuple) or len(item) != 5:
            return False, None, None
        C_k, e0, e1, s0, s1 = item
        if not is_valid_point(C_k):
            return False, None, None
        if not (_is_strict_int(e0) and _is_strict_int(e1) and _is_strict_int(s0) and _is_strict_int(s1)):
            return False, None, None
        if not (0 <= e0 < Q_EC and 0 <= e1 < Q_EC and 0 <= s0 < Q_EC and 0 <= s1 < Q_EC):
            return False, None, None

        P0 = C_k
        P1 = ec_sub(C_k, G_EC)
        A0 = ec_sub(ec_mul_H(s0), ec_mul(e0, P0))
        A1 = ec_sub(ec_mul_H(s1), ec_mul(e1, P1))
        if not is_valid_point(A0) or not is_valid_point(A1):
            return False, None, None

        e = (
            int.from_bytes(
                hashlib.sha256(
                    b"ENIGMA_V8_BITPROOF"
                    + instance_id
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
            return False, None, None

        if k >= 16:
            acc_hi = jac_double(acc_hi)
            acc_hi = jac_add(acc_hi, (C_k[0], C_k[1], 1))
        else:
            acc_lo = jac_double(acc_lo)
            acc_lo = jac_add(acc_lo, (C_k[0], C_k[1], 1))

    C_lo = to_aff(acc_lo)
    C_hi = to_aff(acc_hi)
    if not is_valid_point(C_lo) or not is_valid_point(C_hi):
        return False, None, None
    if ec_add(C_lo, ec_mul(1 << 16, C_hi)) != C_total:
        return False, None, None
    return True, C_lo, C_hi

def zk_link_proof_prove(v_lo, v_hi, r_lo, r_hi, k_lo, k_hi, C_lo, C_hi, U_lo, V_lo, U_hi, V_hi, pk_i, instance_id, ctx_bytes):
    """
    Sigma Proof (6 equazioni) che dimostra pubblicamente:
    C_lo, C_hi (Pedersen) e (U_lo, V_lo, U_hi, V_hi) (ElGamal cifrato) contengono gli STESSI (v_lo, v_hi).
    Chiude definitivamente la vulnerabilita' C2 ([LINK-BROKEN]).
    """
    w_lo = secrets.randbelow(Q_EC - 1) + 1
    w_hi = secrets.randbelow(Q_EC - 1) + 1
    w_r1 = secrets.randbelow(Q_EC - 1) + 1
    w_r2 = secrets.randbelow(Q_EC - 1) + 1
    w_k1 = secrets.randbelow(Q_EC - 1) + 1
    w_k2 = secrets.randbelow(Q_EC - 1) + 1

    TC_lo = pedersen_commit(w_lo, w_r1)
    TC_hi = pedersen_commit(w_hi, w_r2)
    TU1 = ec_mul_G(w_k1)
    TV1 = ec_add(ec_mul_G(w_lo), ec_mul(w_k1, pk_i))
    TU2 = ec_mul_G(w_k2)
    TV2 = ec_add(ec_mul_G(w_hi), ec_mul(w_k2, pk_i))

    e = (
        int.from_bytes(
            hashlib.sha256(
                b"ENIGMA_V8_LINKPROOF"
                + instance_id
                + ctx_bytes
                + point_to_bytes(pk_i)
                + point_to_bytes(C_lo)
                + point_to_bytes(C_hi)
                + point_to_bytes(U_lo)
                + point_to_bytes(V_lo)
                + point_to_bytes(U_hi)
                + point_to_bytes(V_hi)
                + point_to_bytes(TC_lo)
                + point_to_bytes(TC_hi)
                + point_to_bytes(TU1)
                + point_to_bytes(TV1)
                + point_to_bytes(TU2)
                + point_to_bytes(TV2)
            ).digest(),
            "big",
        )
        % Q_EC
    )
    return (
        e,
        (w_lo + e * v_lo) % Q_EC,
        (w_hi + e * v_hi) % Q_EC,
        (w_r1 + e * r_lo) % Q_EC,
        (w_r2 + e * r_hi) % Q_EC,
        (w_k1 + e * k_lo) % Q_EC,
        (w_k2 + e * k_hi) % Q_EC,
    )

def zk_link_proof_verify(C_lo, C_hi, U_lo, V_lo, U_hi, V_hi, pk_i, link_proof, instance_id, ctx_bytes):
    if not all(is_valid_point(pt) for pt in (C_lo, C_hi, U_lo, V_lo, U_hi, V_hi, pk_i)):
        return False
    if not isinstance(link_proof, tuple) or len(link_proof) != 7:
        return False
    if not all(_is_strict_int(x) and 0 <= x < Q_EC for x in link_proof):
        return False
    e, s_lo, s_hi, s_r1, s_r2, s_k1, s_k2 = link_proof

    TC_lo = ec_sub(pedersen_commit(s_lo, s_r1), ec_mul(e, C_lo))
    TC_hi = ec_sub(pedersen_commit(s_hi, s_r2), ec_mul(e, C_hi))
    TU1 = ec_sub(ec_mul_G(s_k1), ec_mul(e, U_lo))
    TV1 = ec_sub(ec_add(ec_mul_G(s_lo), ec_mul(s_k1, pk_i)), ec_mul(e, V_lo))
    TU2 = ec_sub(ec_mul_G(s_k2), ec_mul(e, U_hi))
    TV2 = ec_sub(ec_add(ec_mul_G(s_hi), ec_mul(s_k2, pk_i)), ec_mul(e, V_hi))

    if not all(is_valid_point(pt) for pt in (TC_lo, TC_hi, TU1, TV1, TU2, TV2)):
        return False

    e_calc = (
        int.from_bytes(
            hashlib.sha256(
                b"ENIGMA_V8_LINKPROOF"
                + instance_id
                + ctx_bytes
                + point_to_bytes(pk_i)
                + point_to_bytes(C_lo)
                + point_to_bytes(C_hi)
                + point_to_bytes(U_lo)
                + point_to_bytes(V_lo)
                + point_to_bytes(U_hi)
                + point_to_bytes(V_hi)
                + point_to_bytes(TC_lo)
                + point_to_bytes(TC_hi)
                + point_to_bytes(TU1)
                + point_to_bytes(TV1)
                + point_to_bytes(TU2)
                + point_to_bytes(TV2)
            ).digest(),
            "big",
        )
        % Q_EC
    )
    return e_calc == e

# ==============================================================================
# 3. FWHT POLIFONICA SU CURVA ELLITTICA (O(M log M) SU PUNTI SECP256K1)
# ==============================================================================
def fwht_ec(points):
    M = len(points)
    if M < 2 or (M & (M - 1)) != 0:
        raise ValueError("M deve essere potenza di 2 >= 2")
    res = []
    for pt in points:
        if pt is not None and not is_valid_point(pt):
            raise DodecafoniaError("Punto non valido in ingresso a fwht_ec")
        res.append(None if pt is None else (pt[0], pt[1], 1))
    h = 1
    while h < M:
        for i in range(0, M, h * 2):
            for j in range(i, i + h):
                x = res[j]
                y = res[j + h]
                res[j] = jac_add(x, y)
                res[j + h] = jac_add(x, jac_neg(y))
        h *= 2
    return [to_aff(pt) for pt in res]

def fwht_ec_invert_all(campo_pts):
    M = len(campo_pts)
    inv_M = pow(M, -1, Q_EC)
    spettro = fwht_ec(campo_pts)
    return [None if pt is None else ec_mul(inv_M, pt) for pt in spettro]

# ==============================================================================
# 4. ATTORI V8.0: CLIENT, AUDITOR ZERO-TRUST E VALIDATORE STATELESS
# ==============================================================================
def _hash_audit_payload(audit_payload, instance_id):
    h = hashlib.sha256()
    h.update(b"ENIGMA_V8_AUDIT_PAYLOAD_HASH" + instance_id)
    for gid in sorted(audit_payload.keys()):
        entry = audit_payload[gid]
        gid_b = gid.encode("utf-8")
        h.update(struct.pack(">I", len(gid_b)) + gid_b)
        h.update(point_to_bytes(entry["D_i"], allow_infinity=True))
        p_map = entry["p_map"]
        h.update(struct.pack(">I", len(p_map)))
        for j in sorted(p_map.keys()):
            h.update(struct.pack(">I", j) + point_to_bytes(p_map[j]))
        h.update(struct.pack(">I", len(entry["ct_auditor"])) + entry["ct_auditor"])
        h.update(struct.pack(">I", len(entry["tag_auditor"])) + entry["tag_auditor"])
    return h.digest()


class ClientStrumentoV8:
    def __init__(self, id_strumento, idx, p, M, instance_id=b"ENIGMA_MAINNET_V8", sk_ec=None):
        if M < 2 or (M & (M - 1)) != 0:
            raise ValueError("M deve essere potenza di 2 >= 2")
        if not (0 <= idx < M):
            raise ValueError("Indice fuori range")
        if not isinstance(instance_id, (bytes, bytearray)) or len(instance_id) == 0:
            raise ValueError("instance_id obbligatorio e non vuoto")
        if sk_ec is not None:
            if not _is_strict_int(sk_ec) or not (1 <= sk_ec < Q_EC):
                raise DodecafoniaError("sk_ec deve essere intero in [1, Q_EC - 1]")
            self.sk = sk_ec
        else:
            self.sk = secrets.randbelow(Q_EC - 1) + 1
        self.pk = ec_mul_G(self.sk)
        if not is_valid_point(self.pk):
            raise DodecafoniaError("Chiave pubblica client generata non valida")

        self.id = id_strumento
        self.idx = idx
        self.p = p
        self.byte_len = (p.bit_length() + 7) // 8
        self.M = M
        self.instance_id = bytes(instance_id)

        # Stato di freschezza obbligatorio (chiude H2 [REPLAY])
        self.last_verified_battuta = 0
        self.last_verified_seal = None
        self.expected_battuta = 1
        self.expected_armatura = 1
        self.expected_prev_sigillo = "0" * 64

    def prepara_contributo(self, valore_nota, numero_battuta, armatura_chiave, prev_sigillo, peer_pks, gruppi_audit=None):
        if not _is_strict_int(valore_nota) or not (0 <= valore_nota < (1 << BITS_RANGE)):
            raise ValueError("valore_nota deve essere intero in [0, 2^32 - 1]")
        if not _is_strict_int(numero_battuta) or numero_battuta < 1:
            raise ValueError("numero_battuta deve essere >= 1")
        if not _is_strict_int(armatura_chiave) or not (1 <= armatura_chiave < self.p):
            raise ValueError("armatura_chiave fuori range")

        arm_bytes = armatura_chiave.to_bytes(self.byte_len, "big")
        prev_bytes = bytes.fromhex(prev_sigillo)
        ctx_bytes = struct.pack(">QI", numero_battuta, self.idx) + arm_bytes + prev_bytes

        v_lo = valore_nota & 0xFFFF
        v_hi = (valore_nota >> 16) & 0xFFFF

        # 1. Pedersen Commitment C_i + Range Proof 32 bit (restituisce r_lo, r_hi esatti)
        r_i = secrets.randbelow(Q_EC - 1) + 1
        C_i = pedersen_commit(valore_nota, r_i)
        range_proof, r_lo, r_hi = zk_range_proof_prove(valore_nota, r_i, self.instance_id, ctx_bytes)
        C_lo = pedersen_commit(v_lo, r_lo)
        C_hi = pedersen_commit(v_hi, r_hi)

        # 2. Cifratura Lifted ElGamal 16-bit chunked (occulta v_i=0 in modo IND-CPA!)
        k_lo = secrets.randbelow(Q_EC - 1) + 1
        k_hi = secrets.randbelow(Q_EC - 1) + 1
        U_lo = ec_mul_G(k_lo)
        V_lo = ec_add(ec_mul_G(v_lo), ec_mul(k_lo, self.pk))
        U_hi = ec_mul_G(k_hi)
        V_hi = ec_add(ec_mul_G(v_hi), ec_mul(k_hi, self.pk))

        # 3. Sigma Link Proof: C_i ed ElGamal cifrano lo STESSO v_i
        link_proof = zk_link_proof_prove(
            v_lo, v_hi, r_lo, r_hi, k_lo, k_hi, C_lo, C_hi, U_lo, V_lo, U_hi, V_hi, self.pk, self.instance_id, ctx_bytes
        )

        # 4. Contributi Audit ECDH Zero-Sum (con validazione preventiva di tutti i PK!)
        audit_payload = {}
        if gruppi_audit:
            for gid, cfg in gruppi_audit.items():
                membri = cfg["membri"]
                if self.idx not in membri:
                    continue
                peso = cfg["pesi"][self.idx]
                if not _is_strict_int(peso) or peso not in (-1, 1):
                    raise DodecafoniaError(f"Peso audit non valido {peso}: ammessi solo -1 o +1")
                pk_aud = cfg["pk_auditor"]
                if not is_valid_point(pk_aud):
                    raise DodecafoniaError("Chiave pubblica Auditor non valida o nulla!")

                delta_v = 0
                delta_r = 0
                p_map = {}
                d_points = []
                for j in membri:
                    if j == self.idx:
                        continue
                    pk_peer = peer_pks.get(j)
                    shared_pt = ecdh_shared_point(self.sk, pk_peer)
                    i_min, i_max = (self.idx, j) if self.idx < j else (j, self.idx)
                    pair_ctx = (
                        self.instance_id
                        + gid.encode("utf-8")
                        + struct.pack(">QII", numero_battuta, i_min, i_max)
                        + arm_bytes
                        + prev_bytes
                    )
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

                aud_shared = ecdh_shared_point(self.sk, pk_aud)
                km = hmac.new(
                    point_to_bytes(aud_shared),
                    b"ENIGMA_V8_TO_AUD" + self.instance_id + gid.encode("utf-8") + ctx_bytes,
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

        # 5. Firma Schnorr canonica su TUTTO il contributo (incluso audit_payload!)
        audit_hash = _hash_audit_payload(audit_payload, self.instance_id)
        sig_msg = self._serializza_per_firma(
            self.instance_id, numero_battuta, arm_bytes, prev_bytes, self.idx, C_i, U_lo, V_lo, U_hi, V_hi, audit_hash
        )
        sig = schnorr_sign(self.sk, sig_msg, self.instance_id)

        return {
            "id_strumento": self.id,
            "idx": self.idx,
            "C_i": C_i,
            "U_lo": U_lo,
            "V_lo": V_lo,
            "U_hi": U_hi,
            "V_hi": V_hi,
            "range_proof": range_proof,
            "link_proof": link_proof,
            "audit_payload": audit_payload,
            "sig": sig,
        }

    def genera_prova_disputa(self, pk_peer):
        """Genera prova DLEQ in caso di disputa P_{i,j} != P_{j,i} dopo abort della battuta."""
        K_shared = ecdh_shared_point(self.sk, pk_peer)
        proof = dleq_prove(self.sk, pk_peer, K_shared, self.instance_id)
        return K_shared, proof

    @staticmethod
    def _serializza_per_firma(instance_id, battuta, arm_bytes, prev_bytes, idx, C_i, U_lo, V_lo, U_hi, V_hi, audit_hash):
        return (
            b"ENIGMA_V8_CONTRIB"
            + instance_id
            + struct.pack(">QI", battuta, idx)
            + arm_bytes
            + prev_bytes
            + point_to_bytes(C_i)
            + point_to_bytes(U_lo)
            + point_to_bytes(V_lo)
            + point_to_bytes(U_hi)
            + point_to_bytes(V_hi)
            + audit_hash
        )

    def estrai_e_verifica_nota(self, pacchetto_battuta, pk_val):
        if not RegistroValidatoreStatelessV8.verifica_pubblica_battuta(
            pacchetto_battuta,
            self.instance_id,
            pk_val,
            self.p,
            self.M,
            battuta_attesa=self.expected_battuta,
            armatura_attesa=self.expected_armatura,
            prev_sigillo_atteso=self.expected_prev_sigillo,
            verifica_zk=True,
        ):
            raise DodecafoniaError("Verifica pubblica, firma validatore, ZK o freschezza fallita!")

        self.last_verified_battuta = pacchetto_battuta["battuta"]
        self.last_verified_seal = pacchetto_battuta["sigillo_contrappunto"]
        self.expected_battuta = pacchetto_battuta["battuta"] + 1
        self.expected_armatura = pacchetto_battuta["prossima_armatura"]
        self.expected_prev_sigillo = pacchetto_battuta["sigillo_contrappunto"]

        # Inversione FWHT_EC e decifratura Lifted ElGamal 16-bit
        U_lo = fwht_ec_invert_all(pacchetto_battuta["campo_U_lo"])[self.idx]
        V_lo = fwht_ec_invert_all(pacchetto_battuta["campo_V_lo"])[self.idx]
        U_hi = fwht_ec_invert_all(pacchetto_battuta["campo_U_hi"])[self.idx]
        V_hi = fwht_ec_invert_all(pacchetto_battuta["campo_V_hi"])[self.idx]

        pt_lo = ec_sub(V_lo, ec_mul(self.sk, U_lo))
        pt_hi = ec_sub(V_hi, ec_mul(self.sk, U_hi))
        v_lo = bsgs_solve_16bit(pt_lo)
        v_hi = bsgs_solve_16bit(pt_hi)
        return v_lo + (v_hi << 16)


class AuditorZeroTrustV8:
    def __init__(self, id_auditor, p, M, instance_id=b"ENIGMA_MAINNET_V8", sk_aud=None):
        if not isinstance(instance_id, (bytes, bytearray)) or len(instance_id) == 0:
            raise ValueError("instance_id obbligatorio")
        if sk_aud is not None:
            if not _is_strict_int(sk_aud) or not (1 <= sk_aud < Q_EC):
                raise DodecafoniaError("Chiave segreta Auditor sk_aud non valida (deve essere in [1, Q_EC - 1])")
            self.sk = sk_aud
        else:
            self.sk = secrets.randbelow(Q_EC - 1) + 1
        self.pk = ec_mul_G(self.sk)
        if not is_valid_point(self.pk):
            raise DodecafoniaError("Chiave pubblica Auditor non valida")

        self.id = id_auditor
        self.p = p
        self.byte_len = (p.bit_length() + 7) // 8
        self.M = M
        self.instance_id = bytes(instance_id)

        # Stato di freschezza obbligatorio (traccia anche i gid gia' verificati nel round corrente)
        self.last_verified_battuta = 0
        self.last_verified_arm = 1
        self.last_verified_prev = "0" * 64
        self.last_verified_seal = None
        self.verified_gids_current_round = set()
        self.expected_battuta = 1
        self.expected_armatura = 1
        self.expected_prev_sigillo = "0" * 64

    def verifica_e_calcola_audit(self, gid, pacchetto_battuta, pk_val, peer_pks, pesi):
        # Controllo stretto dei pesi: ammessi SOLO -1 e +1 (chiude H4!)
        if not pesi:
            raise DodecafoniaError("Dizionario pesi vuoto")
        for idx, w in pesi.items():
            if not _is_strict_int(w) or w not in (-1, 1):
                raise DodecafoniaError(f"Peso non valido {w} su slot {idx}: ammessi solo -1 o +1")

        bat = pacchetto_battuta.get("battuta", 0)
        if (
            bat == self.last_verified_battuta
            and pacchetto_battuta.get("sigillo_contrappunto") == self.last_verified_seal
            and gid not in self.verified_gids_current_round
        ):
            exp_bat, exp_arm, exp_prev = self.last_verified_battuta, self.last_verified_arm, self.last_verified_prev
        else:
            exp_bat, exp_arm, exp_prev = self.expected_battuta, self.expected_armatura, self.expected_prev_sigillo

        if not RegistroValidatoreStatelessV8.verifica_pubblica_battuta(
            pacchetto_battuta,
            self.instance_id,
            pk_val,
            self.p,
            self.M,
            battuta_attesa=exp_bat,
            armatura_attesa=exp_arm,
            prev_sigillo_atteso=exp_prev,
            verifica_zk=True,
        ):
            raise DodecafoniaError("Pacchetto battuta invalido, firma validatore errata o replay rilevato!")

        # Controlla che peer_pks corrisponda alle chiavi registrate nel pacchetto firmato
        reg_pks = pacchetto_battuta["registered_pks"]
        for idx in pesi:
            if not is_valid_point(peer_pks.get(idx)) or peer_pks[idx] != reg_pks[idx]:
                raise DodecafoniaError(f"peer_pks[{idx}] non valido o difforme dalla chiave registrata!")

        arm = pacchetto_battuta["armatura_usata"]
        arm_bytes = arm.to_bytes(self.byte_len, "big")
        prev_bytes = bytes.fromhex(pacchetto_battuta["prev_sigillo"])

        audit_group = pacchetto_battuta["audit_groups"][gid]
        membri = sorted(pesi.keys())
        if sorted(audit_group.keys()) != membri:
            raise DodecafoniaError("Set membri audit non corrispondente ai pesi forniti")

        V_tot = 0
        R_tot = 0
        weighted_Cs = []

        for idx in membri:
            entry = audit_group[idx]
            C_i = pacchetto_battuta["commitments_C"][idx]
            D_i = entry["D_i"]
            ct = entry["ct_auditor"]
            tag = entry["tag_auditor"]

            ctx_bytes = struct.pack(">QI", bat, idx) + arm_bytes + prev_bytes
            aud_shared = ecdh_shared_point(self.sk, reg_pks[idx])
            km = hmac.new(
                point_to_bytes(aud_shared),
                b"ENIGMA_V8_TO_AUD" + self.instance_id + gid.encode("utf-8") + ctx_bytes,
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

            if pedersen_commit(v_tilde, r_tilde) != ec_add(C_weighted, D_i):
                raise DodecafoniaError(f"Frode rilevata sull'audit del client slot {idx}!")

            V_tot = (V_tot + v_tilde) % Q_EC
            R_tot = (R_tot + r_tilde) % Q_EC

        if pedersen_commit(V_tot, R_tot) != ec_sum(weighted_Cs):
            raise DodecafoniaError("Fallimento consistenza omomorfica globale!")

        if bat > self.last_verified_battuta:
            self.last_verified_battuta = bat
            self.last_verified_arm = exp_arm
            self.last_verified_prev = exp_prev
            self.last_verified_seal = pacchetto_battuta["sigillo_contrappunto"]
            self.verified_gids_current_round = {gid}
            self.expected_battuta = bat + 1
            self.expected_armatura = pacchetto_battuta["prossima_armatura"]
            self.expected_prev_sigillo = pacchetto_battuta["sigillo_contrappunto"]
        else:
            self.verified_gids_current_round.add(gid)

        if V_tot > Q_EC // 2:
            return V_tot - Q_EC
        return V_tot


class RegistroValidatoreStatelessV8:
    def __init__(self, M=8, p=2**127 - 1, instance_id=b"ENIGMA_MAINNET_V8", sk_val=None):
        if M < 2 or (M & (M - 1)) != 0:
            raise ValueError("M deve essere potenza di 2 >= 2")
        if not isinstance(instance_id, (bytes, bytearray)) or len(instance_id) == 0:
            raise ValueError("instance_id obbligatorio")
        if sk_val is not None:
            if not _is_strict_int(sk_val) or not (1 <= sk_val < Q_EC):
                raise DodecafoniaError("sk_val non valida")
            self.sk_val = sk_val
        else:
            self.sk_val = secrets.randbelow(Q_EC - 1) + 1
        self.pk_val = ec_mul_G(self.sk_val)

        self.M = M
        self.p = p
        self.byte_len = (p.bit_length() + 7) // 8
        self.instance_id = bytes(instance_id)
        self.numero_battuta = 0
        self.armatura_chiave = 1
        self.prev_sigillo = "0" * 64
        self.registro_slot = {}

    def registra_slot(self, id_strumento, idx, pk_ec):
        if not (0 <= idx < self.M):
            raise ValueError("Slot fuori range")
        if idx in self.registro_slot:
            raise DodecafoniaError(f"Slot {idx} gia' occupato")
        if not is_valid_point(pk_ec):
            raise DodecafoniaError("Chiave pubblica EC non valida o nulla")
        self.registro_slot[idx] = (id_strumento, pk_ec)

    def chiudi_battuta_stateless(self, contributi_client, gruppi_audit=None):
        if len(self.registro_slot) != self.M or len(contributi_client) != self.M:
            raise DodecafoniaError(f"Tutti gli {self.M} slot registrati devono partecipare")

        next_bat = self.numero_battuta + 1
        arm_usata = self.armatura_chiave
        prev_sig = self.prev_sigillo
        arm_bytes = arm_usata.to_bytes(self.byte_len, "big")
        prev_bytes = bytes.fromhex(prev_sig)

        registered_pks = [self.registro_slot[i][1] for i in range(self.M)]
        C_list = [None] * self.M
        U_lo_list = [None] * self.M
        V_lo_list = [None] * self.M
        U_hi_list = [None] * self.M
        V_hi_list = [None] * self.M
        range_proofs = [None] * self.M
        link_proofs = [None] * self.M
        by_idx = {}

        for c in contributi_client:
            idx = c["idx"]
            if idx in by_idx or idx not in self.registro_slot:
                raise DodecafoniaError("Slot duplicato o non registrato")
            id_reg, pk_reg = self.registro_slot[idx]
            if c["id_strumento"] != id_reg:
                raise DodecafoniaError(f"ID strumento errato su slot {idx}")

            # 1. Verifica firma Schnorr su TUTTO il payload (incluso audit_payload!)
            audit_hash = _hash_audit_payload(c["audit_payload"], self.instance_id)
            sig_msg = ClientStrumentoV8._serializza_per_firma(
                self.instance_id, next_bat, arm_bytes, prev_bytes, idx,
                c["C_i"], c["U_lo"], c["V_lo"], c["U_hi"], c["V_hi"], audit_hash
            )
            if not schnorr_verify(pk_reg, sig_msg, c["sig"], self.instance_id):
                raise DodecafoniaError(f"Firma Schnorr non valida per slot {idx}")

            # 2. Verifica ZK Range Proof 32-bit -> C_lo, C_hi
            ctx_bytes = struct.pack(">QI", next_bat, idx) + arm_bytes + prev_bytes
            ok_rp, C_lo, C_hi = zk_range_proof_verify(c["C_i"], c["range_proof"], self.instance_id, ctx_bytes)
            if not ok_rp:
                raise DodecafoniaError(f"ZK Range Proof fallita per slot {idx}")

            # 3. Verifica ZK Link Proof tra (C_lo, C_hi) ed ElGamal (U, V)
            if not zk_link_proof_verify(
                C_lo, C_hi, c["U_lo"], c["V_lo"], c["U_hi"], c["V_hi"], pk_reg, c["link_proof"], self.instance_id, ctx_bytes
            ):
                raise DodecafoniaError(f"ZK Link Proof fallita per slot {idx}: nota cifrata disallineata da C_i!")

            by_idx[idx] = c
            C_list[idx] = c["C_i"]
            U_lo_list[idx] = c["U_lo"]
            V_lo_list[idx] = c["V_lo"]
            U_hi_list[idx] = c["U_hi"]
            V_hi_list[idx] = c["V_hi"]
            range_proofs[idx] = c["range_proof"]
            link_proofs[idx] = c["link_proof"]

        # 4. Verifica coerenza pairwise P_ij (con errore PairwiseDisputeError attribuibile via DLEQ)
        audit_groups_pub = {}
        if gruppi_audit:
            for gid, cfg in gruppi_audit.items():
                if not is_valid_point(cfg.get("pk_auditor")):
                    raise DodecafoniaError(f"pk_auditor non valida in {gid}")
                membri = sorted(cfg["membri"])
                grp_out = {}
                for i in membri:
                    w_i = cfg["pesi"].get(i)
                    if not _is_strict_int(w_i) or w_i not in (-1, 1):
                        raise DodecafoniaError(f"Peso non valido in {gid} per slot {i}")
                    if gid not in by_idx[i]["audit_payload"]:
                        raise DodecafoniaError(f"Manca payload audit {gid} per slot {i}")
                    d_points = []
                    for j in membri:
                        if i == j:
                            continue
                        p_ij = by_idx[i]["audit_payload"][gid]["p_map"].get(j)
                        p_ji = by_idx[j]["audit_payload"][gid]["p_map"].get(i)
                        if not is_valid_point(p_ij) or p_ij != p_ji:
                            raise PairwiseDisputeError(gid, i, j, f"Disallineamento pairwise P_{{{i},{j}}} in {gid}")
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

        # 5. FWHT_EC polifonica + Sigillo firmato dal Validatore
        campo_U_lo = fwht_ec(U_lo_list)
        campo_V_lo = fwht_ec(V_lo_list)
        campo_U_hi = fwht_ec(U_hi_list)
        campo_V_hi = fwht_ec(V_hi_list)

        sigillo = self._calcola_sigillo(
            self.instance_id, next_bat, arm_usata, prev_sig,
            campo_U_lo, campo_V_lo, campo_U_hi, campo_V_hi,
            C_list, registered_pks, audit_groups_pub, self.p
        )
        validator_sig = schnorr_sign(
            self.sk_val, b"ENIGMA_V8_VAL_SEAL" + self.instance_id + bytes.fromhex(sigillo), self.instance_id
        )

        self.numero_battuta = next_bat
        self.prev_sigillo = sigillo
        self.armatura_chiave = (int.from_bytes(bytes.fromhex(sigillo), "big") % (self.p - 1)) + 1

        return {
            "instance_id": self.instance_id,
            "battuta": next_bat,
            "armatura_usata": arm_usata,
            "prev_sigillo": prev_sig,
            "registered_pks": registered_pks,
            "campo_U_lo": campo_U_lo,
            "campo_V_lo": campo_V_lo,
            "campo_U_hi": campo_U_hi,
            "campo_V_hi": campo_V_hi,
            "commitments_C": C_list,
            "range_proofs": range_proofs,
            "link_proofs": link_proofs,
            "audit_groups": audit_groups_pub,
            "sigillo_contrappunto": sigillo,
            "validator_sig": validator_sig,
            "prossima_armatura": self.armatura_chiave,
        }

    def risolvi_disputa_pairwise(self, gid, i, j, battuta, armatura, prev_sigillo, K_i, dleq_i, K_j, dleq_j, p_ij_signed, p_ji_signed):
        """
        Attribuisce crittograficamente chi tra i e j ha falsificato P_{i,j} dopo PairwiseDisputeError.
        """
        pk_i = self.registro_slot[i][1]
        pk_j = self.registro_slot[j][1]
        ok_i = dleq_verify(pk_i, pk_j, K_i, dleq_i, self.instance_id)
        ok_j = dleq_verify(pk_j, pk_i, K_j, dleq_j, self.instance_id)
        if not ok_i and not ok_j:
            return "ENTRAMBI_NON_VALIDI"
        if not ok_i:
            return f"COLPEVOLE_SLOT_{i}_DLEQ_INVALIDA"
        if not ok_j:
            return f"COLPEVOLE_SLOT_{j}_DLEQ_INVALIDA"

        i_min, i_max = (i, j) if i < j else (j, i)
        arm_bytes = armatura.to_bytes(self.byte_len, "big")
        prev_bytes = bytes.fromhex(prev_sigillo)
        pair_ctx = self.instance_id + gid.encode("utf-8") + struct.pack(">QII", battuta, i_min, i_max) + arm_bytes + prev_bytes
        sv = int.from_bytes(hmac.new(point_to_bytes(K_i), b"AUD_V" + pair_ctx, hashlib.sha256).digest(), "big") % Q_EC
        sr = int.from_bytes(hmac.new(point_to_bytes(K_i), b"AUD_R" + pair_ctx, hashlib.sha256).digest(), "big") % Q_EC
        P_canon = pedersen_commit(sv, sr)

        bad_i = (p_ij_signed != P_canon)
        bad_j = (p_ji_signed != P_canon)
        if bad_i and bad_j:
            return "ENTRAMBI_DIFETTUOSI"
        if bad_i:
            return f"COLPEVOLE_SLOT_{i}"
        if bad_j:
            return f"COLPEVOLE_SLOT_{j}"
        return "NESSUNA_DISCREPANZA"

    @staticmethod
    def _calcola_sigillo(instance_id, battuta, armatura, prev_sigillo, u_lo, v_lo, u_hi, v_hi, cs, reg_pks, audit_groups, p):
        byte_len = (p.bit_length() + 7) // 8
        h = hashlib.sha256()
        h.update(b"ENIGMA_V8_SIGILLO" + instance_id)
        h.update(struct.pack(">Q", battuta))
        h.update(armatura.to_bytes(byte_len, "big"))
        h.update(bytes.fromhex(prev_sigillo))
        for vec in (u_lo, v_lo, u_hi, v_hi, cs, reg_pks):
            for pt in vec:
                h.update(point_to_bytes(pt))
        for gid in sorted(audit_groups.keys()):
            gid_b = gid.encode("utf-8")
            h.update(struct.pack(">I", len(gid_b)) + gid_b)
            for idx in sorted(audit_groups[gid].keys()):
                e = audit_groups[gid][idx]
                h.update(struct.pack(">I", idx))
                h.update(point_to_bytes(e["D_i"], allow_infinity=True))
                h.update(struct.pack(">I", len(e["ct_auditor"])) + e["ct_auditor"])
                h.update(struct.pack(">I", len(e["tag_auditor"])) + e["tag_auditor"])
        return h.hexdigest()

    @staticmethod
    def verifica_pubblica_battuta(
        pacchetto, instance_id, pk_val, p, M, battuta_attesa, armatura_attesa, prev_sigillo_atteso, verifica_zk=True
    ):
        if pacchetto.get("instance_id") != instance_id:
            return False
        if not is_valid_point(pk_val):
            return False
        bat = pacchetto.get("battuta", 0)
        arm = pacchetto.get("armatura_usata", 0)
        prev = pacchetto.get("prev_sigillo", "")
        if bat != battuta_attesa or arm != armatura_attesa or prev != prev_sigillo_atteso:
            return False

        u_lo = pacchetto.get("campo_U_lo", [])
        v_lo = pacchetto.get("campo_V_lo", [])
        u_hi = pacchetto.get("campo_U_hi", [])
        v_hi = pacchetto.get("campo_V_hi", [])
        cs = pacchetto.get("commitments_C", [])
        reg_pks = pacchetto.get("registered_pks", [])
        rproofs = pacchetto.get("range_proofs", [])
        lproofs = pacchetto.get("link_proofs", [])
        audit_groups = pacchetto.get("audit_groups", {})

        for lst in (u_lo, v_lo, u_hi, v_hi, cs, reg_pks, rproofs, lproofs):
            if not isinstance(lst, list) or len(lst) != M:
                return False
        for vec in (u_lo, v_lo, u_hi, v_hi, cs, reg_pks):
            if not all(is_valid_point(pt) for pt in vec):
                return False

        sig_calc = RegistroValidatoreStatelessV8._calcola_sigillo(
            instance_id, bat, arm, prev, u_lo, v_lo, u_hi, v_hi, cs, reg_pks, audit_groups, p
        )
        if not hmac.compare_digest(sig_calc, pacchetto.get("sigillo_contrappunto", "")):
            return False
        if not schnorr_verify(
            pk_val, b"ENIGMA_V8_VAL_SEAL" + instance_id + bytes.fromhex(sig_calc), pacchetto.get("validator_sig"), instance_id
        ):
            return False
        arm_next = (int.from_bytes(bytes.fromhex(sig_calc), "big") % (p - 1)) + 1
        if arm_next != pacchetto.get("prossima_armatura"):
            return False

        if verifica_zk:
            byte_len = (p.bit_length() + 7) // 8
            arm_bytes = arm.to_bytes(byte_len, "big")
            prev_bytes = bytes.fromhex(prev)
            U_lo_slots = fwht_ec_invert_all(u_lo)
            V_lo_slots = fwht_ec_invert_all(v_lo)
            U_hi_slots = fwht_ec_invert_all(u_hi)
            V_hi_slots = fwht_ec_invert_all(v_hi)

            for idx in range(M):
                ctx_bytes = struct.pack(">QI", bat, idx) + arm_bytes + prev_bytes
                ok_rp, C_lo, C_hi = zk_range_proof_verify(cs[idx], rproofs[idx], instance_id, ctx_bytes)
                if not ok_rp:
                    return False
                if not zk_link_proof_verify(
                    C_lo, C_hi,
                    U_lo_slots[idx], V_lo_slots[idx], U_hi_slots[idx], V_hi_slots[idx],
                    reg_pks[idx], lproofs[idx], instance_id, ctx_bytes
                ):
                    return False
        return True

# ==============================================================================
# 5. SUITE AVVERSARIALE V8.0 (COPRE TUTTI I PoC DELL'AUDIT)
# ==============================================================================
if __name__ == "__main__":
    t_start = time.perf_counter()
    M = 4
    p = 2**127 - 1
    INST_A = b"ENIGMA_PROD_IT_DOP_01"
    INST_B = b"ENIGMA_STAGING_02"

    reg = RegistroValidatoreStatelessV8(M=M, p=p, instance_id=INST_A)
    aud = AuditorZeroTrustV8("Consorzio_DOP", p=p, M=M, instance_id=INST_A)

    nomi = ["Produttore_A", "Produttore_B", "Trasportatore", "Confezionatore"]
    clients = []
    peer_pks = {}
    for i, nome in enumerate(nomi):
        cli = ClientStrumentoV8(nome, i, p, M, instance_id=INST_A)
        clients.append(cli)
        peer_pks[i] = cli.pk
        reg.registra_slot(nome, i, cli.pk)

    gruppi = {
        "SOMMA_PROD": {"membri": [0, 1], "pesi": {0: 1, 1: 1}, "pk_auditor": aud.pk},
        "CONS_ECO": {"membri": [0, 1, 2], "pesi": {0: 1, 1: 1, 2: -1}, "pk_auditor": aud.pk},
    }

    # --- BATTUTA 1 (Prod_A=1200, Prod_B=850, Trasportatore=2050, Confezionatore=0) ---
    v_b1 = [1200, 850, 2050, 0]
    contribs_b1 = [
        clients[i].prepara_contributo(v_b1[i], 1, reg.armatura_chiave, reg.prev_sigillo, peer_pks, gruppi)
        for i in range(M)
    ]
    pac_b1 = reg.chiudi_battuta_stateless(contribs_b1, gruppi)

    for i in range(M):
        assert clients[i].estrai_e_verifica_nota(pac_b1, reg.pk_val) == v_b1[i]
    assert aud.verifica_e_calcola_audit("SOMMA_PROD", pac_b1, reg.pk_val, peer_pks, {0: 1, 1: 1}) == 2050
    assert aud.verifica_e_calcola_audit("CONS_ECO", pac_b1, reg.pk_val, peer_pks, {0: 1, 1: 1, 2: -1}) == 0

    # --- BATTUTA 2 (Prod_B in pausa v_1=0, Prod_A=500, Trasportatore=500) ---
    v_b2 = [500, 0, 500, 0]
    contribs_b2 = [
        clients[i].prepara_contributo(v_b2[i], 2, reg.armatura_chiave, reg.prev_sigillo, peer_pks, gruppi)
        for i in range(M)
    ]
    pac_b2 = reg.chiudi_battuta_stateless(contribs_b2, gruppi)
    for i in range(M):
        assert clients[i].estrai_e_verifica_nota(pac_b2, reg.pk_val) == v_b2[i]
    assert aud.verifica_e_calcola_audit("SOMMA_PROD", pac_b2, reg.pk_val, peer_pks, {0: 1, 1: 1}) == 500

    # PoC 1 BLOCCATO [ECDH-NULL & BAD-POINT & TYPEERROR]
    assert not is_valid_point(("not-an-int", 1))
    assert not is_valid_point((1, 1))
    for bad_sk in (0, Q_EC):
        try:
            AuditorZeroTrustV8("bad", p, M, INST_A, sk_aud=bad_sk)
            raise AssertionError("sk_aud=0 accettata!")
        except DodecafoniaError:
            pass
    try:
        ecdh_shared_point(7, (1, 1))
        raise AssertionError("Invalid-curve non bloccato!")
    except DodecafoniaError:
        pass
    try:
        ecdh_shared_point(7, None)
        raise AssertionError("ECDH-NULL non bloccato!")
    except DodecafoniaError:
        pass

    # PoC 2 BLOCCATO [LINK-BROKEN: nota 10 vs commitment 99]
    c10 = clients[0].prepara_contributo(10, 3, reg.armatura_chiave, reg.prev_sigillo, peer_pks, gruppi)
    c99 = clients[0].prepara_contributo(99, 3, reg.armatura_chiave, reg.prev_sigillo, peer_pks, gruppi)
    c_mix = dict(c99)
    c_mix["U_lo"], c_mix["V_lo"], c_mix["U_hi"], c_mix["V_hi"] = c10["U_lo"], c10["V_lo"], c10["U_hi"], c10["V_hi"]
    arm_b3 = reg.armatura_chiave.to_bytes(reg.byte_len, "big")
    prev_b3 = bytes.fromhex(reg.prev_sigillo)
    c_mix["sig"] = schnorr_sign(
        clients[0].sk,
        ClientStrumentoV8._serializza_per_firma(
            INST_A, 3, arm_b3, prev_b3, 0, c_mix["C_i"], c_mix["U_lo"], c_mix["V_lo"], c_mix["U_hi"], c_mix["V_hi"],
            _hash_audit_payload(c_mix["audit_payload"], INST_A)
        ),
        INST_A,
    )
    bad_batch = [
        clients[i].prepara_contributo(0, 3, reg.armatura_chiave, reg.prev_sigillo, peer_pks, gruppi)
        for i in range(M)
    ]
    bad_batch[0] = c_mix
    try:
        reg.chiudi_battuta_stateless(bad_batch, gruppi)
        raise AssertionError("LINK-BROKEN non bloccato!")
    except DodecafoniaError:
        pass

    # PoC 3 BLOCCATO [REPLAY pac_b1 dopo b2, REPLAY stesso round su auditor & CROSS-INSTANCE]
    try:
        clients[0].estrai_e_verifica_nota(pac_b1, reg.pk_val)
        raise AssertionError("Replay B1 su client non bloccato!")
    except DodecafoniaError:
        pass
    try:
        clients[0].estrai_e_verifica_nota(pac_b2, reg.pk_val)
        raise AssertionError("Replay immediato B2 su client non bloccato!")
    except DodecafoniaError:
        pass
    try:
        aud.verifica_e_calcola_audit("SOMMA_PROD", pac_b1, reg.pk_val, peer_pks, {0: 1, 1: 1})
        raise AssertionError("Replay B1 su auditor non bloccato!")
    except DodecafoniaError:
        pass
    try:
        aud.verifica_e_calcola_audit("SOMMA_PROD", pac_b2, reg.pk_val, peer_pks, {0: 1, 1: 1})
        raise AssertionError("Replay stesso round/gid su auditor non bloccato!")
    except DodecafoniaError:
        pass
    cli_inst_b = ClientStrumentoV8("Produttore_A", 0, p, M, instance_id=INST_B, sk_ec=clients[0].sk)
    try:
        cli_inst_b.estrai_e_verifica_nota(pac_b1, reg.pk_val)
        raise AssertionError("Cross-instance replay non bloccato!")
    except DodecafoniaError:
        pass

    # PoC 4 BLOCCATO [AUDIT-DOS MITM su p_map + ATTRIBUZIONE DLEQ]
    tamper_batch = [
        clients[i].prepara_contributo(10, 3, reg.armatura_chiave, reg.prev_sigillo, peer_pks, gruppi)
        for i in range(M)
    ]
    tamper_batch[0]["audit_payload"]["SOMMA_PROD"]["p_map"][1] = ec_mul_G(123456)
    try:
        reg.chiudi_battuta_stateless(tamper_batch, gruppi)
        raise AssertionError("MITM su p_map non bloccato da Schnorr!")
    except DodecafoniaError:
        pass

    dispute_batch = [
        clients[i].prepara_contributo(10, 3, reg.armatura_chiave, reg.prev_sigillo, peer_pks, gruppi)
        for i in range(M)
    ]
    p_fake_01 = ec_mul_G(999999)
    dispute_batch[0]["audit_payload"]["SOMMA_PROD"]["p_map"][1] = p_fake_01
    dispute_batch[0]["sig"] = schnorr_sign(
        clients[0].sk,
        ClientStrumentoV8._serializza_per_firma(
            INST_A, 3, arm_b3, prev_b3, 0,
            dispute_batch[0]["C_i"], dispute_batch[0]["U_lo"], dispute_batch[0]["V_lo"],
            dispute_batch[0]["U_hi"], dispute_batch[0]["V_hi"],
            _hash_audit_payload(dispute_batch[0]["audit_payload"], INST_A),
        ),
        INST_A,
    )
    try:
        reg.chiudi_battuta_stateless(dispute_batch, gruppi)
        raise AssertionError("Disputa pairwise non rilevata!")
    except PairwiseDisputeError as err:
        K0, dleq0 = clients[0].genera_prova_disputa(clients[1].pk)
        K1, dleq1 = clients[1].genera_prova_disputa(clients[0].pk)
        verdetto = reg.risolvi_disputa_pairwise(
            err.gid, err.i, err.j, 3, reg.armatura_chiave, reg.prev_sigillo,
            K0, dleq0, K1, dleq1, p_fake_01, dispute_batch[1]["audit_payload"]["SOMMA_PROD"]["p_map"][0]
        )
        assert verdetto == "COLPEVOLE_SLOT_0", f"Atteso COLPEVOLE_SLOT_0, ottenuto {verdetto}"

    # PoC 5 BLOCCATO [AUDIT-WEIGHTS invalidi: w=0]
    try:
        aud.verifica_e_calcola_audit("SOMMA_PROD", pac_b2, reg.pk_val, peer_pks, {0: 0, 1: 0})
        raise AssertionError("Peso audit w=0 non bloccato!")
    except DodecafoniaError:
        pass

    t_end = time.perf_counter()
    print("=== REPORT VERIFICA PROTOCOLLO ENIGMA V8.0 ===")
    print(f"Tempo esecuzione completa + tutti i PoC avversariali: {(t_end - t_start)*1000:.2f} ms")
    print("[OK] C2 LINK-BROKEN (nota 10 / commitment 99): BLOCCATO da Sigma Link Proof")
    print("[OK] C3/M2 ECDH-NULL, invalid-curve (1,1), sk=0, TypeError: BLOCCATI")
    print("[OK] H1 AUDIT-DOS MITM bloccato da Schnorr + Disputa attribuita via DLEQ (COLPEVOLE_SLOT_0)")
    print("[OK] H2/M1 REPLAY storico, stesso round & cross-instance: BLOCCATI (freschezza + pk_val + instance_id)")
    print("[OK] H4 Pesi audit w=0 / non in {-1, +1}: BLOCCATI")