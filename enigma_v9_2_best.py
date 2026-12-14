# enigma_v9_2_best.py
# Enigma V9.2 - "best security & stability"
# =============================================================================
# Basato su V9.1 (tutti i fix P0.1-P0.5 + P1.1).
# Aggiunte V9.2:
#   - normalizzazione gruppi_audit (None -> {}) in tutti i punti di ingresso
#   - type check strict in verifica_header (bool rifiutati, tipi espliciti)
#   - validazione struttura audit_payload su ricezione
#   - audit_cfg_hash validato come hex 64-char prima di bytes.fromhex
#   - self_test() richiamabile (primitive core)
#   - test di stabilità (input malformati) nella suite
# Nota: la specifica crittografica e' invariata rispetto a V9.1. Le aggiunte
# sono difese in profondita' che non cambiano il threat model.
# =============================================================================

from fractions import Fraction
import hashlib
import hmac
import secrets
import struct
import time


# =============================================================================
# 0. ECCEZIONI
# =============================================================================
class DodecafoniaError(Exception):
    """Eccezione base per violazioni crittografiche, di freschezza, config o audit."""
    pass


class PairwiseDisputeError(DodecafoniaError):
    def __init__(self, gid, i, j, msg):
        super().__init__(msg)
        self.gid = gid
        self.i = i
        self.j = j


# =============================================================================
# 1. CURVA ELLITTICA SECP256K1 + TABELLE PRECALCOLATE + BSGS 16-BIT
# =============================================================================
P_EC = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
Q_EC = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G_EC = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
BITS_RANGE = 32
MIN_AUDIT_GROUP_SIZE = 3


def _is_strict_int(val):
    return isinstance(val, int) and not isinstance(val, bool)


def is_valid_point(P):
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
        raise DodecafoniaError("Punto all'infinito non consentito")
    if not is_valid_point(P):
        raise DodecafoniaError("Punto non valido su secp256k1")
    prefix = b"\x02" if (P[1] & 1) == 0 else b"\x03"
    return prefix + P[0].to_bytes(32, "big")


def ec_neg(P):
    if P is None:
        return None
    if not is_valid_point(P):
        raise DodecafoniaError("Punto non valido in ec_neg")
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
    if not _is_strict_int(k):
        raise DodecafoniaError("Scalare non intero in ec_mul")
    if P is None:
        return None
    if not is_valid_point(P):
        raise DodecafoniaError("Punto fuori curva rifiutato da ec_mul")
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
    if not _is_strict_int(sk) or not (1 <= sk < Q_EC):
        raise DodecafoniaError("Chiave segreta ECDH fuori range [1, Q_EC - 1]")
    if not is_valid_point(pk):
        raise DodecafoniaError("Chiave pubblica ECDH non valida o nulla")
    shared = ec_mul(sk, pk)
    if not is_valid_point(shared):
        raise DodecafoniaError("Segreto condiviso ECDH nullo o non valido")
    return shared


def _derive_nums_H():
    ctr = 0
    while True:
        digest = hashlib.sha256(b"ENIGMA_V9_NUMS_H" + struct.pack(">I", ctr)).digest()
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
        raise DodecafoniaError("Punto non valido in BSGS")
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
    raise DodecafoniaError("Decifratura BSGS fallita: valore fuori intervallo 16-bit")


# =============================================================================
# 2. SCHNORR (P0.3), DLEQ, RANGE PROOF 32-BIT (P0.4), LINK PROOF, BATCH (P1.1)
# =============================================================================
def schnorr_sign(sk, msg_bytes, instance_id):
    if not _is_strict_int(sk) or not (1 <= sk < Q_EC):
        raise DodecafoniaError("Chiave segreta Schnorr non valida")
    pk = ec_mul_G(sk)
    k = int.from_bytes(hmac.new(
        sk.to_bytes(32, "big"), b"ENIGMA_V9_SCHNORR_K" + instance_id + msg_bytes, hashlib.sha256
    ).digest(), "big") % (Q_EC - 1) + 1
    R = ec_mul_G(k)
    e = int.from_bytes(hashlib.sha256(
        b"ENIGMA_V9_SCHNORR_E" + instance_id + point_to_bytes(R) + point_to_bytes(pk) + msg_bytes
    ).digest(), "big") % Q_EC
    s = (k + e * sk) % Q_EC
    return (R, s)


def schnorr_verify(pk, msg_bytes, sig, instance_id):
    if not is_valid_point(pk) or not isinstance(sig, tuple) or len(sig) != 2:
        return False
    R, s = sig
    if not is_valid_point(R) or not _is_strict_int(s) or not (0 <= s < Q_EC):
        return False
    e = int.from_bytes(hashlib.sha256(
        b"ENIGMA_V9_SCHNORR_E" + instance_id + point_to_bytes(R) + point_to_bytes(pk) + msg_bytes
    ).digest(), "big") % Q_EC
    lhs = ec_mul_G(s)
    rhs = ec_add(R, ec_mul(e, pk))
    # P0.3: rifiuta None == None (s=0 e R=-e*pk)
    if lhs is None or rhs is None:
        return False
    return lhs == rhs


def dleq_prove(sk, pk_peer, K_shared, instance_id):
    pk = ec_mul_G(sk)
    w = secrets.randbelow(Q_EC - 1) + 1
    A1 = ec_mul_G(w)
    A2 = ec_mul(w, pk_peer)
    e = int.from_bytes(hashlib.sha256(
        b"ENIGMA_V9_DLEQ" + instance_id + point_to_bytes(pk) + point_to_bytes(pk_peer)
        + point_to_bytes(K_shared) + point_to_bytes(A1) + point_to_bytes(A2)
    ).digest(), "big") % Q_EC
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
    e_calc = int.from_bytes(hashlib.sha256(
        b"ENIGMA_V9_DLEQ" + instance_id + point_to_bytes(pk) + point_to_bytes(pk_peer)
        + point_to_bytes(K_shared) + point_to_bytes(A1) + point_to_bytes(A2)
    ).digest(), "big") % Q_EC
    return e_calc == e


def zk_range_proof_prove(v, r, instance_id, ctx_bytes):
    if not _is_strict_int(v) or not (0 <= v < (1 << BITS_RANGE)):
        raise ValueError("v fuori intervallo [0, 2^32 - 1]")
    bits = [(v >> k) & 1 for k in range(BITS_RANGE)]
    inv_last = pow(1 << (BITS_RANGE - 1), -1, Q_EC)
    # P0.4: evita r_bits[k]=0 quando bits[k]=0 (C_k=O -> point_to_bytes crash)
    while True:
        r_bits = [secrets.randbelow(Q_EC) for _ in range(BITS_RANGE - 1)]
        sum_w = sum((r_bits[k] << k) for k in range(BITS_RANGE - 1)) % Q_EC
        r_last = ((r - sum_w) * inv_last) % Q_EC
        r_bits.append(r_last)
        if all(r_bits[k] != 0 for k in range(BITS_RANGE) if bits[k] == 0):
            break
    proof_bits = []
    for k in range(BITS_RANGE):
        b = bits[k]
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
        e = int.from_bytes(hashlib.sha256(
            b"ENIGMA_V9_BITPROOF" + instance_id + ctx_bytes + struct.pack(">I", k)
            + point_to_bytes(C_k) + point_to_bytes(A0) + point_to_bytes(A1)
        ).digest(), "big") % Q_EC
        e_real = (e - e_sim) % Q_EC
        s_real = (w + e_real * rk) % Q_EC
        e0, e1, s0, s1 = (e_real, e_sim, s_real, s_sim) if b == 0 else (e_sim, e_real, s_sim, s_real)
        proof_bits.append((C_k, e0, e1, s0, s1))
    r_lo = sum((r_bits[k] << k) for k in range(16)) % Q_EC
    r_hi = sum((r_bits[16 + k] << k) for k in range(16)) % Q_EC
    return proof_bits, r_lo, r_hi


def zk_range_proof_verify(C_total, proof_bits, instance_id, ctx_bytes):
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
        e = int.from_bytes(hashlib.sha256(
            b"ENIGMA_V9_BITPROOF" + instance_id + ctx_bytes + struct.pack(">I", k)
            + point_to_bytes(C_k) + point_to_bytes(A0) + point_to_bytes(A1)
        ).digest(), "big") % Q_EC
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


def zk_link_proof_prove(v_lo, v_hi, r_lo, r_hi, k_lo, k_hi, C_lo, C_hi,
                        U_lo, V_lo, U_hi, V_hi, pk_enc, instance_id, ctx_bytes):
    w_lo = secrets.randbelow(Q_EC - 1) + 1
    w_hi = secrets.randbelow(Q_EC - 1) + 1
    w_r1 = secrets.randbelow(Q_EC - 1) + 1
    w_r2 = secrets.randbelow(Q_EC - 1) + 1
    w_k1 = secrets.randbelow(Q_EC - 1) + 1
    w_k2 = secrets.randbelow(Q_EC - 1) + 1
    TC_lo = pedersen_commit(w_lo, w_r1)
    TC_hi = pedersen_commit(w_hi, w_r2)
    TU1 = ec_mul_G(w_k1)
    TV1 = ec_add(ec_mul_G(w_lo), ec_mul(w_k1, pk_enc))
    TU2 = ec_mul_G(w_k2)
    TV2 = ec_add(ec_mul_G(w_hi), ec_mul(w_k2, pk_enc))
    e = int.from_bytes(hashlib.sha256(
        b"ENIGMA_V9_LINKPROOF" + instance_id + ctx_bytes
        + point_to_bytes(pk_enc) + point_to_bytes(C_lo) + point_to_bytes(C_hi)
        + point_to_bytes(U_lo) + point_to_bytes(V_lo)
        + point_to_bytes(U_hi) + point_to_bytes(V_hi)
        + point_to_bytes(TC_lo) + point_to_bytes(TC_hi)
        + point_to_bytes(TU1) + point_to_bytes(TV1)
        + point_to_bytes(TU2) + point_to_bytes(TV2)
    ).digest(), "big") % Q_EC
    return (e,
            (w_lo + e * v_lo) % Q_EC, (w_hi + e * v_hi) % Q_EC,
            (w_r1 + e * r_lo) % Q_EC, (w_r2 + e * r_hi) % Q_EC,
            (w_k1 + e * k_lo) % Q_EC, (w_k2 + e * k_hi) % Q_EC)


def zk_link_proof_verify(C_lo, C_hi, U_lo, V_lo, U_hi, V_hi, pk_enc, link_proof, instance_id, ctx_bytes):
    if not all(is_valid_point(pt) for pt in (C_lo, C_hi, U_lo, V_lo, U_hi, V_hi, pk_enc)):
        return False
    if not isinstance(link_proof, tuple) or len(link_proof) != 7:
        return False
    if not all(_is_strict_int(x) and 0 <= x < Q_EC for x in link_proof):
        return False
    e, s_lo, s_hi, s_r1, s_r2, s_k1, s_k2 = link_proof
    TC_lo = ec_sub(pedersen_commit(s_lo, s_r1), ec_mul(e, C_lo))
    TC_hi = ec_sub(pedersen_commit(s_hi, s_r2), ec_mul(e, C_hi))
    TU1 = ec_sub(ec_mul_G(s_k1), ec_mul(e, U_lo))
    TV1 = ec_sub(ec_add(ec_mul_G(s_lo), ec_mul(s_k1, pk_enc)), ec_mul(e, V_lo))
    TU2 = ec_sub(ec_mul_G(s_k2), ec_mul(e, U_hi))
    TV2 = ec_sub(ec_add(ec_mul_G(s_hi), ec_mul(s_k2, pk_enc)), ec_mul(e, V_hi))
    if not all(is_valid_point(pt) for pt in (TC_lo, TC_hi, TU1, TV1, TU2, TV2)):
        return False
    e_calc = int.from_bytes(hashlib.sha256(
        b"ENIGMA_V9_LINKPROOF" + instance_id + ctx_bytes
        + point_to_bytes(pk_enc) + point_to_bytes(C_lo) + point_to_bytes(C_hi)
        + point_to_bytes(U_lo) + point_to_bytes(V_lo)
        + point_to_bytes(U_hi) + point_to_bytes(V_hi)
        + point_to_bytes(TC_lo) + point_to_bytes(TC_hi)
        + point_to_bytes(TU1) + point_to_bytes(TV1)
        + point_to_bytes(TU2) + point_to_bytes(TV2)
    ).digest(), "big") % Q_EC
    return e_calc == e


def schnorr_batch_verify(items, instance_id):
    """P1.1: batch verify di (pk, msg, sig). Ritorna True sse tutti validi."""
    if not items:
        return True
    sum_rs = 0
    rhs_terms = []
    for pk, msg_bytes, sig in items:
        if not is_valid_point(pk) or not isinstance(sig, tuple) or len(sig) != 2:
            return False
        R, s = sig
        if not is_valid_point(R) or not _is_strict_int(s) or not (0 <= s < Q_EC):
            return False
        e = int.from_bytes(hashlib.sha256(
            b"ENIGMA_V9_SCHNORR_E" + instance_id + point_to_bytes(R) + point_to_bytes(pk) + msg_bytes
        ).digest(), "big") % Q_EC
        rho = secrets.randbelow(Q_EC - 1) + 1
        sum_rs = (sum_rs + rho * s) % Q_EC
        e_pk = ec_mul(e, pk)
        term = ec_add(R, e_pk) if e_pk is not None else R
        if term is not None:
            rhs_terms.append((rho, term))
    lhs = ec_mul_G(sum_rs)
    acc = None
    for rho, pt in rhs_terms:
        sc = ec_mul(rho, pt)
        if sc is not None:
            acc = jac_add(acc, (sc[0], sc[1], 1))
    rhs = to_aff(acc)
    if lhs is None and rhs is None:
        return True
    if lhs is None or rhs is None:
        return False
    return lhs == rhs


# =============================================================================
# 3. VALIDAZIONE ALGEBRICA CONFIG GRUPPI AUDIT (P0.5 global_check)
# =============================================================================
def _in_rowspace(matrix_rows, target_vec):
    if not matrix_rows:
        return all(x == 0 for x in target_vec)
    n_cols = len(target_vec)
    pivots = {}
    for row in matrix_rows:
        r = [Fraction(x) for x in row]
        for col in sorted(pivots.keys()):
            if r[col] != 0:
                factor = r[col]
                prow = pivots[col]
                r = [r[c] - factor * prow[c] for c in range(n_cols)]
        piv_col = next((c for c in range(n_cols) if r[c] != 0), None)
        if piv_col is not None:
            inv = Fraction(1) / r[piv_col]
            pivots[piv_col] = [x * inv for x in r]
    t = [Fraction(x) for x in target_vec]
    for col in sorted(pivots.keys()):
        if t[col] != 0:
            factor = t[col]
            prow = pivots[col]
            t = [t[c] - factor * prow[c] for c in range(n_cols)]
    return all(x == 0 for x in t)


def verifica_sicurezza_gruppi_audit(gruppi_audit, M, min_group_size=MIN_AUDIT_GROUP_SIZE, global_check=False):
    """Valida la configurazione dei gruppi di audit.
    global_check=False: non-deducibilita' per singolo Auditor (modello V9.0).
    global_check=True:  non-deducibilita' globale (anti-collusione tra Auditor)."""
    if not gruppi_audit:
        return
    if not isinstance(gruppi_audit, dict):
        raise DodecafoniaError("gruppi_audit deve essere un dict")
    rows_by_auditor = {}
    for gid, cfg in gruppi_audit.items():
        if not isinstance(gid, str) or not isinstance(cfg, dict):
            raise DodecafoniaError(f"configurazione gruppo {gid} malformata")
        membri = cfg.get("membri", [])
        pesi = cfg.get("pesi", {})
        pk_aud = cfg.get("pk_auditor")
        if not is_valid_point(pk_aud):
            raise DodecafoniaError(f"pk_auditor non valida in {gid}")
        if not isinstance(membri, (list, tuple)) or not isinstance(pesi, dict):
            raise DodecafoniaError(f"membri/pesi malformati in {gid}")
        if len(membri) != len(set(membri)) or len(membri) < min_group_size:
            raise DodecafoniaError(f"Gruppo {gid} non sicuro: richiesti almeno {min_group_size} membri distinti")
        if set(membri) != set(pesi.keys()):
            raise DodecafoniaError(f"Membri e pesi disallineati in {gid}")
        row = [0] * M
        for idx in membri:
            if not _is_strict_int(idx) or not (0 <= idx < M):
                raise DodecafoniaError(f"Slot {idx} fuori range in {gid}")
            w = pesi[idx]
            if not _is_strict_int(w) or w not in (-1, 1):
                raise DodecafoniaError(f"Peso non valido {w} in {gid}: ammessi solo -1 o +1")
            row[idx] = w
        rows_by_auditor.setdefault(point_to_bytes(pk_aud), []).append(row)

    for _, rows in rows_by_auditor.items():
        active_cols = [c for c in range(M) if any(r[c] != 0 for r in rows)]
        for c in active_cols:
            e_c = [1 if k == c else 0 for k in range(M)]
            if _in_rowspace(rows, e_c):
                raise DodecafoniaError(
                    f"Configurazione audit non sicura: slot {c} deducibile per combinazione lineare tra gruppi!"
                )
        for colluder in active_cols:
            rows_wo_j = [[r[k] for k in range(M) if k != colluder] for r in rows]
            rem_cols = [k for k in active_cols if k != colluder]
            for pos, c in enumerate(rem_cols):
                e_c = [1 if k == pos else 0 for k in range(len(rem_cols))]
                if _in_rowspace(rows_wo_j, e_c):
                    raise DodecafoniaError(
                        f"Configurazione audit vulnerabile a 1-collusione: slot {colluder} espone slot {c}!"
                    )

    if global_check:
        all_rows = [r for rows in rows_by_auditor.values() for r in rows]
        active_cols = [c for c in range(M) if any(r[c] != 0 for r in all_rows)]
        for c in active_cols:
            e_c = [1 if k == c else 0 for k in range(M)]
            if _in_rowspace(all_rows, e_c):
                raise DodecafoniaError(f"Slot {c} deducibile per collusione tra Auditor!")
        for colluder in active_cols:
            rows_wo_j = [[r[k] for k in range(M) if k != colluder] for r in all_rows]
            rem_cols = [k for k in active_cols if k != colluder]
            for pos, c in enumerate(rem_cols):
                e_c = [1 if k == pos else 0 for k in range(len(rem_cols))]
                if _in_rowspace(rows_wo_j, e_c):
                    raise DodecafoniaError(f"1-collusione globale: {colluder} espone {c}!")


# =============================================================================
# 4. HASHING CONFIG E PAYLOAD AUDIT
# =============================================================================
def _hash_audit_config(gruppi_audit, instance_id):
    h = hashlib.sha256()
    h.update(b"ENIGMA_V9_AUDIT_CFG" + instance_id)
    if not gruppi_audit:
        h.update(struct.pack(">I", 0))
        return h.digest()
    h.update(struct.pack(">I", len(gruppi_audit)))
    for gid in sorted(gruppi_audit.keys()):
        cfg = gruppi_audit[gid]
        gid_b = gid.encode("utf-8")
        h.update(struct.pack(">I", len(gid_b)) + gid_b)
        h.update(point_to_bytes(cfg["pk_auditor"]))
        membri = sorted(cfg["membri"])
        h.update(struct.pack(">I", len(membri)))
        for idx in membri:
            h.update(struct.pack(">Ib", idx, cfg["pesi"][idx]))
    return h.digest()


def _hash_audit_payload(audit_payload, instance_id):
    h = hashlib.sha256()
    h.update(b"ENIGMA_V9_AUDIT_PAYLOAD_HASH" + instance_id)
    if not isinstance(audit_payload, dict):
        raise DodecafoniaError("audit_payload deve essere un dict")
    for gid in sorted(audit_payload.keys()):
        entry = audit_payload[gid]
        if not isinstance(entry, dict):
            raise DodecafoniaError(f"entry audit malformata per {gid}")
        gid_b = gid.encode("utf-8")
        h.update(struct.pack(">I", len(gid_b)) + gid_b)
        h.update(point_to_bytes(entry["D_i"], allow_infinity=True))
        p_map = entry["p_map"]
        if not isinstance(p_map, dict):
            raise DodecafoniaError(f"p_map malformata per {gid}")
        h.update(struct.pack(">I", len(p_map)))
        for j in sorted(p_map.keys()):
            h.update(struct.pack(">I", j) + point_to_bytes(p_map[j]))
        ct = entry["ct_auditor"]
        tag = entry["tag_auditor"]
        if not isinstance(ct, (bytes, bytearray)) or not isinstance(tag, (bytes, bytearray)):
            raise DodecafoniaError(f"ct/tag malformati per {gid}")
        h.update(struct.pack(">I", len(ct)) + bytes(ct))
        h.update(struct.pack(">I", len(tag)) + bytes(tag))
    return h.digest()


def _verifica_coerenza_audit(slots, gruppi_audit):
    """P0.1: verifica P_ij == P_ji e D_i == sum_{j>i} P_ij - sum_{j<i} P_ij."""
    if not gruppi_audit:
        return True
    for gid, cfg in gruppi_audit.items():
        membri = sorted(cfg["membri"])
        for i in membri:
            ap_i = slots[i].get("audit_payload")
            if not isinstance(ap_i, dict):
                return False
            entry_i = ap_i.get(gid)
            if not isinstance(entry_i, dict):
                return False
            p_map_i = entry_i.get("p_map")
            if not isinstance(p_map_i, dict):
                return False
            d_points = []
            for j in membri:
                if i == j:
                    continue
                p_ij = p_map_i.get(j)
                if not is_valid_point(p_ij):
                    return False
                ap_j = slots[j].get("audit_payload")
                if not isinstance(ap_j, dict):
                    return False
                entry_j = ap_j.get(gid)
                if not isinstance(entry_j, dict):
                    return False
                p_map_j = entry_j.get("p_map")
                if not isinstance(p_map_j, dict):
                    return False
                p_ji = p_map_j.get(i)
                if not is_valid_point(p_ji) or p_ij != p_ji:
                    return False
                d_points.append(p_ij if i < j else ec_neg(p_ij))
            D_i = entry_i.get("D_i")
            if ec_sum(d_points) != D_i:
                return False
    return True


# =============================================================================
# 5. CLIENT
# =============================================================================
class ClientStrumentoV9:
    def __init__(self, id_strumento, idx, M, instance_id=b"ENIGMA_MAINNET_V9", sk_sign=None, sk_enc=None):
        if not _is_strict_int(M) or M < 3:
            raise ValueError("M deve essere >= 3 per garantire gruppi di audit sicuri")
        if not (0 <= idx < M):
            raise ValueError("Indice fuori range")
        if not isinstance(instance_id, (bytes, bytearray)) or len(instance_id) == 0:
            raise ValueError("instance_id obbligatorio")

        self.sk_sign = self._validate_sk(sk_sign) if sk_sign is not None else (secrets.randbelow(Q_EC - 1) + 1)
        self.sk_enc = self._validate_sk(sk_enc) if sk_enc is not None else (secrets.randbelow(Q_EC - 1) + 1)
        if self.sk_sign == self.sk_enc:
            raise DodecafoniaError("Separazione chiavi violata: sk_sign e sk_enc devono essere distinte")

        self.pk_sign = ec_mul_G(self.sk_sign)
        self.pk_enc = ec_mul_G(self.sk_enc)
        self.id = id_strumento
        self.idx = idx
        self.M = M
        self.instance_id = bytes(instance_id)

        self.reg_sign_pks = None
        self.reg_enc_pks = None

        self.ephemeral_dh = {}
        self.finalized_rounds = set()  # P0.2
        self.last_verified_battuta = 0
        self.expected_battuta = 1
        self.expected_prev_sigillo = "0" * 64

    @staticmethod
    def _validate_sk(sk):
        if not _is_strict_int(sk) or not (1 <= sk < Q_EC):
            raise DodecafoniaError("Chiave segreta non valida (fuori [1, Q_EC - 1])")
        return sk

    def imposta_registro_chiavi(self, reg_sign_pks, reg_enc_pks):
        if len(reg_sign_pks) != self.M or len(reg_enc_pks) != self.M:
            raise DodecafoniaError("Numero chiavi registrate non coerente con M")
        if not all(is_valid_point(pk) for pk in reg_sign_pks) or not all(is_valid_point(pk) for pk in reg_enc_pks):
            raise DodecafoniaError("Chiavi pubbliche registrate non valide")
        if reg_sign_pks[self.idx] != self.pk_sign or reg_enc_pks[self.idx] != self.pk_enc:
            raise DodecafoniaError("Le chiavi proprie nel registro non corrispondono")
        self.reg_sign_pks = list(reg_sign_pks)
        self.reg_enc_pks = list(reg_enc_pks)

    def annuncia_chiave_efimera(self, numero_battuta, prev_sigillo):
        if not _is_strict_int(numero_battuta) or numero_battuta < 1:
            raise ValueError("numero_battuta deve essere >= 1")
        try:
            prev_bytes = bytes.fromhex(prev_sigillo)
        except (ValueError, TypeError):
            raise DodecafoniaError("prev_sigillo non valido (atteso hex 64-char)")
        if len(prev_bytes) != 32:
            raise DodecafoniaError("prev_sigillo deve essere 32 byte (64 hex char)")
        eph_sk = secrets.randbelow(Q_EC - 1) + 1
        eph_pk = ec_mul_G(eph_sk)
        self.ephemeral_dh[numero_battuta] = (eph_sk, eph_pk)
        msg = (b"ENIGMA_V9_EPH" + self.instance_id
               + struct.pack(">QI", numero_battuta, self.idx) + prev_bytes + point_to_bytes(eph_pk))
        sig = schnorr_sign(self.sk_sign, msg, self.instance_id)
        return {"idx": self.idx, "eph_pk": eph_pk, "sig": sig}

    def prepara_contributo(self, valore_nota, numero_battuta, prev_sigillo, annunci_efimeri, gruppi_audit=None):
        if not _is_strict_int(valore_nota) or not (0 <= valore_nota < (1 << BITS_RANGE)):
            raise ValueError("valore_nota deve essere intero in [0, 2^32 - 1]")
        if numero_battuta not in self.ephemeral_dh:
            raise DodecafoniaError("Chiave efimera della battuta non ancora annunciata")
        if self.reg_sign_pks is None:
            raise DodecafoniaError("Registro chiavi pubbliche non inizializzato sul client")

        # normalizzazione (stability): None -> {}
        if gruppi_audit is None:
            gruppi_audit = {}
        if not isinstance(gruppi_audit, dict):
            raise DodecafoniaError("gruppi_audit deve essere dict o None")

        verifica_sicurezza_gruppi_audit(gruppi_audit, self.M)
        audit_cfg_hash = _hash_audit_config(gruppi_audit, self.instance_id)
        prev_bytes = bytes.fromhex(prev_sigillo)
        ctx_bytes = struct.pack(">QI", numero_battuta, self.idx) + prev_bytes + audit_cfg_hash

        eph_sk, eph_pk = self.ephemeral_dh[numero_battuta]
        v_lo = valore_nota & 0xFFFF
        v_hi = (valore_nota >> 16) & 0xFFFF

        r_i = secrets.randbelow(Q_EC - 1) + 1
        C_i = pedersen_commit(valore_nota, r_i)
        range_proof, r_lo, r_hi = zk_range_proof_prove(valore_nota, r_i, self.instance_id, ctx_bytes)
        C_lo = pedersen_commit(v_lo, r_lo)
        C_hi = pedersen_commit(v_hi, r_hi)

        k_lo = secrets.randbelow(Q_EC - 1) + 1
        k_hi = secrets.randbelow(Q_EC - 1) + 1
        U_lo = ec_mul_G(k_lo)
        V_lo = ec_add(ec_mul_G(v_lo), ec_mul(k_lo, self.pk_enc))
        U_hi = ec_mul_G(k_hi)
        V_hi = ec_add(ec_mul_G(v_hi), ec_mul(k_hi, self.pk_enc))

        link_proof = zk_link_proof_prove(
            v_lo, v_hi, r_lo, r_hi, k_lo, k_hi, C_lo, C_hi, U_lo, V_lo, U_hi, V_hi,
            self.pk_enc, self.instance_id, ctx_bytes
        )

        audit_payload = {}
        if gruppi_audit:
            for gid, cfg in gruppi_audit.items():
                membri = cfg["membri"]
                if self.idx not in membri:
                    continue
                peso = cfg["pesi"][self.idx]
                pk_aud = cfg["pk_auditor"]

                delta_v = 0
                delta_r = 0
                p_map = {}
                d_points = []
                for j in membri:
                    if j == self.idx:
                        continue
                    ann_j = annunci_efimeri.get(j)
                    if not isinstance(ann_j, dict) or ann_j.get("idx") != j:
                        raise DodecafoniaError(f"Annuncio efimero mancante per slot {j}")
                    eph_pk_j = ann_j.get("eph_pk")
                    if not is_valid_point(eph_pk_j):
                        raise DodecafoniaError(f"Chiave efimera non valida per slot {j}")
                    eph_msg = (b"ENIGMA_V9_EPH" + self.instance_id
                               + struct.pack(">QI", numero_battuta, j) + prev_bytes + point_to_bytes(eph_pk_j))
                    if not schnorr_verify(self.reg_sign_pks[j], eph_msg, ann_j.get("sig"), self.instance_id):
                        raise DodecafoniaError(f"Firma chiave efimera non valida per slot {j}")

                    shared_pt = ecdh_shared_point(eph_sk, eph_pk_j)
                    i_min, i_max = (self.idx, j) if self.idx < j else (j, self.idx)
                    pair_ctx = (self.instance_id + gid.encode("utf-8")
                                + struct.pack(">QII", numero_battuta, i_min, i_max)
                                + prev_bytes + audit_cfg_hash)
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

                aud_shared = ecdh_shared_point(eph_sk, pk_aud)
                km = hmac.new(point_to_bytes(aud_shared),
                              b"ENIGMA_V9_TO_AUD" + self.instance_id + gid.encode("utf-8") + ctx_bytes,
                              hashlib.sha512).digest()
                plain = v_tilde.to_bytes(32, "big") + r_tilde.to_bytes(32, "big")
                ct = bytes(a ^ b for a, b in zip(plain, km))
                mac_key = hashlib.sha256(km + b"MAC").digest()
                tag = hmac.new(mac_key, ct, hashlib.sha256).digest()

                audit_payload[gid] = {"p_map": p_map, "D_i": D_i, "ct_auditor": ct, "tag_auditor": tag}

        audit_hash = _hash_audit_payload(audit_payload, self.instance_id)
        sig_msg = self._serializza_per_firma(
            self.instance_id, numero_battuta, prev_bytes, audit_cfg_hash,
            self.idx, C_i, U_lo, V_lo, U_hi, V_hi, eph_pk, audit_hash
        )
        sig = schnorr_sign(self.sk_sign, sig_msg, self.instance_id)

        return {
            "id_strumento": self.id,
            "idx": self.idx,
            "C_i": C_i,
            "U_lo": U_lo, "V_lo": V_lo, "U_hi": U_hi, "V_hi": V_hi,
            "eph_pk": eph_pk,
            "range_proof": range_proof,
            "link_proof": link_proof,
            "audit_payload": audit_payload,
            "sig": sig,
        }

    def genera_prova_disputa(self, numero_battuta, prev_sigillo, audit_cfg_hash, contrib_peer):
        if numero_battuta <= self.last_verified_battuta:
            raise DodecafoniaError("Negata prova disputa su battuta gia' finalizzata")
        if numero_battuta in self.finalized_rounds:  # P0.2
            raise DodecafoniaError("Negata prova disputa su battuta in finalized_rounds")
        if numero_battuta not in self.ephemeral_dh:
            raise DodecafoniaError("Nessuna chiave efimera attiva per questa battuta")
        if self.reg_sign_pks is None:
            raise DodecafoniaError("Registro chiavi pubbliche non inizializzato")

        if not isinstance(contrib_peer, dict):
            raise DodecafoniaError("contrib_peer malformato")
        p_idx = contrib_peer.get("idx")
        if not _is_strict_int(p_idx) or not (0 <= p_idx < self.M):
            raise DodecafoniaError("Indice peer non valido")
        pk_sign_peer = self.reg_sign_pks[p_idx]

        prev_bytes = bytes.fromhex(prev_sigillo)
        audit_hash = _hash_audit_payload(contrib_peer["audit_payload"], self.instance_id)
        sig_msg = self._serializza_per_firma(
            self.instance_id, numero_battuta, prev_bytes, audit_cfg_hash,
            p_idx, contrib_peer["C_i"], contrib_peer["U_lo"], contrib_peer["V_lo"],
            contrib_peer["U_hi"], contrib_peer["V_hi"], contrib_peer["eph_pk"], audit_hash
        )
        if not schnorr_verify(pk_sign_peer, sig_msg, contrib_peer["sig"], self.instance_id):
            raise DodecafoniaError("Contributo peer non autenticato da firma Schnorr valida: negata prova disputa!")

        eph_sk, _ = self.ephemeral_dh[numero_battuta]
        eph_pk_peer = contrib_peer["eph_pk"]
        K_shared = ecdh_shared_point(eph_sk, eph_pk_peer)
        proof = dleq_prove(eph_sk, eph_pk_peer, K_shared, self.instance_id)
        return K_shared, proof

    @staticmethod
    def _serializza_per_firma(instance_id, battuta, prev_bytes, audit_cfg_hash, idx,
                              C_i, U_lo, V_lo, U_hi, V_hi, eph_pk, audit_hash):
        return (b"ENIGMA_V9_CONTRIB" + instance_id + struct.pack(">QI", battuta, idx)
                + prev_bytes + audit_cfg_hash
                + point_to_bytes(C_i) + point_to_bytes(U_lo) + point_to_bytes(V_lo)
                + point_to_bytes(U_hi) + point_to_bytes(V_hi)
                + point_to_bytes(eph_pk) + audit_hash)

    def sincronizza_da_headers(self, headers, pk_val):
        for hdr in headers:
            if not RegistroValidatoreStatelessV9.verifica_header(
                hdr, self.instance_id, pk_val, self.expected_battuta, self.expected_prev_sigillo
            ):
                raise DodecafoniaError("Header non valido durante sincronizzazione client")
            self.last_verified_battuta = hdr["battuta"]
            self.expected_battuta = hdr["battuta"] + 1
            self.expected_prev_sigillo = hdr["sigillo_contrappunto"]
            self.ephemeral_dh.pop(hdr["battuta"], None)
            self.finalized_rounds.add(hdr["battuta"])  # P0.2

    def estrai_e_verifica_nota(self, pacchetto_battuta, pk_val, headers_intermedi=None):
        if self.reg_sign_pks is None or self.reg_enc_pks is None:
            raise DodecafoniaError("Registro chiavi pubbliche non inizializzato sul client")
        if headers_intermedi:
            self.sincronizza_da_headers(headers_intermedi, pk_val)

        if not RegistroValidatoreStatelessV9.verifica_pubblica_battuta(
            pacchetto_battuta, self.instance_id, pk_val, self.M,
            battuta_attesa=self.expected_battuta, prev_sigillo_atteso=self.expected_prev_sigillo,
            expected_sign_pks=self.reg_sign_pks, expected_enc_pks=self.reg_enc_pks,
            verifica_zk=True,
        ):
            raise DodecafoniaError("Verifica pubblica, firme client, firma validatore, ZK o freschezza fallita!")

        bat = pacchetto_battuta["battuta"]
        self.last_verified_battuta = bat
        self.expected_battuta = bat + 1
        self.expected_prev_sigillo = pacchetto_battuta["sigillo_contrappunto"]
        self.ephemeral_dh.pop(bat, None)
        self.finalized_rounds.add(bat)  # P0.2

        slot = pacchetto_battuta["slots"][self.idx]
        pt_lo = ec_sub(slot["V_lo"], ec_mul(self.sk_enc, slot["U_lo"]))
        pt_hi = ec_sub(slot["V_hi"], ec_mul(self.sk_enc, slot["U_hi"]))
        return bsgs_solve_16bit(pt_lo) + (bsgs_solve_16bit(pt_hi) << 16)


# =============================================================================
# 6. AUDITOR
# =============================================================================
class AuditorZeroTrustV9:
    def __init__(self, id_auditor, M, instance_id=b"ENIGMA_MAINNET_V9", sk_aud=None):
        if not isinstance(instance_id, (bytes, bytearray)) or len(instance_id) == 0:
            raise ValueError("instance_id obbligatorio")
        if sk_aud is not None:
            if not _is_strict_int(sk_aud) or not (1 <= sk_aud < Q_EC):
                raise DodecafoniaError("Chiave segreta Auditor non valida")
            self.sk = sk_aud
        else:
            self.sk = secrets.randbelow(Q_EC - 1) + 1
        self.pk = ec_mul_G(self.sk)
        self.id = id_auditor
        self.M = M
        self.instance_id = bytes(instance_id)

        self.reg_sign_pks = None
        self.reg_enc_pks = None

        self.last_verified_battuta = 0
        self.last_verified_prev = "0" * 64
        self.last_verified_seal = None
        self.verified_gids_current_round = set()
        self.expected_battuta = 1
        self.expected_prev_sigillo = "0" * 64

    def imposta_registro_chiavi(self, reg_sign_pks, reg_enc_pks):
        if len(reg_sign_pks) != self.M or len(reg_enc_pks) != self.M:
            raise DodecafoniaError("Numero chiavi registrate non coerente con M")
        if not all(is_valid_point(pk) for pk in reg_sign_pks) or not all(is_valid_point(pk) for pk in reg_enc_pks):
            raise DodecafoniaError("Chiavi pubbliche registrate non valide")
        self.reg_sign_pks = list(reg_sign_pks)
        self.reg_enc_pks = list(reg_enc_pks)

    def sincronizza_da_headers(self, headers, pk_val):
        for hdr in headers:
            if not RegistroValidatoreStatelessV9.verifica_header(
                hdr, self.instance_id, pk_val, self.expected_battuta, self.expected_prev_sigillo
            ):
                raise DodecafoniaError("Header non valido durante sincronizzazione auditor")
            self.last_verified_battuta = hdr["battuta"]
            self.last_verified_prev = hdr["prev_sigillo"]
            self.last_verified_seal = hdr["sigillo_contrappunto"]
            self.verified_gids_current_round = set()
            self.expected_battuta = hdr["battuta"] + 1
            self.expected_prev_sigillo = hdr["sigillo_contrappunto"]

    def verifica_e_calcola_audit(self, gid, pacchetto_battuta, pk_val, headers_intermedi=None):
        if self.reg_sign_pks is None or self.reg_enc_pks is None:
            raise DodecafoniaError("Registro chiavi pubbliche non inizializzato sull'auditor")
        if headers_intermedi:
            self.sincronizza_da_headers(headers_intermedi, pk_val)

        if not isinstance(pacchetto_battuta, dict):
            raise DodecafoniaError("pacchetto_battuta malformato")

        bat = pacchetto_battuta.get("battuta", 0)
        if (bat == self.last_verified_battuta
                and pacchetto_battuta.get("sigillo_contrappunto") == self.last_verified_seal
                and gid not in self.verified_gids_current_round):
            exp_bat, exp_prev = self.last_verified_battuta, self.last_verified_prev
        else:
            exp_bat, exp_prev = self.expected_battuta, self.expected_prev_sigillo

        if not RegistroValidatoreStatelessV9.verifica_pubblica_battuta(
            pacchetto_battuta, self.instance_id, pk_val, self.M,
            battuta_attesa=exp_bat, prev_sigillo_atteso=exp_prev,
            expected_sign_pks=self.reg_sign_pks, expected_enc_pks=self.reg_enc_pks,
            verifica_zk=True,
        ):
            raise DodecafoniaError("Pacchetto battuta invalido, firme client mancanti/errate o replay rilevato!")

        # stability: gruppi_audit normalizzato
        gruppi_audit = pacchetto_battuta.get("gruppi_audit") or {}
        if not isinstance(gruppi_audit, dict):
            raise DodecafoniaError("gruppi_audit malformato nel pacchetto")
        if gid not in gruppi_audit:
            raise DodecafoniaError(f"Gruppo {gid} non presente nella configurazione firmata")
        cfg = gruppi_audit[gid]
        if cfg["pk_auditor"] != self.pk:
            raise DodecafoniaError("Il pacchetto non e' destinato a questo Auditor")

        membri = sorted(cfg["membri"])
        pesi = cfg["pesi"]
        prev_bytes = bytes.fromhex(pacchetto_battuta["prev_sigillo"])
        audit_cfg_hash = pacchetto_battuta["audit_cfg_hash"]

        V_tot = 0
        R_tot = 0
        weighted_Cs = []

        for idx in membri:
            slot = pacchetto_battuta["slots"][idx]
            entry = slot["audit_payload"][gid]
            C_i = slot["C_i"]
            D_i = entry["D_i"]
            ct = entry["ct_auditor"]
            tag = entry["tag_auditor"]
            eph_pk_i = slot["eph_pk"]

            ctx_bytes = struct.pack(">QI", bat, idx) + prev_bytes + audit_cfg_hash
            aud_shared = ecdh_shared_point(self.sk, eph_pk_i)
            km = hmac.new(point_to_bytes(aud_shared),
                          b"ENIGMA_V9_TO_AUD" + self.instance_id + gid.encode("utf-8") + ctx_bytes,
                          hashlib.sha512).digest()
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
            self.last_verified_prev = exp_prev
            self.last_verified_seal = pacchetto_battuta["sigillo_contrappunto"]
            self.verified_gids_current_round = {gid}
            self.expected_battuta = bat + 1
            self.expected_prev_sigillo = pacchetto_battuta["sigillo_contrappunto"]
        else:
            self.verified_gids_current_round.add(gid)

        if V_tot > Q_EC // 2:
            return V_tot - Q_EC
        return V_tot


# =============================================================================
# 7. VALIDATORE STATELESS
# =============================================================================
class RegistroValidatoreStatelessV9:
    def __init__(self, M=8, instance_id=b"ENIGMA_MAINNET_V9", sk_val=None):
        if not _is_strict_int(M) or M < 3:
            raise ValueError("M deve essere >= 3")
        if not isinstance(instance_id, (bytes, bytearray)) or len(instance_id) == 0:
            raise ValueError("instance_id obbligatorio")
        self.sk_val = ClientStrumentoV9._validate_sk(sk_val) if sk_val is not None else (secrets.randbelow(Q_EC - 1) + 1)
        self.pk_val = ec_mul_G(self.sk_val)
        self.M = M
        self.instance_id = bytes(instance_id)
        self.numero_battuta = 0
        self.prev_sigillo = "0" * 64
        self.registro_slot = {}

    def registra_slot(self, id_strumento, idx, pk_sign, pk_enc):
        if not (0 <= idx < self.M):
            raise ValueError("Slot fuori range")
        if idx in self.registro_slot:
            raise DodecafoniaError(f"Slot {idx} gia' occupato")
        if not is_valid_point(pk_sign) or not is_valid_point(pk_enc) or pk_sign == pk_enc:
            raise DodecafoniaError("Chiavi pubbliche non valide o non separate")
        self.registro_slot[idx] = (id_strumento, pk_sign, pk_enc)

    def ottieni_chiavi_registrate(self):
        return (
            [self.registro_slot[i][1] for i in range(self.M)],
            [self.registro_slot[i][2] for i in range(self.M)],
        )

    def chiudi_battuta_stateless(self, contributi_client, gruppi_audit=None):
        if len(self.registro_slot) != self.M or len(contributi_client) != self.M:
            raise DodecafoniaError(f"Tutti gli {self.M} slot registrati devono partecipare")
        if gruppi_audit is None:
            gruppi_audit = {}
        if not isinstance(gruppi_audit, dict):
            raise DodecafoniaError("gruppi_audit deve essere dict o None")

        verifica_sicurezza_gruppi_audit(gruppi_audit, self.M)
        audit_cfg_hash = _hash_audit_config(gruppi_audit, self.instance_id)

        next_bat = self.numero_battuta + 1
        prev_sig = self.prev_sigillo
        prev_bytes = bytes.fromhex(prev_sig)

        reg_sign_pks, reg_enc_pks = self.ottieni_chiavi_registrate()
        slots_out = [None] * self.M
        by_idx = {}

        for c in contributi_client:
            if not isinstance(c, dict):
                raise DodecafoniaError("contributo client malformato")
            idx = c.get("idx")
            if not _is_strict_int(idx):
                raise DodecafoniaError("idx contributo non intero")
            if idx in by_idx or idx not in self.registro_slot:
                raise DodecafoniaError("Slot duplicato o non registrato")
            id_reg, pk_sign_reg, pk_enc_reg = self.registro_slot[idx]
            if c.get("id_strumento") != id_reg:
                raise DodecafoniaError(f"ID strumento errato su slot {idx}")

            ap = c.get("audit_payload")
            if not isinstance(ap, dict):
                raise DodecafoniaError(f"audit_payload non dict su slot {idx}")

            audit_hash = _hash_audit_payload(ap, self.instance_id)
            sig_msg = ClientStrumentoV9._serializza_per_firma(
                self.instance_id, next_bat, prev_bytes, audit_cfg_hash,
                idx, c["C_i"], c["U_lo"], c["V_lo"], c["U_hi"], c["V_hi"], c["eph_pk"], audit_hash
            )
            if not schnorr_verify(pk_sign_reg, sig_msg, c["sig"], self.instance_id):
                raise DodecafoniaError(f"Firma Schnorr non valida per slot {idx}")

            ctx_bytes = struct.pack(">QI", next_bat, idx) + prev_bytes + audit_cfg_hash
            ok_rp, C_lo, C_hi = zk_range_proof_verify(c["C_i"], c["range_proof"], self.instance_id, ctx_bytes)
            if not ok_rp:
                raise DodecafoniaError(f"ZK Range Proof fallita per slot {idx}")

            if not zk_link_proof_verify(
                C_lo, C_hi, c["U_lo"], c["V_lo"], c["U_hi"], c["V_hi"],
                pk_enc_reg, c["link_proof"], self.instance_id, ctx_bytes
            ):
                raise DodecafoniaError(f"ZK Link Proof fallita per slot {idx}")

            by_idx[idx] = c
            slots_out[idx] = {
                "C_i": c["C_i"],
                "U_lo": c["U_lo"], "V_lo": c["V_lo"],
                "U_hi": c["U_hi"], "V_hi": c["V_hi"],
                "eph_pk": c["eph_pk"],
                "range_proof": c["range_proof"],
                "link_proof": c["link_proof"],
                "audit_payload": ap,
                "sig": c["sig"],
            }

        if gruppi_audit:
            for gid, cfg in gruppi_audit.items():
                membri = sorted(cfg["membri"])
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
                            raise PairwiseDisputeError(gid, i, j, f"Disallineamento pairwise P_{{{i},{j}}} in {gid}")
                        d_points.append(p_ij if i < j else ec_neg(p_ij))
                    if ec_sum(d_points) != by_idx[i]["audit_payload"][gid]["D_i"]:
                        raise DodecafoniaError(f"D_i incoerente per slot {i} in {gid}")

        sigillo = self._calcola_sigillo(
            self.instance_id, next_bat, prev_sig, audit_cfg_hash, reg_sign_pks, reg_enc_pks, slots_out
        )
        seal_msg = (b"ENIGMA_V9_VAL_SEAL" + self.instance_id + struct.pack(">Q", next_bat)
                    + prev_bytes + bytes.fromhex(sigillo))
        validator_sig = schnorr_sign(self.sk_val, seal_msg, self.instance_id)

        self.numero_battuta = next_bat
        self.prev_sigillo = sigillo

        return {
            "instance_id": self.instance_id,
            "battuta": next_bat,
            "prev_sigillo": prev_sig,
            "audit_cfg_hash": audit_cfg_hash,
            "gruppi_audit": gruppi_audit if gruppi_audit else {},
            "registered_sign_pks": reg_sign_pks,
            "registered_enc_pks": reg_enc_pks,
            "slots": slots_out,
            "sigillo_contrappunto": sigillo,
            "validator_sig": validator_sig,
        }

    def risolvi_disputa_pairwise(self, gid, i, j, battuta, prev_sigillo, gruppi_audit,
                                 contrib_i, contrib_j, K_i, dleq_i, K_j, dleq_j):
        if i not in self.registro_slot or j not in self.registro_slot:
            raise DodecafoniaError("Slot non registrati")
        pk_sign_i = self.registro_slot[i][1]
        pk_sign_j = self.registro_slot[j][1]
        audit_cfg_hash = _hash_audit_config(gruppi_audit, self.instance_id)
        prev_bytes = bytes.fromhex(prev_sigillo)

        for idx_c, contrib, pk_s in ((i, contrib_i, pk_sign_i), (j, contrib_j, pk_sign_j)):
            if not isinstance(contrib, dict) or contrib.get("idx") != idx_c:
                raise DodecafoniaError(f"Idx incoerente nel contributo firmato per slot {idx_c}")
            ah = _hash_audit_payload(contrib["audit_payload"], self.instance_id)
            smsg = ClientStrumentoV9._serializza_per_firma(
                self.instance_id, battuta, prev_bytes, audit_cfg_hash,
                idx_c, contrib["C_i"], contrib["U_lo"], contrib["V_lo"],
                contrib["U_hi"], contrib["V_hi"], contrib["eph_pk"], ah
            )
            if not schnorr_verify(pk_s, smsg, contrib["sig"], self.instance_id):
                raise DodecafoniaError(f"Firma Schnorr non valida per slot {idx_c}: dati disputa rifiutati!")

        eph_pk_i = contrib_i["eph_pk"]
        eph_pk_j = contrib_j["eph_pk"]
        p_ij_signed = contrib_i["audit_payload"][gid]["p_map"].get(j)
        p_ji_signed = contrib_j["audit_payload"][gid]["p_map"].get(i)

        ok_i = dleq_verify(eph_pk_i, eph_pk_j, K_i, dleq_i, self.instance_id)
        ok_j = dleq_verify(eph_pk_j, eph_pk_i, K_j, dleq_j, self.instance_id)
        if not ok_i and not ok_j:
            return "ENTRAMBI_NON_VALIDI"
        if not ok_i:
            return f"COLPEVOLE_SLOT_{i}_DLEQ_INVALIDA"
        if not ok_j:
            return f"COLPEVOLE_SLOT_{j}_DLEQ_INVALIDA"

        i_min, i_max = (i, j) if i < j else (j, i)
        pair_ctx = (self.instance_id + gid.encode("utf-8")
                    + struct.pack(">QII", battuta, i_min, i_max)
                    + prev_bytes + audit_cfg_hash)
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
    def estrai_header(pacchetto):
        if not isinstance(pacchetto, dict):
            raise DodecafoniaError("pacchetto malformato")
        for k in ("instance_id", "battuta", "prev_sigillo", "sigillo_contrappunto", "validator_sig"):
            if k not in pacchetto:
                raise DodecafoniaError(f"campo header mancante: {k}")
        return {
            "instance_id": pacchetto["instance_id"],
            "battuta": pacchetto["battuta"],
            "prev_sigillo": pacchetto["prev_sigillo"],
            "sigillo_contrappunto": pacchetto["sigillo_contrappunto"],
            "validator_sig": pacchetto["validator_sig"],
        }

    @staticmethod
    def verifica_header(header, instance_id, pk_val, battuta_attesa, prev_sigillo_atteso):
        if not isinstance(header, dict):
            return False
        if not isinstance(instance_id, (bytes, bytearray)) or not instance_id:
            return False
        if not is_valid_point(pk_val):
            return False

        hdr_inst = header.get("instance_id")
        if not isinstance(hdr_inst, (bytes, bytearray)):
            return False
        if bytes(hdr_inst) != bytes(instance_id):
            return False

        bat = header.get("battuta")
        if not _is_strict_int(bat):  # bool rifiutati
            return False
        if not _is_strict_int(battuta_attesa):
            return False
        if bat != battuta_attesa:
            return False

        prev = header.get("prev_sigillo")
        sigillo = header.get("sigillo_contrappunto")
        if not isinstance(prev, str) or not isinstance(sigillo, str):
            return False
        if not isinstance(prev_sigillo_atteso, str):
            return False
        if prev != prev_sigillo_atteso:
            return False

        try:
            prev_bytes = bytes.fromhex(prev)
            sig_bytes = bytes.fromhex(sigillo)
        except ValueError:
            return False
        if len(prev_bytes) != 32 or len(sig_bytes) != 32:
            return False

        seal_msg = (b"ENIGMA_V9_VAL_SEAL" + instance_id + struct.pack(">Q", bat)
                    + prev_bytes + sig_bytes)
        return schnorr_verify(pk_val, seal_msg, header.get("validator_sig"), instance_id)

    @staticmethod
    def _calcola_sigillo(instance_id, battuta, prev_sigillo, audit_cfg_hash, reg_sign_pks, reg_enc_pks, slots):
        h = hashlib.sha256()
        h.update(b"ENIGMA_V9_SIGILLO" + instance_id)
        h.update(struct.pack(">Q", battuta))
        h.update(bytes.fromhex(prev_sigillo))
        h.update(audit_cfg_hash)
        for pk in reg_sign_pks:
            h.update(point_to_bytes(pk))
        for pk in reg_enc_pks:
            h.update(point_to_bytes(pk))
        for idx, s in enumerate(slots):
            h.update(struct.pack(">I", idx))
            h.update(point_to_bytes(s["C_i"]))
            h.update(point_to_bytes(s["U_lo"]))
            h.update(point_to_bytes(s["V_lo"]))
            h.update(point_to_bytes(s["U_hi"]))
            h.update(point_to_bytes(s["V_hi"]))
            h.update(point_to_bytes(s["eph_pk"]))
            h.update(_hash_audit_payload(s["audit_payload"], instance_id))
            h.update(point_to_bytes(s["sig"][0]) + s["sig"][1].to_bytes(32, "big"))
        return h.hexdigest()

    @staticmethod
    def verifica_pubblica_battuta(pacchetto, instance_id, pk_val, M, battuta_attesa, prev_sigillo_atteso,
                                  expected_sign_pks, expected_enc_pks, verifica_zk=True, global_rank_check=False):
        if not isinstance(pacchetto, dict):
            return False
        if not RegistroValidatoreStatelessV9.verifica_header(
            pacchetto, instance_id, pk_val, battuta_attesa, prev_sigillo_atteso
        ):
            return False

        bat = pacchetto["battuta"]
        prev = pacchetto["prev_sigillo"]
        prev_bytes = bytes.fromhex(prev)

        # stability: normalizza gruppi_audit
        gruppi_audit = pacchetto.get("gruppi_audit")
        if gruppi_audit is None:
            gruppi_audit = {}
        if not isinstance(gruppi_audit, dict):
            return False

        try:
            verifica_sicurezza_gruppi_audit(gruppi_audit, M, global_check=global_rank_check)
        except DodecafoniaError:
            return False

        audit_cfg_hash = _hash_audit_config(gruppi_audit, instance_id)
        if not isinstance(pacchetto.get("audit_cfg_hash"), (bytes, bytearray)):
            return False
        if bytes(pacchetto["audit_cfg_hash"]) != audit_cfg_hash:
            return False

        reg_sign_pks = pacchetto.get("registered_sign_pks", [])
        reg_enc_pks = pacchetto.get("registered_enc_pks", [])
        slots = pacchetto.get("slots", [])
        if reg_sign_pks != expected_sign_pks or reg_enc_pks != expected_enc_pks:
            return False
        if len(reg_sign_pks) != M or len(reg_enc_pks) != M or len(slots) != M:
            return False
        if not all(is_valid_point(pk) for pk in reg_sign_pks) or not all(is_valid_point(pk) for pk in reg_enc_pks):
            return False

        # Verifica TUTTE le M firme Schnorr dei client
        for idx in range(M):
            s = slots[idx]
            if not isinstance(s, dict):
                return False
            try:
                ah = _hash_audit_payload(s.get("audit_payload"), instance_id)
                smsg = ClientStrumentoV9._serializza_per_firma(
                    instance_id, bat, prev_bytes, audit_cfg_hash,
                    idx, s["C_i"], s["U_lo"], s["V_lo"], s["U_hi"], s["V_hi"], s["eph_pk"], ah
                )
            except Exception:
                return False
            if not schnorr_verify(expected_sign_pks[idx], smsg, s.get("sig"), instance_id):
                return False

        sig_calc = RegistroValidatoreStatelessV9._calcola_sigillo(
            instance_id, bat, prev, audit_cfg_hash, reg_sign_pks, reg_enc_pks, slots
        )
        if not hmac.compare_digest(sig_calc, pacchetto.get("sigillo_contrappunto", "")):
            return False

        # P0.1: pairwise + D_i coherence
        if not _verifica_coerenza_audit(slots, gruppi_audit):
            return False

        if verifica_zk:
            for idx in range(M):
                s = slots[idx]
                ctx_bytes = struct.pack(">QI", bat, idx) + prev_bytes + audit_cfg_hash
                ok_rp, C_lo, C_hi = zk_range_proof_verify(s["C_i"], s["range_proof"], instance_id, ctx_bytes)
                if not ok_rp:
                    return False
                if not zk_link_proof_verify(
                    C_lo, C_hi, s["U_lo"], s["V_lo"], s["U_hi"], s["V_hi"],
                    expected_enc_pks[idx], s["link_proof"], instance_id, ctx_bytes
                ):
                    return False
        return True


# =============================================================================
# 8. SELF-TEST (primitive core, ~0.5s)
# =============================================================================
def self_test():
    """Verifica rapida delle primitive. Da chiamare per sanity check."""
    assert is_valid_point(G_EC), "G non valido"
    assert not is_valid_point((0, 0)), "(0,0) accettato"
    assert not is_valid_point((True, 1)), "bool point accettato"
    assert ec_mul_G(0) is None
    assert ec_mul_G(1) == G_EC
    assert ec_add(G_EC, ec_neg(G_EC)) is None
    assert ec_sub(G_EC, G_EC) is None
    # Pedersen hiding
    C1 = pedersen_commit(0, 1)
    C2 = pedersen_commit(0, 2)
    assert C1 != C2, "Pedersen non hiding"
    # BSGS
    for v in [0, 1, 255, 256, 65535]:
        pt = ec_mul_G(v) if v > 0 else None
        assert bsgs_solve_16bit(pt) == v, f"BSGS fallito su {v}"
    # Schnorr
    sk = 12345
    pk = ec_mul_G(sk)
    sig = schnorr_sign(sk, b"msg", b"inst")
    assert schnorr_verify(pk, b"msg", sig, b"inst")
    assert not schnorr_verify(pk, b"msg2", sig, b"inst")
    assert not schnorr_verify(pk, b"msg", (sig[0], 0), b"inst")  # P0.3
    # Range proof
    v, r = 12345, 98765
    C = pedersen_commit(v, r)
    rp, r_lo, r_hi = zk_range_proof_prove(v, r, b"inst", b"ctx")
    ok, C_lo, C_hi = zk_range_proof_verify(C, rp, b"inst", b"ctx")
    assert ok, "range proof valida rifiutata"
    # Range proof tampered
    rp_bad = list(rp)
    e0, e1, s0, s1 = rp_bad[0][1], rp_bad[0][2], rp_bad[0][3], rp_bad[0][4]
    rp_bad[0] = (rp_bad[0][0], (e0 + 1) % Q_EC, e1, s0, s1)
    ok_bad, _, _ = zk_range_proof_verify(C, rp_bad, b"inst", b"ctx")
    assert not ok_bad, "range proof tampered accettata"
    # Link proof
    k_lo = 111
    k_hi = 222
    v_lo = v & 0xFFFF
    v_hi = (v >> 16) & 0xFFFF
    r_lo2 = 333
    r_hi2 = 444
    C_lo2 = pedersen_commit(v_lo, r_lo2)
    C_hi2 = pedersen_commit(v_hi, r_hi2)
    U_lo = ec_mul_G(k_lo)
    V_lo = ec_add(ec_mul_G(v_lo), ec_mul(k_lo, pk))
    U_hi = ec_mul_G(k_hi)
    V_hi = ec_add(ec_mul_G(v_hi), ec_mul(k_hi, pk))
    lp = zk_link_proof_prove(v_lo, v_hi, r_lo2, r_hi2, k_lo, k_hi,
                             C_lo2, C_hi2, U_lo, V_lo, U_hi, V_hi, pk, b"inst", b"ctx")
    assert zk_link_proof_verify(C_lo2, C_hi2, U_lo, V_lo, U_hi, V_hi, pk, lp, b"inst", b"ctx")
    # Batch Schnorr
    items = []
    for i in range(3):
        s = schnorr_sign(1000 + i, b"m" + bytes([i]), b"inst")
        items.append((ec_mul_G(1000 + i), b"m" + bytes([i]), s))
    assert schnorr_batch_verify(items, b"inst")
    print("[self_test] OK")


# =============================================================================
# 9. SUITE DI TEST COMPLETA (V9.1 + stabilità V9.2)
# =============================================================================
if __name__ == "__main__":
    t_start = time.perf_counter()

    # Smoke test primitive
    self_test()

    M = 6
    INST_A = b"ENIGMA_PROD_DOP_V9"

    reg = RegistroValidatoreStatelessV9(M=M, instance_id=INST_A)
    aud_prod = AuditorZeroTrustV9("Auditor_Consorzio_Prod", M=M, instance_id=INST_A)
    aud_eco = AuditorZeroTrustV9("Auditor_Ministero_Eco", M=M, instance_id=INST_A)
    aud_skip = AuditorZeroTrustV9("Auditor_Ministero_Skip", M=M, instance_id=INST_A, sk_aud=aud_eco.sk)

    nomi = ["Prod_1", "Prod_2", "Prod_3", "Trasportatore", "Confezionatore", "Retailer"]
    clients = []
    for i, nome in enumerate(nomi):
        cli = ClientStrumentoV9(nome, i, M, instance_id=INST_A)
        clients.append(cli)
        reg.registra_slot(nome, i, cli.pk_sign, cli.pk_enc)

    reg_sign_pks, reg_enc_pks = reg.ottieni_chiavi_registrate()
    for cli in clients:
        cli.imposta_registro_chiavi(reg_sign_pks, reg_enc_pks)
    for aud in (aud_prod, aud_eco, aud_skip):
        aud.imposta_registro_chiavi(reg_sign_pks, reg_enc_pks)

    gruppi = {
        "SOMMA_PROD": {"membri": [0, 1, 2], "pesi": {0: 1, 1: 1, 2: 1}, "pk_auditor": aud_prod.pk},
        "CONS_ECO": {"membri": [0, 1, 2, 3], "pesi": {0: 1, 1: 1, 2: 1, 3: -1}, "pk_auditor": aud_eco.pk},
    }

    # ---- BATTUTA 1 ----
    v_b1 = [1000, 500, 550, 2050, 0, 42]
    ann_b1 = {i: clients[i].annuncia_chiave_efimera(1, reg.prev_sigillo) for i in range(M)}
    contribs_b1 = [clients[i].prepara_contributo(v_b1[i], 1, reg.prev_sigillo, ann_b1, gruppi) for i in range(M)]
    pac_b1 = reg.chiudi_battuta_stateless(contribs_b1, gruppi)

    for i in range(M):
        assert clients[i].estrai_e_verifica_nota(pac_b1, reg.pk_val) == v_b1[i]
    assert aud_prod.verifica_e_calcola_audit("SOMMA_PROD", pac_b1, reg.pk_val) == 2050
    assert aud_eco.verifica_e_calcola_audit("CONS_ECO", pac_b1, reg.pk_val) == 0

    # ---- TEST P0.1: pairwise mismatch rifiutato ----
    fake_pac_b1 = dict(pac_b1)
    fake_pac_b1["slots"] = [dict(s) for s in pac_b1["slots"]]
    fake_ap0 = {k: dict(v) for k, v in pac_b1["slots"][0]["audit_payload"].items()}
    fake_ap0["SOMMA_PROD"] = dict(fake_ap0["SOMMA_PROD"])
    fake_ap0["SOMMA_PROD"]["p_map"] = dict(fake_ap0["SOMMA_PROD"]["p_map"])
    fake_ap0["SOMMA_PROD"]["p_map"][1] = ec_mul_G(424242)
    fake_pac_b1["slots"][0]["audit_payload"] = fake_ap0
    ah0 = _hash_audit_payload(fake_ap0, INST_A)
    fake_pac_b1["slots"][0]["sig"] = schnorr_sign(
        clients[0].sk_sign,
        ClientStrumentoV9._serializza_per_firma(
            INST_A, pac_b1["battuta"], bytes.fromhex(pac_b1["prev_sigillo"]), pac_b1["audit_cfg_hash"],
            0, fake_pac_b1["slots"][0]["C_i"], fake_pac_b1["slots"][0]["U_lo"],
            fake_pac_b1["slots"][0]["V_lo"], fake_pac_b1["slots"][0]["U_hi"],
            fake_pac_b1["slots"][0]["V_hi"], fake_pac_b1["slots"][0]["eph_pk"], ah0),
        INST_A)
    fake_pac_b1["sigillo_contrappunto"] = RegistroValidatoreStatelessV9._calcola_sigillo(
        INST_A, pac_b1["battuta"], pac_b1["prev_sigillo"], pac_b1["audit_cfg_hash"],
        pac_b1["registered_sign_pks"], pac_b1["registered_enc_pks"], fake_pac_b1["slots"])
    fake_pac_b1["validator_sig"] = schnorr_sign(
        reg.sk_val,
        b"ENIGMA_V9_VAL_SEAL" + INST_A + struct.pack(">Q", pac_b1["battuta"])
        + bytes.fromhex(pac_b1["prev_sigillo"]) + bytes.fromhex(fake_pac_b1["sigillo_contrappunto"]),
        INST_A)
    ok_p01 = RegistroValidatoreStatelessV9.verifica_pubblica_battuta(
        fake_pac_b1, INST_A, reg.pk_val, M,
        battuta_attesa=1, prev_sigillo_atteso="0" * 64,
        expected_sign_pks=reg_sign_pks, expected_enc_pks=reg_enc_pks, verifica_zk=True)
    assert not ok_p01, "P0.1 FALLITO"
    print("[OK] P0.1 (pairwise+D_i): verificato")

    # ---- BATTUTA 2 ----
    v_b2 = [300, 0, 200, 500, 0, 0]
    ann_b2 = {i: clients[i].annuncia_chiave_efimera(2, reg.prev_sigillo) for i in range(M)}
    contribs_b2 = [clients[i].prepara_contributo(v_b2[i], 2, reg.prev_sigillo, ann_b2, gruppi) for i in range(M)]
    pac_b2 = reg.chiudi_battuta_stateless(contribs_b2, gruppi)
    for i in range(M):
        assert clients[i].estrai_e_verifica_nota(pac_b2, reg.pk_val) == v_b2[i]
    assert aud_prod.verifica_e_calcola_audit("SOMMA_PROD", pac_b2, reg.pk_val) == 500
    assert aud_eco.verifica_e_calcola_audit("CONS_ECO", pac_b2, reg.pk_val) == 0

    # ---- TEST P0.2 ----
    assert 1 in clients[0].finalized_rounds and 2 in clients[0].finalized_rounds
    assert 1 not in clients[0].ephemeral_dh and 2 not in clients[0].ephemeral_dh
    print("[OK] P0.2 (finalized_rounds + eph key deletion): verificato")

    # ---- Liveness ----
    hdr_b1 = RegistroValidatoreStatelessV9.estrai_header(pac_b1)
    assert aud_skip.verifica_e_calcola_audit("CONS_ECO", pac_b2, reg.pk_val, headers_intermedi=[hdr_b1]) == 0
    try:
        aud_skip.verifica_e_calcola_audit("CONS_ECO", pac_b1, reg.pk_val)
        raise AssertionError("Replay B1 accettato")
    except DodecafoniaError:
        pass
    print("[OK] Liveness: SUPERATO")

    # ---- ATTACCO #1 ----
    evil_val_sk = secrets.randbelow(Q_EC - 1) + 1
    evil_val_pk = ec_mul_G(evil_val_sk)
    fake_cli0 = ClientStrumentoV9("Prod_1", 0, M, instance_id=INST_A)
    fake_cli0.pk_enc = clients[0].pk_enc
    fake_sign_pks = list(reg_sign_pks)
    fake_sign_pks[0] = fake_cli0.pk_sign
    fake_cli0.reg_sign_pks = fake_sign_pks
    fake_cli0.reg_enc_pks = list(reg_enc_pks)
    fake_prev = pac_b2["sigillo_contrappunto"]
    fake_cli0.annuncia_chiave_efimera(3, fake_prev)
    evil_c0 = fake_cli0.prepara_contributo(999999, 3, fake_prev, {}, None)

    for swap_reg_pk in (False, True):
        pac_evil = dict(pac_b2)
        pac_evil["battuta"] = 3
        pac_evil["prev_sigillo"] = fake_prev
        pac_evil["gruppi_audit"] = {}
        pac_evil["audit_cfg_hash"] = _hash_audit_config({}, INST_A)
        pac_evil["registered_sign_pks"] = fake_sign_pks if swap_reg_pk else list(reg_sign_pks)
        pac_evil["slots"] = [dict(s) for s in pac_b2["slots"]]
        pac_evil["slots"][0] = {
            "C_i": evil_c0["C_i"], "U_lo": evil_c0["U_lo"], "V_lo": evil_c0["V_lo"],
            "U_hi": evil_c0["U_hi"], "V_hi": evil_c0["V_hi"], "eph_pk": evil_c0["eph_pk"],
            "range_proof": evil_c0["range_proof"], "link_proof": evil_c0["link_proof"],
            "audit_payload": {}, "sig": evil_c0["sig"],
        }
        evil_sigillo = RegistroValidatoreStatelessV9._calcola_sigillo(
            INST_A, 3, fake_prev, pac_evil["audit_cfg_hash"],
            pac_evil["registered_sign_pks"], pac_evil["registered_enc_pks"], pac_evil["slots"])
        pac_evil["sigillo_contrappunto"] = evil_sigillo
        pac_evil["validator_sig"] = schnorr_sign(
            evil_val_sk,
            b"ENIGMA_V9_VAL_SEAL" + INST_A + struct.pack(">Q", 3)
            + bytes.fromhex(fake_prev) + bytes.fromhex(evil_sigillo), INST_A)
        try:
            clients[0].estrai_e_verifica_nota(pac_evil, evil_val_pk)
            raise AssertionError(f"Attacco #1 (swap={swap_reg_pk}) riuscito!")
        except DodecafoniaError:
            pass
    print("[OK] Attacco #1 (Validatore disonesto + swap pk): BLOCCATO")

    # ---- ATTACCO #2/#3 ----
    try:
        verifica_sicurezza_gruppi_audit({"SINGLE": {"membri": [0], "pesi": {0: 1}, "pk_auditor": aud_prod.pk}}, M)
        raise AssertionError("gruppo 1 membro accettato")
    except DodecafoniaError:
        pass
    print("[OK] Attacco #2 (Gruppo audit <3): BLOCCATO")

    gruppi_sovrapposti = {
        "SOMMA_PROD": {"membri": [0, 1, 2], "pesi": {0: 1, 1: 1, 2: 1}, "pk_auditor": aud_prod.pk},
        "CONS_ECO": {"membri": [0, 1, 2, 3], "pesi": {0: 1, 1: 1, 2: 1, 3: -1}, "pk_auditor": aud_prod.pk},
    }
    try:
        verifica_sicurezza_gruppi_audit(gruppi_sovrapposti, M)
        raise AssertionError("sovrapposizione stesso auditor non bloccata")
    except DodecafoniaError:
        pass
    print("[OK] Attacco #3 (Gruppi sovrapposti): BLOCCATO")

    # ---- P0.5 global_check ----
    try:
        verifica_sicurezza_gruppi_audit(gruppi, M, global_check=True)
        raise AssertionError("P0.5: collusione cross-auditor non rilevata")
    except DodecafoniaError:
        pass
    print("[OK] P0.5 (global_check): collusione cross-auditor rilevata")
    gruppi_glob_sicuri = {
        "G1": {"membri": [0, 1, 2], "pesi": {0: 1, 1: 1, 2: 1}, "pk_auditor": aud_prod.pk},
        "G2": {"membri": [3, 4, 5], "pesi": {3: 1, 4: 1, 5: 1}, "pk_auditor": aud_eco.pk},
    }
    verifica_sicurezza_gruppi_audit(gruppi_glob_sicuri, M, global_check=True)
    print("[OK] P0.5: config globalmente sicura accettata")

    # ---- ATTACCO #4/#5 + FORWARD SECRECY ----
    ann_b3 = {i: clients[i].annuncia_chiave_efimera(3, reg.prev_sigillo) for i in range(M)}
    dispute_b3 = [clients[i].prepara_contributo(10, 3, reg.prev_sigillo, ann_b3, gruppi) for i in range(M)]
    cfg_h = _hash_audit_config(gruppi, INST_A)

    try:
        clients[0].genera_prova_disputa(1, "0" * 64, cfg_h, contribs_b1[1])
        raise AssertionError("disputa su battuta finalizzata accettata")
    except DodecafoniaError:
        pass
    fake_peer_contrib = dict(dispute_b3[1])
    fake_peer_contrib["eph_pk"] = dispute_b3[0]["U_lo"]
    try:
        clients[0].genera_prova_disputa(3, reg.prev_sigillo, cfg_h, fake_peer_contrib)
        raise AssertionError("U_lo non autenticato accettato")
    except DodecafoniaError:
        pass
    print("[OK] Attacco #5 + Forward Secrecy: BLOCCATO")

    dispute_b3[0]["audit_payload"]["SOMMA_PROD"]["p_map"][1] = ec_mul_G(987654)
    ah0b = _hash_audit_payload(dispute_b3[0]["audit_payload"], INST_A)
    dispute_b3[0]["sig"] = schnorr_sign(
        clients[0].sk_sign,
        ClientStrumentoV9._serializza_per_firma(
            INST_A, 3, bytes.fromhex(reg.prev_sigillo), cfg_h, 0,
            dispute_b3[0]["C_i"], dispute_b3[0]["U_lo"], dispute_b3[0]["V_lo"],
            dispute_b3[0]["U_hi"], dispute_b3[0]["V_hi"], dispute_b3[0]["eph_pk"], ah0b),
        INST_A)
    K0, dleq0 = clients[0].genera_prova_disputa(3, reg.prev_sigillo, cfg_h, dispute_b3[1])
    K1, dleq1 = clients[1].genera_prova_disputa(3, reg.prev_sigillo, cfg_h, dispute_b3[0])
    try:
        reg.chiudi_battuta_stateless(dispute_b3, gruppi)
        raise AssertionError("disputa non rilevata")
    except PairwiseDisputeError as err:
        verdetto = reg.risolvi_disputa_pairwise(
            err.gid, err.i, err.j, 3, reg.prev_sigillo, gruppi,
            dispute_b3[0], dispute_b3[1], K0, dleq0, K1, dleq1)
        assert verdetto == "COLPEVOLE_SLOT_0", f"verdetto {verdetto}"
    print("[OK] Attacco #4 (Disputa + DLEQ): BLOCCATO")

    # ---- P1.1 batch Schnorr ----
    test_msgs = [b"msg" + bytes([i]) for i in range(3)]
    test_items = [(clients[i].pk_sign, test_msgs[i],
                   schnorr_sign(clients[i].sk_sign, test_msgs[i], INST_A)) for i in range(3)]
    assert schnorr_batch_verify(test_items, INST_A)
    tampered = list(test_items)
    tampered[1] = (test_items[1][0], test_items[1][1],
                   (test_items[1][2][0], (test_items[1][2][1] + 1) % Q_EC))
    assert not schnorr_batch_verify(tampered, INST_A)
    print("[OK] P1.1 (batch Schnorr): verificato")

    # ---- P0.3 ----
    assert not schnorr_verify(clients[0].pk_sign, b"test", (G_EC, 0), INST_A)
    print("[OK] P0.3 (Schnorr None==None): verificato")

    # =========================================================================
    # TEST DI STABILITA' V9.2 (input malformati)
    # =========================================================================

    # (a) gruppi_audit=None accettato come {}
    try:
        verifica_sicurezza_gruppi_audit(None, M)
        print("[OK] Stabilità (a): gruppi_audit=None normalizzato")
    except Exception as e:
        raise AssertionError(f"Stabilità (a) fallita: {e}")

    # (b) verifica_header rifiuta battuta bool
    hdr_malformed = dict(hdr_b1)
    hdr_malformed["battuta"] = True  # bool, non int
    assert not RegistroValidatoreStatelessV9.verifica_header(
        hdr_malformed, INST_A, reg.pk_val, 1, "0" * 64
    ), "Stabilità (b): battuta=True accettata"
    print("[OK] Stabilità (b): battuta bool rifiutata")

    # (c) verifica_header rifiuta sigillo non stringa
    hdr_malformed2 = dict(hdr_b1)
    hdr_malformed2["sigillo_contrappunto"] = 12345
    assert not RegistroValidatoreStatelessV9.verifica_header(
        hdr_malformed2, INST_A, reg.pk_val, 1, "0" * 64
    ), "Stabilità (c): sigillo int accettato"
    print("[OK] Stabilità (c): sigillo non-str rifiutato")

    # (d) audit_payload non dict rifiutato in _hash_audit_payload
    try:
        _hash_audit_payload(None, INST_A)
        raise AssertionError("Stabilità (d): audit_payload=None accettato")
    except DodecafoniaError:
        print("[OK] Stabilità (d): audit_payload=None rifiutato")

    # (e) pacchetto con gruppi_audit=None a verifica_pubblica_battuta
    # (deve normalizzare e rifiutare perché audit_cfg_hash non matcha)
    pac_no_cfg = dict(pac_b1)
    pac_no_cfg["gruppi_audit"] = None
    ok_no_cfg = RegistroValidatoreStatelessV9.verifica_pubblica_battuta(
        pac_no_cfg, INST_A, reg.pk_val, M,
        battuta_attesa=1, prev_sigillo_atteso="0" * 64,
        expected_sign_pks=reg_sign_pks, expected_enc_pks=reg_enc_pks, verifica_zk=False)
    assert not ok_no_cfg, "Stabilità (e): pacchetto con gruppi_audit=None accettato"
    print("[OK] Stabilità (e): pacchetto con gruppi_audit=None rifiutato")

    # (f) verifica_header con instance_id=None
    hdr_malformed3 = dict(hdr_b1)
    hdr_malformed3["instance_id"] = None
    assert not RegistroValidatoreStatelessV9.verifica_header(
        hdr_malformed3, INST_A, reg.pk_val, 1, "0" * 64
    ), "Stabilità (f): instance_id=None accettato"
    print("[OK] Stabilità (f): instance_id=None rifiutato")

    t_end = time.perf_counter()
    print("\n" + "=" * 70)
    print("=== REPORT VERIFICA ENIGMA V9.2 (BEST SECURITY & STABILITY) ===")
    print(f"Tempo totale: {(t_end - t_start)*1000:.2f} ms")
    print("=" * 70)
    print("[OK] self_test primitive")
    print("[OK] B1, B2 happy path")
    print("[OK] Liveness (Auditor skip + sync)")
    print("[OK] Attacco #1 (Validatore disonesto + swap pk)")
    print("[OK] Attacco #2 (Gruppo audit <3)")
    print("[OK] Attacco #3 (Gruppi sovrapposti stesso Auditor)")
    print("[OK] Attacco #4 (Disputa + DLEQ)")
    print("[OK] Attacco #5 (U_lo + Forward Secrecy)")
    print("[OK] P0.1 (pairwise+D_i in verifica_pubblica)")
    print("[OK] P0.2 (finalized_rounds + eph key deletion)")
    print("[OK] P0.3 (Schnorr None==None rejected)")
    print("[OK] P0.5 (global_check collusion)")
    print("[OK] P1.1 (batch Schnorr)")
    print("[OK] Stabilità (a)-(f): input malformati gestiti")
    print("=" * 70)