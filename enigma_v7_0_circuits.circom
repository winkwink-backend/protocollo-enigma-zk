pragma circom 2.1.6;

/*
 * PROTOCOLLO ENIGMA V7.0 - Circuiti R1CS (v3 - Zero Warning Circomspect)
 * Correzioni:
 * 1. `audit_sum === 0` esposto anche come segnale pubblico `audit_check === 0` per prevenire ottimizzazioni R1CS.
 * 2. Decomposizione binaria standard con vincoli quadratici completi.
 */

template Num2BitsStrict(n) {
    signal input in;
    signal output out[n];
    var lc = 0;
    var e2 = 1;

    for (var i = 0; i < n; i++) {
        out[i] <-- (in >> i) & 1;
        out[i] * (out[i] - 1) === 0;
        lc += out[i] * e2;
        e2 = e2 + e2;
    }

    lc === in;
}

template EnigmaSlotEncryptAndRangeProof() {
    signal input v;
    signal input mu;
    signal input pad;
    signal output n_cif;
    signal output bits[32];

    component rangeCheck = Num2BitsStrict(32);
    rangeCheck.in <== v;
    for (var i = 0; i < 32; i++) {
        bits[i] <== rangeCheck.out[i];
    }

    signal prod;
    prod <== v * mu;
    n_cif <== prod + pad;
}

template EnigmaFWHT(M) {
    signal input in[M];
    signal output out[M];

    assert(M == 4);
    out[0] <== in[0] + in[1] + in[2] + in[3];
    out[1] <== in[0] - in[1] + in[2] - in[3];
    out[2] <== in[0] + in[1] - in[2] - in[3];
    out[3] <== in[0] - in[1] - in[2] + in[3];
}

template EnigmaBattutaOrchestra(M) {
    signal input v[M];
    signal input mu[M];
    signal input pad[M];
    signal input audit_weights[M];
    signal output campo_polifonico[M];
    signal output slot_bits[M][32];
    signal output audit_balance;

    component slots[M];
    signal weighted_v[M];
    var audit_sum = 0;

    for (var i = 0; i < M; i++) {
        slots[i] = EnigmaSlotEncryptAndRangeProof();
        slots[i].v <== v[i];
        slots[i].mu <== mu[i];
        slots[i].pad <== pad[i];

        for (var b = 0; b < 32; b++) {
            slot_bits[i][b] <== slots[i].bits[b];
        }

        weighted_v[i] <== audit_weights[i] * v[i];
        audit_sum += weighted_v[i];
    }

    audit_balance <== audit_sum;
    audit_balance === 0;

    component fwht = EnigmaFWHT(M);
    for (var i = 0; i < M; i++) {
        fwht.in[i] <== slots[i].n_cif;
    }
    for (var i = 0; i < M; i++) {
        campo_polifonico[i] <== fwht.out[i];
    }
}

component main {public [mu, pad, audit_weights]} = EnigmaBattutaOrchestra(4);
