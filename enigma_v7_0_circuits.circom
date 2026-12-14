pragma circom 2.1.6;

/*
 * PROTOCOLLO ENIGMA V7.0 - CIRCUITI ZERO-KNOWLEDGE (R1CS)
 * Traduzione formale dei vincoli critici per audit statico / zkao:
 * 1. Decomposizione binaria stretta e Range Proof a 32-bit (v_i in [0, 2^32 - 1])
 * 2. Cifratura affine di slot per occultamento pause (n_cif = v_i * mu + pad)
 * 3. Trasformata Rapida di Walsh-Hadamard (FWHT) su M slot
 * 4. Verifica di conservazione per Eco Retrogrado (somma pesata w_i * v_i == 0)
 */

template Num2BitsStrict(n) {
    signal input in;
    signal output out[n];
    var lc1 = 0;
    var e2 = 1;

    for (var i = 0; i < n; i++) {
        out[i] <-- (in >> i) & 1;
        out[i] * (out[i] - 1) === 0;
        lc1 += out[i] * e2;
        e2 = e2 + e2;
    }

    lc1 === in;
}

template EnigmaSlotEncryptAndRangeProof() {
    // Input privati (witness del singolo client)
    signal input v;
    signal input mu;
    signal input pad;

    // Output pubblico (nota cifrata inviata allo slot)
    signal output n_cif;

    // 1. Range Proof 32-bit: impedisce overflow negativi (es. p - 500)
    component rangeCheck = Num2BitsStrict(32);
    rangeCheck.in <== v;

    // 2. Cifratura affine: occulta v = 0 rendendo le pause indistinguibili
    signal prod;
    prod <== v * mu;
    n_cif <== prod + pad;
}

template EnigmaFWHT(M) {
    signal input in[M];
    signal output out[M];

    // Calcolo lineare FWHT (M potenza di 2)
    // Per M = 4 (2 stadi butterfly)
    assert(M == 4);

    signal s1[4];
    s1[0] <== in[0] + in[1];
    s1[1] <== in[0] - in[1];
    s1[2] <== in[2] + in[3];
    s1[3] <== in[2] - in[3];

    out[0] <== s1[0] + s1[2];
    out[1] <== s1[1] + s1[3];
    out[2] <== s1[0] - s1[2];
    out[3] <== s1[1] - s1[3];
}

template EnigmaBattutaOrchestra(M) {
    assert(M == 4);

    // Witness privati dei singoli strumenti
    signal input v[M];
    signal input mu[M];
    signal input pad[M];

    // Input pubblici della battuta
    signal input audit_weights[M];
    signal output campo_polifonico[M];

    component slots[M];
    signal weighted_v[M];
    var audit_sum = 0;

    for (var i = 0; i < M; i++) {
        slots[i] = EnigmaSlotEncryptAndRangeProof();
        slots[i].v <== v[i];
        slots[i].mu <== mu[i];
        slots[i].pad <== pad[i];

        // Vincolo di conservazione per Eco Retrogrado (es. ProdA + ProdB - Trasp == 0)
        weighted_v[i] <== audit_weights[i] * v[i];
        audit_sum += weighted_v[i];
    }

    // Il bilancio dell'Eco Retrogrado deve chiudere esattamente a zero
    audit_sum === 0;

    // Sintesi del campo polifonico tramite FWHT
    component fwht = EnigmaFWHT(M);
    for (var i = 0; i < M; i++) {
        fwht.in[i] <== slots[i].n_cif;
    }

    for (var i = 0; i < M; i++) {
        campo_polifonico[i] <== fwht.out[i];
    }
}

component main {public [audit_weights]} = EnigmaBattutaOrchestra(4);
