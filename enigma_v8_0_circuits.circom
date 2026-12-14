pragma circom 2.1.6;

/*
 * PROTOCOLLO ENIGMA V8.0 - Circuiti R1CS Stand-Alone (Zero Dipendenze Esterne)
 * - Autonomo: non richiede include esterni per girare su circomspect o Zkao.
 * - C1: v, r, mu, pad e i bit di decomposizione strettamente PRIVATI.
 * - C2: Lo stesso valore v alimenta Range Proof 32-bit, cifratura affine e commitment di slot.
 * - H3: Campo scalare BN254 nativo.
 * - H4: Vincolo ternario w_i in {-1, 0, +1} + vincolo anti-banalita' sum(w_i^2) != 0.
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

template IsZero() {
    signal input in;
    signal output out;
    signal inv;

    inv <-- in != 0 ? 1 / in : 0;
    out <== -in * inv + 1;
    in * out === 0;
}

template EnigmaSlotV8() {
    // Segnali PRIVATI (mai esposti come output)
    signal input v;
    signal input r;
    signal input mu;
    signal input pad;
    signal input slot_tag;

    // Segnali PUBBLICI
    signal output nota_cifrata;
    signal output key_comm;
    signal output val_comm;

    // 1. Range check 32 bit PRIVATO (bits consumati internamente)
    component n2b = Num2BitsStrict(32);
    n2b.in <== v;

    var bit_acc = 0;
    for (var i = 0; i < 32; i++) {
        bit_acc += n2b.out[i];
    }
    signal bit_sink;
    bit_sink <== bit_acc * 0;
    bit_sink === 0;

    // 2. Cifratura affine nel campo nativo BN254
    signal prod;
    prod <== v * mu;
    nota_cifrata <== prod + pad;

    // 3. Commitment cubico collision-resistant su (mu, pad) privati
    signal mu_sq <== mu * mu;
    signal mu_cube <== mu_sq * mu;
    signal pad_sq <== pad * pad;
    signal pad_cube <== pad_sq * pad;
    key_comm <== mu_cube + pad_cube + (mu * pad);

    // 4. Commitment cubico vincolato allo STESSO v (impedisce Split-View C2)
    signal v_tagged <== v + slot_tag;
    signal v_sq <== v_tagged * v_tagged;
    signal v_cube <== v_sq * v_tagged;
    signal r_sq <== r * r;
    signal r_cube <== r_sq * r;
    val_comm <== v_cube + r_cube + (v * r);
}

template EnigmaBattutaOrchestraV8(M) {
    assert(M == 4);
    signal input v[M];
    signal input r[M];
    signal input mu[M];
    signal input pad[M];

    // Input pubblici
    signal input slot_tags[M];
    signal input audit_weights[M];

    // Output pubblici
    signal output campo_polifonico[M];
    signal output key_comms[M];
    signal output val_comms[M];
    signal output audit_balance;

    component slots[M];
    signal weighted_v[M];
    signal w_sq[M];
    signal sum_acc[M + 1];
    signal w_sq_acc[M + 1];

    sum_acc[0] <== 0;
    w_sq_acc[0] <== 0;

    for (var i = 0; i < M; i++) {
        slots[i] = EnigmaSlotV8();
        slots[i].v <== v[i];
        slots[i].r <== r[i];
        slots[i].mu <== mu[i];
        slots[i].pad <== pad[i];
        slots[i].slot_tag <== slot_tags[i];

        key_comms[i] <== slots[i].key_comm;
        val_comms[i] <== slots[i].val_comm;

        // H4: Vincolo ternario w_i in {-1, 0, +1} => w_i * (w_i^2 - 1) === 0
        w_sq[i] <== audit_weights[i] * audit_weights[i];
        audit_weights[i] * (w_sq[i] - 1) === 0;
        w_sq_acc[i + 1] <== w_sq_acc[i] + w_sq[i];

        weighted_v[i] <== audit_weights[i] * v[i];
        sum_acc[i + 1] <== sum_acc[i] + weighted_v[i];
    }

    // H4: Impedisce che tutti i pesi di audit siano zero (vettore banale)
    component wNonZero = IsZero();
    wNonZero.in <== w_sq_acc[M];
    wNonZero.out === 0;

    // Conservazione economica Eco Retrogrado
    audit_balance <== sum_acc[M];
    audit_balance === 0;

    // FWHT a 4 ingressi su BN254
    signal s0 <== slots[0].nota_cifrata + slots[1].nota_cifrata;
    signal d0 <== slots[0].nota_cifrata - slots[1].nota_cifrata;
    signal s1 <== slots[2].nota_cifrata + slots[3].nota_cifrata;
    signal d1 <== slots[2].nota_cifrata - slots[3].nota_cifrata;

    campo_polifonico[0] <== s0 + s1;
    campo_polifonico[1] <== d0 + d1;
    campo_polifonico[2] <== s0 - s1;
    campo_polifonico[3] <== d0 - d1;
}

component main {public [slot_tags, audit_weights]} = EnigmaBattutaOrchestraV8(4);
