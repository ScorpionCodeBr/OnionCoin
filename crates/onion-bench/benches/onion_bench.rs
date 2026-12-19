use criterion::{black_box, criterion_group, criterion_main, Criterion};
use onion_core::{build_onion_chain, verify_onion_claim};
use onion_crypto::derive_keypair;

fn bench_onion_chain(c: &mut Criterion) {
    let (_, payer_pk) = derive_keypair(&[1u8; 32]).expect("payer");
    let (_, payee_pk) = derive_keypair(&[2u8; 32]).expect("payee");
    let salt = [0xAAu8; 32];
    let secret = [0xBBu8; 32];
    let steps = 200u64;

    c.bench_function("build_onion_chain_200", |b| {
        b.iter(|| {
            build_onion_chain(
                black_box(secret),
                black_box(&salt),
                black_box(&payer_pk),
                black_box(&payee_pk),
                black_box(steps),
            )
            .expect("chain")
        })
    });

    let chain = build_onion_chain(secret, &salt, &payer_pk, &payee_pk, steps).expect("chain");
    let tip = chain[chain.len() - 1];
    c.bench_function("verify_onion_claim_200", |b| {
        b.iter(|| {
            let mut counter = 0u64;
            let ok = verify_onion_claim(
                black_box(&salt),
                black_box(&payer_pk),
                black_box(&payee_pk),
                black_box(steps),
                black_box(steps),
                black_box(&chain[0]),
                black_box(&tip),
                &mut counter,
            )
            .expect("verify");
            assert!(ok);
        })
    });
}

criterion_group!(benches, bench_onion_chain);
criterion_main!(benches);
