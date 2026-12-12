//! Plain secp256k1 ECDSA: what every verifier has to support, then the
//! boundary values. Signature scalars at and beyond the group order, high-S,
//! wrong message or key, and edge-case public keys.
//!
//! The Wycheproof vectors are not used: they sign arbitrary messages, while an
//! `Advance` only verifies the SHA-256 of `"vector:" || message` for a message
//! the transaction determines. So the cases are generated with `k256`.

use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey as Secp256k1SigningKey};
use mollusk_svm::{program::keyed_account_for_system_program, result::Check, Mollusk};
use sha2::{Digest, Sha256};
use solana_account::Account;
use solana_address::Address;
use solana_program_error::ProgramError;
use solana_vector_sdk::{
    advance_message, create_advance_instructions, create_initialize_instruction, find_vector_pda,
    signed, AdvanceSigner,
};
use solana_vector_secp256k1_sdk::{ID as SECP256K1, IDENTITY_LEN};
use solana_vector_testing::{
    account_len, build_vector_account, load_vector, process_transaction, Key, NONCE,
};

/// Vector and this verifier, as built.
fn mollusk() -> Mollusk {
    let mut mollusk = Mollusk::new(&SECP256K1, "../target/deploy/vector_secp256k1");
    load_vector(&mut mollusk);
    mollusk
}

/// The identity of a plain secp256k1 key: its compressed point.
fn secp256k1_compressed_pubkey(signing_key: &Secp256k1SigningKey) -> [u8; 33] {
    let encoded = signing_key.verifying_key().to_encoded_point(true);
    encoded.as_bytes().try_into().expect("a compressed point")
}

/// `r || s` over the SHA-256 of `"vector:" || message`.
fn sign_message_secp256k1(signing_key: &Secp256k1SigningKey, message: &[u8; 32]) -> [u8; 64] {
    let (signature, _recid) = signing_key
        .sign_prehash(&Sha256::digest(signed(message)))
        .expect("secp256k1 signing failed");
    signature.to_bytes().into()
}

/// The order of the group, big-endian.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// The field's prime, big-endian.
const P: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
];

fn key_from(private: [u8; 32]) -> Secp256k1SigningKey {
    Secp256k1SigningKey::from_bytes(&private.into()).unwrap()
}

/// The private key `k`, for a small `k`.
fn small(k: u8) -> Secp256k1SigningKey {
    let mut private = [0u8; 32];
    private[31] = k;
    key_from(private)
}

/// `n - 1`, the private key of `-G`.
fn n_minus_one() -> Secp256k1SigningKey {
    let mut private = N;
    private[31] -= 1;
    key_from(private)
}

/// `N` with its last byte raised by `add` (no carry for the values used).
fn n_plus(add: u8) -> [u8; 32] {
    let mut value = N;
    value[31] += add;
    value
}

fn rs(r: &[u8; 32], s: &[u8; 32]) -> [u8; 64] {
    [&r[..], &s[..]].concat().try_into().unwrap()
}

/// A secp256k1 account for `key`, and the message of an empty
/// `Advance` on it.
struct Account1 {
    identity: [u8; 33],
    vector: Address,
    accounts: Vec<(Address, Account)>,
    message: [u8; 32],
}

fn world(key: &Secp256k1SigningKey) -> Account1 {
    world_of(&secp256k1_compressed_pubkey(key))
}

/// As [`world`], for 33 bytes that may not be a key.
fn world_of(key: &[u8; 33]) -> Account1 {
    let identity = *key;
    let (vector, _) = find_vector_pda(&SECP256K1, &identity);
    let lamports = mollusk()
        .sysvars
        .rent
        .minimum_balance(account_len(&identity));
    let accounts = vec![(
        vector,
        build_vector_account(NONCE, &SECP256K1, &identity, lamports, &identity),
    )];
    let message = advance_message(
        &[(AdvanceSigner::new(&SECP256K1, &identity), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    Account1 {
        identity,
        vector,
        accounts,
        message,
    }
}

/// What the program verifies against: the SHA-256 of `"vector:" || message`.
fn prehash(message: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(signed(message)).into()
}

/// The `r || s` of `key` over `prehash`, `s` low.
fn sign(key: &Secp256k1SigningKey, prehash: &[u8; 32]) -> [u8; 64] {
    let (signature, _): (Signature, _) = key.sign_prehash(prehash).unwrap();
    signature.to_bytes().into()
}

/// Run an advance with `signature` in its `Verify`, on `world`'s account;
/// `None` is success.
fn advance(world: &Account1, signature: &[u8], expected: Option<ProgramError>) {
    let ixs = create_advance_instructions(
        &world.message,
        &[(AdvanceSigner::new(&SECP256K1, &world.identity), signature)],
        None,
    );
    let check = match expected {
        None => Check::success(),
        Some(error) => Check::err(error),
    };
    process_transaction(
        &mollusk(),
        &ixs.iter().collect::<Vec<_>>(),
        &world.accounts,
        &[check],
    );
}

/// The scenarios every scheme shares, with the key 1.
fn with_key(run: impl FnOnce(Key)) {
    let key = small(1);
    run(Key {
        name: "secp256k1",
        verifier: &SECP256K1,
        identity: &secp256k1_compressed_pubkey(&key),
        identity_len: IDENTITY_LEN,
        sign: &|message| sign_message_secp256k1(&key, message).to_vec(),
        mollusk,
    });
}

#[test]
fn initialize() {
    with_key(|key| key.initialize());
}

#[test]
fn advance_empty() {
    with_key(|key| key.advance_empty());
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    with_key(|key| key.round_trip_spl());
}

#[test]
fn close_via_advance() {
    with_key(|key| key.close_via_advance());
}

#[test]
fn withdraw_via_advance() {
    with_key(|key| key.withdraw_via_advance());
}

const REJECTED: Option<ProgramError> = Some(ProgramError::MissingRequiredSignature);

#[test]
fn a_valid_signature_is_the_control() {
    let world = world(&small(3));
    advance(&world, &sign(&small(3), &prehash(&world.message)), None);
}

/// `(r, n - s)` verifies too. It is harmless here: a signature is no nonce,
/// nothing is keyed on its bytes, and the nonce that stops replay is the
/// message, which the signature does not change.
#[test]
fn the_high_s_twin_of_a_valid_signature_is_accepted() {
    let key = small(3);
    let world = world(&key);
    let (signature, _): (Signature, _) = key.sign_prehash(&prehash(&world.message)).unwrap();
    let high_s: [u8; 32] = (-*signature.s().as_ref()).to_bytes().into();
    assert!(high_s > signature.s().to_bytes().into());
    let r: [u8; 32] = signature.r().to_bytes().into();
    advance(&world, &rs(&r, &high_s), None);
}

#[test]
fn scalars_at_and_beyond_the_group_order_fail() {
    let key = small(3);
    let world = world(&key);
    let good = sign(&key, &prehash(&world.message));
    let (good_r, good_s): ([u8; 32], [u8; 32]) = (
        good[..32].try_into().unwrap(),
        good[32..].try_into().unwrap(),
    );
    let bad = [
        [0u8; 32],
        N,
        n_plus(1),
        [0xff; 32],
        // n + (a real r) would equal r modulo n if the check were missing.
        n_plus(good_r[31]),
    ];
    for value in bad {
        advance(&world, &rs(&value, &good_s), REJECTED);
        advance(&world, &rs(&good_r, &value), REJECTED);
    }
    // Both at once, and the all-zero signature.
    advance(&world, &[0u8; 64], REJECTED);
    advance(&world, &rs(&N, &N), REJECTED);
    advance(&world, &[0xff; 64], REJECTED);
    // r = 1 and s = 1 are in range, and are not this signature.
    let mut one = [0u8; 32];
    one[31] = 1;
    advance(&world, &rs(&one, &good_s), REJECTED);
    advance(&world, &rs(&good_r, &one), REJECTED);
    // A real signature with a bit flipped in each half.
    for bit in [0usize, 100, 255, 256, 400, 511] {
        let mut flipped = good;
        flipped[bit / 8] ^= 1 << (bit % 8);
        advance(&world, &flipped, REJECTED);
    }
}

#[test]
fn a_signature_for_a_different_message_fails() {
    let key = small(3);
    let world = world(&key);
    let other_message = [0x42u8; 32];
    assert_ne!(other_message, world.message);
    advance(&world, &sign(&key, &prehash(&other_message)), REJECTED);
    // The bare message, and the message's own hash, without the prefix.
    advance(&world, &sign(&key, &world.message), REJECTED);
    advance(
        &world,
        &sign(&key, &Sha256::digest(world.message).into()),
        REJECTED,
    );
}

#[test]
fn a_signature_under_a_different_key_fails() {
    let world = world(&small(3));
    advance(&world, &sign(&small(4), &prehash(&world.message)), REJECTED);
    advance(
        &world,
        &sign(&n_minus_one(), &prehash(&world.message)),
        REJECTED,
    );
}

/// The generator, its negation and its double are valid keys, and sign.
#[test]
fn keys_at_the_generator_initialize_and_sign() {
    for key in [small(1), n_minus_one(), small(2)] {
        let identity = secp256k1_compressed_pubkey(&key);
        let (system, system_account) = keyed_account_for_system_program();
        let payer = Address::new_unique();
        let (vector, _) = find_vector_pda(&SECP256K1, &identity);
        let init = create_initialize_instruction(&payer, &SECP256K1, &identity);
        let result = mollusk().process_instruction(
            &init,
            &[
                (payer, Account::new(1_000_000_000, 0, &system)),
                (vector, Account::default()),
                (system, system_account),
                (
                    SECP256K1,
                    mollusk_svm::program::create_program_account_loader_v3(&SECP256K1),
                ),
            ],
        );
        assert!(result.program_result.is_ok(), "{identity:02x?}");

        let world = world(&key);
        assert_eq!(world.vector, vector);
        advance(&world, &sign(&key, &prehash(&world.message)), None);
        // And no other key's signature passes for it.
        advance(&world, &sign(&small(5), &prehash(&world.message)), REJECTED);
    }
}

fn compressed(prefix: u8, x: &[u8; 32]) -> [u8; 33] {
    let mut key = [0u8; 33];
    key[0] = prefix;
    key[1..].copy_from_slice(x);
    key
}

/// `Initialize` stores a key as given, so the verifier is what refuses one
/// that is not a key: no signature passes for it.
#[test]
fn edge_case_public_keys_never_verify() {
    let mut generator_x = [0u8; 32];
    generator_x.copy_from_slice(&secp256k1_compressed_pubkey(&small(1))[1..]);

    // x = 0, n, p and 2^256-1 under both parities, and a valid x under a
    // prefix that does not mean compressed. Where x has a point (x = n),
    // nobody knows its private key.
    let keys = [[0; 32], N, P, [0xff; 32]]
        .into_iter()
        .flat_map(|x| [compressed(2, &x), compressed(3, &x)])
        .chain([0x00, 0x01, 0x04, 0x05, 0xff].map(|prefix| compressed(prefix, &generator_x)));
    for key in keys {
        let world = world_of(&key);
        let signature = sign(&small(1), &prehash(&world.message));
        advance(&world, &signature, REJECTED);
    }
}

/// The key never changes. A `Verify` that carries a next
/// key, validly signed, is refused by the verifier: the account keeps the
/// key its address was derived from.
#[test]
fn a_next_key_is_refused() {
    let refused = [Check::err(ProgramError::InvalidInstructionData)];

    let key = small(3);
    let world = world(&key);
    let next_key = secp256k1_compressed_pubkey(&small(4));
    let message = advance_message(
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&SECP256K1, &world.identity)
            },
            NONCE,
        )],
        &[],
        &[],
        None,
        None,
    );
    let ixs = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&SECP256K1, &world.identity)
            },
            &sign(&key, &prehash(&message)),
        )],
        None,
    );
    process_transaction(
        &mollusk(),
        &ixs.iter().collect::<Vec<_>>(),
        &world.accounts,
        &refused,
    );
}
