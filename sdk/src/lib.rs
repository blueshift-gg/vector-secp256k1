//! The plain secp256k1 ECDSA verifier for Vector accounts: its address and
//! its lengths.
//!
//! The identity is the sec1-compressed public key. A signature is the
//! 64-byte `(r, s)`, with no recovery id, over the SHA-256 of
//! `"vector:" || message`.
#![no_std]

use solana_address::declare_id;

// A placeholder until the program has its deployment key.
declare_id!("7BiUuJ89VjbsRCVW7gUxCCXvFm76cEVjyBXLDnqBMkcV");

/// Length of the identity: the compressed public key.
pub const IDENTITY_LEN: usize = 33;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 64;
