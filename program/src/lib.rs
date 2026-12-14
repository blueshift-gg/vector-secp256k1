//! The plain secp256k1 ECDSA verifier for Vector accounts.
//!
//! The identity is the 33-byte sec1-compressed public key. A signature is
//! the 64-byte `(r, s)`, with no recovery, over the SHA-256 of `"vector:" ||
//! message`. `Initialize` stores the key as given: one that is not a
//! compressed point of the curve never verifies.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_secp256k1::{CompressedPoint, Secp256k1Point};
use solana_secp256k1_ecdsa::{hash::sha256::Sha256, Secp256k1EcdsaSignature};
use vector_interface::{signed, Entry};

pinocchio::program_entrypoint_with_r2!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub use vector_secp256k1::ID;
use vector_secp256k1::IDENTITY_LEN;

// The length clients build with is the key's own.
const _: () = assert!(IDENTITY_LEN == CompressedPoint::SIZE);

/// `Verify`, the program's one instruction: see [`vector_interface::verify`].
pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    vector_interface::verify(program_id, accounts, instruction_data, verify)
}

/// Check that the key `identity` signed `entry`'s digest.
pub fn verify(identity: &[u8], entry: Entry) -> ProgramResult {
    // A key that stays names no next identity, and this verifier no account
    // of its own.
    if entry.next.is_some() || !entry.accounts.is_empty() {
        return Err(ProgramError::InvalidArgument);
    }
    // The prefix is checked here: without it, `0x00 || x` would pass as the
    // even point at `x`.
    let key = identity
        .try_into()
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let key = CompressedPoint::try_from_sec1_bytes(key)
        .map_err(|_| ProgramError::MissingRequiredSignature)?;
    let signature = entry
        .signature
        .try_into()
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    Secp256k1EcdsaSignature(signature)
        .verify::<Sha256, CompressedPoint>(&signed(entry.digest), key)
        .map_err(|_| ProgramError::MissingRequiredSignature)
}
