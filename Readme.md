# secp256k1 for Vector

[![mainnet](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-secp256k1/badges/mainnet.json)](https://github.com/blueshift-gg/vector-secp256k1/actions/workflows/badges.yml)
[![devnet](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-secp256k1/badges/devnet.json)](https://github.com/blueshift-gg/vector-secp256k1/actions/workflows/badges.yml)
[![audit](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-secp256k1/badges/audit.json)](https://github.com/blueshift-gg/vector-secp256k1/actions/workflows/badges.yml)
[![formal verification](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-secp256k1/badges/formal-verification.json)](https://github.com/blueshift-gg/vector-secp256k1/actions/workflows/badges.yml)

A [Vector](https://github.com/blueshift-gg/vector) account controlled by a secp256k1 key with plain ECDSA, as Bitcoin libraries, HSMs and cloud key services sign. For an Ethereum wallet, use [vector-eip191](https://github.com/blueshift-gg/vector-eip191).

> [!WARNING]
> Unaudited, and not deployed. The program ID is a placeholder.

| | |
|---|---|
| Program ID | `7BiUuJ89VjbsRCVW7gUxCCXvFm76cEVjyBXLDnqBMkcV` |
| Identity | the 33-byte compressed public key |
| Signature | 64 bytes, `(r, s)`, with no recovery id |
| The key signs | the SHA-256 of `"vector:" \|\| message` |
| Compute units | 71.0K, with the `Advance` |

## Use it

```rust
use solana_vector_sdk::{execute, Options};

let mut signer = solana_vector_secp256k1_sdk::signer(&public_key, |digest| {
    let signature: Signature = key.sign_prehash(digest)?;
    Ok(signature.to_bytes().into())
});
let executed = execute(
    &mut [signer.at(nonce)],
    &fee_payer,
    &instructions,
    &Options { valid_until: Some(slot + 150), ..Options::default() },
)?;
```

```ts
import { execute } from "@blueshift-gg/vector";
import { secp256k1Signer } from "@blueshift-gg/vector/secp256k1";

const signer = secp256k1Signer(publicKey, (digest) => kms.signDigest(digest));
const { instructions } = await execute({
  signers: [{ signer, nonce }],
  feePayer,
  instructions: actions,
  validUntil: slot + 150,
});
```

The SDK hands your function the 32-byte digest to sign, and never sees the key. Do not hash it again.

`initialize` creates the account, and everything else that is the same for every verifier is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## What it refuses

The account stores the key as given, and `Verify` refuses one that is not a compressed point of the curve, every time.

It accepts a high `s`. That is harmless here: the second form of a signature approves the same message, and the message is what can't be used twice.

It refuses a next key: a secp256k1 account keeps its key.

## This repository

```text
program/    the verifier: one `verify` function on solana-vector-verifier
sdk/        solana-vector-secp256k1-sdk: its address, lengths and signer. The program takes its ID from here
idl.json    the IDL, read from the SDK by Codama
```

```sh
cargo build-sbf --arch v0 --manifest-path program/Cargo.toml
cargo test --workspace

# The exact bytes that are deployed, in Docker.
solana-verify build --library-name vector_secp256k1
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
