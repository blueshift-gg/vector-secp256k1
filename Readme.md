# secp256k1 for Vector

A [Vector](https://github.com/blueshift-gg/vector) account controlled by a secp256k1 key with plain ECDSA, as Bitcoin libraries, HSMs and cloud key services sign. For an Ethereum wallet, use [vector-eip191](https://github.com/blueshift-gg/vector-eip191).

> [!WARNING]
> Unaudited, and not deployed. The program ID is a placeholder.

| | |
|---|---|
| Program ID | `7BiUuJ89VjbsRCVW7gUxCCXvFm76cEVjyBXLDnqBMkcV` |
| Identity | the 33-byte compressed public key |
| Signature | 64 bytes, `(r, s)`, with no recovery id |
| The key signs | the SHA-256 of `"vector:" \|\| message` |
| Compute units | 71.5K, with the `Advance` |

## Use it

```rust
use vector_secp256k1::Secp256k1;
use vector_signer::{execute, Account, Options};

let account = Account::new(Secp256k1::new(public_key));
let sign = |digest: &[u8]| {
    let signature: Signature = key.sign_prehash(digest)?;
    Ok(signature.to_bytes().to_vec())
};
let executed = execute(
    &mut [account.at(nonce, ()).sign_with(sign)],
    &fee_payer,
    &instructions,
    &Options { valid_until: Some(slot + 150), ..Options::default() },
)?;
```

```ts
import { execute, vector } from "@blueshift-gg/vector";
import { secp256k1 } from "@blueshift-gg/vector-secp256k1";

const account = vector(secp256k1(publicKey));
const { instructions } = await execute({
  signers: [{ ...account.at(nonce), sign: (digest) => kms.signDigest(digest) }],
  feePayer,
  instructions: actions,
  validUntil: slot + 150,
});
```

The SDK hands your function the 32-byte digest to sign, and never sees the key. Do not hash it again.

`account.initialize` creates the account, and everything else that is the same for every verifier is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## What it refuses

The account stores the key as given, and `Verify` refuses one that is not a compressed point of the curve, every time.

It accepts a high `s`. That is harmless here: the second form of a signature approves the same message, and the message is what can't be used twice.

It has no account of its own, so it refuses a `Verify` with any account after the digest.

## This repository

```text
program/    the verifier: one `verify` function on vector-interface
sdk/        vector-secp256k1: its address, lengths and key. The program takes its ID from here
sdk/ts/     @blueshift-gg/vector-secp256k1: the same key in TypeScript, checked against the Rust one by fixtures/sdk.json
idl.json    the IDL, read from the SDK by Codama
```

```sh
cargo build-sbf --arch v3 --manifest-path program/Cargo.toml
cargo test --workspace
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
