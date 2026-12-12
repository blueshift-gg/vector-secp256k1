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
| Compute units | 72.6K, with the `Advance` |

## Use it

```rust
use solana_vector_secp256k1_sdk::ID as SECP256K1;

let advance = sign_advance_instructions(
    AdvanceSigner::new(&SECP256K1, &public_key),
    &nonce,
    |message| {
        let signature: Signature = key.sign_prehash(&Sha256::digest(signed(message))).unwrap();
        signature.to_bytes()
    },
    &[],
    &[passthrough],
    None,
    None,
);
```

```ts
import { SECP256K1, signMessageSecp256k1 } from "@blueshift-gg/vector/secp256k1";

const advance = signAdvanceInstructions(
  { verifier: SECP256K1, identity: publicKey, nonce },
  (message) => signMessageSecp256k1(key, message),
  [],
  [passthrough]
);
```

`passthrough` is what the account does. Creating an account, and everything else that is the same for every verifier, is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## What it refuses

The account stores the key as given, and `Verify` refuses one that is not a compressed point of the curve, every time.

It accepts a high `s`. That is harmless here: the second form of a signature approves the same message, and the message is what can't be used twice.

It refuses a next key: a secp256k1 account keeps its key.

## This repository

```text
program/    the verifier: one `verify` function on solana-vector-verifier
sdk/        solana-vector-secp256k1-sdk: its address and lengths, which the program uses too
```

```sh
cargo build-sbf --arch v0 --manifest-path program/Cargo.toml
cargo test --workspace
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
