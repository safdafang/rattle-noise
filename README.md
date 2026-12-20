<p align="center">
  <img src="docs/assets/banner.png" alt="rattle-noise: formally verified Noise Protocol Framework and hybrid PQNoise for Rattle and AnTT" width="100%">
</p>

<p align="center">
  <a href="https://github.com/safdafang/rattle-noise/actions/workflows/ci.yml"><img src="https://github.com/safdafang/rattle-noise/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/safdafang/rattle-noise/releases"><img src="https://img.shields.io/github/v/release/safdafang/rattle-noise?color=58a6ff" alt="Release"></a>
  <img src="https://img.shields.io/badge/rattle-0.1.0-b84a27" alt="Rattle 0.1.0">
  <img src="https://img.shields.io/badge/proved-7%2F7%20targets-1b7a4b" alt="Proved 7/7 targets">
  <img src="https://img.shields.io/badge/unsafe%20%2F%20axioms-0%20%2F%200-1b7a4b" alt="Zero unsafe, zero axioms">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-334ec2" alt="Apache-2.0"></a>
</p>

<p align="center">
  <b>End-to-end verified Noise Protocol Framework (rev. 34) and hybrid post-quantum PQNoise for Rattle.</b><br>
  Zero-allocation handshakes, PSK modifiers, and X25519 + ML-KEM-768 hybrid key exchange built on <a href="https://github.com/safdafang/rattle-crypto">rattle-crypto</a>,<br>
  compiled under <code>#![total]</code> and checked in AnTT down to x86-64 machine-code verdicts with zero <code>unsafe</code> and zero axioms.
</p>

<p align="center">
  <a href="#crates">Crates</a> &middot;
  <a href="#see-it-in-action">Demo</a> &middot;
  <a href="#supported-patterns">Patterns</a> &middot;
  <a href="#formal-guarantees">Formal guarantees</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#differential-testing">Differential testing</a> &middot;
  <a href="#usage">Usage</a> &middot;
  <a href="#building-and-proving">Build &amp; prove</a> &middot;
  <a href="#security">Security</a>
</p>

## Why

Secure channel implementations rarely fail in the underlying cipher; they fail in the state machine around it: nonce wraparound or reuse on `u64::MAX`, calling transport encryption before the handshake completes, initiator/responder role confusion, leaving partially decrypted plaintext in caller buffers after an AEAD tag failure, forgetting to wipe ephemeral keys or chaining keys after `Split` / `Rekey`, or exposing long-term transcripts to harvest-now-decrypt-later quantum adversaries.

**rattle-noise** is a modular, zero-allocation implementation of the [Noise Protocol Framework (rev. 34)](https://noiseprotocol.org/noise.html) and hybrid post-quantum **PQNoise** (`X25519 + ML-KEM-768`) in [Rattle](https://github.com/anthropics/rattle) on top of [`safdafang/rattle-crypto`](https://github.com/safdafang/rattle-crypto) (`v0.3.0`). Every crate builds under `#![total]` with AnTT specifications and zero `proved = False` escape hatches.

## See it in action

<p align="center">
  <img src="docs/assets/demo.gif" alt="bazel test running AnTT proofs, 28 cacophony test vectors, OpenSSL 3 differential tests, and O3 benchmarks" width="820">
</p>

## Crates

| Target | Role | Highlights |
|---|---|---|
| `//cipher:noise_cipher` | `CipherState` | ChaCha20-Poly1305 with 4-zero + 8-byte LE Noise nonce, strict monotonicity, `u64::MAX` refusal, `rekey_and_wipe` |
| `//symmetric:noise_symmetric` | `SymmetricState` | `mix_key`, `mix_hash`, `mix_key_and_hash`, `encrypt_and_hash`, `decrypt_and_hash`, `split` over SHA-256, SHA-512, and BLAKE3 |
| `//handshake:noise_handshake` | `HandshakeState` & `TransportState` | All 12 fundamental interactive patterns + `XXpsk3` / `IKpsk2`, verified turn FSM, `MAX_MSG_LEN = 65535` framing |
| `//pqnoise:noise_pq` | `PqHandshakeState` | Hybrid `X25519 + ML-KEM-768` (`PQNN`, `PQXX`), FIPS 203 `ek` validation, implicit rejection, 2400-byte `dk` zeroization |
| `//:rattle_noise` | Umbrella | Re-exports all 4 crates and runs 28 official `cacophony` Noise rev. 34 test vectors |
| `//tools/diff_oracle:noise_oracle` | Proved O3 oracle | Stdin/stdout harness verified against OpenSSL 3 in CI (`o3 = True`) |
| `//benches:noise_bench` | Proved O3 benchmark | Handshake latency (`us/op`) and transport throughput (`MiB/s`) (`o3 = True`) |

## Supported patterns

| Pattern | Messages | Auth / Properties | Hash functions |
|---|---|---|---|
| `NN`, `NK`, `NX` | 2 | Unauthenticated initiator; optional pre-known or transmitted responder static key | SHA-256, SHA-512, BLAKE3 |
| `KN`, `KK`, `KX` | 2 | Pre-known initiator static key; optional responder static key | SHA-256, SHA-512, BLAKE3 |
| `XN`, `XK`, `XX` | 3 | Transmitted initiator static key; `XX` provides mutual authentication with identity hiding | SHA-256, SHA-512, BLAKE3 |
| `IN`, `IK`, `IX` | 2 | Immediate initiator static key; `IK` supports 0-RTT payload encryption to known server key | SHA-256, SHA-512, BLAKE3 |
| `XXpsk3` | 3 | `XX` with pre-shared key mixed in message 3 + `MixKey(e)` on ephemeral tokens | SHA-256, SHA-512, BLAKE3 |
| `IKpsk2` | 2 | WireGuard handshake pattern (`<- s ... -> e, es, s, ss <- e, ee, se, psk`) | SHA-256, SHA-512, BLAKE3 |
| `PQNN` | 2 | Ephemeral `X25519 + ML-KEM-768` hybrid handshake against harvest-now-decrypt-later | SHA-256, SHA-512, BLAKE3 |
| `PQXX` | 3 | Mutually authenticated `X25519 + ML-KEM-768` hybrid handshake (static keys encrypted under PQ hybrid key) | SHA-256, SHA-512, BLAKE3 |

## Formal guarantees

Every target satisfies the static verification policy enforced in [CI](.github/workflows/ci.yml):

| Property | Where proved | Guarantee |
|---|---|---|
| Proof hygiene | All `BUILD.bazel`, `*.rt`, `*.antt` | Zero `unsafe`, zero AnTT `axiom`, zero `?` holes, zero `proved = False` / `unproved` targets |
| Nonce monotonicity & exhaustion | `//cipher:noise_cipher`, `//handshake:noise_handshake` | `encrypt_with_ad` / `decrypt_with_ad` prove `self.old.n == u64::MAX -> (result.0 == false) * (self.new.n == self.old.n)` and `result.0 == true -> (self.old.n < u64::MAX) * (self.new.n == self.old.n + 1)`, plus `strict_monotonic_no_reuse` |
| Noise nonce prefix | `//cipher:noise_cipher` | `encode_nonce` proves `HasNoiseNoncePrefix`: 4 leading zero bytes followed by 8-byte little-endian counter |
| Handshake FSM & role safety | `//handshake:noise_handshake`, `//pqnoise:noise_pq` | `write_message` / `read_message` prove `IsWriteTurn` / `IsReadTurn` (`turns_disjoint`, `roles_exclusive_write`), increment `msg_idx` by 1 only on success, and reject out-of-turn or wrong-role calls |
| No premature transport split | `//handshake:noise_handshake`, `//pqnoise:noise_pq` | `into_transport` requires `msg_idx == total_msgs` at compile time; `try_into_transport` proves `msg_idx != total_msgs -> (result.0 == false) * (result.1.valid == false)` |
| Fail-closed decryption & lengths | All crates | Every output slice preserves `length out.new == length out.old`, enforces `result.1 <= 65535`, and proves `result.0 == false -> AllZero out.new` on authentication, truncation, low-order DH, or framing failure |
| Secret zeroization on `split` / `rekey` | `//cipher`, `//symmetric`, `//handshake`, `//pqnoise` | `rekey_and_wipe` proves `AllZero old_key.new`; `SymmetricState::split` proves `AllZero ck` and `AllZero cipher.k`; `into_transport` proves `AllZero e_priv`, `AllZero psk`, `AllZero kem_dk` (2400B), `AllZero kem_m`, and `AllZero ck` |

## Benchmarks

Measured with `//benches:noise_bench` (`o3 = True`, single thread, Intel Core i7-10750H x86-64 AVX2 inside Linux container; handshake timings include full key exchange on both initiator and responder):

| Workload | Latency / Throughput | Notes |
|---|---|---|
| `Noise_XX` (BLAKE3, both peers) | **566.8 us/op** | 1,764 full handshakes/s |
| `Noise_IK` (SHA-256, both peers) | **664.7 us/op** | 1,504 full handshakes/s |
| `Noise_XX` (SHA-256, both peers) | **706.4 us/op** | 1,415 full handshakes/s |
| `Noise_IKpsk2` (SHA-256, both peers) | **727.1 us/op** | 1,375 full handshakes/s (WireGuard pattern) |
| `PQNoise_NN` (X25519 + ML-KEM-768 + SHA-256) | **576.5 us/op** | 1,734 hybrid PQ handshakes/s |
| `PQNoise_XX` (X25519 + ML-KEM-768 + BLAKE3) | **893.0 us/op** | 1,119 mutually-authenticated PQ handshakes/s |
| `TransportState::write_message` (65,519B max frame) | **342.8 MiB/s** | Zero-allocation ChaCha20-Poly1305 |
| `TransportState::write_message` (16 KiB) | **339.7 MiB/s** | Zero-allocation ChaCha20-Poly1305 |
| `TransportState` round-trip (16 KiB write + read) | **165.4 MiB/s** | Full authenticated encrypt + decrypt |
| `TransportState` round-trip (65,519B max frame) | **161.1 MiB/s** | Full authenticated encrypt + decrypt |

## Differential testing

1. **Official Noise rev. 34 test vectors** ([src/vectors.rt](src/vectors.rt)): 28 official `cacophony` vectors covering all 14 classical patterns (`NN`, `NK`, `NX`, `KN`, `KK`, `KX`, `XN`, `XK`, `IN`, `IK`, `IX`, `XX`, `XXpsk3`, `IKpsk2`) for both `SHA256` and `SHA512`, asserting byte-for-byte equality on every handshake message, transport packet, and `handshake_hash`.
2. **Randomized OpenSSL 3 differential harness** ([tools/diff_test.py](tools/diff_test.py)): compares the proved O3 binary `//tools/diff_oracle:noise_oracle` against an independent Python + OpenSSL 3 (`libcrypto.so.3`) Noise rev. 34 implementation across 456 checks:
   - 300 randomized classical sessions (all 14 patterns x SHA-256 / SHA-512, random prologues, payloads, and `rekey`)
   - 56 tampered-packet checks verifying rejection, nonce preservation, and full plaintext zeroization
   - 40 `u64::MAX - 1` -> `u64::MAX` nonce boundary checks matching OpenSSL 3
   - 60 end-to-end hybrid `X25519 + ML-KEM-768` PQNoise sessions (`PQNN` / `PQXX` x SHA-256 / SHA-512 / BLAKE3) including forged KEM ciphertext rejection and 2400-byte `kem_dk` wiping

```sh
bazel build //tools/diff_oracle:noise_oracle //benches:noise_bench
python3 tools/diff_test.py --binary "$(bazel info bazel-bin)/tools/diff_oracle/noise_oracle" --cases 300 --pq-cases 60
```

## Usage

Add `rattle_noise` via Bzlmod in `MODULE.bazel` and depend on `//:rattle_noise` or individual crates in `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "tunnel",
    deps = [
        "@rattle//library/std",
        "@rattle_noise//:rattle_noise",
    ],
)
```

Hybrid post-quantum `PQNoise_XX` handshake (`X25519 + ML-KEM-768 + ChaChaPoly + BLAKE3`):

```rust
use rattle_noise::pq::{PQ_PATTERN_XX, PqHandshakeState};
use rattle_noise::symmetric::HASH_BLAKE3;

let (ok_i, mut init) = PqHandshakeState::new_initiator(
    PQ_PATTERN_XX, HASH_BLAKE3, b"app-v1", &init_s, true, &init_e, &d_seed, &z_seed,
);
let (ok_r, mut resp) = PqHandshakeState::new_responder(
    PQ_PATTERN_XX, HASH_BLAKE3, b"app-v1", &resp_s, true, &resp_e, &m_seed,
);
assert!(ok_i && ok_r);

let mut wire = [0u8; 2048];
let mut pt = [0u8; 256];

let (ok0, l0) = init.write_message(b"hello", &mut wire);
assert!(ok0 && resp.read_message(&wire[0..l0], &mut pt).0);

let (ok1, l1) = resp.write_message(b"world", &mut wire);
assert!(ok1 && init.read_message(&wire[0..l1], &mut pt).0);

let (ok2, l2) = init.write_message(b"auth", &mut wire);
assert!(ok2 && resp.read_message(&wire[0..l2], &mut pt).0);

let (ok_ti, mut ti) = init.try_into_transport();
let (ok_tr, mut tr) = resp.try_into_transport();
assert!(ok_ti && ok_tr);

let (ok_tx, ct_len) = ti.write_message(b"post-quantum tunnel", &mut wire);
let (ok_rx, pt_len) = tr.read_message(&wire[0..ct_len], &mut pt);
assert!(ok_tx && ok_rx && pt[0..pt_len] == *b"post-quantum tunnel");
```

## Building and proving

With the prebuilt Docker toolchain (Linux x86-64):

```sh
docker run --rm -v "$PWD":/workspace -w /workspace ghcr.io/rattle-tools/rattle:0.1.0 \
  bazel test --override_module=rattle=/opt/rattle/rattle //...
```

With a local Rattle checkout configured in `user.bazelrc`:

```sh
echo "common --override_module=rattle=/path/to/rattle/rattle" > user.bazelrc
bazel test //...
```

## Security

Upstream Rattle and AnTT are unmaintained research previews and have not undergone an independent cryptographic or compiler security audit. Constant-time operations are delegated to `rattle-crypto` and written branchlessly at the source level, while machine-code constant-time preservation and dead-store elimination resistance depend on the compiler backend. See [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
