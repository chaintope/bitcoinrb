# Threat model

## What this project does and where untrusted input enters

bitcoinrb is a Ruby library (gem `bitcoinrb`, `require 'bitcoin'`) that implements the Bitcoin protocol:
(de)serialization of transactions, blocks and P2P messages, the Script interpreter (legacy, SegWit v0, Taproot/Tapscript),
keys and signatures (ECDSA, BIP-340 Schnorr, MuSig2), HD keys, addresses, PSBT, output descriptors and related BIPs.
It is used by wallets, payment processors, block explorers and indexers, which feed it data that comes from the
network, from other parties or from users. It is not a full node: it does not keep a UTXO set or validate the chain by itself.

Assume that every byte string, hex string, Base58/Base64/Bech32 string, descriptor string, URI or word list passed to the
following public APIs can be attacker-controlled:

- **Transactions and blocks**: `Bitcoin::Tx.parse_from_payload`, `Bitcoin::TxIn/TxOut/OutPoint/ScriptWitness.parse_from_payload`,
  `Bitcoin::Block.parse_from_payload`, `Bitcoin::BlockHeader.parse_from_payload`, `Bitcoin::PartialTree` (merkle blocks),
  `Bitcoin::BlockFilter.decode`, `Bitcoin::GCSFilter`, `Bitcoin::BloomFilter`. Helpers in `Bitcoin::Util`
  (`unpack_var_int`, `unpack_var_string`, `unpack_var_int_from_io`, `read_exact`).
- **Script**: `Bitcoin::Script.parse_from_payload`, `Script.parse_from_addr`, `Script.from_string`,
  `Bitcoin::ScriptInterpreter#verify_script` / `ScriptInterpreter.eval`, `Bitcoin::TxChecker`,
  `Bitcoin::Tx#verify_input_sig`, `Tx#sighash_for_input`, `Bitcoin::SigHashGenerator`,
  `Bitcoin::Taproot::ControlBlock.parse_from_payload`, `Tx#standard?`, `Script#standard?`,
  `Bitcoin::Validation#check_tx` / `#check_block` / `#check_block_header`.
- **P2P messages** (`lib/bitcoin/message/`): `Bitcoin::Message.decode(command, payload)`,
  `Bitcoin::Message::Base.from_pkt`, and every `Bitcoin::Message::*.parse_from_payload`
  (version, addr, addrv2, inv/getdata/notfound, headers, block, tx, cmpctblock, blocktxn, getblocktxn, merkleblock,
  filterload/filteradd, cfilter/cfheaders/cfcheckpt, reject, sendtxrcncl, ...).
- **BIP-324 v2 transport** (`lib/bitcoin/bip324.rb`, `lib/bitcoin/bip324/`): ElligatorSwift decoding and ECDH of the peer's
  64-byte key (`BIP324.v2_ecdh`, `BIP324::EllSwiftPubkey`), and `BIP324::Cipher` / `FSChaCha20Poly1305` decryption of
  packets, including length handling.
- **PSBT**: `Bitcoin::PSBT::Tx.parse_from_base64` / `parse_from_payload`, `PSBT::Input/Output.parse_from_buf`,
  `PSBT::KeyOriginInfo`, and the merge, finalize and signing paths (`PSBT::Tx#merge`, `#finalize!`, `Input#finalize!`, `#extract_tx`, ...).
  A PSBT is typically received from another party and then signed locally.
- **Addresses and encodings**: `Bitcoin::Base58`, `Bitcoin::Util#decode_base58_address`, `valid_address?`, Bech32/Bech32m
  decoding through `Script.parse_from_addr`, `Bitcoin::Key.from_wif`, `Bitcoin::ExtKey.from_base58` / `ExtPubkey.from_base58`,
  `ExtKey/ExtPubkey.parse_from_payload`, `Bitcoin::PaymentCode.from_base58` (BIP-47), `Bitcoin::BIP85Entropy.from_base58`,
  `Bitcoin::BIP321URI.parse` (payment URIs), `Bitcoin::KeyPath` (derivation path strings).
- **Descriptors**: `Bitcoin::Descriptor.parse` (including checksum, `tr()` trees, `musig()`, `sp()`).
- **Keys and signatures**: `Bitcoin::Key.new(pubkey: ...)`, `Key#verify` (ECDSA and Schnorr), `Key.recover_compact`,
  DER parsing (`Key.valid_signature_encoding?`, lax DER parsing), `Bitcoin::Secp256k1::Ruby` and `Bitcoin::Secp256k1::Native`
  (FFI to libsecp256k1, used when `SECP256K1_LIB_PATH` is set), `lib/bitcoin/ext/ecdsa.rb` (point decoding).
- **Message signing**: `Bitcoin::MessageSign.verify_message` (legacy and BIP-322 simple/full formats).
- **Silent payments**: `Bitcoin::SilentPayment` (`scan_sp_outputs`, `extract_public_key` on received transactions).
- **Mnemonics / secret sharing**: `Bitcoin::Mnemonic` (BIP-39), `Bitcoin::SLIP39` (share parsing and recovery).
- **RPC client** (`Bitcoin::RPC::BitcoinCoreClient`): parses JSON responses of a Bitcoin Core node. The node is normally
  operated by the user, so a malicious response is a weaker threat, but a response must not lead to code execution.

Secrets handled by the library: private keys (`Bitcoin::Key`, WIF), extended private keys, BIP-39/SLIP-39 seeds, MuSig2 nonces,
BIP-324 session keys. They must never be leaked through output, errors or derived values, and signing must not be steerable
into signing something other than what the caller intended (e.g. wrong sighash or a PSBT field that changes what is signed).

## Components that matter most / least

Matter most (core of the library, the code other software trusts):

- `lib/bitcoin/script/` (`script_interpreter.rb`, `tx_checker.rb`, `script.rb`), `lib/bitcoin/sighash_generator.rb`,
  `lib/bitcoin/taproot/`: behaviour must match Bitcoin Core consensus (and policy where the library claims it, e.g. `standard?`).
- Signature and key code: `lib/bitcoin/key.rb`, `lib/bitcoin/secp256k1/` (`ruby.rb`, `native.rb`, `rfc6979.rb`),
  `lib/bitcoin/ext/ecdsa.rb`, `lib/bitcoin/ext_key.rb`, `lib/bitcoin/message_sign.rb`.
- Serialization: `lib/bitcoin/tx.rb`, `tx_in.rb`, `tx_out.rb`, `out_point.rb`, `script_witness.rb`, `block.rb`, `block_header.rb`,
  `util.rb`, `lib/bitcoin/message/`, `lib/bitcoin/psbt/`, `lib/bitcoin/psbt.rb`.
- BIP-324 (`lib/bitcoin/bip324*`), descriptors (`lib/bitcoin/descriptor*`), silent payments, Base58/Bech32 address handling,
  BIP-39/SLIP-39, payment codes, BIP-85.

Still in scope but lower priority:

- `Bitcoin::Validation` (only context-free checks, not full chain validation), `BloomFilter`, `GCSFilter`/`BlockFilter`,
  `BIP321URI`, `Bitcoin::RPC::BitcoinCoreClient`, `Bitcoin::Logger`.

Out of scope:

- `lib/bitcoin/wallet/` (`Bitcoin::Wallet::*`, LevelDB-backed wallet): experimental, reads only its own local database.
- `lib/bitcoin/chainparams/*.yml` and anything configured by the application itself (chain params, file paths, `SECP256K1_LIB_PATH`).
- `spec/` (including `spec/bitcoin/script/test_script_parser.rb` and the prebuilt `spec/lib/libsecp256k1.so`), `bin/`.
- Bugs in third-party gems (`ecdsa`, `ecdsa_ext`, `bip-schnorr`, `bech32`, `secp256k1rb`, `leveldb-native`, ...) and in
  libsecp256k1 itself, unless bitcoinrb calls them in a way that is wrong.

## How to exercise it

- The image has Ruby 4.0, all gems from the Gemfile/gemspec, LevelDB and libsecp256k1 (built from source at
  `/usr/local/lib/libsecp256k1.so`). No network is needed.
- Run everything: `bundle exec rspec` (in `/src`). One file: `bundle exec rspec spec/bitcoin/tx_spec.rb`.
  Parallel: `bundle exec parallel_rspec spec/`.
- Specs mirror `lib/`: `lib/bitcoin/foo.rb` is tested by `spec/bitcoin/foo_spec.rb`, `lib/bitcoin/message/inv.rb` by
  `spec/bitcoin/message/inv_spec.rb`, and so on. `spec/spec_helper.rb` defines helpers (`fixture_file`, `load_block`, ...).
- By default the specs use the pure Ruby secp256k1 implementation. Examples tagged `use_secp256k1: true` use the native
  library: `spec_helper.rb` sets `SECP256K1_LIB_PATH` from `TEST_LIBSECP256K1_PATH` (set in the image). Both backends are in scope.
- Test vectors are under `spec/fixtures/`: Bitcoin Core vectors (`script_tests.json`, `tx_valid.json`, `tx_invalid.json`,
  `sighash.json`, `key_io_valid.json`, `key_io_invalid.json`, `base58_encode_decode.json`, `blockfilters.json`),
  `bip341_wallet_vectors.json`, `taproot/`, `psbt/`, `bip322/`, `bip324/`, `bip352/`, `slip39/`, `block/` (raw blocks).
- Quick driver: `bundle exec ruby -Ilib -e 'require "bitcoin"; p Bitcoin::Tx.parse_from_payload(ARGV[0].htb).to_h' <hex>`.

## How you rate severity

- **critical**: leak or recovery of a private key, seed or nonce (including through a biased or reused nonce);
  a forged or invalid signature accepted by `Key#verify`, `TxChecker`, `ScriptInterpreter` or `MessageSign.verify_message`;
  a disagreement with Bitcoin Core consensus rules (a script/transaction/block that Core rejects is accepted, or the reverse,
  or a different txid/wtxid/sighash/block hash is computed for the same data); a sighash or PSBT flaw that makes the
  library sign something other than what the caller asked for.
- **high**: input from outside that makes the library produce a wrong address, script or derived key that would send or
  lock funds wrongly (e.g. a descriptor, xpub, payment code or silent-payment output computed incorrectly);
  a BIP-324 flaw that breaks the confidentiality or integrity of the transport.
- **medium**: denial of service reachable from outside input: an unhandled exception other than the documented
  parse errors in a parser that a network-facing application calls, an infinite loop, or CPU/memory use out of
  proportion to the input size (e.g. a small payload that allocates gigabytes); a policy mismatch with Bitcoin Core in
  `standard?`/`Script#standard?`.
- **low**: problems only reachable through internal APIs or arguments that an application controls (not outside input),
  wrong error types or messages, and issues in the out-of-scope components above.

Raising `ArgumentError`, `RuntimeError`, `EOFError`, `Bitcoin::BIP324::Error` or a similar Ruby exception for malformed input is the
expected behaviour and is not a vulnerability by itself; it becomes medium only if it escapes in a way a caller cannot
reasonably catch (e.g. `SystemStackError`, `NoMemoryError`) or comes after unbounded work.

## Anything to leave alone

- Timing side channels in the pure Ruby secp256k1 implementation (`Bitcoin::Secp256k1::Ruby`, the `ecdsa` gem) are known:
  Ruby integers are not constant time. Applications that need constant time should use libsecp256k1 via `SECP256K1_LIB_PATH`.
  Report them only if there is a concrete, practical key recovery.
- `Bitcoin::Validation` is intentionally partial (no UTXO or contextual checks); missing contextual checks there are not bugs.
- Deprecated or legacy features kept for compatibility (e.g. the `reject` message, hybrid public keys accepted only when
  `allow_hybrid` is passed) are not vulnerabilities by themselves.
