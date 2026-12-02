# How we would like reports written

## Layout and length
- Keep a report short: about one page. Use these sections, in this order:
  1. **Summary**: two or three sentences: what is wrong and what an attacker gains.
  2. **Affected code**: file and line (e.g. `lib/bitcoin/script/script_interpreter.rb:123`), the method, and the public API
     that reaches it (e.g. `Bitcoin::Tx.parse_from_payload`, `Bitcoin::PSBT::Tx.parse_from_base64`).
  3. **Reproduction**: a minimal, self-contained Ruby snippet or RSpec example that runs in the image from `/src`
     (`bundle exec ruby -Ilib -e '...'` or a spec file), with the input inline as hex, and the output it produces.
  4. **Expected behaviour**: what should happen instead, with a reference (BIP number and section, or the corresponding
     Bitcoin Core function and file) when the claim is about protocol or consensus behaviour.
  5. **Suggested fix**: one paragraph, or a reference to the attached patch.

## What every report should state
- The commit or version of bitcoinrb that was tested.
- Which secp256k1 backend was used (pure Ruby, or libsecp256k1 via `SECP256K1_LIB_PATH`), and whether the issue occurs with both.
- The chain params in effect (`Bitcoin.chain_params`) if the behaviour depends on them.
- Where the attacker's input comes from (P2P peer, PSBT from a co-signer, address or URI from a user, ...) and what
  the attacker has to control.
- For a consensus or policy claim: the result Bitcoin Core gives for the same input, and how you obtained it (a test
  vector, a reading of Core's source).

## Style
- Plain, direct English. No speculation beyond what the reproduction shows; say so clearly when something is not verified.
- One root cause per report. If several call sites share a root cause, list them in one report.
- Title format: `<component>: <what goes wrong>`, e.g. `Script interpreter: OP_CHECKSIGADD accepts ...`.
- Put hex inputs in code blocks; do not paste large blocks of library source.
