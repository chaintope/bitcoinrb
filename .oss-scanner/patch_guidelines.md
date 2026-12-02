# How we would like patches made

## Size and scope of a fix
- As narrow as possible: change only the faulty method (and its direct helper if the bug lives there). No refactoring,
  renaming, reformatting or unrelated clean-up in the same patch.
- Keep the public API and its return types unchanged. If malformed input must now be rejected, raise the error type the
  surrounding code already uses for the same situation (often `ArgumentError` or `RuntimeError` with a message).
- When the behaviour follows Bitcoin Core, mirror Core's logic and name the Core function in a short comment
  (e.g. `# as Bitcoin Core's IsWitnessStandard`). When it follows a BIP, name the BIP.
- Do not add new gem dependencies.

## Code style
- Ruby, 2-space indentation, `snake_case` methods, existing file layout. Match the style of the surrounding code.
- Few comments: only where the code is not obvious. Public methods keep their YARD comments (`@param`, `@return`,
  `@raise`); update them if the behaviour changes.
- The code must work on every Ruby version the CI tests (3.2, 3.3, 3.4, 4.0) and with both secp256k1 backends
  (`Bitcoin::Secp256k1::Ruby` and `Bitcoin::Secp256k1::Native`).

## Tests
- Add a regression test to the spec file that corresponds to the changed file: `lib/bitcoin/foo.rb` →
  `spec/bitcoin/foo_spec.rb`, `lib/bitcoin/message/inv.rb` → `spec/bitcoin/message/inv_spec.rb`,
  `lib/bitcoin/script/script_interpreter.rb` → `spec/bitcoin/script/script_interpreter_spec.rb`, and so on.
  Add it inside the existing `describe`/`context` for the method; create a new spec file only if none exists.
- Name the example after the method and the behaviour it checks (e.g. `it 'raises ArgumentError for a truncated witness'`),
  not after how the bug was found.
- Put inputs inline as hex. Use `spec/fixtures/` only for large vectors, and only add vectors that come from Bitcoin Core or a BIP.
- If the code path differs between the secp256k1 backends, cover the native one with `use_secp256k1: true`.
- `bundle exec rspec` must pass.

## Branch and commit message
- Against the `master` branch.
- One commit per fix. Subject line: `fix: ` followed by a capitalized imperative sentence saying what the code now does,
  as in the existing log, e.g. `fix: Reject a PSBT input whose ..., as BIP-174 specifies`. Tests-only changes use `test: ...`.
