# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities by email to **security@chaintope.com**.

**Do not report security vulnerabilities through public GitHub issues, pull requests or discussions.**
Public reports put users at risk before a fix is available.

Please include as much of the following as you can:

- The affected version(s) of bitcoinrb (and the commit, if you tested `master`).
- Steps to reproduce, ideally a minimal Ruby snippet or RSpec example with the input inline (e.g. as hex).
- The expected impact: what an attacker can achieve and what input they need to control.
- A suggested fix or patch, if you have one.

## Supported Versions

Security fixes are released only for the latest minor version.

| Version | Supported          |
| ------- | ------------------ |
| 1.16.x  | :white_check_mark: |
| < 1.16  | :x:                |

If you use an older version, please upgrade to the latest release to receive security fixes.

## How We Handle Reports

1. **Acknowledge**: we reply to confirm that we have received your report within 3 business days.
2. **Investigate**: we confirm the issue, assess its impact and may ask you for more information.
   We aim to give you an initial assessment within 14 days.
3. **Fix and release**: we prepare a fix and publish a new release of the gem.
   We aim to release a fix within 90 days of confirming the issue, depending on its complexity.
4. **Disclose**: after the fixed release is available, we publish details of the vulnerability.
   We will credit you in the disclosure unless you prefer to remain anonymous.

## Scope

In scope:

- The bitcoinrb gem itself: the code under `lib/`.

Out of scope:

- The experimental wallet under `lib/bitcoin/wallet/`.
- Vulnerabilities in dependencies themselves, such as libsecp256k1, LevelDB and other gems that bitcoinrb uses.
  Please report these to the respective upstream projects. If bitcoinrb uses a dependency incorrectly, that is in scope.
- Test code and fixtures under `spec/`.
