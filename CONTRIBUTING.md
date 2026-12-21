# Contributing to busbar-secret-c

Thanks for your interest in improving `busbar-secret-c`.

## Ground rules

- Be respectful and constructive in all project spaces (see
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- By contributing, you agree your contributions are licensed under the project's
  [Apache-2.0](LICENSE) license.
- Security issues go through [SECURITY.md](SECURITY.md), **not** public issues.

## Layout

This repository is a C plugin: `secret-c/` holds its C source (`busbar_secret_c.c`) and C tests
(`secret-c/tests/`). It includes `busbar_plugin.h` (from busbar at the ref `.busbar-ref` names, a
symbolic engine tag) together with standard C headers (`<limits.h>`, `<stdlib.h>`, and
`<TargetConditionals.h>` on macOS), with no Rust and no Busbar crates.

## This repo tests itself against busbar

CI uses `busbar-ci/templates/c.yml`. It validates the source pin, compiles the shared library and
C tests against the public header, and runs the secret-kind conformance suite in
`testing/conformance/cases.toml`.

Keep behavior assertions with this implementation. The external C ABI witness is a separate test
input with its own fixed contract, not a generic test framework or a built-in secret provider.

## Before you open a pull request

Build it as the README's Build section does, and run its ordinary tests.
Add or update assertions for any behavior change, and update the README when you change
behavior or config. Keep commits focused and describe what changed, why, and how it was verified.
