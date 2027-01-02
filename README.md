# busbar-secret-c

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-secret-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

A reference `kind: secret` plugin written in C against Busbar 1.6.0's memory ABI, using only the
public header `busbar_plugin.h`: no Rust and no Busbar crate. Its canonical name is
`busbar-secret-c` and its alias `secret-c` (the one name in its plugin header's former names), so
`module: secret-c` selects it. It is **not
linked into the default Busbar 1.6.0 distribution**. It exists as the external C input for Busbar's
header-only build, dynamic-loading and ABI-refusal tests, and as a worked example for third-party
plugin authors.

## What it is for

The plugin shows that a third party can build a Busbar plugin from the header alone, and that Busbar
loads it through the same single exported symbol, `busbar_plugin`, as every Rust plugin. It serves
named secret strings held in its own instance settings. That makes it a test fixture and reference
implementation, not a production secret backend: its material sits in configuration. For real
deployments use `env`, `file` or `vault`.

Its stamp states:

| Field | Value |
|---|---|
| name | `busbar-secret-c` |
| version | `1.6.0` (a literal in the source; bumped by hand at release) |
| kind | `secret` |
| crypto | `external` |

The alias `secret-c` is carried in the plugin header (`PLUGIN`), not the stamp. The one method,
`resolve`, is the single entry of the secret method table and is what `describe` reports in its
methods mask.

## Installation (Busbar 1.6.0)

Build the shared library (see [Build](#build)), package it as a plugin tarball with
`busbar-plugin-pack` ([plugins.md → Signing and packaging](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#signing-and-packaging)),
and drop the tarball into `plugins.dir`:

```sh
# SIGN_SEED_HEX: your ed25519 signing seed, 64 hex characters (32 bytes).
# PUBLISHER: your publisher name.
BUSBAR_SIGN_KEY="$SIGN_SEED_HEX" busbar-plugin-pack pack \
    --lib target/libbusbar_secret_c.so \
    --name busbar-secret-c --alias secret-c --kind secret \
    --version 1.6.0 --publisher "$PUBLISHER" \
    --license Apache-2.0 \
    --out busbar-secret-c-1.6.0-x86_64-linux.tar.gz
```

`--alias` is required and must match the alias in the plugin header (`secret-c`). `--name`, `--kind`
and `--version` must agree with the stamp.

A signed tarball is trusted only through an entry under `plugins.trust.publishers` that names the
publisher, lists the exact plugin names it may sign (here `busbar-secret-c`) and holds its
non-revoked public key. For local development, `--allow-unsigned` packages an unsigned tarball, but
only when `BUSBAR_SIGN_KEY` is unset. A set key must be a valid 32-byte hex seed (64 hex digits) and
then signs. An empty or malformed value makes packaging fail, even with `--allow-unsigned`. Busbar
loads an unsigned tarball only under `plugins.trust.allow_untrusted: true`. That switch also admits a
signed tarball from a publisher that no `plugins.trust.publishers` entry names. It never admits an
unsigned or badly signed tarball that names a configured publisher. `busbar --list-plugins` lists the archives in `plugins.dir`
with each one's trust status, judged before the native image is admitted. `busbar --validate`
checks the configuration offline. Busbar 1.6.0 uses `allow_untrusted` (and still accepts
`allow_unsigned` together with `allow_third_party`).

## Configuration

Instance settings go under the top-level `secrets:` map, keyed by the module name. References use
the canonical form `{ module: secret-c, settings: { name: <name> } }`. The plugin declares no
shorthand.

```yaml
plugins:
  enabled: true
  dir: plugins
  trust:
    allow_untrusted: true    # local development only: admits unsigned and unknown-publisher archives

secrets:
  secret-c:
    settings:
      values:
        db: s3cr3t
        api: k3y

providers:
  openai:
    api_key: { module: secret-c, settings: { name: api } }
```

### Instance settings

| Key | Type | Required | Constraints |
|---|---|---|---|
| `values` | object of string → string | yes | The only setting, given once. Each name and each secret decodes to 1–1024 UTF-8 bytes. A name may appear only once. An empty map `{}` is accepted. |

Any other key is refused, as is a non-string entry, an empty name or value, a name or value over
1 KiB, or a duplicate name. Settings of no bytes are refused
(`settings: c requires settings (values); none provided`). Every settings refusal is REFUSED CONFIG
naming why, and `open` with DRY_RUN refuses exactly the settings that `open` refuses. A real `open`
can still FAIL (INTERNAL) after that point, if the instance cannot be allocated or its INSTANCE
record does not fit the answer. An `open` call without its flags head or settings blob is a host
defect and returns FAULT with nothing written. Each `open` is its own instance.

### Reference settings

| Key | Type | Required | Constraints |
|---|---|---|---|
| `name` | string | yes | Non-empty. Names one entry of the instance's `values`. |

A reference is exactly `{"name": "<non-empty string>"}`. A name the instance does not hold, including
one longer than 1 KiB, is REFUSED NOT_FOUND (`c holds no secret by that name`). A reference that is
not a JSON object, has no string `name`, has a blank `name`, names another key alongside `name` or
gives `name` twice is REFUSED INVALID.

### Limits

| Limit | Value |
|---|---|
| Settings document (as written) | 8 KiB (8192 bytes) |
| Each `values` name (decoded) | 1 KiB (1024 bytes) |
| Each secret (decoded) | 1 KiB (1024 bytes) |
| JSON nesting | 32 containers (the top object counts as the first; scalars add no level) |

Limits count UTF-8 bytes, not characters. `\u` escapes decode to UTF-8 and a surrogate pair to its
4 bytes. An unpaired surrogate is refused. Raw bytes must be well-formed UTF-8 (RFC 3629): a stray
continuation byte, an overlong form, a surrogate or a code point past U+10FFFF is refused as
malformed JSON.

## Behavior

- **`describe`** answers the methods mask (`resolve`), the settings schema (D_SCHEMA) and the
  reference schema (D_REF_SCHEMA). Busbar's core stores the reference schema; malformed references
  are refused by the plugin itself at resolve time. There is no D_SUGAR (no shorthand) and no
  D_ERRORS.
- **`open`** validates the settings and, unless it is a DRY_RUN, keeps one immutable copy of them
  with a hash index of the names, then answers one INSTANCE record. It has no `migrate` entry: there
  are no older formats to rewrite.
- **`resolve`** takes the reference's settings as exactly one CONFIG record (the loader's
  `encode_reference`): reserved half zero, padded to 8 bytes, zero padding, no trailing bytes.
  Any other request is REFUSED INVALID. A call with no instance or no request blob is a host defect
  and returns FAULT with nothing written. Fields the host appends to the call later are not read. The
  material is decoded straight into one VALUE record of the host's answer, which grows through the
  host's `grow` callback. The plugin keeps no copy of it.
- **`resume`** is FAULT (the plugin never answers NEED). **`cancel`** is a no-op.
  **`close`** wipes and frees the instance.
- **`health`** answers one HEALTH record whose state is always OK (the instance holds only its
  settings). If that record does not fit the answer, `health` returns FAILED (INTERNAL).
  **`drain`** checks its call head and answers OK (there is no background work). Both FAULT without
  an instance.

## Security

- **Zeroization.** Every REFUSED or FAILED answer goes through `bb_fail`, which zeroes what was
  already written to the answer. A FAULT return writes nothing to the answer. `close` wipes the instance through volatile stores before freeing it. Decoding scratch and
  truncated name buffers are wiped the same way.
- **Fail-closed parsing.** The plugin's own JSON parser enforces the byte, depth, UTF-8 and
  duplicate-key rules above, beyond what the JSON schemas express. An empty secret is never served.
- **Loading.** Plugins are off unless `plugins.enabled: true`, and Busbar loads a dropped-in plugin
  only if its signature verifies against a trusted publisher, or under `allow_untrusted`. This
  plugin's stamp says crypto `external`, so a Busbar build whose crypto backend admits no external
  plugins (a FIPS build) refuses it (BUSBAR-6002) unless `plugins.trust.fips_strict: false` is set.
  See [plugins.md](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md).

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Build

Build against `busbar_plugin.h` from Busbar 1.6.0 (`crates/busbar-plugin-sdk/include/`, at the Busbar ref
that `.busbar-ref` pins: a symbolic engine tag, not a branch or a commit hash, which CI resolves to
one commit per pipeline). Supported builds are Linux (glibc)
with GCC or Clang, and macOS with Clang, on x86_64 and aarch64. The stamp's target is chosen at
compile time. The target guard also accepts x86_64 Windows with `clang-cl` (`x86_64-windows-msvc`;
pure MSVC `cl.exe` is not supported), but that toolchain is not qualified or tested. Any other
target, musl included, fails to compile.

```bash
# BUSBAR_SDK_INCLUDE: path to crates/busbar-plugin-sdk/include in a Busbar checkout.
mkdir -p target
cc -std=c11 -Wall -Wextra -Werror -pedantic -fPIC -fvisibility=hidden -shared \
  -I "$BUSBAR_SDK_INCLUDE" -o target/libbusbar_secret_c.so secret-c/busbar_secret_c.c
```

On macOS use `-dynamiclib` and `target/libbusbar_secret_c.dylib`. A release build passes its build
id as `-DBB_BUILD_ID_BYTES=0x..,...` (exactly 32 bytes, not all zero, checked at compile time). Without it the
build id is zero and the stamp says STAMP_LOCAL_BUILD.

## Tests

Each `.c` file under `secret-c/tests/` is one translation unit that includes the plugin source and
then the shared C test host `secret-c/tests/host.h`, a header written against the public header
alone:

| File | Covers |
|---|---|
| `c_header_admit.c` | stamp, `describe`, one instance, `health` and `drain` |
| `unit.c` | settings and reference grammar, decoding, limits and custody (wiping) |
| `settings_schema.c` | the D_SCHEMA against the plugin's own parser |
| `guard.c` | every input placed flush against an unreadable page, at the end of the readable region and at its start, so a one-byte overread (end placement) or underread (start placement) faults even without a sanitizer |

CI builds and runs each one with no sanitizer. It shares the library's other flags, but builds the
library with `-shared` and the test executables with `-I secret-c` instead. Run the sanitizers by hand,
one test file at a time:

```bash
cc -std=c11 -Wall -Wextra -Werror -pedantic -g -O1 -fsanitize=address,undefined \
  -fno-sanitize-recover=all -I "$BUSBAR_SDK_INCLUDE" -I secret-c \
  -o target/secret-c-unit secret-c/tests/unit.c && target/secret-c-unit
```

Then repeat with `-fsanitize=thread` in place of `-fsanitize=address,undefined`.

### Conformance

[`testing/conformance/cases.toml`](testing/conformance/cases.toml) holds this plugin's data for
Busbar's secret-kind conformance suite: the expected stamp name and former names, a reference
schema in `describe`, settings that open, two names that resolve to their values, and one that is
not found. CI runs the suite against the built library.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
