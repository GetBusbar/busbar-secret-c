# C memory ABI integration test

This repository supplies the external C input for Busbar's header-only build, dynamic loading,
and ABI-refusal tests. It uses the secret kind's MIN-3 entries to exercise host-owned answer
buffers and the plugin lifecycle. Its repository name and history remain available for
reproducible test inputs.


## What it is for

The plugin is written in C from busbar's MIN-3 header (`busbar_plugin.h`, ABI-MIN3-INTERFACE §7.8)
alone: no Rust and no busbar crate. It is decision #84's witness (BUSBAR-1.6.0.md): a third party
builds a busbar plugin from the header alone, and busbar loads it through the same exported
`busbar_plugin` header as every Rust plugin. Its stamp names it `busbar-secret-c` with crypto
`external`, and its `former_names` is `secret-c`, so `module: secret-c` selects it.

## Settings and references

`{ module: secret-c, settings: { name: db } }` is a reference. The instance's settings name each
secret and its material:

```json
{"values": {"db": "s3cr3t", "api": "k3y"}}
```

`values` is the only setting, given once; any other is refused, and so is an empty value or one
over 1 KiB, and a name that is empty, over 1 KiB or given twice (every name kept can be asked for),
at `open` and `open` DRY_RUN alike, REFUSED CONFIG naming why. Settings of no bytes are refused
(`settings: c requires settings (values); none provided`). Each `open` is its own instance.

`describe` answers the methods mask (M_RESOLVE), the settings schema (D_SCHEMA) and the reference
schema (D_REF_SCHEMA), which core's binder judges every reference against before anything resolves.

`resolve` receives the reference's settings as one CONFIG record (the loader's `encode_reference`);
a request that is not one is refused INVALID. A reference names one secret: `{"name": "db"}`. A name
it does not hold is REFUSED NOT_FOUND (`c holds no secret by that name`); a reference that is not
`{"name": "<non-empty string>"}`, that names another setting, or that names `name` twice is REFUSED
INVALID, in the vault plugin's words. An empty material is refused INVALID. The material is decoded
straight into one VALUE record of the host's answer, growing it through the host's `grow`, and the
plugin keeps no copy of it; every failure goes through `bb_fail`, which zeroes what was written.
`resume` is FAULT (it never answers NEED), `cancel` a no-op, and `close` wipes and frees the instance.

At most 8 KiB of settings (as written), 1 KiB of material per value and 1 KiB for each name (both
decoded), and JSON nested at most 32 containers deep (the top object is the first; scalars add no
level). `\u` escapes decode to UTF-8, a surrogate pair to its 4 bytes; an unpaired surrogate is
refused. Raw bytes must be well-formed UTF-8 (no stray continuation byte, overlong form, surrogate
or code point past U+10FFFF); other text is refused as malformed JSON.

## Build

Against `busbar_plugin.h` from busbar at the commit in `.busbar-ref`
(`crates/busbar-plugin-abi/include/`). The supported builds are Linux with GCC or Clang and macOS
with Clang; Windows toolchains are not currently qualified.

```bash
mkdir -p target
cc -std=c11 -Wall -Wextra -Werror -pedantic -fPIC -fvisibility=hidden -shared \
  -I <busbar>/crates/busbar-plugin-abi/include -o target/libbusbar_secret_c.so secret-c/busbar_secret_c.c
```

On macOS use `-dynamiclib` and `target/libbusbar_secret_c.dylib`. A release build passes its build
id as `-DBB_BUILD_ID_BYTES=0x..,...` (32 bytes); without it the stamp says STAMP_LOCAL_BUILD.
The stamp version is a literal (`"1.6.0"`, there is no Cargo here): bump it by hand at release.

## Tests

Each file under `secret-c/tests/` is one translation unit with the plugin source, driven by the C
test host (`tests/host.h`, written against the public header alone): `c_header_admit.c` (stamp,
describe, one instance), `unit.c` (settings and reference grammar, decoding, caps and custody) and
`settings_schema.c` (the D_SCHEMA against the plugin's own parser). CI's c-check builds and runs
each one. To run the unit tests locally under ThreadSanitizer:

```bash
cc -std=c11 -Wall -Wextra -Werror -pedantic -fsanitize=thread -g \
  -I <busbar>/crates/busbar-plugin-abi/include -I secret-c -o /tmp/secret-c-unit \
  secret-c/tests/unit.c && /tmp/secret-c-unit
```

The case that reads the dead stack for decoding scratch needs a build without
`-fsanitize=thread` (the sanitizer's own spills would fail it): run the same command once more
with `-fsanitize=address` in its place, which also catches a parser read past the end of
settings handed over at their exact length.

## License

Apache-2.0. See [LICENSE](LICENSE).
