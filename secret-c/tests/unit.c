/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Busbar Inc and contributors
 *
 * The plugin's own rules, driven through its door's table by the C test host (host.h): the settings
 * grammar and its refusals (open, and validate), the reference grammar and its refusals (resolve, and
 * check), decoding, caps, and custody (what is kept, what is wiped). The header-level answers (door,
 * Statement, the table) are c_header_admit.c's.
 *
 * Ported from the MIN-3 entries to the door (core c2533b0d): every case is kept with its exact texts.
 * What the ABI states differently: a refused settings is FAILED (validate and open; there is no
 * REFUSED CONFIG), and a resolve failure is FAILED with an error_kind (an unknown name NOT_FOUND, a
 * malformed reference INVALID, a fault of the plugin INTERNAL) where it was REFUSED with a code; the
 * helper resolve_bytes keeps the old classes (T_REFUSED for INVALID and NOT_FOUND, T_FAILED for
 * INTERNAL). The answer no longer grows through a host callback: the material goes into the buffer the
 * host lends, and a buffer too small is the short answer (a_value_over_the_host_buffer_is_a_short_answer).
 * Dropped, each because its subject is gone from the ABI: the host's grow, and the old in/out framing.
 */
#define _POSIX_C_SOURCE 200809L
#include "busbar_plugin.h"

/* One translation unit with the plugin source, in unit mode. */
#ifndef BUSBAR_SECRET_C_UNIT
#define BUSBAR_SECRET_C_UNIT
#endif
#include "busbar_secret_c.c"
#include "host.h"

enum { T_OK, T_REFUSED, T_FAILED, T_FAULT, T_BAD_ANSWER };
enum { KIND_NONE, KIND_INVALID, KIND_NOT_FOUND, KIND_INTERNAL, KIND_CONFIG };

#define NOT_OBJECT_TEXT                                                                            \
    "settings: must be a JSON object; nested at most 32 deep, with no unpaired \\u surrogate"
#define NONE_TEXT "settings: c requires settings (values); none provided"
#define BAD_REFERENCE_OBJECT_TEXT                                                                  \
    "secret reference settings must be well-formed JSON, nested at most 32 deep, with no unpaired \\u surrogate"
#define NOT_STRINGS_TEXT "settings: every `values` entry must be a string"
#define ONLY_VALUES_TEXT "settings: `values` is the only setting"
#define NAMES_ONLY_TEXT "c secret reference names only settings.name (fail-closed)"

/* validate or open over exactly these bytes; 1 when READY. A refusal is FAILED, its text in why. */
static int open_bytes(bb_mech_Blob config, uint32_t how, void **inst, char *why, size_t cap) {
    return t_settings(how, config, inst, why, cap, 0, 0);
}

static int validate(const char *settings, char *why, size_t cap) {
    return open_bytes(t_bytes(settings), T_VALIDATE, 0, why, cap);
}

static void *open_instance(const char *settings) {
    char why[256];
    void *inst = 0;
    open_bytes(t_bytes(settings), T_OPEN, &inst, why, sizeof why);
    return inst;
}

static int open_text(const char *settings, char *why, size_t cap) {
    void *inst = 0;
    if (!open_bytes(t_bytes(settings), T_OPEN, &inst, why, cap)) {
        return 0;
    }
    if (inst) {
        t_close(inst);
    }
    return 1;
}

static void close_instance(void *inst) {
    CHECK(t_close(inst) == BB_MECH_Outcome_Ready, "close is READY");
}

/* resolve over exactly these bytes, into a buffer of buf_cap bytes. READY copies the material to buf;
 * a failure's error_kind becomes kind, its text why. */
static int resolve_bytes(void *inst, bb_mech_Blob reference, uint8_t *buf, size_t buf_cap,
                         size_t *got, uint32_t *kind, char *why, size_t cap) {
    uint8_t lent[2048];
    bb_secret_ResolveOut o;
    bb_mech_RawOutcome ret;
    int r = T_BAD_ANSWER;
    why[0] = 0;
    *kind = KIND_NONE;
    *got = 0;
    ret = t_resolve(inst, reference, lent, sizeof lent, &o);
    t_text(o.head.error, why, cap);
    if (ret == BB_MECH_Outcome_Ready) {
        *got = o.secret.len;
        if (buf != 0 && o.secret.len <= buf_cap) {
            memcpy(buf, lent, o.secret.len);
        }
        r = T_OK;
    } else if (ret == BB_MECH_Outcome_Fault) {
        r = T_FAULT;
    } else if (ret == BB_MECH_Outcome_Failed) {
        if (o.error_kind == BB_SECRET_ERROR_KIND_INVALID) {
            r = T_REFUSED;
            *kind = KIND_INVALID;
        } else if (o.error_kind == BB_SECRET_ERROR_KIND_NOT_FOUND) {
            r = T_REFUSED;
            *kind = KIND_NOT_FOUND;
        } else if (o.error_kind == BB_SECRET_ERROR_KIND_INTERNAL) {
            r = T_FAILED;
            *kind = KIND_INTERNAL;
        }
    }
    memset(lent, 0, sizeof lent);
    return r;
}

static int resolve(void *inst, const char *reference, uint32_t *kind, char *why, size_t cap) {
    size_t got;
    return resolve_bytes(inst, t_bytes(reference), 0, 0, &got, kind, why, cap);
}

static void serves_bytes(void *inst, const char *reference, const uint8_t *expected, size_t len) {
    static uint8_t buf[2048];
    char why[256];
    uint32_t kind;
    size_t got;
    int r = resolve_bytes(inst, t_bytes(reference), buf, sizeof buf, &got, &kind, why, sizeof why);
    CHECK(r == T_OK && got == len && memcmp(buf, expected, len) == 0,
          "resolved bytes differ: outcome %d len %zu '%s'", r, got, why);
    memset(buf, 0, sizeof buf);
}

static int held_copies(void *inst, const char *needle) {
    size_t len;
    const uint8_t *mem = busbar_secret_c_instance(inst, &len);
    size_t n = strlen(needle), k;
    int copies = 0;
    for (k = 0; k + n <= len; k++) {
        if (memcmp(mem + k, needle, n) == 0) {
            copies++;
        }
    }
    return copies;
}

static void refused_settings_everywhere(const char *settings, const char *expected) {
    char why[256];
    CHECK(!validate(settings, why, sizeof why) && strcmp(why, expected) == 0,
          "validate refusal: '%s'", why);
    CHECK(!open_text(settings, why, sizeof why) && strcmp(why, expected) == 0, "open refusal: '%s'",
          why);
}

static bb_mech_Blob blob_of(const void *p, size_t n) {
    bb_mech_Blob b = t_bytes("");
    b.ptr = p;
    b.len = n;
    return b;
}

#define CANARY "ZEROIZE-CANARY-c-7f3e"

/* The value lands in the answer only: the instance keeps its one copy (the settings), and close wipes it. */
static void a_resolve_leaves_no_copy_behind(void) {
    void *inst = open_instance("{\"values\": {\"db\": \"" CANARY "\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    CHECK(held_copies(inst, CANARY) == 1, "the settings hold the value once: %d",
          held_copies(inst, CANARY));
    serves_bytes(inst, "{\"name\": \"db\"}", (const uint8_t *)CANARY, strlen(CANARY));
    CHECK(held_copies(inst, CANARY) == 1, "resolve left a copy in the plugin: %d copies",
          held_copies(inst, CANARY));
    close_instance(inst);
    CHECK(busbar_secret_c_last_close_wiped() == 1, "close wiped the settings before freeing them");
}

/* The material goes into the buffer the host lends. One too small is the short answer: FAILED with
 * `needed`, nothing written, no error kind; the host calls again with that much. */
static void a_value_over_the_host_buffer_is_a_short_answer(void) {
    static char settings[1200];
    static uint8_t lent[1000];
    bb_secret_ResolveOut o;
    size_t k;
    void *inst;
    size_t n = (size_t)snprintf(settings, sizeof settings, "{\"values\": {\"db\": \"");
    memset(settings + n, 'g', 1000);
    snprintf(settings + n + 1000, sizeof settings - n - 1000, "\"}}");
    inst = open_instance(settings);
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    memset(lent, 0, sizeof lent);
    CHECK(t_resolve(inst, t_bytes("{\"name\": \"db\"}"), lent, 16, &o) == BB_MECH_Outcome_Failed &&
              o.needed == 1000 && o.error_kind == BB_SECRET_ERROR_KIND_UNSET,
          "a 1000-byte value in a 16-byte buffer is short, needing 1000: needed %llu",
          (unsigned long long)o.needed);
    for (k = 0; k < sizeof lent; k++) {
        if (lent[k] != 0) {
            break;
        }
    }
    CHECK(k == sizeof lent, "nothing of the value is written on a short answer");
    CHECK(t_resolve(inst, t_bytes("{\"name\": \"db\"}"), 0, 0, &o) == BB_MECH_Outcome_Failed &&
              o.needed == 1000,
          "no buffer at all is short too");
    CHECK(t_resolve(inst, t_bytes("{\"name\": \"db\"}"), lent, 999, &o) == BB_MECH_Outcome_Failed &&
              o.needed == 1000,
          "one byte short is short");
    CHECK(t_resolve(inst, t_bytes("{\"name\": \"db\"}"), lent, 1000, &o) == BB_MECH_Outcome_Ready &&
              o.secret.len == 1000 && lent[0] == 'g' && lent[999] == 'g',
          "a buffer of exactly the value is served whole");
    memset(lent, 0, sizeof lent);
    close_instance(inst);
}

static char big_value[2200];

static void settings_are_judged_whole(void) {
    char why[256];
    size_t k;
    CHECK(validate("{\"values\": {\"db\": \"x\"}}", why, sizeof why), "good settings: %s", why);
    CHECK(!validate("{\"values\": {\"db\": \"x\"}, \"valuse\": {}}", why, sizeof why) &&
              strcmp(why, "settings: `values` is the only setting") == 0,
          "a setting other than `values` is refused naming why: '%s'", why);
    CHECK(!validate("{\"values\": {\"db\": \"\"}}", why, sizeof why) &&
              strcmp(why, "settings: a `values` entry is EMPTY; a secret must be non-empty (fail-closed)") == 0,
          "an empty value is refused at DRY_RUN: '%s'", why);
    strcpy(big_value, "{\"values\": {\"big\": \"");
    for (k = 0; k < 1025; k++) {
        strcat(big_value, "x");
    }
    strcat(big_value, "\"}}");
    CHECK(!validate(big_value, why, sizeof why) &&
              strcmp(why, "settings: a `values` entry is larger than 1024 bytes, the most this "
                          "plugin serves") == 0,
          "a value over the cap is refused at DRY_RUN: '%s'", why);
    CHECK(open_instance(big_value) == 0, "open refuses what DRY_RUN refuses");
}

static void references_name_only_a_non_empty_name(void) {
    char why[256];
    uint32_t kind;
    void *inst = open_instance("{\"values\": {\"db\": \"s3cr3t\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    CHECK(resolve(inst, "{\"name\": \"db\"}", &kind, why, sizeof why) == T_OK, "a known name resolves");
    CHECK(resolve(inst, "{\"name\": \"\"}", &kind, why, sizeof why) == T_REFUSED &&
              kind == KIND_INVALID &&
              strcmp(why, "`name` in secret reference settings must not be blank") == 0,
          "an empty name is INVALID: kind=%u '%s'", kind, why);
    CHECK(resolve(inst, "{\"name\": \"db\", \"path\": \"/x\"}", &kind, why, sizeof why) == T_REFUSED &&
              kind == KIND_INVALID && strcmp(why, NAMES_ONLY_TEXT) == 0,
          "a reference naming another setting is INVALID: kind=%u '%s'", kind, why);
    close_instance(inst);
}

/* MIN-3 opens one instance per open: two live instances each serve their own values, and a refused
 * open touches neither. */
static void instances_are_independent(void) {
    char why[256];
    const void *one = open_instance("{\"values\": {\"db\": \"first\"}}");
    const void *two = open_instance("{\"values\": {\"db\": \"second\"}}");
    CHECK(one != 0 && two != 0 && one != two, "two instances open at once");
    CHECK(!open_text("{\"values\": {\"db\": \"\"}}", why, sizeof why), "a bad third open is refused");
    if (one != 0) {
        serves_bytes(one, "{\"name\":\"db\"}", (const uint8_t *)"first", 5);
    }
    if (two != 0) {
        serves_bytes(two, "{\"name\":\"db\"}", (const uint8_t *)"second", 6);
        close_instance(two);
    }
    if (one != 0) {
        serves_bytes(one, "{\"name\":\"db\"}", (const uint8_t *)"first", 5);
        close_instance(one);
    }
}

static char cap_value[1100];

static void a_value_at_the_cap_is_served(void) {
    static uint8_t want[1024];
    char why[256];
    size_t k;
    void *inst;
    strcpy(cap_value, "{\"values\": {\"cap\": \"");
    for (k = 0; k < 1024; k++) {
        strcat(cap_value, "y");
    }
    strcat(cap_value, "\"}}");
    CHECK(validate(cap_value, why, sizeof why), "a 1024-byte value validates: '%s'", why);
    inst = open_instance(cap_value);
    CHECK(inst != 0, "a 1024-byte value opens");
    if (inst == 0) {
        return;
    }
    memset(want, 'y', sizeof want);
    serves_bytes(inst, "{\"name\": \"cap\"}", want, sizeof want);
    close_instance(inst);
}

static char long_name[1100];

static void every_kept_name_can_be_resolved(void) {
    char why[256];
    size_t k;
    CHECK(!validate("{\"values\": {\"a\": \"x\"}, \"values\": {\"b\": \"y\"}}", why, sizeof why) &&
              strcmp(why, "settings: `values` is given more than once") == 0,
          "`values` twice is refused: '%s'", why);
    CHECK(!validate("{\"values\": {\"\": \"x\"}}", why, sizeof why) &&
              strcmp(why, "settings: a `values` name is empty") == 0,
          "an empty name is refused: '%s'", why);
    CHECK(!validate("{\"values\": {\"a\": \"x\", \"b\": \"y\", \"a\": \"z\"}}", why, sizeof why) &&
              strcmp(why, "settings: a `values` name is given more than once") == 0,
          "a name twice is refused: '%s'", why);
    CHECK(!validate("{\"values\": {\"a\": \"x\", \"\\u0061\": \"z\"}}", why, sizeof why) &&
              strcmp(why, "settings: a `values` name is given more than once") == 0,
          "a name twice, once escaped, is refused: '%s'", why);
    CHECK(validate("{\"values\": {\"a\": \"x\", \"ab\": \"y\", \"b\": \"z\"}}", why, sizeof why),
          "distinct names validate: '%s'", why);
    strcpy(long_name, "{\"values\": {\"");
    for (k = 0; k < 1025; k++) {
        strcat(long_name, "n");
    }
    strcat(long_name, "\": \"x\"}}");
    CHECK(!validate(long_name, why, sizeof why) &&
              strcmp(why, "settings: a `values` name is longer than 1024 bytes, the most a "
                          "reference may name") == 0,
          "a name over the cap is refused: '%s'", why);
    CHECK(!open_text("{\"values\": {\"db\": \"one\", \"db\": \"two\"}}", why, sizeof why) &&
              strcmp(why, "settings: a `values` name is given more than once") == 0,
          "open refuses a name given twice: '%s'", why);
    CHECK(!open_text("{\"values\": {\"\": \"x\"}}", why, sizeof why) &&
              strcmp(why, "settings: a `values` name is empty") == 0,
          "open refuses an empty name: '%s'", why);
}

static void a_reference_names_name_once_as_a_string(void) {
    char why[256];
    uint32_t kind;
    void *inst = open_instance("{\"values\": {\"db\": \"one\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    CHECK(resolve(inst, "{\"name\": 5}", &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
              strcmp(why, "missing or non-string `name` in secret reference settings") == 0,
          "a number for a name is INVALID: kind=%u '%s'", kind, why);
    CHECK(resolve(inst, "{\"name\": \"db\", \"name\": \"db\"}", &kind, why, sizeof why) == T_REFUSED &&
              kind == KIND_INVALID &&
              strcmp(why, "c secret reference names settings.name once (fail-closed)") == 0,
          "`name` twice is INVALID: kind=%u '%s'", kind, why);
    close_instance(inst);
}

static void a_surrogate_pair_decodes_to_utf8(void) {
    char why[256];
    void *inst = open_instance("{\"values\": {\"e\": \"a\\ud83d\\ude00b\"}}");
    CHECK(inst != 0, "a surrogate pair opens");
    if (inst != 0) {
        serves_bytes(inst, "{\"name\": \"e\"}", (const uint8_t *)"a\xF0\x9F\x98\x80" "b", 6);
        close_instance(inst);
    }
    CHECK(!validate("{\"values\": {\"e\": \"\\ud83d\"}}", why, sizeof why) &&
              strcmp(why, NOT_OBJECT_TEXT) == 0,
          "an unpaired high surrogate is refused naming why: '%s'", why);
    CHECK(!validate("{\"values\": {\"e\": \"\\ude00\"}}", why, sizeof why),
          "an unpaired low surrogate is refused");
    CHECK(!validate("{\"values\": {\"e\": \"\\ud83d\\u0041\"}}", why, sizeof why),
          "a high surrogate followed by a non-surrogate is refused");
}

static void instance_settings_use_the_shared_grammar(void) {
    char why[256];
    refused_settings_everywhere("", NONE_TEXT);
    refused_settings_everywhere("{}", "settings: `values` is required");
    refused_settings_everywhere("{\"values\": []}", "settings: `values` must be an object");
    refused_settings_everywhere("[]", NOT_OBJECT_TEXT);
    CHECK(!open_bytes(blob_of(NULL, 0), 0, 0, why, sizeof why) && strcmp(why, NONE_TEXT) == 0,
          "{NULL, 0} is no settings: '%s'", why);
}

static void reference_refusals_use_the_vault_grammar(void) {
    char why[256];
    uint32_t kind;
    void *inst = open_instance("{\"values\": {\"db\": \"s3cr3t\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    CHECK(resolve(inst, "[]", &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
              strcmp(why, "secret settings are not a JSON object") == 0,
          "a non-object reference: kind=%u '%s'", kind, why);
    CHECK(resolve(inst, "", &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
              strcmp(why, "missing or non-string `name` in secret reference settings") == 0,
          "an empty reference is {} (missing name): kind=%u '%s'", kind, why);
    CHECK(resolve(inst, "{}", &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
              strcmp(why, "missing or non-string `name` in secret reference settings") == 0,
          "{} is missing name: kind=%u '%s'", kind, why);
    CHECK(resolve(inst, "{\"name\": \"nope\"}", &kind, why, sizeof why) == T_REFUSED &&
              kind == KIND_NOT_FOUND && strcmp(why, "c holds no secret by that name") == 0,
          "an unknown name: kind=%u '%s'", kind, why);
    close_instance(inst);
}

static void resolve_refuses_empty_material_in_the_shared_words(void) {
    char why[256];
    uint32_t kind;
    size_t len, k;
    const char *from = "{\"values\": {\"db\": \" \"}}";
    const char *to = "{\"values\": {\"db\": \"\"}} ";
    uint8_t *mem;
    void *inst = open_instance(from);
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    mem = busbar_secret_c_instance(inst, &len);
    for (k = 0; k + strlen(from) <= len; k++) {
        if (memcmp(mem + k, from, strlen(from)) == 0) {
            memcpy(mem + k, to, strlen(to));
            break;
        }
    }
    CHECK(k + strlen(from) <= len, "found the kept settings");
    CHECK(resolve(inst, "{\"name\": \"db\"}", &kind, why, sizeof why) == T_REFUSED &&
              kind == KIND_INVALID &&
              strcmp(why, "the material is EMPTY; a secret must be non-empty (fail-closed)") == 0,
          "an empty material: kind=%u '%s'", kind, why);
    close_instance(inst);
}

static void prefix_and_escaped_names_resolve_their_own_material(void) {
    void *inst = open_instance("{\"values\":{\"ab\":\"AB\",\"a\":\"A\",\"b\":\"B\",\"e\\u0073c\":\"E\"}}");
    CHECK(inst != 0, "prefix and escaped names open");
    if (inst == 0) {
        return;
    }
    serves_bytes(inst, "{\"name\":\"a\"}", (const uint8_t *)"A", 1);
    serves_bytes(inst, "{\"name\":\"ab\"}", (const uint8_t *)"AB", 2);
    serves_bytes(inst, "{\"name\":\"b\"}", (const uint8_t *)"B", 1);
    serves_bytes(inst, "{\"name\":\"\\u0061\"}", (const uint8_t *)"A", 1);
    serves_bytes(inst, "{\"name\":\"esc\"}", (const uint8_t *)"E", 1);
    serves_bytes(inst, "{\"name\":\"e\\u0073c\"}", (const uint8_t *)"E", 1);
    close_instance(inst);
}

static void names_at_and_beyond_the_existing_cap(void) {
    static char settings[1100], reference[1100];
    char why[256];
    size_t start, k;
    uint32_t kind;
    void *inst;
    strcpy(settings, "{\"values\":{\"");
    start = strlen(settings);
    memset(settings + start, 'n', 1024);
    strcpy(settings + start + 1024, "\":\"x\"}}");
    CHECK(validate(settings, why, sizeof why), "a 1024-byte name validates: '%s'", why);
    inst = open_instance(settings);
    CHECK(inst != 0, "a 1024-byte name opens");
    if (inst == 0) {
        return;
    }
    strcpy(reference, "{\"name\":\"");
    start = strlen(reference);
    for (k = 0; k < 1024; k++) {
        reference[start + k] = 'n';
    }
    strcpy(reference + start + 1024, "\"}");
    serves_bytes(inst, reference, (const uint8_t *)"x", 1);
    reference[start + 1024] = 'n';
    strcpy(reference + start + 1025, "\"}");
    CHECK(resolve(inst, reference, &kind, why, sizeof why) == T_REFUSED && kind == KIND_NOT_FOUND &&
              strcmp(why, "c holds no secret by that name") == 0,
          "a well-formed 1025-byte reference is NOT_FOUND: kind=%u '%s'", kind, why);
    close_instance(inst);
}

static void settings_at_the_existing_cap_and_diagnostic_boundaries(void) {
    static char settings[8194];
    char why[256];
    size_t start;
    void *inst;
    strcpy(settings, "{\"values\":{\"db\":\"x\"}}");
    start = strlen(settings);
    memset(settings + start, ' ', 8192 - start);
    settings[8192] = 0;
    CHECK(validate(settings, why, sizeof why), "8192-byte settings validate: '%s'", why);
    inst = open_instance(settings);
    CHECK(inst != 0, "8192-byte settings open");
    if (inst != 0) {
        size_t len;
        busbar_secret_c_instance(inst, &len);
        CHECK(len == 8192, "8192 bytes are kept whole: %zu", len);
        serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)"x", 1);
        close_instance(inst);
    }
    settings[8192] = ' ';
    settings[8193] = 0;
    refused_settings_everywhere(settings, "settings: larger than 8192 bytes, the most this plugin keeps");
    refused_settings_everywhere("{}", "settings: `values` is required");
    refused_settings_everywhere("{\"values\":{\"db\":\"x\"}} trailing", NOT_OBJECT_TEXT);
}

static void nested_extra(char *text, const char *prefix, size_t arrays) {
    size_t k, n;
    strcpy(text, prefix);
    n = strlen(text);
    for (k = 0; k < arrays; k++) text[n++] = '[';
    text[n++] = '0';
    for (k = 0; k < arrays; k++) text[n++] = ']';
    text[n++] = '}';
    text[n] = 0;
}

static void depth_and_malformed_reference_diagnostics_name_the_cause(void) {
    char text[256], why[256];
    uint32_t kind;
    size_t k;
    const char *bad[] = { "{\"name\":\"\\ud800\"}", "{\"name\":\"\\udc00\"}",
                          "{\"name\":\"db\"} trailing", "{\"name\":\"\\q\"}" };
    void *inst;
    nested_extra(text, "{\"values\":{},\"extra\":", 31);
    refused_settings_everywhere(text, ONLY_VALUES_TEXT);
    nested_extra(text, "{\"values\":{},\"extra\":", 32);
    refused_settings_everywhere(text, NOT_OBJECT_TEXT);
    inst = open_instance("{\"values\":{\"db\":\"x\"}}");
    CHECK(inst != 0, "opens for malformed references");
    if (inst == 0) {
        return;
    }
    nested_extra(text, "{\"name\":\"db\",\"extra\":", 31);
    CHECK(resolve(inst, text, &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
              strcmp(why, NAMES_ONLY_TEXT) == 0,
          "depth 32 parsed before the extra-member refusal: '%s'", why);
    nested_extra(text, "{\"name\":\"db\",\"extra\":", 32);
    CHECK(resolve(inst, text, &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
              strcmp(why, BAD_REFERENCE_OBJECT_TEXT) == 0,
          "depth 33 names the parser restriction: '%s'", why);
    for (k = 0; k < sizeof bad / sizeof bad[0]; k++) {
        CHECK(resolve(inst, bad[k], &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
                  strcmp(why, BAD_REFERENCE_OBJECT_TEXT) == 0,
              "malformed object reference names parser restrictions: '%s'", why);
    }
    close_instance(inst);
}

static void every_escape_class_decodes_into_the_answer(void) {
    static const struct {
        const char *json;
        const char *bytes;
        size_t len;
    } cases[] = {
        { "\\n", "\n", 1 }, { "\\t", "\t", 1 }, { "\\\"", "\"", 1 },
        { "\\\\", "\\", 1 }, { "\\/", "/", 1 }, { "\\b", "\b", 1 },
        { "\\f", "\f", 1 }, { "\\r", "\r", 1 }, { "\\u00e9", "\xC3\xA9", 2 },
        { "\\u20ac", "\xE2\x82\xAC", 3 }, { "\\u0000", "\0", 1 },
        { "caf\xC3\xA9", "caf\xC3\xA9", 5 },
        { "\\ud83d\\ude00", "\xF0\x9F\x98\x80", 4 },
    };
    char settings[128];
    size_t k;
    for (k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        void *inst;
        snprintf(settings, sizeof settings, "{\"values\":{\"db\":\"%s\"}}", cases[k].json);
        inst = open_instance(settings);
        CHECK(inst != 0, "escape class %zu opens", k);
        if (inst != 0) {
            serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)cases[k].bytes, cases[k].len);
            close_instance(inst);
        }
    }
}

#define REJECTED_MATERIAL "REFUSED-CREDENTIAL-c-7f3e"

/* A refused candidate is neither echoed in the FAIL detail nor left anywhere in the answer buffer. */
static void refused_candidates_are_not_echoed_or_kept(void) {
    static const struct {
        const char *settings;
        const char *why;
    } cases[] = {
        { "{\"values\":{\"db\":\"" REJECTED_MATERIAL "\",\"api\":\"k\\u00e9y\",\"bad\":7}}",
          "settings: every `values` entry must be a string" },
        { "{\"values\":{\"db\":\"" REJECTED_MATERIAL "\",\"api\":\"k\\u00e9y\"},\"values\":{}}",
          "settings: `values` is given more than once" },
        { "{\"values\":{\"db\":\"" REJECTED_MATERIAL "\",\"api\":\"k\\u00e9y\",\"db\":\"other\"}}",
          "settings: a `values` name is given more than once" },
        { "{\"values\":{\"db\":\"" REJECTED_MATERIAL "\",\"api\":\"k\\u00e9y\",\"empty\":\"\"}}",
          "settings: a `values` entry is EMPTY; a secret must be non-empty (fail-closed)" },
        { "{\"values\":{\"db\":\"" REJECTED_MATERIAL "\",\"api\":\"k\\u00e9y\"},\"extra\":{}}",
          "settings: `values` is the only setting" },
    };
    static const char *const spellings[] = { REJECTED_MATERIAL, "REFUSED-CREDENTIAL", "k\\u00e9y",
                                             "k\xC3\xA9y" };
    static const uint8_t planted[] = "before " REJECTED_MATERIAL " after";
    size_t k, j;
    uint32_t flags;
    CHECK(t_contains(planted, sizeof planted - 1, REJECTED_MATERIAL),
          "the leak search must detect planted credential bytes");
    CHECK(!t_contains((const uint8_t *)"static refusal", 14, REJECTED_MATERIAL),
          "the leak search must allow an unrelated static refusal");
    for (k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        for (flags = T_OPEN; flags <= T_VALIDATE; flags++) {
            uint8_t seen[sizeof(bb_mech_OpenOut)];
            char why[256];
            int ok;
            memset(seen, 0, sizeof seen);
            ok = t_settings(flags, t_bytes(cases[k].settings), 0, why, sizeof why, seen, sizeof seen);
            CHECK(!ok && strcmp(why, cases[k].why) == 0,
                  "a credential-bearing settings (how %u) is refused with its static reason: '%s'",
                  (unsigned)flags, why);
            for (j = 0; j < sizeof spellings / sizeof spellings[0]; j++) {
                CHECK(!t_contains(seen, sizeof seen, spellings[j]) &&
                          !t_contains((const uint8_t *)why, strlen(why), spellings[j]),
                      "the answer disclosed a configured credential spelling");
            }
        }
    }
}

static void every_escape_decodes_to_its_bytes(void) {
    static const char want[] = "q\"b\\s/\bf\fn\nr\rt\t" "\xE2\x82\xAC" "e";
    char why[256];
    void *inst = open_instance("{\"values\": {\"e\": \"q\\\"b\\\\s\\/\\bf\\fn\\nr\\rt\\t\\u20ace\"}}");
    CHECK(inst != 0, "every escape opens");
    if (inst != 0) {
        serves_bytes(inst, "{\"name\": \"e\"}", (const uint8_t *)want, sizeof want - 1);
        close_instance(inst);
    }
    CHECK(!validate("{\"values\": {\"e\": \"a\x01" "b\"}}", why, sizeof why),
          "a raw control byte inside a string is refused");
    CHECK(!validate("{\"values\": {\"e\": \"\\u12g4\"}}", why, sizeof why),
          "a bad hex digit in a \\u escape is refused");
}

static char deep[20100];

static void nest(size_t n, const char *open_, const char *inner, const char *close_) {
    size_t k;
    strcpy(deep, open_);
    for (k = 0; k < n; k++) {
        strcat(deep, "[");
    }
    strcat(deep, inner);
    for (k = 0; k < n; k++) {
        strcat(deep, "]");
    }
    strcat(deep, close_);
}

static void nesting_is_capped(void) {
    char why[256];
    uint32_t kind;
    void *inst;
    nest(31, "{\"values\": {\"db\": \"x\"}, \"x\": ", "", "}");
    CHECK(!validate(deep, why, sizeof why) && strcmp(why, ONLY_VALUES_TEXT) == 0,
          "32 containers deep parses (refused as another setting): '%s'", why);
    nest(31, "{\"values\": {\"db\": \"x\"}, \"x\": ", "0", "}");
    CHECK(!validate(deep, why, sizeof why) && strcmp(why, ONLY_VALUES_TEXT) == 0,
          "32 containers deep parses whatever the innermost holds: '%s'", why);
    nest(32, "{\"values\": {\"db\": \"x\"}, \"x\": ", "", "}");
    CHECK(!validate(deep, why, sizeof why) && strcmp(why, NOT_OBJECT_TEXT) == 0,
          "33 containers deep are refused even when the innermost is empty: '%s'", why);
    nest(31, "{\"values\": {\"db\": \"x\"}, \"x\": ", "{}", "}");
    CHECK(!validate(deep, why, sizeof why) && strcmp(why, NOT_OBJECT_TEXT) == 0,
          "an empty object as the 33rd container is refused: '%s'", why);
    nest(32, "{\"values\": {\"db\": \"x\"}, \"x\": ", "0", "}");
    CHECK(!validate(deep, why, sizeof why) && strcmp(why, NOT_OBJECT_TEXT) == 0,
          "33 containers deep are refused when the innermost holds a scalar: '%s'", why);
    nest(33, "{\"values\": {\"db\": \"x\"}, \"x\": ", "", "}");
    CHECK(!validate(deep, why, sizeof why) && strcmp(why, NOT_OBJECT_TEXT) == 0,
          "past the depth cap is refused as not parseable: '%s'", why);
    inst = open_instance("{\"values\": {\"db\": \"one\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    nest(32, "{\"name\": \"db\", \"x\": ", "", "}");
    CHECK(resolve(inst, deep, &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
              strcmp(why, BAD_REFERENCE_OBJECT_TEXT) == 0,
          "a reference 33 containers deep, innermost empty, names the depth: kind=%u '%s'", kind, why);
    nest(10000, "{\"name\": \"db\", \"x\": ", "", "}");
    CHECK(resolve(inst, deep, &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
              strcmp(why, BAD_REFERENCE_OBJECT_TEXT) == 0,
          "a reference nested 10000 deep is refused: kind=%u '%s'", kind, why);
    close_instance(inst);
}

static void the_decoding_scratch_is_wiped(void) {
    char why[256];
    busbar_secret_c_reset_scratch_check();
    CHECK(validate("{\"values\":{\"api\":\"k\\ud83d\\udca9y\"}}", why, sizeof why),
          "the surrogate pair validates: %s", why);
    CHECK(busbar_secret_c_scratch_is_cleared(),
          "successful decoding clears its live code point, surrogate, hex and encoded scratch");
    busbar_secret_c_reset_scratch_check();
    CHECK(!validate("{\"values\":{\"api\":\"k\\ud83dX\"}}", why, sizeof why),
          "an incomplete surrogate is refused");
    CHECK(busbar_secret_c_scratch_is_cleared(),
          "failed decoding clears its live code point, surrogate, hex and encoded scratch");
}

static void raw_bytes_must_be_utf8(void) {
    static const char *const refused[] = {
        "\xFF", "\x80", "\xC0\x80", "\xC1\x81", "\xC3", "\xE2\x82", "\xE0\x80\x80",
        "\xED\xA0\x80", "\xED\xBF\xBF", "\xF0\x80\x80\x80", "\xF4\x90\x80\x80",
        "\xF5\x80\x80\x80", "\xF8\x88\x80\x80\x80", "a\xC3(b",
    };
    static const char *const served[] = {
        "\xC3\xA9", "\xE2\x82\xAC", "\xED\x9F\xBF", "\xEE\x80\x80", "\xEF\xBF\xBF",
        "\xF0\x9F\x98\x80", "\xF4\x8F\xBF\xBF", "\xC2\x80",
    };
    char text[128], why[256];
    size_t k;
    uint32_t kind;
    void *inst;
    for (k = 0; k < sizeof refused / sizeof refused[0]; k++) {
        snprintf(text, sizeof text, "{\"values\":{\"db\":\"%s\"}}", refused[k]);
        refused_settings_everywhere(text, NOT_OBJECT_TEXT);
        snprintf(text, sizeof text, "{\"values\":{\"%s\":\"x\"}}", refused[k]);
        refused_settings_everywhere(text, NOT_OBJECT_TEXT);
    }
    for (k = 0; k < sizeof served / sizeof served[0]; k++) {
        snprintf(text, sizeof text, "{\"values\":{\"db\":\"%s\",\"%s\":\"n\"}}", served[k], served[k]);
        inst = open_instance(text);
        CHECK(inst != 0, "valid raw UTF-8 %zu opens", k);
        if (inst == 0) {
            continue;
        }
        serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)served[k], strlen(served[k]));
        snprintf(text, sizeof text, "{\"name\":\"%s\"}", served[k]);
        serves_bytes(inst, text, (const uint8_t *)"n", 1);
        close_instance(inst);
    }
    inst = open_instance("{\"values\":{\"db\":\"x\"}}");
    CHECK(inst != 0, "opens for an invalid UTF-8 reference");
    if (inst != 0) {
        CHECK(resolve(inst, "{\"name\":\"\xED\xA0\x80\"}", &kind, why, sizeof why) == T_REFUSED &&
                  kind == KIND_INVALID,
              "a reference naming invalid UTF-8 is INVALID: %u '%s'", (unsigned)kind, why);
        close_instance(inst);
    }
}

static void every_json_whitespace_separates_tokens(void) {
    void *inst = open_instance("\r\n{\r\n\t\"values\"\t:\n{\n\t\t\"db\" :\t\"x\",\r\n\t\t\"api\"\n:\r"
                                     "\"y\"\n\t}\r\n}\n\t ");
    CHECK(inst != 0, "settings separated by tab, CR and LF open");
    if (inst == 0) {
        return;
    }
    serves_bytes(inst, "\n{\r\n\t\"name\"\t:\n\"api\"\r\n}\t", (const uint8_t *)"y", 1);
    close_instance(inst);
}

/* Well-formed JSON values of every type: the settings parse whole, and the refusal names the
 * entry type (or the extra member), never the grammar. */
static void every_json_value_type_parses_before_the_settings_rules(void) {
    static const char *const values[] = {
        "true", "false", "null", "0", "-0", "-12", "3.25", "-0.5e+10", "1E-3", "2e7",
        "[]", "[ 1 , \"a\" , [true, null] ]", "{}", "{ \"k\" : { \"j\" : null } , \"m\" : [1,2] }",
    };
    char text[256], why[256];
    uint32_t kind;
    size_t k;
    void *inst;
    for (k = 0; k < sizeof values / sizeof values[0]; k++) {
        snprintf(text, sizeof text, "{\"values\":{\"db\":%s}}", values[k]);
        refused_settings_everywhere(text, NOT_STRINGS_TEXT);
        snprintf(text, sizeof text, "{\"values\":{\"db\":\"x\"},\"extra\":%s}", values[k]);
        refused_settings_everywhere(text, ONLY_VALUES_TEXT);
    }
    inst = open_instance("{\"values\":{\"db\":\"x\"}}");
    CHECK(inst != 0, "opens for references with extra members of every type");
    if (inst == 0) {
        return;
    }
    for (k = 0; k < sizeof values / sizeof values[0]; k++) {
        snprintf(text, sizeof text, "{\"extra\":%s,\"name\":\"db\"}", values[k]);
        CHECK(resolve(inst, text, &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
                  strcmp(why, NAMES_ONLY_TEXT) == 0,
              "an extra member holding %s is refused as extra: %u '%s'", values[k], (unsigned)kind, why);
    }
    close_instance(inst);
}

/* Text cut off mid-token is handed over in a heap buffer of exactly its length, with no NUL after
 * it, so a read past the end is caught by AddressSanitizer (see README). */
static void refused_exact_everywhere(const char *text) {
    size_t n = strlen(text);
    uint8_t *exact = malloc(n);
    char why[256];
    bb_mech_Blob b;
    CHECK(exact != 0, "allocates");
    if (exact == 0) {
        return;
    }
    memcpy(exact, text, n);
    b.ptr = exact;
    b.len = n;
    CHECK(!open_bytes(b, T_VALIDATE, 0, why, sizeof why) && strcmp(why, NOT_OBJECT_TEXT) == 0,
          "cut-off settings are malformed: '%s'", text);
    free(exact);
}

/* Ill-formed JSON is refused as malformed wherever it sits, including text cut off mid-token. */
static void malformed_json_tokens_are_refused_as_malformed(void) {
    static const char *const values[] = {
        "tru", "fals", "nul", "nulL", "trUe", "-", "-x", "+1", "1.", "1.e5", "1e", "1e+", "01",
        "[1 2]", "[1,]", "[", "{\"k\" 1}", "{\"k\":1 \"j\":2}", "{1:2}", "{\"k\":}",
        "\"\\uD800\\uZZZZ\"", "\"\\uD800\\u12\"",
    };
    static const char *const truncated[] = {
        "{\"values\":{\"db\":\"abc", "{\"values\":{\"db\":\"\\", "{\"values\":{\"db\":\"\\u12",
        "{\"values\":{\"db\":\"\xE2\x82", "{\"values\":{\"db\":\"\xF0\x9F\x98",
        "{\"values\":{\"db\":\"\\uD83D\\uDE0", "{\"values\":{\"db\":tr", "{\"values\":{\"db\":",
    };
    char text[256], why[256];
    uint32_t kind;
    size_t k;
    void *inst;
    for (k = 0; k < sizeof values / sizeof values[0]; k++) {
        snprintf(text, sizeof text, "{\"values\":{\"db\":%s}}", values[k]);
        refused_settings_everywhere(text, NOT_OBJECT_TEXT);
    }
    for (k = 0; k < sizeof truncated / sizeof truncated[0]; k++) {
        refused_exact_everywhere(truncated[k]);
    }
    inst = open_instance("{\"values\":{\"db\":\"x\"}}");
    CHECK(inst != 0, "opens for malformed references");
    if (inst == 0) {
        return;
    }
    for (k = 0; k < sizeof values / sizeof values[0]; k++) {
        snprintf(text, sizeof text, "{\"name\":\"db\",\"extra\":%s}", values[k]);
        CHECK(resolve(inst, text, &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
                  strcmp(why, BAD_REFERENCE_OBJECT_TEXT) == 0,
              "a reference holding %s is malformed: %u '%s'", values[k], (unsigned)kind, why);
    }
    CHECK(resolve(inst, "{\"name\":\"d", &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
              strcmp(why, BAD_REFERENCE_OBJECT_TEXT) == 0,
          "a reference cut off inside the name is malformed: %u '%s'", (unsigned)kind, why);
    serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)"x", 1);
    close_instance(inst);
}

/* Bytes with a length but no pointer are not an object: refused, never dereferenced. */
static void a_null_pointer_with_a_length_is_refused(void) {
    char why[256];
    uint32_t kind;
    size_t got;
    void *inst;
    CHECK(!open_bytes(blob_of(NULL, 16), T_VALIDATE, 0, why, sizeof why) &&
              strcmp(why, NOT_OBJECT_TEXT) == 0,
          "open refuses a NULL pointer with a length as not an object: '%s'", why);
    inst = open_instance("{\"values\":{\"db\":\"x\"}}");
    CHECK(inst != 0, "opens for a NULL reference pointer");
    if (inst == 0) {
        return;
    }
    CHECK(resolve_bytes(inst, blob_of(NULL, 13), 0, 0, &got, &kind, why, sizeof why) == T_REFUSED &&
              kind == KIND_INVALID && strcmp(why, "secret settings are not a JSON object") == 0,
          "resolve refuses a NULL reference pointer with a length as not an object: '%s'", why);
    close_instance(inst);
}

static char long_key_text[1300];

/* A key longer than any name is still a key. Settings refuse it as an extra setting; a reference
 * steps over it to find `name` (were it read as malformed, `name` would be missed), and refuses it
 * as an extra member wherever it sits. */
static void a_key_longer_than_any_name_is_an_extra_member(void) {
    char why[256];
    uint32_t kind;
    size_t n;
    void *inst;
    strcpy(long_key_text, "{\"");
    n = strlen(long_key_text);
    memset(long_key_text + n, 'k', 1100);
    strcpy(long_key_text + n + 1100, "\":1,\"values\":{\"db\":\"x\"}}");
    refused_settings_everywhere(long_key_text, ONLY_VALUES_TEXT);
    inst = open_instance("{\"values\":{\"db\":\"x\"}}");
    CHECK(inst != 0, "opens for a long reference key");
    if (inst == 0) {
        return;
    }
    strcpy(long_key_text + n + 1100, "\":\"db\",\"name\":\"db\"}");
    CHECK(resolve(inst, long_key_text, &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
              strcmp(why, NAMES_ONLY_TEXT) == 0,
          "a long extra key before `name` is refused as extra: %u '%s'", (unsigned)kind, why);
    strcpy(long_key_text, "{\"name\":\"db\",\"");
    n = strlen(long_key_text);
    memset(long_key_text + n, 'k', 1100);
    strcpy(long_key_text + n + 1100, "\":\"db\"}");
    CHECK(resolve(inst, long_key_text, &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
              strcmp(why, NAMES_ONLY_TEXT) == 0,
          "a long extra key after `name` is refused as extra: %u '%s'", (unsigned)kind, why);
    close_instance(inst);
}

static void the_plain_byte_table_is_printable_ascii_but_quote_and_backslash(void) {
    unsigned b;
    for (b = 0; b < 256; b++) {
        int want = b >= 0x20 && b < 0x80 && b != '"' && b != '\\';
        CHECK(busbar_secret_c_plain_byte(b) == want, "byte 0x%02x: plain %d, want %d", b,
              busbar_secret_c_plain_byte(b), want);
    }
}

/* The instance keeps exactly its settings, as given, and close wipes every byte of them. */
static void the_instance_keeps_exactly_its_settings(void) {
    static char long_settings[6000];
    size_t len, n;
    const uint8_t *mem;
    void *inst;
    n = (size_t)snprintf(long_settings, sizeof long_settings, "{\"values\": {\"db\": \"");
    memset(long_settings + n, 'q', 1000);
    n += 1000;
    snprintf(long_settings + n, sizeof long_settings - n, "\", \"api\": \"k3y\"}}");
    inst = open_instance(long_settings);
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    mem = busbar_secret_c_instance(inst, &len);
    CHECK(len == strlen(long_settings) && memcmp(mem, long_settings, len) == 0,
          "the instance holds its settings byte for byte");
    close_instance(inst);
    CHECK(busbar_secret_c_last_close_wiped() == 1, "close: every kept byte is zero before the free");
}

static char many_names[8300];

static size_t many_names_text(size_t count, size_t again, int escaped) {
    size_t n = (size_t)snprintf(many_names, sizeof many_names, "{\"values\":{");
    size_t k;
    for (k = 0; k < count; k++) {
        n += (size_t)snprintf(many_names + n, sizeof many_names - n, "%s\"n%04u\":\"v\"", k ? "," : "",
                              (unsigned)k);
    }
    if (again < count) {
        n += (size_t)snprintf(many_names + n, sizeof many_names - n,
                              escaped ? ",\"\\u006e%04u\":\"v\"" : ",\"n%04u\":\"v\"", (unsigned)again);
    }
    n += (size_t)snprintf(many_names + n, sizeof many_names - n, "}}");
    return n;
}

static void a_name_given_twice_among_many_is_refused(void) {
    static const size_t again[] = { 0, 1, 7, 100, 333, 598 };
    char why[256];
    size_t k;
    many_names_text(599, 599, 0);
    CHECK(validate(many_names, why, sizeof why), "599 distinct names validate: %s", why);
    for (k = 0; k < sizeof again / sizeof again[0]; k++) {
        int escaped;
        for (escaped = 0; escaped < 2; escaped++) {
            many_names_text(599, again[k], escaped);
            CHECK(!validate(many_names, why, sizeof why) &&
                      strcmp(why, "settings: a `values` name is given more than once") == 0,
                  "name %u given again last (escaped %d) is refused: '%s'", (unsigned)again[k], escaped,
                  why);
        }
    }
}

static void plain_and_escaped_materials_decode_alike(void) {
    void *inst = open_instance(
        "{\"values\": {\"raw\": \"k\xc3\xa9y \xf0\x9f\x92\xa9\", \"esc\": \"k\\u00e9y \\ud83d\\udca9\","
        " \"tail\": \"abc\\n\", \"head\": \"\\tabc\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    serves_bytes(inst, "{\"name\": \"raw\"}", (const uint8_t *)"k\xc3\xa9y \xf0\x9f\x92\xa9", 9);
    serves_bytes(inst, "{\"name\": \"esc\"}", (const uint8_t *)"k\xc3\xa9y \xf0\x9f\x92\xa9", 9);
    serves_bytes(inst, "{\"name\": \"tail\"}", (const uint8_t *)"abc\n", 4);
    serves_bytes(inst, "{\"name\": \"head\"}", (const uint8_t *)"\tabc", 4);
    close_instance(inst);
}

static void reference_refusals_keep_their_order(void) {
    static const struct {
        const char *reference;
        const char *why;
    } cases[] = {
        { "{\"x\": 1}", "missing or non-string `name` in secret reference settings" },
        { "{\"x\": 1, \"name\": \"db\"}", NAMES_ONLY_TEXT },
        { "{\"name\": \"db\", \"x\": 1, \"name\": \"db\"}", NAMES_ONLY_TEXT },
        { "{\"name\": \"db\", \"name\": \"db\", \"x\": 1}", NAMES_ONLY_TEXT },
        { "{\"name\": 1, \"name\": \"db\"}", "c secret reference names settings.name once (fail-closed)" },
        { "{\"n\\u0061me\": \"db\", \"name\": \"db\"}",
          "c secret reference names settings.name once (fail-closed)" },
        { "{\"x\": {\"name\": \"db\"}}", "missing or non-string `name` in secret reference settings" },
    };
    char why[256];
    uint32_t kind;
    size_t k;
    void *inst = open_instance("{\"values\": {\"db\": \"s3cr3t\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    for (k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        CHECK(resolve(inst, cases[k].reference, &kind, why, sizeof why) == T_REFUSED &&
                  kind == KIND_INVALID && strcmp(why, cases[k].why) == 0,
              "%s: kind=%u '%s'", cases[k].reference, kind, why);
    }
    CHECK(resolve(inst, "{\"n\\u0061me\": \"d\\u0062\"}", &kind, why, sizeof why) == T_OK,
          "an escaped `name` key and value resolve: '%s'", why);
    close_instance(inst);
}

/* check judges one reference's grammar, with no instance, in the words resolve refuses it in; a name
 * that only names nothing kept passes (only an instance can say what it holds). */
static void check_judges_a_reference_alone(void) {
    static const struct {
        const char *reference;
        const char *why; /* NULL: passes */
    } cases[] = {
        { "{\"name\": \"db\"}", NULL },
        { "{\"name\": \"nothing-kept-by-this-name\"}", NULL },
        { "{\"n\\u0061me\": \"d\\u0062\"}", NULL },
        { "", "missing or non-string `name` in secret reference settings" },
        { "{}", "missing or non-string `name` in secret reference settings" },
        { "[]", "secret settings are not a JSON object" },
        { "{\"name\": \"\"}", "`name` in secret reference settings must not be blank" },
        { "{\"x\": 1, \"name\": \"db\"}", NAMES_ONLY_TEXT },
        { "{\"name\": \"db\", \"name\": \"db\"}", "c secret reference names settings.name once (fail-closed)" },
        { "{\"name\": \"db\"", BAD_REFERENCE_OBJECT_TEXT },
    };
    char why[256];
    size_t k;
    for (k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        bb_mech_RawOutcome r = t_check(t_bytes(cases[k].reference), why, sizeof why);
        if (cases[k].why == NULL) {
            CHECK(r == BB_MECH_Outcome_Ready, "%s passes check: '%s'", cases[k].reference, why);
        } else {
            CHECK(r == BB_MECH_Outcome_Failed && strcmp(why, cases[k].why) == 0,
                  "%s fails check: outcome %u '%s'", cases[k].reference, (unsigned)r, why);
        }
    }
}

int main(void) {
    a_resolve_leaves_no_copy_behind();
    a_value_over_the_host_buffer_is_a_short_answer();
    settings_are_judged_whole();
    references_name_only_a_non_empty_name();
    instances_are_independent();
    a_value_at_the_cap_is_served();
    every_kept_name_can_be_resolved();
    a_reference_names_name_once_as_a_string();
    a_surrogate_pair_decodes_to_utf8();
    instance_settings_use_the_shared_grammar();
    reference_refusals_use_the_vault_grammar();
    resolve_refuses_empty_material_in_the_shared_words();
    prefix_and_escaped_names_resolve_their_own_material();
    names_at_and_beyond_the_existing_cap();
    settings_at_the_existing_cap_and_diagnostic_boundaries();
    depth_and_malformed_reference_diagnostics_name_the_cause();
    every_escape_class_decodes_into_the_answer();
    refused_candidates_are_not_echoed_or_kept();
    every_escape_decodes_to_its_bytes();
    nesting_is_capped();
    the_decoding_scratch_is_wiped();
    raw_bytes_must_be_utf8();
    every_json_whitespace_separates_tokens();
    every_json_value_type_parses_before_the_settings_rules();
    malformed_json_tokens_are_refused_as_malformed();
    a_null_pointer_with_a_length_is_refused();
    a_key_longer_than_any_name_is_an_extra_member();
    the_plain_byte_table_is_printable_ascii_but_quote_and_backslash();
    the_instance_keeps_exactly_its_settings();
    a_name_given_twice_among_many_is_refused();
    plain_and_escaped_materials_decode_alike();
    reference_refusals_keep_their_order();
    check_judges_a_reference_alone();
    return t_done("secret-c unit");
}
