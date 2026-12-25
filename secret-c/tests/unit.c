/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Busbar Inc and contributors
 *
 * The plugin's own rules, driven through its MIN-3 entries by the C test host (host.h): the settings
 * grammar and its refusals (open, and open DRY_RUN, which is the old `validate`), the reference grammar
 * and its refusals, decoding, caps, and custody (what is kept, what is wiped). The header-level answers
 * (stamp, describe, the entry table) are c_header_admit.c's.
 *
 * TEST-VALUE (ported from the old door's unit.c): every case the MIN-3 entries still have is kept with
 * its exact texts. Dropped, each because its subject is gone from the ABI: refresh (a reload opens a new
 * instance; the race, refused-refresh and shorter-refresh-tail cases), release/lease and `check` (no such
 * entries), the one-instance rule (instances are independent now: see instances_are_independent), the
 * host-supplied value buffer and its short answer (the answer grows through bb_host.grow: see
 * a_value_over_the_first_buffer_grows_the_answer), and the old in/out struct framing (short, NULL and
 * foreign in/out frames: MIN-3 passes bb_bytes and a host-owned bb_raw_out). a_name_at_the_cap_is_served
 * was the same assertions as names_at_and_beyond_the_existing_cap and the_settings_cap_is_enforced the
 * same as settings_at_the_existing_cap; each pair is one case now.
 */
#define _POSIX_C_SOURCE 200809L
#include "busbar_plugin.h"
#include <pthread.h>
#include <stdlib.h>

/* The plugin's allocations: counted, the last one's block and size kept (so a close wipe is held to the
 * size open allocated, not to the wipe's own arithmetic), and the next one failed on request. */
static size_t plugin_alloc_calls;
static int plugin_alloc_fail_next;
static const void *plugin_last_alloc;
static size_t plugin_last_alloc_size;
static void *unit_plugin_malloc(size_t n) {
    void *p;
    plugin_alloc_calls++;
    if (plugin_alloc_fail_next) {
        plugin_alloc_fail_next = 0;
        return 0;
    }
    p = malloc(n);
    plugin_last_alloc = p;
    plugin_last_alloc_size = n;
    return p;
}

/* One translation unit with the plugin source, in unit mode. */
#ifndef BUSBAR_CPLUGIN_UNIT_MODE
#define BUSBAR_CPLUGIN_UNIT_MODE
#endif
#define malloc(n) unit_plugin_malloc(n)
#include "busbar_secret_c.c"
#undef malloc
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

static const bb_plugin *plugin(void) { return busbar_plugin(); }
static const bb_entry *vt(void) { return plugin()->table; }

/* open over exactly these bytes; 1 when BB_OK. A refusal must be exactly one FAIL, REFUSED CONFIG,
 * whose detail lands in why. DRY_RUN answers no records; a real open exactly one INSTANCE. */
static int open_bytes(bb_bytes config, uint32_t flags, const void **inst, char *why, size_t cap) {
    bb_raw_out o = t_out(BB_RAW_OUT_MIN);
    uint32_t status = 0, code = 0;
    bb_status s = t_open(plugin(), config, flags, &o);
    int ok = 0;
    why[0] = 0;
    if (inst) {
        *inst = 0;
    }
    if (s == BB_OK) {
        if (flags & BB_OPEN_DRY_RUN) {
            CHECK(o.len == 0, "a DRY_RUN open answers no records: len %zu", o.len);
        } else {
            const uint8_t *body;
            uint32_t len;
            bb_instance_rec rec;
            CHECK(t_records(&o) == 1 && t_only(&o, BB_TAG_INSTANCE, &body, &len) && len == sizeof rec,
                  "an open answers exactly one INSTANCE");
            if (t_only(&o, BB_TAG_INSTANCE, &body, &len) && len == sizeof rec) {
                memcpy(&rec, body, sizeof rec);
                if (inst) {
                    *inst = (const void *)(uintptr_t)rec.inst;
                }
            }
        }
        ok = 1;
    } else {
        CHECK(s == BB_REFUSED && t_fail(&o, &status, &code, why, cap) && status == BB_REFUSED &&
                  code == BB_R_CONFIG,
              "a refused open is one FAIL, REFUSED CONFIG: status %u code %u", (unsigned)status,
              (unsigned)code);
    }
    t_free(&o);
    return ok;
}

static int validate(const char *settings, char *why, size_t cap) {
    return open_bytes(t_bytes(settings), BB_OPEN_DRY_RUN, 0, why, cap);
}

static const void *open_instance(const char *settings) {
    char why[256] = { 0 };
    const void *inst = 0;
    open_bytes(t_bytes(settings), 0, &inst, why, sizeof why);
    return inst;
}

static int open_text(const char *settings, char *why, size_t cap) {
    const void *inst = 0;
    if (!open_bytes(t_bytes(settings), 0, &inst, why, cap)) {
        return 0;
    }
    if (inst) {
        plugin()->close(inst);
    }
    return 1;
}

static void close_instance(const void *inst) {
    CHECK(plugin()->close(inst) == BB_OK, "close is BB_OK");
}

/* resolve over exactly this request. On BB_OK the answer must be exactly one VALUE, copied into buf;
 * on a refusal or failure exactly one FAIL, whose code becomes kind. */
static int resolve_request(const void *inst, bb_bytes request, uint8_t *buf, size_t buf_cap,
                           size_t *got, uint32_t *kind, char *why, size_t cap) {
    bb_raw_out o = t_out(BB_RAW_OUT_MIN);
    uint32_t status = 0, code = 0;
    bb_status s = t_resolve(vt(), inst, request, &o);
    int r = T_BAD_ANSWER;
    why[0] = 0;
    *kind = KIND_NONE;
    *got = 0;
    if (s == BB_OK) {
        const uint8_t *body;
        uint32_t len;
        if (t_records(&o) == 1 && t_only(&o, BB_TAG_SECRET_VALUE, &body, &len)) {
            *got = len;
            if (buf != 0 && len <= buf_cap) {
                memcpy(buf, body, len);
            }
            r = T_OK;
        }
    } else if (s == BB_FAULT) {
        r = T_FAULT;
    } else if (t_fail(&o, &status, &code, why, cap) && status == s) {
        r = s == BB_REFUSED ? T_REFUSED : T_FAILED;
        *kind = code == BB_R_INVALID && s == BB_REFUSED       ? KIND_INVALID
                : code == BB_R_NOT_FOUND && s == BB_REFUSED   ? KIND_NOT_FOUND
                : code == BB_F_INTERNAL && s == BB_FAILED     ? KIND_INTERNAL
                                                              : KIND_NONE;
    }
    t_free(&o);
    return r;
}

/* resolve over exactly these reference settings bytes, sent as the loader sends them: one CONFIG
 * record. */
static int resolve_bytes(const void *inst, bb_bytes reference, uint8_t *buf, size_t buf_cap,
                         size_t *got, uint32_t *kind, char *why, size_t cap) {
    bb_bytes request = t_config_request(reference);
    int r = resolve_request(inst, request, buf, buf_cap, got, kind, why, cap);
    t_drop_request(request);
    return r;
}

static int resolve(const void *inst, const char *reference, uint32_t *kind, char *why, size_t cap) {
    size_t got;
    return resolve_bytes(inst, t_bytes(reference), 0, 0, &got, kind, why, cap);
}

static void serves_bytes(const void *inst, const char *reference, const uint8_t *expected, size_t len) {
    static uint8_t buf[2048];
    char why[256] = { 0 };
    uint32_t kind;
    size_t got;
    int r = resolve_bytes(inst, t_bytes(reference), buf, sizeof buf, &got, &kind, why, sizeof why);
    CHECK(r == T_OK && got == len && memcmp(buf, expected, len) == 0,
          "resolved bytes differ: outcome %d len %zu '%s'", r, got, why);
    memset(buf, 0, sizeof buf);
}

/* The instance's kept settings (the plugin source is this translation unit, so its struct is in reach). */
static uint8_t *kept(const void *inst, size_t *len) {
    const struct instance *s = inst;
    *len = s->settings_len;
    return (uint8_t *)(uintptr_t)instance_settings(s);
}

static int held_copies(const void *inst, const char *needle) {
    const struct instance *s = (const struct instance *)(uintptr_t)inst;
    const uint8_t *mem = (const uint8_t *)s;
    size_t len = instance_size(s->slot_count, s->settings_len);
    size_t n = strlen(needle), k;
    int copies = 0;
    for (k = 0; k + n <= len; k++) {
        if (memcmp(mem + k, needle, n) == 0) {
            copies++;
        }
    }
    return copies;
}

/* The size open allocated for this instance, which must be the plugin's last allocation. */
static size_t allocated_for(const void *inst) {
    int last = inst != 0 && inst == plugin_last_alloc;
    CHECK(last, "the instance is the plugin's last allocation");
    return last ? plugin_last_alloc_size : 0;
}

/* close, holding the wipe to every byte open allocated: a shorter wipe frees kept bytes unwiped. */
static void close_wiped(const void *inst, size_t allocated, const char *what) {
    last_close_wiped = -1;
    last_close_wiped_len = 0;
    close_instance(inst);
    CHECK(last_close_wiped == 1 && allocated != 0 && last_close_wiped_len == allocated,
          "%s: close zeroes all %zu allocated bytes before the free: wiped %d over %zu bytes", what,
          allocated, last_close_wiped, last_close_wiped_len);
}

static void refused_settings_everywhere(const char *settings, const char *expected) {
    char why[256] = { 0 };
    CHECK(!validate(settings, why, sizeof why) && strcmp(why, expected) == 0,
          "DRY_RUN refusal: '%s'", why);
    CHECK(!open_text(settings, why, sizeof why) && strcmp(why, expected) == 0, "open refusal: '%s'",
          why);
}

#define CANARY "ZEROIZE-CANARY-c-7f3e"
#define ESCAPED_CANARY "\\u005aEROIZE-CANARY-c-7f3e"

/* The value lands in the answer only: resolve performs no heap allocations, leaves no decoded copy
 * in the instance allocation, and close wipes the kept settings before freeing them. */
static void a_resolve_leaves_no_copy_behind(void) {
    const void *inst = open_instance("{\"values\": {\"db\": \"ZEROIZE-CANARY-c-7f3e\"}}");
    const void *esc;
    size_t allocs_before, allocated;
    CHECK(inst != 0, "opens");
    if (inst != 0) {
        allocated = allocated_for(inst);
        CHECK(held_copies(inst, CANARY) == 1, "the instance holds the value once: %d",
              held_copies(inst, CANARY));
        allocs_before = plugin_alloc_calls;
        serves_bytes(inst, "{\"name\": \"db\"}", (const uint8_t *)CANARY, strlen(CANARY));
        CHECK(plugin_alloc_calls == allocs_before,
              "resolve allocated %zu heap blocks", plugin_alloc_calls - allocs_before);
        CHECK(held_copies(inst, CANARY) == 1, "resolve left a copy in the plugin: %d copies",
              held_copies(inst, CANARY));
        close_wiped(inst, allocated, "plain settings");
    }

    esc = open_instance("{\"values\": {\"db\": \"\\u005aEROIZE-CANARY-c-7f3e\"}}");
    CHECK(esc != 0, "escaped canary opens");
    if (esc != 0) {
        allocated = allocated_for(esc);
        CHECK(held_copies(esc, CANARY) == 0, "escaped settings hold no decoded canary: %d",
              held_copies(esc, CANARY));
        allocs_before = plugin_alloc_calls;
        serves_bytes(esc, "{\"name\": \"db\"}", (const uint8_t *)CANARY, strlen(CANARY));
        CHECK(plugin_alloc_calls == allocs_before,
              "escaped resolve allocated %zu heap blocks", plugin_alloc_calls - allocs_before);
        CHECK(held_copies(esc, CANARY) == 0, "escaped resolve retained decoded canary: %d copies",
              held_copies(esc, CANARY));
        close_wiped(esc, allocated, "escaped settings");
    }
}

/* The value the grow cases serve: 1000 bytes, under MATERIAL_CAP. Its VALUE record is its head and the value
 * padded to 8. It outgrows the host's first buffer exactly when that record is larger than BB_RAW_OUT_MIN. */
#define GROW_VALUE_LEN 1000u
#define GROW_VALUE_RECORD (sizeof(bb_rec_head) + ((GROW_VALUE_LEN + 7u) & ~7u))
#define GROW_VALUE_OUTGROWS (GROW_VALUE_RECORD > (size_t)BB_RAW_OUT_MIN)

/* A value larger than the host's first buffer grows the answer through bb_host.grow and is written
 * whole; when the host refuses to grow, the answer is FAILED INTERNAL with the partial answer zeroed. A value
 * that fits the first buffer is served without asking. Which of the two a 1000-byte value is follows
 * BB_RAW_OUT_MIN, so this case holds whatever the contract names as the first buffer. */
static void a_value_over_the_first_buffer_grows_the_answer(void) {
    static char settings[1200];
    bb_raw_out o;
    uint32_t status = 0, code = 0;
    char why[256] = { 0 };
    const uint8_t *body;
    uint32_t len;
    bb_status s;
    const void *inst;
    bb_bytes request;
    size_t n = (size_t)snprintf(settings, sizeof settings, "{\"values\": {\"db\": \"");
    memset(settings + n, 'g', GROW_VALUE_LEN);
    snprintf(settings + n + GROW_VALUE_LEN, sizeof settings - n - GROW_VALUE_LEN, "\"}}");
    inst = open_instance(settings);
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    /* The host's first buffer is BB_RAW_OUT_MIN bytes, never less (busbar_plugin.h): the old fixture handed 16,
     * which no host does and which bb_fail, written to fit the first buffer, cannot answer in. Whether this
     * 1000-byte value outgrows the first buffer is decided by the contract's constant, not by this file. */
    o = t_out(BB_RAW_OUT_MIN);
    T_SEEN.grows = 0;
    request = t_config_request(t_bytes("{\"name\": \"db\"}"));
    s = t_resolve(vt(), inst, request, &o);
    t_drop_request(request);
    CHECK(s == BB_OK && t_only(&o, BB_TAG_SECRET_VALUE, &body, &len) && len == GROW_VALUE_LEN &&
              body[0] == 'g' && body[GROW_VALUE_LEN - 1] == 'g',
          "a %u-byte value is written whole into a first buffer of %u: status %u",
          (unsigned)GROW_VALUE_LEN, (unsigned)BB_RAW_OUT_MIN, (unsigned)s);
    CHECK(GROW_VALUE_OUTGROWS ? T_SEEN.grows >= 1 : T_SEEN.grows == 0,
          "grow is asked exactly when the record outgrows the first buffer: grows %d", T_SEEN.grows);
    CHECK(t_records(&o) == 1, "the VALUE record is padded with zeros to 8");
    t_free(&o);

    o = t_out(BB_RAW_OUT_MIN);
    T_SEEN.grows = 0;
    T_SEEN.grow_cap = 512;
    request = t_config_request(t_bytes("{\"name\": \"db\"}"));
    s = t_resolve(vt(), inst, request, &o);
    t_drop_request(request);
    T_SEEN.grow_cap = 0;
    if (GROW_VALUE_OUTGROWS) {
        CHECK(s == BB_FAILED && t_fail(&o, &status, &code, why, sizeof why) &&
                  code == BB_F_INTERNAL &&
                  strcmp(why, "resolve: the value does not fit the answer") == 0,
              "a value the host will not grow for is FAILED INTERNAL: status %u '%s'", (unsigned)s,
              why);
        CHECK(!t_contains(o.ptr, o.cap, "gggggggg"), "nothing of the value is left in the answer");
    } else {
        /* The largest value this plugin can hold fits the first buffer, so a host that refuses every grow
         * is never asked and the value is served. */
        CHECK(s == BB_OK && T_SEEN.grows == 0 && t_only(&o, BB_TAG_SECRET_VALUE, &body, &len) &&
                  len == GROW_VALUE_LEN,
              "a value that fits the first buffer never asks a refusing host to grow: status %u grows %d",
              (unsigned)s, T_SEEN.grows);
        (void)status;
        (void)code;
        (void)why;
    }
    t_free(&o);
    close_instance(inst);
}

/* The one call shape (core 2.0): a call that does not carry what the method reads is a host defect and is
 * answered FAULT with nothing written; fields a later host appends past what this plugin reads are ignored. */
static void a_call_is_read_by_prefix_and_a_short_one_is_a_fault(void) {
    bb_raw_out o = t_out(BB_RAW_OUT_MIN);
    const void *inst = open_instance("{\"values\": {\"db\": \"x\"}}");
    bb_bytes two[2];
    bb_call call;
    uint32_t wide[4] = { 0, 7, 7, 7 }; /* flags 0, then numbers a later version might append */
    const uint8_t *body;
    uint32_t len;
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        t_free(&o);
        return;
    }
    /* resolve with no blob at all, and with a null call. */
    call = t_call(NULL, 0, NULL, 0);
    CHECK(vt()[0](inst, t_host(), &call, &o) == BB_FAULT && o.len == 0,
          "resolve without its blob is FAULT and writes nothing");
    CHECK(vt()[0](inst, t_host(), NULL, &o) == BB_FAULT && o.len == 0,
          "resolve without a call is FAULT and writes nothing");
    /* resolve with no instance, resume (it never answers NEED), cancel and close of no instance. */
    two[0] = t_config_request(t_bytes("{\"name\": \"db\"}"));
    call = t_call(NULL, 0, two, 1);
    CHECK(vt()[0](NULL, t_host(), &call, &o) == BB_FAULT && o.len == 0,
          "resolve without an instance is FAULT and writes nothing");
    t_drop_request(two[0]);
    call = t_call(NULL, 0, NULL, 0);
    CHECK(plugin()->resume(inst, t_host(), &call, &o) == BB_FAULT && o.len == 0,
          "resume is FAULT and writes nothing");
    CHECK(plugin()->cancel(inst, 1) == BB_OK, "cancel is a no-op BB_OK");
    CHECK(plugin()->close(NULL) == BB_FAULT, "close of no instance is FAULT");
    /* resolve with a second blob and a head it does not read: served as if they were absent. */
    two[0] = t_config_request(t_bytes("{\"name\": \"db\"}"));
    two[1] = t_bytes("appended by a later second number");
    call = t_call(wide, sizeof wide, two, 2);
    CHECK(vt()[0](inst, t_host(), &call, &o) == BB_OK &&
              t_only(&o, BB_TAG_SECRET_VALUE, &body, &len) && len == 1 && body[0] == 'x',
          "resolve ignores a blob and a head appended after what it reads");
    t_drop_request(two[0]);
    t_free(&o);
    /* open with a head too short for its flags, and with no settings blob. */
    o = t_out(BB_RAW_OUT_MIN);
    two[0] = t_bytes("{\"values\": {\"db\": \"x\"}}");
    call = t_call(wide, 3, two, 1);
    CHECK(plugin()->open(NULL, t_host(), &call, &o) == BB_FAULT && o.len == 0,
          "open with a head shorter than its flags is FAULT");
    call = t_call(wide, sizeof(uint32_t), NULL, 0);
    CHECK(plugin()->open(NULL, t_host(), &call, &o) == BB_FAULT && o.len == 0,
          "open without its settings blob is FAULT");
    /* open with a longer head (DRY_RUN in the first number) reads only its flags. */
    wide[0] = BB_OPEN_DRY_RUN;
    call = t_call(wide, sizeof wide, two, 1);
    CHECK(plugin()->open(NULL, t_host(), &call, &o) == BB_OK && o.len == 0,
          "open reads its flags by prefix: a dry run answers no records");
    t_free(&o);
    close_instance(inst);
}

static char big_value[2200];

static void settings_are_judged_whole(void) {
    char why[256] = { 0 };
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
    char why[256] = { 0 };
    uint32_t kind;
    const void *inst = open_instance("{\"values\": {\"db\": \"s3cr3t\"}}");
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
    char why[256] = { 0 };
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

/* string() copies into a fixed buffer: a value one byte over it is refused, never answered as a
 * shortened success, and the partial destination bytes are wiped. */
static void a_truncated_copy_is_refused_and_wiped(void) {
    static uint8_t json[MATERIAL_CAP + 16];
    uint8_t buf[MATERIAL_CAP];
    size_t len = 0, k;
    int escaped;
    for (escaped = 0; escaped < 2; escaped++) {
        struct cursor c;
        size_t n = 0;
        int ok;
        json[n++] = '"';
        for (k = 0; k < (size_t)(escaped ? MATERIAL_CAP - 1 : MATERIAL_CAP + 1); k++) {
            json[n++] = 'x';
        }
        if (escaped) {
            memcpy(json + n, "\\u00e9", 6); /* two bytes: MATERIAL_CAP + 1 decoded */
            n += 6;
        }
        json[n++] = '"';
        memset(buf, 0x5a, sizeof buf);
        c.p = json;
        c.end = json + n;
        ok = string(&c, buf, sizeof buf, &len);
        CHECK(!ok, "a value one byte over the buffer is refused (escaped %d)", escaped);
        for (k = 0; k < sizeof buf; k++) {
            if (buf[k] != 0) {
                CHECK(0, "the partial copy is wiped at %zu (escaped %d)", k, escaped);
                break;
            }
        }
    }
}

static void a_value_at_the_cap_is_served(void) {
    static uint8_t want[1024];
    char why[256] = { 0 };
    size_t k;
    const void *inst;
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
    char why[256] = { 0 };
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
    char why[256] = { 0 };
    uint32_t kind;
    const void *inst = open_instance("{\"values\": {\"db\": \"one\"}}");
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
    char why[256] = { 0 };
    const void *inst = open_instance("{\"values\": {\"e\": \"a\\ud83d\\ude00b\"}}");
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
    CHECK(!validate("{\"values\": {\"e\": \"\\ud800\\ue000\"}}", why, sizeof why) &&
              strcmp(why, NOT_OBJECT_TEXT) == 0,
          "a high surrogate followed by a code unit above 0xDFFF is refused: '%s'", why);
}

static void instance_settings_use_the_shared_grammar(void) {
    char why[256] = { 0 };
    refused_settings_everywhere("", NONE_TEXT);
    refused_settings_everywhere("{}", "settings: `values` is required");
    refused_settings_everywhere("{\"values\": []}", "settings: `values` must be an object");
    refused_settings_everywhere("[]", NOT_OBJECT_TEXT);
    CHECK(!open_bytes((bb_bytes){ NULL, 0 }, 0, 0, why, sizeof why) && strcmp(why, NONE_TEXT) == 0,
          "{NULL, 0} is no settings: '%s'", why);
}

static void reference_refusals_use_the_vault_grammar(void) {
    char why[256] = { 0 };
    uint32_t kind;
    const void *inst = open_instance("{\"values\": {\"db\": \"s3cr3t\"}}");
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
    char why[256] = { 0 };
    uint32_t kind;
    size_t len, k;
    const char *from = "{\"values\": {\"db\": \" \"}}";
    const char *to = "{\"values\": {\"db\": \"\"}} ";
    uint8_t *mem;
    const void *inst = open_instance(from);
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    mem = kept(inst, &len);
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

static void resolve_rejects_a_changed_decoded_length(void) {
    static const char plain[] = "{\"values\":{\"db\":\"longer\"}}";
    static const char escaped[] = "{\"values\":{\"db\":\"\\u0041\"}}";
    const char *settings[] = { plain, escaped };
    size_t k;
    for (k = 0; k < 2; k++) {
        const void *inst = open_instance(settings[k]);
        char why[256] = { 0 };
        uint32_t kind;
        size_t len;
        uint8_t *mem;
        CHECK(inst != 0, "opens for a changed decoded length");
        if (inst == 0) {
            continue;
        }
        mem = kept(inst, &len);
        CHECK(len == strlen(settings[1 - k]), "replacement fits the kept settings");
        if (len == strlen(settings[1 - k])) {
            memcpy(mem, settings[1 - k], len);
            CHECK(resolve(inst, "{\"name\":\"db\"}", &kind, why, sizeof why) == T_FAILED &&
                      kind == KIND_INTERNAL,
                  "a changed decoded length fails without serving a value: %u '%s'", kind, why);
        }
        close_instance(inst);
    }
}

static void prefix_and_escaped_names_resolve_their_own_material(void) {
    const void *inst = open_instance("{\"values\":{\"ab\":\"AB\",\"a\":\"A\",\"b\":\"B\",\"e\\u0073c\":\"E\"}}");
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
    char why[256] = { 0 };
    size_t start, k;
    uint32_t kind;
    const void *inst;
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
    char why[256] = { 0 };
    size_t start;
    const void *inst;
    strcpy(settings, "{\"values\":{\"db\":\"x\"}}");
    start = strlen(settings);
    memset(settings + start, ' ', 8192 - start);
    settings[8192] = 0;
    CHECK(validate(settings, why, sizeof why), "8192-byte settings validate: '%s'", why);
    inst = open_instance(settings);
    CHECK(inst != 0, "8192-byte settings open");
    if (inst != 0) {
        size_t len;
        kept(inst, &len);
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
    const void *inst;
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
        /* codeaudit round 1: the encoder's one-, two-, three- and four-byte boundaries. */
        { "\\u007f", "\x7F", 1 }, { "\\u0080", "\xC2\x80", 2 },
        { "\\u07ff", "\xDF\xBF", 2 }, { "\\u0800", "\xE0\xA0\x80", 3 },
        { "\\uffff", "\xEF\xBF\xBF", 3 }, { "\\ud800\\udc00", "\xF0\x90\x80\x80", 4 },
        { "\\udbff\\udfff", "\xF4\x8F\xBF\xBF", 4 },
    };
    char settings[128];
    size_t k;
    for (k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        const void *inst;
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
        { "{\"values\":{\"db\":\"REFUSED-CREDENTIAL-c-7f3e\",\"api\":\"k\\u00e9y\",\"bad\":7}}",
          "settings: every `values` entry must be a string" },
        { "{\"values\":{\"db\":\"REFUSED-CREDENTIAL-c-7f3e\",\"api\":\"k\\u00e9y\"},\"values\":{}}",
          "settings: `values` is given more than once" },
        { "{\"values\":{\"db\":\"REFUSED-CREDENTIAL-c-7f3e\",\"api\":\"k\\u00e9y\",\"db\":\"other\"}}",
          "settings: a `values` name is given more than once" },
        { "{\"values\":{\"db\":\"REFUSED-CREDENTIAL-c-7f3e\",\"api\":\"k\\u00e9y\",\"empty\":\"\"}}",
          "settings: a `values` entry is EMPTY; a secret must be non-empty (fail-closed)" },
        { "{\"values\":{\"db\":\"REFUSED-CREDENTIAL-c-7f3e\",\"api\":\"k\\u00e9y\"},\"extra\":{}}",
          "settings: `values` is the only setting" },
    };
    static const char *const spellings[] = { REJECTED_MATERIAL, "REFUSED-CREDENTIAL", "k\\u00e9y",
                                             "k\xC3\xA9y" };
    static const uint8_t planted[] = "before REFUSED-CREDENTIAL-c-7f3e after";
    size_t k, j;
    uint32_t flags;
    CHECK(t_contains(planted, sizeof planted - 1, REJECTED_MATERIAL),
          "the leak search must detect planted credential bytes");
    CHECK(!t_contains((const uint8_t *)"static refusal", 14, REJECTED_MATERIAL),
          "the leak search must allow an unrelated static refusal");
    for (k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        for (flags = 0; flags <= BB_OPEN_DRY_RUN; flags++) {
            bb_raw_out o = t_out(BB_RAW_OUT_MIN);
            uint32_t status = 0, code = 0;
            char why[256] = { 0 };
            bb_status s = t_open(plugin(), t_bytes(cases[k].settings), flags, &o);
            CHECK(s == BB_REFUSED && t_fail(&o, &status, &code, why, sizeof why) &&
                      code == BB_R_CONFIG && strcmp(why, cases[k].why) == 0,
                  "a credential-bearing open (flags %u) is refused with its static reason: '%s'",
                  (unsigned)flags, why);
            for (j = 0; j < sizeof spellings / sizeof spellings[0]; j++) {
                CHECK(!t_contains(o.ptr, o.cap, spellings[j]),
                      "the answer buffer disclosed a configured credential spelling");
            }
            t_free(&o);
        }
    }
}

static void every_escape_decodes_to_its_bytes(void) {
    static const char want[] = "q\"b\\s/\bf\fn\nr\rt\t" "\xE2\x82\xAC" "e";
    char why[256] = { 0 };
    const void *inst = open_instance("{\"values\": {\"e\": \"q\\\"b\\\\s\\/\\bf\\fn\\nr\\rt\\t\\u20ace\"}}");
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
    char why[256] = { 0 };
    uint32_t kind;
    const void *inst;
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
    char why[256] = { 0 };
    decoding_scratch_cleared = -1;
    CHECK(validate("{\"values\":{\"api\":\"k\\ud83d\\udca9y\"}}", why, sizeof why),
          "the surrogate pair validates: %s", why);
    CHECK(decoding_scratch_cleared == 1,
          "successful decoding clears its live code point, surrogate, hex and encoded scratch");
    decoding_scratch_cleared = -1;
    CHECK(!validate("{\"values\":{\"api\":\"k\\ud83dX\"}}", why, sizeof why),
          "an incomplete surrogate is refused");
    CHECK(decoding_scratch_cleared == 1,
          "failed decoding clears its live code point, surrogate, hex and encoded scratch");
    {
        static const char bad_str[] = "\"abc\\ud83dX\"";
        struct cursor cur = { (const uint8_t *)bad_str, (const uint8_t *)bad_str + sizeof bad_str - 1 };
        uint8_t out_buf[16];
        size_t got_len = 0;
        size_t k;
        int all_zero = 1;
        memset(out_buf, 0xAA, sizeof out_buf);
        CHECK(!string_prefix(&cur, out_buf, sizeof out_buf, &got_len),
              "malformed escape string_prefix is refused");
        for (k = 0; k < sizeof out_buf; k++) {
            if (out_buf[k] != 0) {
                all_zero = 0;
            }
        }
        CHECK(all_zero, "failed string_prefix wipes partial out buffer");
    }
}

static void raw_bytes_must_be_utf8(void) {
    static const char *const refused[] = {
        "\xFF", "\x80", "\xC0\x80", "\xC1\x81", "\xC3", "\xE2\x82", "\xE0\x80\x80",
        "\xED\xA0\x80", "\xED\xBF\xBF", "\xF0\x80\x80\x80", "\xF4\x90\x80\x80",
        "\xF5\x80\x80\x80", "\xF8\x88\x80\x80\x80", "a\xC3(b",
        /* codeaudit round 1: overlong three- and four-byte forms at the E0 and F0 minimums. */
        "\xE0\x9F\xBF", "\xF0\x8F\xBF\xBF",
        /* invalid third or fourth UTF-8 continuation bytes with a valid closing quote. */
        "\xE2\x82\x41", "\xE2\x82\xC0", "\xF0\x90\x41\x80", "\xF0\x90\x80\x41", "\xF0\x90\x80\xC0",
    };
    static const char *const served[] = {
        "\xC3\xA9", "\xE2\x82\xAC", "\xED\x9F\xBF", "\xEE\x80\x80", "\xEF\xBF\xBF",
        "\xF0\x9F\x98\x80", "\xF4\x8F\xBF\xBF", "\xC2\x80",
        /* codeaudit round 1: the smallest three- and four-byte code points (U+0800, U+10000). */
        "\xE0\xA0\x80", "\xF0\x90\x80\x80",
    };
    char text[128], why[256];
    size_t k;
    uint32_t kind;
    const void *inst;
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
    static const uint8_t bad_ctrl[] = { 0x00, 0x01, 0x0B, 0x0C, 0x1F };
    const void *inst = open_instance("\r\n{\r\n\t\"values\"\t:\n{\n\t\t\"db\" :\t\"x\",\r\n\t\t\"api\"\n:\r"
                                     "\"y\"\n\t}\r\n}\n\t ");
    size_t k;
    char why[256] = { 0 };
    uint32_t kind;
    CHECK(inst != 0, "settings separated by tab, CR and LF open");
    if (inst == 0) {
        return;
    }
    serves_bytes(inst, "\n{\r\n\t\"name\"\t:\n\"api\"\r\n}\t", (const uint8_t *)"y", 1);

    for (k = 0; k < sizeof bad_ctrl / sizeof bad_ctrl[0]; k++) {
        uint8_t cfg[64];
        uint8_t ref[64];
        uint8_t buf[16];
        size_t got = 0;
        uint8_t b = bad_ctrl[k];
        /* 0: before token, 1: between tokens, 2: after token */
        int pos;
        for (pos = 0; pos < 3; pos++) {
            size_t cfg_len = 0, ref_len = 0;
            if (pos == 0) {
                cfg[cfg_len++] = b;
                memcpy(cfg + cfg_len, "{\"values\":{\"db\":\"x\"}}", 21);
                cfg_len += 21;
                ref[ref_len++] = b;
                memcpy(ref + ref_len, "{\"name\":\"db\"}", 13);
                ref_len += 13;
            } else if (pos == 1) {
                memcpy(cfg + cfg_len, "{\"values\":", 10);
                cfg_len += 10;
                cfg[cfg_len++] = b;
                memcpy(cfg + cfg_len, "{\"db\":\"x\"}}", 11);
                cfg_len += 11;
                memcpy(ref + ref_len, "{\"name\":", 8);
                ref_len += 8;
                ref[ref_len++] = b;
                memcpy(ref + ref_len, "\"db\"}", 5);
                ref_len += 5;
            } else {
                memcpy(cfg + cfg_len, "{\"values\":{\"db\":\"x\"}}", 21);
                cfg_len += 21;
                cfg[cfg_len++] = b;
                memcpy(ref + ref_len, "{\"name\":\"db\"}", 13);
                ref_len += 13;
                ref[ref_len++] = b;
            }
            CHECK(!open_bytes((bb_bytes){ cfg, cfg_len }, BB_OPEN_DRY_RUN, 0, why, sizeof why) &&
                      strcmp(why, NOT_OBJECT_TEXT) == 0,
                  "DRY_RUN refuses non-JSON control 0x%02x pos %d: '%s'", b, pos, why);
            CHECK(!open_bytes((bb_bytes){ cfg, cfg_len }, 0, 0, why, sizeof why) &&
                      strcmp(why, NOT_OBJECT_TEXT) == 0,
                  "open refuses non-JSON control 0x%02x pos %d: '%s'", b, pos, why);
            CHECK(resolve_bytes(inst, (bb_bytes){ ref, ref_len }, buf, sizeof buf, &got, &kind, why,
                                sizeof why) == T_REFUSED &&
                      kind == KIND_INVALID &&
                      strcmp(why, pos == 0 ? "secret settings are not a JSON object"
                                           : BAD_REFERENCE_OBJECT_TEXT) == 0,
                  "resolve refuses non-JSON control 0x%02x pos %d: kind=%u '%s'", b, pos,
                  (unsigned)kind, why);
        }
    }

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
    const void *inst;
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
    char why[256] = { 0 };
    bb_bytes b;
    CHECK(exact != 0, "allocates");
    if (exact == 0) {
        return;
    }
    memcpy(exact, text, n);
    b.ptr = exact;
    b.len = n;
    CHECK(!open_bytes(b, BB_OPEN_DRY_RUN, 0, why, sizeof why) && strcmp(why, NOT_OBJECT_TEXT) == 0,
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
    const void *inst;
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

/* Bytes with a length but no pointer are not an object (settings) nor a request (resolve): refused,
 * never dereferenced. */
static void a_null_pointer_with_a_length_is_refused(void) {
    char why[256] = { 0 };
    uint32_t kind;
    size_t got;
    const void *inst;
    CHECK(!open_bytes((bb_bytes){ NULL, 16 }, BB_OPEN_DRY_RUN, 0, why, sizeof why) &&
              strcmp(why, NOT_OBJECT_TEXT) == 0,
          "open refuses a NULL pointer with a length as not an object: '%s'", why);
    inst = open_instance("{\"values\":{\"db\":\"x\"}}");
    CHECK(inst != 0, "opens for a NULL reference pointer");
    if (inst == 0) {
        return;
    }
    CHECK(resolve_request(inst, (bb_bytes){ NULL, 13 }, 0, 0, &got, &kind, why, sizeof why) == T_REFUSED &&
              kind == KIND_INVALID && strcmp(why, "secret settings are not a JSON object") == 0,
          "resolve refuses a NULL reference pointer with a length as not an object: '%s'", why);
    close_instance(inst);
}

/* One record of `tag` around body, its reserved half `r`, its stated length `len` and its first pad
 * byte `pad` (the body is 13 bytes, so 3 pad bytes follow it), into rec; answers the request. */
static bb_bytes framed(uint8_t *rec, size_t cap, uint16_t tag, uint16_t r, uint32_t len, uint8_t pad) {
    static const char body[] = "{\"name\":\"db\"}";
    bb_rec_head head;
    bb_bytes b;
    head.tag = tag;
    head._r = r;
    head.len = len;
    memset(rec, 0, cap);
    memcpy(rec, &head, sizeof head);
    memcpy(rec + sizeof head, body, sizeof body - 1);
    rec[sizeof head + sizeof body - 1] = pad;
    b.ptr = rec;
    b.len = sizeof head + 16;
    return b;
}

/* The reference arrives as the loader writes it: one CONFIG record whose body is the `settings`
 * object (§8.2, encode_reference). A request that does not lead with a well-formed CONFIG record
 * carries no settings object: bare JSON, another tag, a set reserved half, a non-zero pad, a length
 * past the request and a request shorter than a record head are each REFUSED INVALID, never read as a
 * reference. The same settings in a well-formed record resolve. */
static void a_reference_arrives_as_one_config_record(void) {
    static const char *const what[] = {
        "bare JSON", "a TEXT record", "a set reserved half", "a non-zero pad", "a length past the request",
        "a request shorter than a record head",
    };
    uint8_t rec[32];
    char why[256] = { 0 };
    uint32_t kind;
    size_t got, k;
    const void *inst = open_instance("{\"values\":{\"db\":\"x\"}}");
    CHECK(inst != 0, "opens for framed references");
    if (inst == 0) {
        return;
    }
    for (k = 0; k < sizeof what / sizeof what[0]; k++) {
        bb_bytes request;
        switch (k) {
        case 0:
            request = t_bytes("{\"name\":\"db\"}");
            break;
        case 1:
            request = framed(rec, sizeof rec, BB_TAG_TEXT, 0, 13, 0);
            break;
        case 2:
            request = framed(rec, sizeof rec, BB_TAG_CONFIG, 1, 13, 0);
            break;
        case 3:
            request = framed(rec, sizeof rec, BB_TAG_CONFIG, 0, 13, 0x20);
            break;
        case 4:
            request = framed(rec, sizeof rec, BB_TAG_CONFIG, 0, 17, 0);
            break;
        default:
            request = framed(rec, sizeof rec, BB_TAG_CONFIG, 0, 13, 0);
            request.len = sizeof(bb_rec_head) - 1;
            break;
        }
        CHECK(resolve_request(inst, request, 0, 0, &got, &kind, why, sizeof why) == T_REFUSED &&
                  kind == KIND_INVALID && strcmp(why, "secret settings are not a JSON object") == 0,
              "a request of %s is refused as no settings object: kind=%u '%s'", what[k], kind, why);
    }
    {
        uint8_t buf[8];
        CHECK(resolve_request(inst, framed(rec, sizeof rec, BB_TAG_CONFIG, 0, 13, 0), buf, sizeof buf,
                              &got, &kind, why, sizeof why) == T_OK &&
                  got == 1 && buf[0] == 'x',
              "a well-formed CONFIG record resolves: '%s'", why);
    }
    close_instance(inst);
}

/* The request is one CONFIG record and nothing else (README, §8.2): a well-formed padded CONFIG record
 * followed by any byte, a whole zero pad block, or a second CONFIG record is not one record, and is
 * REFUSED INVALID as no settings object, never resolved from its first record. */
static void bytes_after_the_config_record_are_refused(void) {
    static const char *const what[] = {
        "one zero byte", "one non-zero byte", "seven zero bytes", "a whole zero pad block",
        "a second CONFIG record",
    };
    static const size_t extra[] = { 1, 1, 7, 8, 24 };
    uint8_t rec[64];
    char why[256] = { 0 };
    uint32_t kind;
    size_t got, k;
    const void *inst = open_instance("{\"values\":{\"db\":\"x\"}}");
    CHECK(inst != 0, "opens for trailing-byte requests");
    if (inst == 0) {
        return;
    }
    for (k = 0; k < sizeof what / sizeof what[0]; k++) {
        bb_bytes request = framed(rec, sizeof rec, BB_TAG_CONFIG, 0, 13, 0);
        size_t end = request.len;
        if (k == 1) {
            rec[end] = 0x7a;
        } else if (k == 4) {
            framed(rec + end, sizeof rec - end, BB_TAG_CONFIG, 0, 13, 0);
        }
        request.len = end + extra[k];
        CHECK(resolve_request(inst, request, 0, 0, &got, &kind, why, sizeof why) == T_REFUSED &&
                  kind == KIND_INVALID && strcmp(why, "secret settings are not a JSON object") == 0,
              "a CONFIG record followed by %s is refused as no settings object: kind=%u '%s'", what[k],
              kind, why);
    }
    close_instance(inst);
}

/* Exactly one CONFIG record still resolves: a body that needs pad (13 bytes, 3 zero pad bytes), one that
 * needs none (16 bytes), and the record in blobs[0] of a call whose head and blobs a later host widened. */
static void exactly_one_config_record_resolves_with_additive_fields(void) {
    static const char exact[] = "{\"name\":\"db\"}   "; /* 16 bytes: no pad */
    uint8_t rec[32];
    uint8_t buf[8];
    char why[256] = { 0 };
    uint32_t kind;
    size_t got;
    bb_bytes request, blobs[3];
    bb_call call;
    uint32_t wide[4] = { 0, 7, 7, 7 };
    bb_raw_out o;
    const uint8_t *body;
    uint32_t len;
    const void *inst = open_instance("{\"values\":{\"db\":\"x\"}}");
    CHECK(inst != 0, "opens for exact requests");
    if (inst == 0) {
        return;
    }
    request = framed(rec, sizeof rec, BB_TAG_CONFIG, 0, 13, 0);
    CHECK(request.len == sizeof(bb_rec_head) + 16 && rec[sizeof(bb_rec_head) + 13] == 0 &&
              rec[sizeof(bb_rec_head) + 14] == 0 && rec[sizeof(bb_rec_head) + 15] == 0,
          "the framed request is one record with three zero pad bytes");
    CHECK(resolve_request(inst, request, buf, sizeof buf, &got, &kind, why, sizeof why) == T_OK &&
              got == 1 && buf[0] == 'x',
          "one CONFIG record with zero pad resolves: '%s'", why);
    CHECK(sizeof exact - 1 == 16, "the unpadded body is 16 bytes");
    CHECK(resolve_bytes(inst, t_bytes(exact), buf, sizeof buf, &got, &kind, why, sizeof why) == T_OK &&
              got == 1 && buf[0] == 'x',
          "one CONFIG record needing no pad resolves: '%s'", why);
    o = t_out(BB_RAW_OUT_MIN);
    blobs[0] = framed(rec, sizeof rec, BB_TAG_CONFIG, 0, 13, 0);
    blobs[1] = t_bytes("appended by a later host");
    blobs[2] = t_bytes("");
    call = t_call(wide, sizeof wide, blobs, 3);
    CHECK(vt()[0](inst, t_host(), &call, &o) == BB_OK && t_records(&o) == 1 &&
              t_only(&o, BB_TAG_SECRET_VALUE, &body, &len) && len == 1 && body[0] == 'x',
          "one CONFIG record in blobs[0] resolves past an appended head and blobs");
    t_free(&o);
    close_instance(inst);
}

static char long_key_text[1300];

/* A key longer than any name is still a key. Settings refuse it as an extra setting; a reference
 * steps over it to find `name` (were it read as malformed, `name` would be missed), and refuses it
 * as an extra member wherever it sits. */
static void a_key_longer_than_any_name_is_an_extra_member(void) {
    char why[256] = { 0 };
    uint32_t kind;
    size_t n;
    const void *inst;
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
    strcpy(long_key_text + n + 1100, "\\u006b\":\"db\",\"name\":\"db\"}");
    CHECK(resolve(inst, long_key_text, &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
              strcmp(why, NAMES_ONLY_TEXT) == 0,
          "a long plain prefix followed by an escape is still an extra key: %u '%s'", kind, why);
    strcpy(long_key_text + n + 1100, "\\u00zz\":\"db\",\"name\":\"db\"}");
    CHECK(resolve(inst, long_key_text, &kind, why, sizeof why) == T_REFUSED && kind == KIND_INVALID &&
              strcmp(why, BAD_REFERENCE_OBJECT_TEXT) == 0,
          "a malformed escape after a long plain prefix is still checked: %u '%s'", kind, why);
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
        CHECK(PLAIN[b] == want, "byte 0x%02x: plain %d, want %d", b, PLAIN[b], want);
    }
}

/* The instance keeps exactly its settings, as given, and close wipes every byte of them. */
static void the_instance_keeps_exactly_its_settings(void) {
    static char long_settings[6000];
    size_t len, n, allocated;
    const uint8_t *mem;
    const void *inst;
    n = (size_t)snprintf(long_settings, sizeof long_settings, "{\"values\": {\"db\": \"");
    memset(long_settings + n, 'q', 1000);
    n += 1000;
    snprintf(long_settings + n, sizeof long_settings - n, "\", \"api\": \"k3y\"}}");
    inst = open_instance(long_settings);
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    /* Two names take a four-slot index (the smallest power of two over names + names / 2). */
    allocated = allocated_for(inst);
    CHECK(allocated == sizeof(struct instance) + 4 * 2 * sizeof(uint16_t) + strlen(long_settings),
          "the instance holds four offsets, four decoded lengths and its settings: %zu bytes", allocated);
    mem = kept(inst, &len);
    CHECK(len == strlen(long_settings) && memcmp(mem, long_settings, len) == 0,
          "the instance holds its settings byte for byte");
    close_wiped(inst, allocated, "long settings");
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
    char why[256] = { 0 };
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
    const void *inst = open_instance(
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
    char why[256] = { 0 };
    uint32_t kind;
    size_t k;
    const void *inst = open_instance("{\"values\": {\"db\": \"s3cr3t\"}}");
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

/* text = prefix, units copies of unit, tail, suffix. */
static void put_name(char *text, const char *prefix, const char *unit, size_t units, const char *tail,
                     const char *suffix) {
    size_t n = strlen(prefix), u = strlen(unit), k;
    memcpy(text, prefix, n);
    for (k = 0; k < units; k++) {
        memcpy(text + n, unit, u);
        n += u;
    }
    strcpy(text + n, tail);
    n += strlen(tail);
    strcpy(text + n, suffix);
}

/* Names written with \u escapes count their decoded bytes against the 1 KiB cap, which may fall inside
 * the last character: at the cap the name opens and resolves (escaped or raw), one byte over it is
 * refused, and a reference one byte over is NOT_FOUND. */
static void escaped_names_at_and_beyond_the_cap(void) {
    static const struct {
        const char *unit, *unit_raw;
        size_t units;
        const char *tail, *tail_raw;
    } cases[] = {
        { "n", "n", 1022, "\\u00e9", "\xC3\xA9" },              /* long plain prefix */
        { "n", "n", 1022, "\xC3\xA9", "\xC3\xA9" },
        { "\\u00e9", "\xC3\xA9", 512, "", "" },                 /* 1024 bytes */
        { "\\u20ac", "\xE2\x82\xAC", 341, "a", "a" },           /* 1024 bytes */
        { "\\u00e9", "\xC3\xA9", 512, "a", "a" },               /* 1025 bytes */
        { "\\u20ac", "\xE2\x82\xAC", 341, "\\u00e9", "\xC3\xA9" }, /* 1025: the cap splits the last */
    };
    static char settings[4096], reference[4096];
    char why[256] = { 0 };
    uint32_t kind;
    size_t k;
    const void *small = open_instance("{\"values\": {\"db\": \"x\"}}");
    CHECK(small != 0, "opens");
    for (k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        size_t decoded = strlen(cases[k].unit_raw) * cases[k].units + strlen(cases[k].tail_raw);
        put_name(settings, "{\"values\":{\"", cases[k].unit, cases[k].units, cases[k].tail,
                 "\":\"x\"}}");
        if (decoded <= MATERIAL_CAP) {
            const void *inst = open_instance(settings);
            CHECK(inst != 0, "a %zu-byte escaped name opens", decoded);
            if (inst == 0) {
                continue;
            }
            put_name(reference, "{\"name\":\"", cases[k].unit, cases[k].units, cases[k].tail, "\"}");
            serves_bytes(inst, reference, (const uint8_t *)"x", 1);
            put_name(reference, "{\"name\":\"", cases[k].unit_raw, cases[k].units, cases[k].tail_raw,
                     "\"}");
            serves_bytes(inst, reference, (const uint8_t *)"x", 1);
            close_instance(inst);
        } else {
            refused_settings_everywhere(settings, "settings: a `values` name is longer than 1024 bytes, "
                                                  "the most a reference may name");
            if (small != 0) {
                put_name(reference, "{\"name\":\"", cases[k].unit, cases[k].units, cases[k].tail,
                         "\"}");
                CHECK(resolve(small, reference, &kind, why, sizeof why) == T_REFUSED &&
                          kind == KIND_NOT_FOUND,
                      "a %zu-byte escaped reference is NOT_FOUND: kind=%u '%s'", decoded, kind, why);
            }
        }
    }
    if (small != 0) {
        close_instance(small);
    }
}

/* An opened instance answers every one of its names and refuses names it does not hold, at counts
 * around the lookup table's power-of-two sizes: a lookup ends on an empty slot, so the table must never
 * be full. */
static void a_full_instance_finds_every_name_and_no_other(void) {
    static const size_t counts[] = { 256, 512, 599 };
    static const char *const absent[] = { "{\"name\":\"n9999\"}", "{\"name\":\"absent\"}",
                                          "{\"name\":\"n\"}" };
    char why[256] = { 0 }, reference[64];
    uint32_t kind;
    size_t c, k;
    for (c = 0; c < sizeof counts / sizeof counts[0]; c++) {
        const void *inst;
        many_names_text(counts[c], counts[c], 0);
        inst = open_instance(many_names);
        CHECK(inst != 0, "%zu names open", counts[c]);
        if (inst == 0) {
            continue;
        }
        for (k = 0; k < counts[c]; k++) {
            snprintf(reference, sizeof reference, "{\"name\":\"n%04u\"}", (unsigned)k);
            serves_bytes(inst, reference, (const uint8_t *)"v", 1);
        }
        snprintf(reference, sizeof reference, "{\"name\":\"n%04u\"}", (unsigned)counts[c]);
        CHECK(resolve(inst, reference, &kind, why, sizeof why) == T_REFUSED && kind == KIND_NOT_FOUND,
              "%zu names: the next name is NOT_FOUND: kind=%u '%s'", counts[c], kind, why);
        for (k = 0; k < sizeof absent / sizeof absent[0]; k++) {
            CHECK(resolve(inst, absent[k], &kind, why, sizeof why) == T_REFUSED &&
                      kind == KIND_NOT_FOUND,
                  "%zu names: %s is NOT_FOUND: kind=%u '%s'", counts[c], absent[k], kind, why);
        }
        close_instance(inst);
    }
}

/* Settings with >1365 depth-1 members in <= 8192 bytes exercise the MAX_SLOTS clamp on sc_open's stack
 * index without overflowing offsets[MAX_SLOTS]. */
static void many_nested_members_clamp_slot_count(void) {
    uint16_t offsets[MAX_SLOTS], lengths[MAX_SLOTS];
    size_t slot_count = 0;
    const char *why_direct;
    char buf[8193];
    size_t n, k;

    /* 1629 empty-key entries under `"x"`: 6 + 1628*5 + 4 + 2 = 8152 <= 8192 bytes, ~3260 slots unclamped. */
    n = (size_t)snprintf(buf, sizeof buf, "{\"x\":{");
    for (k = 0; k < 1629; k++) {
        memcpy(buf + n, k ? ",\"\":0" : "\"\":0", k ? 5 : 4);
        n += k ? 5 : 4;
    }
    memcpy(buf + n, "}}", 3);
    n += 2;
    CHECK(n <= SETTINGS_CAP, "nested many-member payload fits cap: %zu", n);
    why_direct = settings_refusal((const uint8_t *)buf, n, offsets, lengths, &slot_count);
    CHECK(why_direct != 0 && strcmp(why_direct, ONLY_VALUES_TEXT) == 0 && slot_count == MAX_SLOTS,
          "settings_refusal clamps slot_count=%zu <= MAX_SLOTS=%u (%s)", slot_count,
          (unsigned)MAX_SLOTS, why_direct ? why_direct : "(null)");
    refused_settings_everywhere(buf, ONLY_VALUES_TEXT);

    /* Same 1629 entries under `"values"`: 11 + 1628*5 + 4 + 2 = 8157 <= 8192 bytes, hits EMPTY_NAME cleanly. */
    n = (size_t)snprintf(buf, sizeof buf, "{\"values\":{");
    for (k = 0; k < 1629; k++) {
        memcpy(buf + n, k ? ",\"\":0" : "\"\":0", k ? 5 : 4);
        n += k ? 5 : 4;
    }
    memcpy(buf + n, "}}", 3);
    n += 2;
    CHECK(n <= SETTINGS_CAP, "values many-member payload fits cap: %zu", n);
    slot_count = 0;
    why_direct = settings_refusal((const uint8_t *)buf, n, offsets, lengths, &slot_count);
    CHECK(why_direct != 0 && strcmp(why_direct, EMPTY_NAME) == 0 && slot_count == MAX_SLOTS,
          "values_refusal clamps slot_count=%zu <= MAX_SLOTS=%u (%s)", slot_count,
          (unsigned)MAX_SLOTS, why_direct ? why_direct : "(null)");
    refused_settings_everywhere(buf, EMPTY_NAME);
}

/* codeaudit round 1: describe, given a host that will not grow the answer, fails whole rather than answering a truncated describe. */
static void describe_with_a_refusing_grow_fails_whole(void) {
    bb_raw_out o = t_out(BB_RAW_OUT_MIN);
    uint32_t status = 0, code = 0;
    char why[256] = { 0 };
    bb_status s;
    T_SEEN.grows = 0;
    T_SEEN.grow_cap = 512;
    s = t_describe(plugin(), &o);
    T_SEEN.grow_cap = 0;
    CHECK(T_SEEN.grows >= 1, "describe outgrows the first buffer and asks the host to grow: %d",
          T_SEEN.grows);
    CHECK(s == BB_FAILED && t_fail(&o, &status, &code, why, sizeof why) && status == BB_FAILED &&
              code == BB_F_INTERNAL && strcmp(why, "describe: the answer does not fit") == 0,
          "describe over a refused grow is FAILED INTERNAL, one FAIL and no describe records: "
          "status %u '%s'",
          (unsigned)s, why);
    t_free(&o);
}

/* A real open whose instance allocation fails is FAILED INTERNAL, 'open: out of memory': exactly one FAIL
 * and no INSTANCE. A DRY_RUN open allocates nothing, so a pending failure leaves it untouched. */
static void an_open_out_of_memory_fails_internal(void) {
    static const char oom_settings[] = "{\"values\": {\"db\": \"pw\"}}";
    bb_raw_out o = t_out(BB_RAW_OUT_MIN);
    uint32_t status = 0, code = 0;
    char why[256] = { 0 };
    size_t allocs_before = plugin_alloc_calls;
    bb_status s;
    plugin_alloc_fail_next = 1;
    s = t_open(plugin(), t_bytes(oom_settings), BB_OPEN_DRY_RUN, &o);
    CHECK(s == BB_OK && o.len == 0 && plugin_alloc_calls == allocs_before && plugin_alloc_fail_next == 1,
          "a DRY_RUN open allocates nothing: status %u, %zu allocations", (unsigned)s,
          plugin_alloc_calls - allocs_before);
    t_free(&o);
    o = t_out(BB_RAW_OUT_MIN);
    s = t_open(plugin(), t_bytes(oom_settings), 0, &o);
    CHECK(plugin_alloc_calls == allocs_before + 1 && plugin_alloc_fail_next == 0,
          "a real open asks for exactly one allocation: %zu", plugin_alloc_calls - allocs_before);
    CHECK(s == BB_FAILED && t_fail(&o, &status, &code, why, sizeof why) && status == BB_FAILED &&
              code == BB_F_INTERNAL && strcmp(why, "open: out of memory") == 0,
          "an open out of memory is one FAIL, FAILED INTERNAL, and no INSTANCE: status %u code %u '%s'",
          (unsigned)s, (unsigned)code, why);
    plugin_alloc_fail_next = 0;
    t_free(&o);
}

struct concurrent_worker {
    const void *inst;
    const char *ref_json;
    const char *want;
    size_t want_len;
    int iterations;
    int ok;
};

static void *concurrent_resolve_worker(void *arg) {
    struct concurrent_worker *w = (struct concurrent_worker *)arg;
    bb_bytes req = t_config_request(t_bytes(w->ref_json));
    int i;
    w->ok = 1;
    for (i = 0; i < w->iterations; i++) {
        bb_raw_out o = t_out(BB_RAW_OUT_MIN);
        const uint8_t *body = NULL;
        uint32_t blen = 0;
        bb_status s = t_resolve(vt(), w->inst, req, &o);
        if (s != BB_OK || t_records(&o) != 1 ||
            !t_only(&o, BB_TAG_SECRET_VALUE, &body, &blen) || blen != w->want_len ||
            memcmp(body, w->want, w->want_len) != 0) {
            w->ok = 0;
            t_free(&o);
            break;
        }
        t_free(&o);
    }
    t_drop_request(req);
    return NULL;
}

static void concurrent_resolves_do_not_interfere(void) {
    static const char *const refs[4] = {
        "{\"name\":\"k0\"}", "{\"name\":\"k1\"}", "{\"name\":\"k2\"}", "{\"name\":\"k3\"}",
    };
    static const char *const wants[4] = {
        "secret-alpha-0000", "secret-bravo-1111", "secret-charlie-2222", "secret-delta-3333",
    };
    const void *inst = open_instance(
        "{\"values\":{\"k0\":\"secret-alpha-0000\",\"k1\":\"secret-bravo-1111\","
        "\"k2\":\"secret-charlie-2222\",\"k3\":\"secret-delta-3333\"}}");
    pthread_t threads[4];
    struct concurrent_worker workers[4];
    int started[4] = { 0 };
    size_t k;
    CHECK(inst != 0, "opens for concurrent resolves");
    if (inst == 0) {
        return;
    }
    for (k = 0; k < 4; k++) {
        workers[k].inst = inst;
        workers[k].ref_json = refs[k];
        workers[k].want = wants[k];
        workers[k].want_len = strlen(wants[k]);
        workers[k].iterations = 2000;
        workers[k].ok = 0;
        if (pthread_create(&threads[k], NULL, concurrent_resolve_worker, &workers[k]) == 0) {
            started[k] = 1;
        } else {
            CHECK(0, "creates worker thread %zu", k);
        }
    }
    for (k = 0; k < 4; k++) {
        if (started[k]) {
            CHECK(pthread_join(threads[k], NULL) == 0, "joins worker thread %zu", k);
            CHECK(workers[k].ok, "worker thread %zu resolved its own secret on every iteration", k);
        }
    }
    close_instance(inst);
}

int main(void) {
    a_resolve_leaves_no_copy_behind();
    a_value_over_the_first_buffer_grows_the_answer();
    a_call_is_read_by_prefix_and_a_short_one_is_a_fault();
    settings_are_judged_whole();
    references_name_only_a_non_empty_name();
    instances_are_independent();
    a_value_at_the_cap_is_served();
    a_truncated_copy_is_refused_and_wiped();
    every_kept_name_can_be_resolved();
    a_reference_names_name_once_as_a_string();
    a_surrogate_pair_decodes_to_utf8();
    instance_settings_use_the_shared_grammar();
    reference_refusals_use_the_vault_grammar();
    resolve_refuses_empty_material_in_the_shared_words();
    resolve_rejects_a_changed_decoded_length();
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
    a_reference_arrives_as_one_config_record();
    bytes_after_the_config_record_are_refused();
    exactly_one_config_record_resolves_with_additive_fields();
    a_key_longer_than_any_name_is_an_extra_member();
    the_plain_byte_table_is_printable_ascii_but_quote_and_backslash();
    the_instance_keeps_exactly_its_settings();
    a_name_given_twice_among_many_is_refused();
    plain_and_escaped_materials_decode_alike();
    reference_refusals_keep_their_order();
    escaped_names_at_and_beyond_the_cap();
    a_full_instance_finds_every_name_and_no_other();
    many_nested_members_clamp_slot_count();
    describe_with_a_refusing_grow_fails_whole();
    an_open_out_of_memory_fails_internal();
    concurrent_resolves_do_not_interfere();
    CHECK(T_SEEN.crypto_calls == 0 && T_SEEN.admits == 0 && T_SEEN.logs == 0,
          "the plugin calls no crypto, no kind service and no log: crypto %d service %d logs %d",
          T_SEEN.crypto_calls, T_SEEN.admits, T_SEEN.logs);
    return t_done("secret-c unit");
}
