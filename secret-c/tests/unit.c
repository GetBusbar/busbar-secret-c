/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Busbar Inc and contributors
















 */
#define _POSIX_C_SOURCE 200809L
#include "busbar_plugin.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* CI builds each test as one translation unit: the plugin source joins it in unit mode. A build
 * that compiles the plugin source separately defines BUSBAR_SECRET_C_UNIT itself. */
#ifndef BUSBAR_SECRET_C_UNIT
#define BUSBAR_SECRET_C_UNIT
#include "busbar_secret_c.c"
#endif

const bb_mech_Door *busbar_plugin_door(void);
const void *busbar_secret_c_instance(size_t *len);

static int failures;

#define CHECK(cond, ...)                                                                           \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);                                   \
            fprintf(stderr, __VA_ARGS__);                                                          \
            fprintf(stderr, "\n");                                                                 \
        }                                                                                          \
    } while (0)

static const bb_mech_OpsHead *head_ops(void) { return busbar_plugin_door()->ops; }
static const bb_secret_Ops *secret_ops(void) {
    return (const bb_secret_Ops *)busbar_plugin_door()->ops;
}

static bb_mech_Blob blob(const char *text) {
    bb_mech_Blob b;
    memset(&b, 0, sizeof b);
    b.ptr = (const uint8_t *)text;
    b.len = strlen(text);
    b.fmt = BB_MECH_BLOB_JSON;
    return b;
}


static int validate(const char *settings, char *why, size_t cap) {
    bb_mech_ValidateIn in;
    bb_mech_OutHead out;
    uint8_t buf[256];
    memset(&in, 0, sizeof in);
    memset(&out, 0, sizeof out);
    in.head.size = sizeof in;
    in.settings = blob(settings);
    in.err_buf = buf;
    in.err_cap = sizeof buf;
    out.size = sizeof out;
    head_ops()->validate(0, &in, &out);
    why[0] = 0;
    if (out.outcome == BB_MECH_Outcome_Ready) {
        return 1;
    }
    snprintf(why, cap, "%.*s", (int)out.error.len, (const char *)out.error.ptr);
    return 0;
}

static void *open_instance(const char *settings) {
    bb_mech_OpenIn in;
    bb_mech_OpenOut out;
    uint8_t buf[256];
    memset(&in, 0, sizeof in);
    memset(&out, 0, sizeof out);
    in.head.size = sizeof in;
    in.settings = blob(settings);
    in.err_buf = buf;
    in.err_cap = sizeof buf;
    out.head.size = sizeof out;
    head_ops()->open(0, &in, &out);
    return out.head.outcome == BB_MECH_Outcome_Ready ? out.instance : 0;
}

static int refresh(void *inst, const char *settings) {
    bb_mech_RefreshIn in;
    bb_mech_OutHead out;
    memset(&in, 0, sizeof in);
    memset(&out, 0, sizeof out);
    in.head.size = sizeof in;
    in.settings = blob(settings);
    out.size = sizeof out;
    head_ops()->refresh(inst, &in, &out);
    return out.outcome == BB_MECH_Outcome_Ready;
}

static void release(void *inst, uint64_t lease) {
    bb_mech_ReleaseIn in;
    bb_mech_OutHead out;
    memset(&in, 0, sizeof in);
    memset(&out, 0, sizeof out);
    in.head.size = sizeof in;
    in.lease = lease;
    out.size = sizeof out;
    head_ops()->release(inst, &in, &out);
}

static void close_instance(void *inst) {
    bb_mech_OutHead out;
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    head_ops()->close(inst, 0, &out);
}



static int open_text(const char *settings, char *why, size_t cap) {
    bb_mech_OpenIn in;
    bb_mech_OpenOut out;
    uint8_t buf[256];
    memset(&in, 0, sizeof in);
    memset(&out, 0, sizeof out);
    in.head.size = sizeof in;
    in.settings = blob(settings);
    in.err_buf = buf;
    in.err_cap = sizeof buf;
    out.head.size = sizeof out;
    head_ops()->open(0, &in, &out);
    why[0] = 0;
    if (out.head.outcome == BB_MECH_Outcome_Ready) {
        close_instance(out.instance);
        return 1;
    }
    snprintf(why, cap, "%.*s", (int)out.err_len, (const char *)buf);
    return 0;
}


static int refresh_text(void *inst, const char *settings, char *why, size_t cap) {
    bb_mech_RefreshIn in;
    bb_mech_OutHead out;
    memset(&in, 0, sizeof in);
    memset(&out, 0, sizeof out);
    in.head.size = sizeof in;
    in.settings = blob(settings);
    out.size = sizeof out;
    head_ops()->refresh(inst, &in, &out);
    why[0] = 0;
    if (out.outcome == BB_MECH_Outcome_Ready) {
        return 1;
    }
    snprintf(why, cap, "%.*s", (int)out.error.len, (const char *)out.error.ptr);
    return 0;
}


static bb_secret_ResolveOut resolve_into(void *inst, const char *settings, uint8_t *buf,
                                         size_t buf_cap, char *why, size_t cap) {
    bb_secret_ResolveIn in;
    bb_secret_ResolveOut out;
    memset(&in, 0, sizeof in);
    memset(&out, 0, sizeof out);
    in.head.size = sizeof in;
    in.settings = blob(settings);
    in.secret_buf = buf;
    in.secret_cap = buf_cap;
    out.head.size = sizeof out;
    secret_ops()->resolve(inst, &in, &out);
    why[0] = 0;
    if (out.head.outcome != BB_MECH_Outcome_Ready && out.head.error.ptr != 0) {
        snprintf(why, cap, "%.*s", (int)out.head.error.len, (const char *)out.head.error.ptr);
    }
    if (out.head.outcome == BB_MECH_Outcome_Ready && out.head.lease != 0) {

        release(inst, out.head.lease);
    }
    return out;
}


static int resolve(void *inst, const char *settings, uint32_t *kind, char *why, size_t cap) {
    uint8_t buf[BB_SECRET_FIRST_SECRET_CAP];
    bb_secret_ResolveOut out = resolve_into(inst, settings, buf, sizeof buf, why, cap);
    memset(buf, 0, sizeof buf);
    *kind = out.error_kind;
    return out.head.outcome;
}




static int held_copies(const char *needle) {
    static size_t initialized_len;
    size_t len, n = strlen(needle), k;
    const uint8_t *mem = busbar_secret_c_instance(&len);
    int copies = 0;
    if (len > initialized_len) {
        initialized_len = len;
    }
    for (k = 0; k + n <= initialized_len; k++) {
        if (memcmp(mem + k, needle, n) == 0) {
            copies++;
        }
    }
    return copies;
}

#define CANARY "ZEROIZE-CANARY-c-7f3e"





static void a_resolve_leaves_no_copy_behind(void) {
    char why[256];
    uint8_t buf[64];
    bb_secret_ResolveOut out;
    void *inst = open_instance("{\"values\": {\"db\": \"" CANARY "\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    CHECK(held_copies(CANARY) == 1, "the settings hold the value once: %d", held_copies(CANARY));
    memset(buf, 0, sizeof buf);
    out = resolve_into(inst, "{\"name\": \"db\"}", buf, sizeof buf, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Ready, "a known name resolves: %s", why);
    CHECK(out.head.lease == 0, "no lease: the value is the host's (lease %llu)",
          (unsigned long long)out.head.lease);
    CHECK(out.secret.ptr == buf && out.secret.len == strlen(CANARY) &&
              memcmp(buf, CANARY, strlen(CANARY)) == 0,
          "the value is written at the start of the host's buffer");
    CHECK(out.secret.flags == BB_MECH_BLOB_SECRET, "flagged secret");
    CHECK(held_copies(CANARY) == 1, "resolve left a copy in the plugin: %d copies",
          held_copies(CANARY));
    memset(buf, 0, sizeof buf);
    close_instance(inst);
    CHECK(held_copies(CANARY) == 0, "close wiped the settings: %d copies", held_copies(CANARY));
}



static void a_value_over_the_buffer_is_the_short_answer(void) {
    char why[256];
    uint8_t buf[64];
    size_t n = strlen(CANARY);
    bb_secret_ResolveOut out;
    void *inst = open_instance("{\"values\": {\"db\": \"" CANARY "\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    memset(buf, 0xA5, sizeof buf);
    out = resolve_into(inst, "{\"name\": \"db\"}", buf, n - 1, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Failed && out.needed == n &&
              out.error_kind == BB_SECRET_ERROR_KIND_UNSET && out.secret.ptr == 0,
          "short: outcome %u needed %llu kind %u", out.head.outcome,
          (unsigned long long)out.needed, out.error_kind);
    CHECK(buf[0] == 0xA5, "a short answer writes nothing");
    memset(buf, 0xA5, sizeof buf);
    out = resolve_into(inst, "{\"name\": \"db\"}", buf, n, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == n,
          "the re-call with the size it named resolves");
    CHECK(memcmp(buf, CANARY, n) == 0, "the exact-fit value is written whole");
    CHECK(buf[n] == 0xA5, "nothing is written past the host's buffer (byte after: 0x%02x)",
          buf[n]);
    memset(buf, 0, sizeof buf);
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
          "an empty value is refused at validate: '%s'", why);

    strcpy(big_value, "{\"values\": {\"big\": \"");
    for (k = 0; k < 1025; k++) {
        strcat(big_value, "x");
    }
    strcat(big_value, "\"}}");
    CHECK(!validate(big_value, why, sizeof why) &&
              strcmp(why, "settings: a `values` entry is larger than 1024 bytes, the most this "
                          "plugin serves") == 0,
          "a value over the cap is refused at validate: '%s'", why);
    {
        void *opened = open_instance(big_value);
        CHECK(opened == 0, "open refuses what validate refuses");
        if (opened != 0) {
            close_instance(opened);
        }
    }
}

static void references_name_only_a_non_empty_name(void) {
    char why[256];
    uint32_t kind;
    void *inst = open_instance("{\"values\": {\"db\": \"s3cr3t\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    CHECK(resolve(inst, "{\"name\": \"db\"}", &kind, why, sizeof why) == BB_MECH_Outcome_Ready,
          "a known name resolves");
    CHECK(resolve(inst, "{\"name\": \"\"}", &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID &&
              strcmp(why, "`name` in secret reference settings must not be blank") == 0,
          "an empty name is INVALID: kind=%u '%s'", kind, why);
    CHECK(resolve(inst, "{\"name\": \"db\", \"path\": \"/x\"}", &kind, why, sizeof why) ==
                  BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID &&
              strcmp(why, "c secret reference names only settings.name (fail-closed)") == 0,
          "a reference naming another setting is INVALID: kind=%u '%s'", kind, why);
    close_instance(inst);
}



enum { RACE_ITERATIONS = 2000 };
static atomic_int refresher_started;
static atomic_int refresher_go;
static atomic_int refresher_completed;
static int attempted_refreshes;
static int refused_refreshes;

static void *refresher(void *inst) {
    int k;
    atomic_store_explicit(&refresher_started, 1, memory_order_release);
    while (!atomic_load_explicit(&refresher_go, memory_order_acquire)) {
    }
    for (k = 0; k < RACE_ITERATIONS; k++) {
        attempted_refreshes++;
        if (!refresh(inst, (k & 1) ? "{\"values\": {\"db\": \"one\"}}"
                                   : "{\"values\": {\"db\": \"second\"}}")) {
            refused_refreshes++;
        }
    }
    atomic_store_explicit(&refresher_completed, 1, memory_order_release);
    return 0;
}

static int refresh_and_resolve_do_not_race(void) {
    pthread_t t;
    char why[256];
    uint8_t buf[16];
    bb_secret_ResolveOut out;
    int k, status, torn = 0;
    void *inst = open_instance("{\"values\": {\"db\": \"one\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return 0;
    }
    atomic_store_explicit(&refresher_started, 0, memory_order_relaxed);
    atomic_store_explicit(&refresher_go, 0, memory_order_relaxed);
    atomic_store_explicit(&refresher_completed, 0, memory_order_relaxed);
    attempted_refreshes = 0;
    refused_refreshes = 0;
    status = pthread_create(&t, 0, refresher, inst);
    CHECK(status == 0, "pthread_create: %s", strerror(status));
    if (status != 0) {
        close_instance(inst);
        return 0;
    }
    while (!atomic_load_explicit(&refresher_started, memory_order_acquire)) {
    }
    atomic_store_explicit(&refresher_go, 1, memory_order_release);
    for (k = 0; k < RACE_ITERATIONS ||
                !atomic_load_explicit(&refresher_completed, memory_order_acquire);
         k++) {
        memset(buf, 0, sizeof buf);
        out = resolve_into(inst, "{\"name\": \"db\"}", buf, sizeof buf, why, sizeof why);
        if (out.head.outcome != BB_MECH_Outcome_Ready || out.secret.ptr != buf ||
            !((out.secret.len == 3 && memcmp(buf, "one", 3) == 0) ||
              (out.secret.len == 6 && memcmp(buf, "second", 6) == 0))) {
            torn++;
        }
    }
    memset(buf, 0, sizeof buf);
    status = pthread_join(t, 0);
    CHECK(status == 0, "pthread_join: %s", strerror(status));
    if (status != 0) {

        return 0;
    }
    CHECK(atomic_load_explicit(&refresher_started, memory_order_acquire) == 1,
          "the refresh worker never started");
    CHECK(atomic_load_explicit(&refresher_completed, memory_order_acquire) == 1,
          "the refresh worker never completed");
    CHECK(attempted_refreshes == RACE_ITERATIONS, "%d of %d refreshes ran",
          attempted_refreshes, RACE_ITERATIONS);
    CHECK(torn == 0, "%d resolves of a held name failed or served neither whole value while "
                     "refresh ran", torn);
    CHECK(refused_refreshes == 0, "%d refreshes were refused: the race was never run",
          refused_refreshes);
    close_instance(inst);
    return 1;
}


static char cap_value[1100];

static void a_value_at_the_cap_is_served(void) {
    char why[256];
    static uint8_t buf[1024];
    size_t k;
    bb_secret_ResolveOut out;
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
    out = resolve_into(inst, "{\"name\": \"cap\"}", buf, sizeof buf, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == 1024 && buf[0] == 'y' &&
              buf[1023] == 'y',
          "a 1024-byte value resolves whole: outcome %u len %llu '%s'", out.head.outcome,
          (unsigned long long)out.secret.len, why);
    memset(buf, 0, sizeof buf);
    close_instance(inst);
}




static char long_name[1100];

static void every_kept_name_can_be_resolved(void) {
    char why[256];
    size_t k;
    void *inst;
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
    inst = open_instance("{\"values\": {\"db\": \"one\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    CHECK(!refresh_text(inst, "{\"values\": {\"db\": \"one\", \"db\": \"two\"}}", why, sizeof why) &&
              strcmp(why, "settings: a `values` name is given more than once") == 0,
          "refresh refuses a name given twice: '%s'", why);
    close_instance(inst);
    CHECK(!open_text("{\"values\": {\"\": \"x\"}}", why, sizeof why) &&
              strcmp(why, "settings: a `values` name is empty") == 0,
          "open refuses an empty name: '%s'", why);
}


static void a_refused_refresh_keeps_the_old_values(void) {
    char why[256];
    uint8_t buf[64];
    bb_secret_ResolveOut out;
    void *inst = open_instance("{\"values\": {\"db\": \"one\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    CHECK(!refresh_text(inst, "{\"values\": {\"db\": \"\"}}", why, sizeof why) &&
              strcmp(why, "settings: a `values` entry is EMPTY; a secret must be non-empty "
                          "(fail-closed)") == 0,
          "an empty value is refused at refresh: '%s'", why);
    memset(buf, 0, sizeof buf);
    out = resolve_into(inst, "{\"name\": \"db\"}", buf, sizeof buf, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == 3 &&
              memcmp(buf, "one", 3) == 0,
          "the refused refresh kept the old value: '%s'", why);
    memset(buf, 0, sizeof buf);
    close_instance(inst);
}


static void a_reference_names_name_once_as_a_string(void) {
    char why[256];
    uint32_t kind;
    void *inst = open_instance("{\"values\": {\"db\": \"one\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    CHECK(resolve(inst, "{\"name\": 5}", &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID &&
              strcmp(why, "missing or non-string `name` in secret reference settings") == 0,
          "a number for a name is INVALID: kind=%u '%s'", kind, why);
    CHECK(resolve(inst, "{\"name\": \"db\", \"name\": \"db\"}", &kind, why, sizeof why) ==
                  BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID &&
              strcmp(why, "c secret reference names settings.name once (fail-closed)") == 0,
          "`name` twice is INVALID: kind=%u '%s'", kind, why);
    close_instance(inst);
}



static void a_surrogate_pair_decodes_to_utf8(void) {
    char why[256];
    uint8_t buf[64];
    bb_secret_ResolveOut out;
    void *inst = open_instance("{\"values\": {\"e\": \"a\\ud83d\\ude00b\"}}");
    CHECK(inst != 0, "a surrogate pair opens");
    if (inst != 0) {
        memset(buf, 0, sizeof buf);
        out = resolve_into(inst, "{\"name\": \"e\"}", buf, sizeof buf, why, sizeof why);
        CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == 6 &&
                  memcmp(buf, "a\xF0\x9F\x98\x80" "b", 6) == 0,
              "the pair decodes to U+1F600's UTF-8: outcome %u len %llu '%s'", out.head.outcome,
              (unsigned long long)out.secret.len, why);
        memset(buf, 0, sizeof buf);
        close_instance(inst);
    }
    CHECK(!validate("{\"values\": {\"e\": \"\\ud83d\"}}", why, sizeof why) &&
              strcmp(why, "settings: must be a JSON object; nested at most 32 deep, with no "
                          "unpaired \\u surrogate") == 0,
          "an unpaired high surrogate is refused naming why: '%s'", why);
    CHECK(!validate("{\"values\": {\"e\": \"\\ude00\"}}", why, sizeof why),
          "an unpaired low surrogate is refused");
    CHECK(!validate("{\"values\": {\"e\": \"\\ud83d\\u0041\"}}", why, sizeof why),
          "a high surrogate followed by a non-surrogate is refused");
}


static void a_short_out_is_a_fault(void) {
    bb_mech_ValidateIn vin;
    bb_mech_RefreshIn rin;
    bb_mech_ReleaseIn lin;
    bb_mech_OutHead out;
    uint8_t buf[64];
    void *inst = open_instance("{\"values\": {\"db\": \"one\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    memset(&vin, 0, sizeof vin);
    vin.head.size = sizeof vin;
    vin.settings = blob("[]");
    vin.err_buf = buf;
    vin.err_cap = sizeof buf;
    memset(&out, 0, sizeof out);
    out.size = 4;
    CHECK(head_ops()->validate(0, &vin, &out) == BB_MECH_Outcome_Fault && out.error.len == 0 &&
              out.outcome == 0,
          "validate: a short out is a FAULT");
    memset(&rin, 0, sizeof rin);
    rin.head.size = sizeof rin;
    rin.settings = blob("[]");
    memset(&out, 0, sizeof out);
    out.size = 4;
    CHECK(head_ops()->refresh(inst, &rin, &out) == BB_MECH_Outcome_Fault && out.error.len == 0,
          "refresh: a short out is a FAULT");
    memset(&lin, 0, sizeof lin);
    lin.head.size = sizeof lin;
    lin.lease = 1;
    memset(&out, 0, sizeof out);
    out.size = 4;
    CHECK(head_ops()->release(inst, &lin, &out) == BB_MECH_Outcome_Fault && out.error.len == 0,
          "release: a short out is a FAULT");
    memset(&out, 0, sizeof out);
    out.size = 4;
    CHECK(head_ops()->retire(inst, 0, &out) == BB_MECH_Outcome_Fault && out.outcome == 0,
          "retire: a short out is a FAULT");
    memset(&out, 0, sizeof out);
    out.size = 4;
    CHECK(head_ops()->close(inst, 0, &out) == BB_MECH_Outcome_Fault && out.outcome == 0,
          "close: a short out is a FAULT");
    CHECK(held_copies("one") == 0, "a faulted close still wipes the materials");
    inst = open_instance("{\"values\": {\"db\": \"two\"}}");
    CHECK(inst != 0, "a faulted close still closes the instance, so it opens again");
    if (inst != 0) {
        close_instance(inst);
    }
}


#define NOT_OBJECT_TEXT                                                                            \
    "settings: must be a JSON object; nested at most 32 deep, with no unpaired \\u surrogate"
#define NONE_TEXT "settings: c requires settings (values); none provided"



static void instance_settings_use_the_shared_grammar(void) {
    char why[256];
    void *inst;
    CHECK(!validate("", why, sizeof why) && strcmp(why, NONE_TEXT) == 0,
          "validate: empty settings: '%s'", why);
    CHECK(!open_text("", why, sizeof why) && strcmp(why, NONE_TEXT) == 0,
          "open: empty settings: '%s'", why);
    CHECK(!validate("{}", why, sizeof why) && strcmp(why, "settings: `values` is required") == 0,
          "validate: settings with no `values`: '%s'", why);
    CHECK(!open_text("{}", why, sizeof why) && strcmp(why, "settings: `values` is required") == 0,
          "open: settings with no `values`: '%s'", why);
    CHECK(!validate("{\"values\": []}", why, sizeof why) &&
              strcmp(why, "settings: `values` must be an object") == 0,
          "validate: a wrong-typed `values` keeps the type text: '%s'", why);
    CHECK(!validate("[]", why, sizeof why) && strcmp(why, NOT_OBJECT_TEXT) == 0,
          "validate: a non-object: '%s'", why);
    CHECK(!open_text("[]", why, sizeof why) && strcmp(why, NOT_OBJECT_TEXT) == 0,
          "open: a non-object: '%s'", why);
    inst = open_instance("{\"values\": {\"db\": \"one\"}}");
    CHECK(inst != 0, "opens");
    if (inst != 0) {
        CHECK(!refresh_text(inst, "", why, sizeof why) && strcmp(why, NONE_TEXT) == 0,
              "refresh: empty settings: '%s'", why);
        CHECK(!refresh_text(inst, "[]", why, sizeof why) && strcmp(why, NOT_OBJECT_TEXT) == 0,
              "refresh: a non-object: '%s'", why);
        close_instance(inst);
    }
}



static void reference_refusals_use_the_vault_grammar(void) {
    char why[256];
    uint32_t kind;
    void *inst = open_instance("{\"values\": {\"db\": \"s3cr3t\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    CHECK(resolve(inst, "[]", &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID &&
              strcmp(why, "secret settings are not a JSON object") == 0,
          "a non-object reference: kind=%u '%s'", kind, why);
    CHECK(resolve(inst, "", &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID &&
              strcmp(why, "missing or non-string `name` in secret reference settings") == 0,
          "an empty reference is {} (missing name): kind=%u '%s'", kind, why);
    CHECK(resolve(inst, "{}", &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID &&
              strcmp(why, "missing or non-string `name` in secret reference settings") == 0,
          "{} is missing name: kind=%u '%s'", kind, why);
    CHECK(resolve(inst, "{\"name\": \"nope\"}", &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_NOT_FOUND &&
              strcmp(why, "c holds no secret by that name") == 0,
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
    mem = (uint8_t *)busbar_secret_c_instance(&len);
    for (k = 0; k + strlen(from) <= len; k++) {
        if (memcmp(mem + k, from, strlen(from)) == 0) {
            memcpy(mem + k, to, strlen(to));
            break;
        }
    }
    CHECK(k + strlen(from) <= len, "found the kept settings");
    CHECK(resolve(inst, "{\"name\": \"db\"}", &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID &&
              strcmp(why, "the material is EMPTY; a secret must be non-empty (fail-closed)") == 0,
          "an empty material: kind=%u '%s'", kind, why);
    close_instance(inst);
}


static void release_is_refused_in_the_sdk_words(void) {
    bb_mech_ReleaseIn in;
    bb_mech_OutHead out;
    char why[256];
    memset(&in, 0, sizeof in);
    memset(&out, 0, sizeof out);
    in.head.size = sizeof in;
    in.lease = 1;
    out.size = sizeof out;
    CHECK(head_ops()->release(0, &in, &out) == BB_MECH_Outcome_Refused, "release is refused");
    snprintf(why, sizeof why, "%.*s", (int)out.error.len, (const char *)out.error.ptr);
    CHECK(strcmp(why, "release: no such lease (a resolved value is written into the host's "
                      "buffer, never leased)") == 0,
          "release text: '%s'", why);
}


static void the_statement_states_its_alias(void) {
    const bb_mech_Statement *st = busbar_plugin_door()->statement;
    CHECK(st->rewrites != 0 && st->rewrites_len == 1, "one rewrite: len %llu",
          (unsigned long long)st->rewrites_len);
    if (st->rewrites != 0 && st->rewrites_len == 1) {
        CHECK(st->rewrites[0].class_ == BB_MECH_REWRITE_ALIAS, "an alias rewrite");
        CHECK(st->rewrites[0].from.len == 8 && memcmp(st->rewrites[0].from.ptr, "secret-c", 8) == 0,
              "from is `secret-c`");
        CHECK(st->rewrites[0].to.len == 0, "to is empty");
    }
}


static void a_short_out_is_a_fault_at_the_rest(void) {
    bb_mech_OpenIn oin;
    bb_mech_OpenOut oout;
    bb_secret_ResolveIn rin;
    bb_secret_ResolveOut rout;
    bb_mech_TickOut tout;
    bb_mech_CancelOut cout_;
    uint8_t buf[64];
    void *inst = open_instance("{\"values\": {\"db\": \"one\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    memset(&oin, 0, sizeof oin);
    oin.head.size = sizeof oin;
    oin.settings = blob("{\"values\": {\"db\": \"two\"}}");
    oin.err_buf = buf;
    oin.err_cap = sizeof buf;
    memset(&oout, 0, sizeof oout);
    oout.head.size = 4;
    CHECK(head_ops()->open(0, &oin, &oout) == BB_MECH_Outcome_Fault && oout.err_len == 0,
          "open: a short out is a FAULT");
    CHECK(head_ops()->open(0, &oin, 0) == BB_MECH_Outcome_Fault, "open: a NULL out is a FAULT");
    memset(buf, 0, sizeof buf);
    memset(&rin, 0, sizeof rin);
    rin.head.size = sizeof rin;
    rin.settings = blob("{\"name\": \"db\"}");
    rin.secret_buf = buf;
    rin.secret_cap = sizeof buf;
    memset(&rout, 0, sizeof rout);
    rout.head.size = 4;
    CHECK(secret_ops()->resolve(inst, &rin, &rout) == BB_MECH_Outcome_Fault &&
              rout.secret.len == 0 && buf[0] == 0,
          "resolve: a short out is a FAULT, nothing written");
    CHECK(secret_ops()->resolve(inst, &rin, 0) == BB_MECH_Outcome_Fault,
          "resolve: a NULL out is a FAULT");
    memset(&tout, 0, sizeof tout);
    tout.head.size = 4;
    CHECK(head_ops()->tick(inst, 0, &tout) == BB_MECH_Outcome_Fault && tout.head.outcome == 0,
          "tick: a short out is a FAULT");
    CHECK(head_ops()->tick(inst, 0, 0) == BB_MECH_Outcome_Fault, "tick: a NULL out is a FAULT");
    memset(&cout_, 0, sizeof cout_);
    cout_.head.size = 4;
    CHECK(head_ops()->cancel(inst, 0, &cout_) == BB_MECH_Outcome_Fault && cout_.head.outcome == 0,
          "cancel: a short out is a FAULT");
    CHECK(head_ops()->cancel(inst, 0, 0) == BB_MECH_Outcome_Fault,
          "cancel: a NULL out is a FAULT");
    close_instance(inst);
}


static void refused_settings_everywhere(const char *settings, const char *expected) {
    char why[256];
    void *inst;
    CHECK(!validate(settings, why, sizeof why) && strcmp(why, expected) == 0,
          "validate refusal: '%s'", why);
    CHECK(!open_text(settings, why, sizeof why) && strcmp(why, expected) == 0,
          "open refusal: '%s'", why);
    inst = open_instance("{\"values\":{\"db\":\"unchanged\"}}");
    CHECK(inst != 0, "opens for a refused refresh");
    if (inst != 0) {
        CHECK(!refresh_text(inst, settings, why, sizeof why) && strcmp(why, expected) == 0,
              "refresh refusal: '%s'", why);
        close_instance(inst);
    }
}

static void serves_bytes(void *inst, const char *reference, const uint8_t *expected, size_t len) {
    char why[256];
    uint8_t buf[1024];
    bb_secret_ResolveOut out;
    memset(buf, 0, sizeof buf);
    out = resolve_into(inst, reference, buf, sizeof buf, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.ptr == buf &&
              out.secret.len == len && len <= sizeof buf && memcmp(buf, expected, len) == 0,
          "resolved bytes differ: outcome %u len %llu '%s'", out.head.outcome,
          (unsigned long long)out.secret.len, why);
    memset(buf, 0, sizeof buf);
}

static void good_shorter_refresh_replaces_material_and_clears_the_old_tail(void) {
    void *inst = open_instance("{\"values\":{\"db\":\"prefix-prefix-prefix-prefix-OLD-TAIL-CANARY-c-7f3e\"}}");
    CHECK(inst != 0, "opens for rotation");
    if (inst == 0) {
        return;
    }
    CHECK(held_copies("OLD-TAIL-CANARY-c-7f3e") == 1, "old material starts in kept settings");
    CHECK(refresh(inst, "{\"values\":{\"db\":\"x\"}}"), "a good shorter refresh succeeds");
    serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)"x", 1);
    CHECK(held_copies("OLD-TAIL-CANARY-c-7f3e") == 0,
          "refresh must wipe the old settings tail before copying shorter settings");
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
    char settings[1100], reference[1100], why[256];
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
    CHECK(resolve(inst, reference, &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_NOT_FOUND && strcmp(why, "c holds no secret by that name") == 0,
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
        CHECK(refresh(inst, settings), "8192-byte settings refresh");
        serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)"x", 1);
        close_instance(inst);
    }
    settings[8192] = ' ';
    settings[8193] = 0;
    refused_settings_everywhere(settings,
        "settings: larger than 8192 bytes, the most this plugin keeps");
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

#define BAD_REFERENCE_OBJECT_TEXT \
    "secret reference settings must be well-formed JSON, nested at most 32 deep, with no unpaired \\u surrogate"

static void depth_and_malformed_reference_diagnostics_name_the_cause(void) {
    char text[256], why[256];
    uint32_t kind;
    size_t k;
    const char *bad[] = { "{\"name\":\"\\ud800\"}", "{\"name\":\"\\udc00\"}",
                          "{\"name\":\"db\"} trailing", "{\"name\":\"\\q\"}" };
    void *inst;

    nested_extra(text, "{\"values\":{},\"extra\":", 31);
    refused_settings_everywhere(text, "settings: `values` is the only setting");
    nested_extra(text, "{\"values\":{},\"extra\":", 32);
    refused_settings_everywhere(text, NOT_OBJECT_TEXT);
    inst = open_instance("{\"values\":{\"db\":\"x\"}}");
    CHECK(inst != 0, "opens for malformed references");
    if (inst == 0) {
        return;
    }
    nested_extra(text, "{\"name\":\"db\",\"extra\":", 31);
    CHECK(resolve(inst, text, &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID &&
              strcmp(why, "c secret reference names only settings.name (fail-closed)") == 0,
          "depth 32 parsed before the extra-member refusal: '%s'", why);
    nested_extra(text, "{\"name\":\"db\",\"extra\":", 32);
    CHECK(resolve(inst, text, &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID && strcmp(why, BAD_REFERENCE_OBJECT_TEXT) == 0,
          "depth 33 names the parser restriction: '%s'", why);
    for (k = 0; k < sizeof bad / sizeof bad[0]; k++) {
        CHECK(resolve(inst, bad[k], &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
                  kind == BB_SECRET_ERROR_KIND_INVALID && strcmp(why, BAD_REFERENCE_OBJECT_TEXT) == 0,
              "malformed object reference names parser restrictions: '%s'", why);
    }
    close_instance(inst);
}

static void every_escape_class_decodes_into_the_host_buffer(void) {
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
        CHECK(inst != 0, "escape class %llu opens", (unsigned long long)k);
        if (inst != 0) {
            serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)cases[k].bytes, cases[k].len);
            close_instance(inst);
        }
    }
}

static void a_second_open_keeps_the_first_instance_and_check_stays_unserved(void) {
    bb_mech_OpenIn in;
    bb_mech_OpenOut out;
    bb_secret_CheckIn check;
    bb_mech_OutHead checked, before;
    uint8_t why[256];
    void *inst = open_instance("{\"values\":{\"db\":\"first\"}}");
    CHECK(inst != 0, "first open succeeds");
    if (inst == 0) {
        return;
    }
    memset(&in, 0, sizeof in);
    memset(&out, 0, sizeof out);
    memset(why, 0, sizeof why);
    in.head.size = sizeof in;
    in.settings = blob("{\"values\":{\"db\":\"second\"}}");
    in.err_buf = why;
    in.err_cap = sizeof why;
    out.head.size = sizeof out;
    CHECK(head_ops()->open(0, &in, &out) == BB_MECH_Outcome_Failed &&
              out.err_len == strlen("one instance only") &&
              memcmp(why, "one instance only", strlen("one instance only")) == 0,
          "second open fails with the singleton reason");
    serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)"first", 5);
    memset(&check, 0, sizeof check);
    check.head.size = sizeof check;
    memset(&checked, 0, sizeof checked);
    checked.size = sizeof checked;
    CHECK(secret_ops()->check(inst, &check, &checked) == BB_MECH_Outcome_Refused &&
              checked.outcome == BB_MECH_Outcome_Refused, "check remains unserved");
    memset(&checked, 0, sizeof checked);
    checked.size = sizeof checked;
    CHECK(secret_ops()->check(inst, 0, &checked) == BB_MECH_Outcome_Fault &&
              checked.outcome == BB_MECH_Outcome_Fault, "check NULL in faults");
    memset(&checked, 0, sizeof checked);
    checked.size = 4;
    memcpy(&before, &checked, sizeof before);
    CHECK(secret_ops()->check(inst, &check, &checked) == BB_MECH_Outcome_Fault &&
              memcmp(&checked, &before, sizeof checked) == 0, "short check out is untouched");
    CHECK(secret_ops()->check(inst, &check, 0) == BB_MECH_Outcome_Fault, "check NULL out faults");
    close_instance(inst);
}


static int text_contains(const uint8_t *text, size_t len, const char *needle) {
    size_t n = strlen(needle), k;
    if (text == 0 || n > len) {
        return 0;
    }
    for (k = 0; k <= len - n; k++) {
        if (memcmp(text + k, needle, n) == 0) {
            return 1;
        }
    }
    return 0;
}

#define REJECTED_MATERIAL "REFUSED-CREDENTIAL-c-7f3e"

static void refusal_contains_no_credential(const bb_mech_OutHead *head, const uint8_t *reason,
                                          size_t reason_len) {
    static const char *const spellings[] = {
        REJECTED_MATERIAL, "REFUSED-CREDENTIAL", "k\\u00e9y", "k\xC3\xA9y"
    };
    size_t k;
    CHECK(head->error.ptr != 0 || head->error.len == 0, "an error length needs error bytes");
    for (k = 0; k < sizeof spellings / sizeof spellings[0]; k++) {
        CHECK(!text_contains(head->error.ptr, head->error.len, spellings[k]),
              "head.error disclosed a configured credential spelling");
        CHECK(!text_contains(reason, reason_len, spellings[k]),
              "the lent reason buffer disclosed a configured credential spelling");
    }
}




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
    static const uint8_t planted[] = "before " REJECTED_MATERIAL " after";
    uint8_t reason[256];
    size_t k;
    CHECK(text_contains(planted, sizeof planted - 1, REJECTED_MATERIAL),
          "the leak search must detect planted credential bytes");
    CHECK(text_contains((const uint8_t *)"k\\u00e9y", 8, "k\\u00e9y") &&
              text_contains((const uint8_t *)"k\xC3\xA9y", 4, "k\xC3\xA9y"),
          "the leak search must detect raw escaped and decoded spellings");
    CHECK(!text_contains((const uint8_t *)"static refusal", 14, REJECTED_MATERIAL),
          "the leak search must allow an unrelated static refusal");
    for (k = 0; k < sizeof cases / sizeof cases[0]; k++) {
        bb_mech_ValidateIn validate_in;
        bb_mech_OpenIn open_in;
        bb_mech_RefreshIn refresh_in;
        bb_mech_OutHead validated, refreshed;
        bb_mech_OpenOut opened;
        bb_mech_RawOutcome outcome;
        size_t n = strlen(cases[k].why);
        void *inst;
        memset(&validate_in, 0, sizeof validate_in);
        memset(&validated, 0, sizeof validated);
        memset(reason, 0xA5, sizeof reason);
        validate_in.head.size = sizeof validate_in;
        validate_in.settings = blob(cases[k].settings);
        validate_in.err_buf = reason;
        validate_in.err_cap = sizeof reason;
        validated.size = sizeof validated;
        outcome = head_ops()->validate(0, &validate_in, &validated);
        CHECK(outcome == BB_MECH_Outcome_Failed && validated.outcome == outcome &&
                  validated.error.ptr == reason && validated.error.len == n &&
                  n <= sizeof reason && memcmp(reason, cases[k].why, n) == 0,
              "credential-bearing validate must fail with its specific static reason");
        refusal_contains_no_credential(&validated, reason, sizeof reason);
        CHECK(held_copies(REJECTED_MATERIAL) == 0, "validate retained a rejected candidate");

        memset(&open_in, 0, sizeof open_in);
        memset(&opened, 0, sizeof opened);
        memset(reason, 0xA5, sizeof reason);
        open_in.head.size = sizeof open_in;
        open_in.settings = blob(cases[k].settings);
        open_in.err_buf = reason;
        open_in.err_cap = sizeof reason;
        opened.head.size = sizeof opened;
        outcome = head_ops()->open(0, &open_in, &opened);
        CHECK(outcome == BB_MECH_Outcome_Failed && opened.head.outcome == outcome &&
                  opened.instance == 0 && opened.err_len == n && n <= sizeof reason &&
                  memcmp(reason, cases[k].why, n) == 0,
              "credential-bearing open must fail with its specific static reason");
        refusal_contains_no_credential(&opened.head, reason, sizeof reason);
        CHECK(held_copies(REJECTED_MATERIAL) == 0, "open retained a rejected candidate");
        if (outcome == BB_MECH_Outcome_Ready && opened.instance != 0) {
            close_instance(opened.instance);
        }

        inst = open_instance("{\"values\":{\"db\":\"old-material\"}}");
        CHECK(inst != 0, "the refused refresh control opens");
        if (inst == 0) {
            continue;
        }
        serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)"old-material", 12);
        memset(&refresh_in, 0, sizeof refresh_in);
        memset(&refreshed, 0, sizeof refreshed);
        refresh_in.head.size = sizeof refresh_in;
        refresh_in.settings = blob(cases[k].settings);
        refreshed.size = sizeof refreshed;
        outcome = head_ops()->refresh(inst, &refresh_in, &refreshed);
        CHECK(outcome == BB_MECH_Outcome_Failed && refreshed.outcome == outcome &&
                  refreshed.error.ptr != 0 && refreshed.error.len == n &&
                  memcmp(refreshed.error.ptr, cases[k].why, n) == 0,
              "credential-bearing refresh must fail with its specific static reason");
        refusal_contains_no_credential(&refreshed, 0, 0);
        serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)"old-material", 12);
        CHECK(held_copies(REJECTED_MATERIAL) == 0, "refresh retained a rejected candidate");
        close_instance(inst);
    }
}



static bb_secret_ResolveOut resolve_raw(void *inst, const void *in) {
    bb_secret_ResolveOut out;
    memset(&out, 0, sizeof out);
    out.head.size = sizeof out;
    secret_ops()->resolve(inst, in, &out);
    return out;
}

static void input_prefixes_default_only_whole_fields(void) {
    bb_mech_InHead head;
    bb_mech_ValidateIn validate_in;
    bb_mech_OpenIn open_in;
    bb_mech_RefreshIn refresh_in;
    bb_mech_ReleaseIn release_in;
    bb_mech_OutHead out;
    bb_mech_OpenOut opened;
    bb_secret_ResolveIn resolve_in;
    bb_secret_ResolveOut resolved;
    struct {
        bb_mech_InHead head;
        bb_mech_Blob settings;
    } resolve_prefix;
    uint8_t why[32], buf[16], untouched[32];
    size_t cut, end;
    void *inst;

    memset(&head, 0, sizeof head);
    head.size = sizeof head;
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->validate(0, &head, &out) == BB_MECH_Outcome_Failed &&
              out.error.ptr == 0 && out.error.len == 0,
          "validate: absent settings/reason tail is a normal refusal with no lent reason");
    memset(&opened, 0, sizeof opened);
    opened.head.size = sizeof opened;
    CHECK(head_ops()->open(0, &head, &opened) == BB_MECH_Outcome_Failed &&
              opened.instance == 0 && opened.err_len == 0 && opened.head.error.len == 0,
          "open: absent settings/reason tail fails through OpenOut.err_len=0");

    memset(&validate_in, 0, sizeof validate_in);
    validate_in.settings = blob("{\"values\":{\"db\":\"old\"}}");
    validate_in.head.size = (uint32_t)(offsetof(bb_mech_ValidateIn, settings) +
                                      offsetof(bb_mech_Blob, fmt));
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->validate(0, &validate_in, &out) == BB_MECH_Outcome_Ready,
          "validate: complete settings pointer/length work without fmt/flags/reason tails");
    memset(&open_in, 0, sizeof open_in);
    open_in.settings = validate_in.settings;
    open_in.head.size = (uint32_t)(offsetof(bb_mech_OpenIn, settings) +
                                  offsetof(bb_mech_Blob, fmt));
    memset(&opened, 0, sizeof opened);
    opened.head.size = sizeof opened;
    CHECK(head_ops()->open(0, &open_in, &opened) == BB_MECH_Outcome_Ready && opened.instance != 0,
          "open: complete settings pointer/length work without later input tails");
    if (opened.head.outcome == BB_MECH_Outcome_Ready && opened.instance != 0) {
        serves_bytes(opened.instance, "{\"name\":\"db\"}", (const uint8_t *)"old", 3);
        close_instance(opened.instance);
    }

    memset(untouched, 0xA5, sizeof untouched);
    validate_in.settings = blob("[]");
    validate_in.err_buf = why;
    validate_in.err_cap = 5;
    end = offsetof(bb_mech_ValidateIn, err_cap) + sizeof validate_in.err_cap;
    for (cut = offsetof(bb_mech_ValidateIn, err_buf); cut < end; cut++) {
        validate_in.head.size = (uint32_t)cut;
        memcpy(why, untouched, sizeof why);
        memset(&out, 0, sizeof out);
        out.size = sizeof out;
        CHECK(head_ops()->validate(0, &validate_in, &out) == BB_MECH_Outcome_Failed &&
                  out.error.len == 0 && memcmp(why, untouched, sizeof why) == 0 &&
                  out.error.ptr == (cut >= offsetof(bb_mech_ValidateIn, err_buf) +
                                   sizeof validate_in.err_buf ? why : 0),
              "validate: absent/partial reason pointer or cap writes nothing at %llu",
              (unsigned long long)cut);
    }
    validate_in.head.size = sizeof validate_in;
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->validate(0, &validate_in, &out) == BB_MECH_Outcome_Failed &&
              out.error.ptr == why && out.error.len == 5 && memcmp(why, "settings:", 5) == 0 &&
              why[5] == 0xA5, "validate: a complete reason tail lends only its capacity");

    open_in.settings = blob("[]");
    open_in.err_buf = why;
    open_in.err_cap = 5;
    end = offsetof(bb_mech_OpenIn, err_cap) + sizeof open_in.err_cap;
    for (cut = offsetof(bb_mech_OpenIn, err_buf); cut < end; cut++) {
        open_in.head.size = (uint32_t)cut;
        memcpy(why, untouched, sizeof why);
        memset(&opened, 0, sizeof opened);
        opened.head.size = sizeof opened;
        CHECK(head_ops()->open(0, &open_in, &opened) == BB_MECH_Outcome_Failed &&
                  opened.err_len == 0 && opened.head.error.len == 0 &&
                  memcmp(why, untouched, sizeof why) == 0,
              "open: incomplete reason tail writes no reason at %llu", (unsigned long long)cut);
    }
    open_in.head.size = sizeof open_in;
    memset(&opened, 0, sizeof opened);
    opened.head.size = sizeof opened;
    CHECK(head_ops()->open(0, &open_in, &opened) == BB_MECH_Outcome_Failed &&
              opened.err_len == 5 && opened.head.error.len == 0 &&
              memcmp(why, "settings:", 5) == 0 && why[5] == 0xA5,
          "open: complete reason tail uses the lent bytes and OpenOut.err_len");

    inst = open_instance("{\"values\":{\"db\":\"old\"}}");
    CHECK(inst != 0, "opens for short refresh and resolve");
    if (inst == 0) {
        return;
    }
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->refresh(inst, &head, &out) == BB_MECH_Outcome_Failed &&
              out.error.len == strlen(NONE_TEXT) &&
              memcmp(out.error.ptr, NONE_TEXT, strlen(NONE_TEXT)) == 0,
          "refresh: omitted settings follow the existing missing-settings refusal");
    serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)"old", 3);
    memset(&refresh_in, 0, sizeof refresh_in);
    refresh_in.settings = blob("{\"values\":{\"db\":\"new\"}}");
    end = offsetof(bb_mech_RefreshIn, settings) + offsetof(bb_mech_Blob, fmt);
    for (cut = offsetof(bb_mech_RefreshIn, settings); cut < end; cut++) {
        refresh_in.head.size = (uint32_t)cut;
        memset(&out, 0, sizeof out);
        out.size = sizeof out;
        CHECK(head_ops()->refresh(inst, &refresh_in, &out) == BB_MECH_Outcome_Failed &&
                  out.error.len == strlen(NONE_TEXT) &&
                  memcmp(out.error.ptr, NONE_TEXT, strlen(NONE_TEXT)) == 0,
              "refresh: incomplete settings pointer/length is absent at %llu",
              (unsigned long long)cut);
    }
    refresh_in.head.size = (uint32_t)(offsetof(bb_mech_RefreshIn, settings) +
                                     offsetof(bb_mech_Blob, fmt));
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->refresh(inst, &refresh_in, &out) == BB_MECH_Outcome_Ready,
          "refresh: settings pointer/length are sufficient without the secrets tail");
    serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)"new", 3);

    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->release(inst, &head, &out) == BB_MECH_Outcome_Refused &&
              out.error.len >= strlen("release: no such lease") &&
              memcmp(out.error.ptr, "release: no such lease", strlen("release: no such lease")) == 0,
          "release: an absent lease defaults to zero and follows the normal refusal");
    memset(&release_in, 0, sizeof release_in);
    release_in.head.size = (uint32_t)(offsetof(bb_mech_ReleaseIn, lease) + sizeof release_in.lease - 1);
    release_in.lease = UINT64_C(0x1122334455667788);
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->release(inst, &release_in, &out) == BB_MECH_Outcome_Refused &&
              out.error.len >= strlen("release: no such lease") &&
              memcmp(out.error.ptr, "release: no such lease", strlen("release: no such lease")) == 0,
          "release: a partial lease field is absent, not a short-frame refusal");

    resolved = resolve_raw(inst, &head);
    CHECK(resolved.head.outcome == BB_MECH_Outcome_Failed &&
              resolved.error_kind == BB_SECRET_ERROR_KIND_INVALID && resolved.needed == 0 &&
              resolved.secret.ptr == 0 && resolved.secret.len == 0,
          "resolve: absent reference settings use the existing INVALID answer");
    memset(&resolve_prefix, 0, sizeof resolve_prefix);
    resolve_prefix.head.size = sizeof resolve_prefix;
    resolve_prefix.settings = blob("{\"name\":\"db\"}");
    resolved = resolve_raw(inst, &resolve_prefix);
    CHECK(resolved.head.outcome == BB_MECH_Outcome_Failed &&
              resolved.error_kind == BB_SECRET_ERROR_KIND_UNSET && resolved.needed == 3 &&
              resolved.secret.ptr == 0 && resolved.secret.len == 0 && resolved.head.lease == 0,
          "resolve: an actual settings-only input reports the full needed size with no output");
    memset(&resolve_in, 0, sizeof resolve_in);
    resolve_in.settings = resolve_prefix.settings;
    resolve_in.secret_buf = buf;
    resolve_in.secret_cap = sizeof buf;
    end = offsetof(bb_secret_ResolveIn, secret_cap) + sizeof resolve_in.secret_cap;
    for (cut = offsetof(bb_secret_ResolveIn, secret_buf); cut < end; cut++) {
        resolve_in.head.size = (uint32_t)cut;
        memset(buf, 0xA5, sizeof buf);
        resolved = resolve_raw(inst, &resolve_in);
        CHECK(resolved.head.outcome == BB_MECH_Outcome_Failed &&
                  resolved.error_kind == BB_SECRET_ERROR_KIND_UNSET && resolved.needed == 3 &&
                  resolved.secret.ptr == 0 && resolved.secret.len == 0 &&
                  memcmp(buf, untouched, sizeof buf) == 0,
              "resolve: incomplete output pointer/cap writes nothing at %llu",
              (unsigned long long)cut);
    }
    resolve_in.head.size = sizeof resolve_in;
    resolve_in.secret_cap = 2;
    resolved = resolve_raw(inst, &resolve_in);
    CHECK(resolved.head.outcome == BB_MECH_Outcome_Failed && resolved.needed == 3 &&
              resolved.error_kind == BB_SECRET_ERROR_KIND_UNSET &&
              memcmp(buf, untouched, sizeof buf) == 0, "resolve: real short buffer still writes nothing");
    resolve_in.secret_cap = 3;
    resolved = resolve_raw(inst, &resolve_in);
    CHECK(resolved.head.outcome == BB_MECH_Outcome_Ready && resolved.secret.ptr == buf &&
              resolved.secret.len == 3 && resolved.needed == 0 &&
              memcmp(buf, "new", 3) == 0 && buf[3] == 0xA5,
          "resolve: complete pointer/cap writes exactly the material");
    memset(buf, 0, sizeof buf);
    close_instance(inst);
}

static char settings_8192[8193 + 64];

static void the_settings_cap_is_enforced_at_its_boundary(void) {
    static const char head[] = "{\"values\": {\"db\": \"x\"}}";
    static const char over[] =
        "settings: larger than 8192 bytes, the most this plugin keeps";
    char why[256];
    size_t k, n = strlen(head);
    void *inst;
    uint8_t buf[8];
    bb_secret_ResolveOut out;
    memcpy(settings_8192, head, n);
    for (k = n; k < 8192; k++) {
        settings_8192[k] = ' ';
    }
    settings_8192[8192] = 0;
    CHECK(validate(settings_8192, why, sizeof why), "8192 bytes validate: '%s'", why);
    inst = open_instance(settings_8192);
    CHECK(inst != 0, "8192 bytes open");
    if (inst != 0) {
        memset(buf, 0, sizeof buf);
        out = resolve_into(inst, "{\"name\": \"db\"}", buf, sizeof buf, why, sizeof why);
        CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == 1 && buf[0] == 'x',
              "8192 bytes are kept whole and served");
        settings_8192[8192] = ' ';
        settings_8192[8193] = 0;
        CHECK(!refresh_text(inst, settings_8192, why, sizeof why) && strcmp(why, over) == 0,
              "refresh refuses 8193 bytes: '%s'", why);
        out = resolve_into(inst, "{\"name\": \"db\"}", buf, sizeof buf, why, sizeof why);
        CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == 1,
              "a refused over-cap refresh kept the old settings");
        close_instance(inst);
    }
    settings_8192[8192] = ' ';
    settings_8192[8193] = 0;
    CHECK(!validate(settings_8192, why, sizeof why) && strcmp(why, over) == 0,
          "validate refuses 8193 bytes: '%s'", why);
    CHECK(!open_text(settings_8192, why, sizeof why) && strcmp(why, over) == 0,
          "open refuses 8193 bytes: '%s'", why);
}

static char name_settings[1100];

static char name_ref[1100];

static void a_name_at_the_cap_is_served(void) {
    char why[256];
    uint32_t kind;
    uint8_t buf[16];
    size_t k;
    bb_secret_ResolveOut out;
    void *inst;
    strcpy(name_settings, "{\"values\": {\"");
    for (k = 0; k < 1024; k++) {
        strcat(name_settings, "n");
    }
    strcat(name_settings, "\": \"v\"}}");
    CHECK(validate(name_settings, why, sizeof why), "a 1024-byte name validates: '%s'", why);
    inst = open_instance(name_settings);
    CHECK(inst != 0, "a 1024-byte name opens");
    if (inst == 0) {
        return;
    }
    strcpy(name_ref, "{\"name\": \"");
    for (k = 0; k < 1024; k++) {
        strcat(name_ref, "n");
    }
    strcat(name_ref, "\"}");
    memset(buf, 0, sizeof buf);
    out = resolve_into(inst, name_ref, buf, sizeof buf, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == 1 && buf[0] == 'v',
          "a 1024-byte name resolves: outcome %u '%s'", out.head.outcome, why);
    memset(buf, 0, sizeof buf);
    strcpy(name_ref, "{\"name\": \"");
    for (k = 0; k < 1025; k++) {
        strcat(name_ref, "n");
    }
    strcat(name_ref, "\"}");
    CHECK(resolve(inst, name_ref, &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_NOT_FOUND &&
              strcmp(why, "c holds no secret by that name") == 0,
          "a 1025-byte name is NOT_FOUND: kind=%u '%s'", kind, why);
    close_instance(inst);
}

static void an_accepted_refresh_serves_the_new_value(void) {
    char why[256];
    uint8_t buf[64];
    bb_secret_ResolveOut out;
    void *inst = open_instance("{\"values\": {\"db\": \"one-longer\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    CHECK(held_copies("one-longer") == 1, "the settings hold the first value once");
    CHECK(refresh(inst, "{\"values\": {\"db\": \"two\"}}"), "a good refresh is accepted");
    memset(buf, 0, sizeof buf);
    out = resolve_into(inst, "{\"name\": \"db\"}", buf, sizeof buf, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == 3 &&
              memcmp(buf, "two", 3) == 0,
          "the refresh serves the new value: outcome %u len %llu '%s'", out.head.outcome,
          (unsigned long long)out.secret.len, why);
    CHECK(held_copies("nger") == 0, "the old settings were zeroed: %d copies",
          held_copies("nger"));
    memset(buf, 0, sizeof buf);
    close_instance(inst);
}

static void every_escape_decodes_to_its_bytes(void) {
    static const char want[] = "q\"b\\s/\bf\fn\nr\rt\t" "\xE2\x82\xAC" "e";
    char why[256];
    uint8_t buf[64];
    bb_secret_ResolveOut out;
    void *inst = open_instance("{\"values\": {\"e\": \"q\\\"b\\\\s\\/\\bf\\fn\\nr\\rt\\t\\u20ace\"}}");
    CHECK(inst != 0, "every escape opens");
    if (inst != 0) {
        memset(buf, 0, sizeof buf);
        out = resolve_into(inst, "{\"name\": \"e\"}", buf, sizeof buf, why, sizeof why);
        CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == sizeof want - 1 &&
                  memcmp(buf, want, sizeof want - 1) == 0,
              "the escapes decode to their bytes: outcome %u len %llu '%s'", out.head.outcome,
              (unsigned long long)out.secret.len, why);
        memset(buf, 0, sizeof buf);
        close_instance(inst);
    }
    CHECK(!validate("{\"values\": {\"e\": \"a\x01" "b\"}}", why, sizeof why),
          "a raw control byte inside a string is refused");
    CHECK(!validate("{\"values\": {\"e\": \"\\u12g4\"}}", why, sizeof why),
          "a bad hex digit in a \\u escape is refused");
}

static void a_null_in_is_a_fault(void) {
    bb_mech_OutHead out;
    bb_mech_OpenOut oout;
    bb_secret_ResolveOut rout;
    void *inst = open_instance("{\"values\": {\"db\": \"one\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->validate(0, 0, &out) == BB_MECH_Outcome_Fault &&
              out.outcome == BB_MECH_Outcome_Fault,
          "validate: a NULL in is a FAULT");
    memset(&oout, 0, sizeof oout);
    oout.head.size = sizeof oout;
    CHECK(head_ops()->open(0, 0, &oout) == BB_MECH_Outcome_Fault &&
              oout.head.outcome == BB_MECH_Outcome_Fault,
          "open: a NULL in is a FAULT");
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->refresh(inst, 0, &out) == BB_MECH_Outcome_Fault &&
              out.outcome == BB_MECH_Outcome_Fault,
          "refresh: a NULL in is a FAULT");
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->release(inst, 0, &out) == BB_MECH_Outcome_Fault &&
              out.outcome == BB_MECH_Outcome_Fault,
          "release: a NULL in is a FAULT");
    memset(&rout, 0, sizeof rout);
    rout.head.size = sizeof rout;
    CHECK(secret_ops()->resolve(inst, 0, &rout) == BB_MECH_Outcome_Fault &&
              rout.head.outcome == BB_MECH_Outcome_Fault,
          "resolve: a NULL in is a FAULT");
    close_instance(inst);
}

static void a_second_open_is_refused(void) {
    char why[256];
    uint8_t buf[16];
    bb_secret_ResolveOut out;
    void *inst = open_instance("{\"values\": {\"db\": \"one\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    CHECK(!open_text("{\"values\": {\"db\": \"two\"}}", why, sizeof why) &&
              strcmp(why, "one instance only") == 0,
          "a second open is refused: '%s'", why);
    memset(buf, 0, sizeof buf);
    out = resolve_into(inst, "{\"name\": \"db\"}", buf, sizeof buf, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == 3 &&
              memcmp(buf, "one", 3) == 0,
          "the live instance still serves its own value: '%s'", why);
    memset(buf, 0, sizeof buf);
    close_instance(inst);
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
    CHECK(!validate(deep, why, sizeof why) && strcmp(why, "settings: `values` is the only setting") == 0,
          "32 containers deep parses (refused as another setting): '%s'", why);
    nest(31, "{\"values\": {\"db\": \"x\"}, \"x\": ", "0", "}");
    CHECK(!validate(deep, why, sizeof why) && strcmp(why, "settings: `values` is the only setting") == 0,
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
    CHECK(resolve(inst, deep, &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID && strcmp(why, BAD_REFERENCE_OBJECT_TEXT) == 0,
          "a reference 33 containers deep, innermost empty, names the depth: kind=%u '%s'", kind,
          why);
    nest(10000, "{\"name\": \"db\", \"x\": ", "", "}");
    CHECK(resolve(inst, deep, &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID &&
              strcmp(why, "secret reference settings must be well-formed JSON, nested at most 32 deep, with no unpaired \\u surrogate") == 0,
          "a reference nested 10000 deep is refused: kind=%u '%s'", kind, why);
    close_instance(inst);
}

static void check_and_short_in_frames(void) {
    bb_mech_ValidateIn vin;
    bb_mech_OpenIn oin;
    bb_mech_OpenOut oout;
    bb_mech_RefreshIn rin;
    bb_mech_ReleaseIn lin;
    bb_secret_ResolveIn sin;
    bb_secret_ResolveOut sout;
    bb_mech_OutHead out;
    uint8_t buf[32];
    size_t k;
    void *inst = open_instance("{\"values\":{\"db\":\"one\"}}");
    CHECK(inst != 0, "opens before malformed shared-header controls");
    if (inst == 0) {
        return;
    }
    memset(&vin, 0, sizeof vin);
    vin.head.size = sizeof(uint32_t);
    vin.settings = blob("{\"values\":{\"db\":\"two\"}}");
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->validate(0, &vin, &out) == BB_MECH_Outcome_Fault &&
              out.outcome == BB_MECH_Outcome_Fault && out.error.ptr == 0 && out.error.len == 0,
          "validate: an incomplete shared header faults without reading the settings tail");
    memset(&oin, 0, sizeof oin);
    oin.head.size = sizeof(uint32_t);
    oin.settings = vin.settings;
    memset(&oout, 0, sizeof oout);
    oout.head.size = sizeof oout;
    CHECK(head_ops()->open(0, &oin, &oout) == BB_MECH_Outcome_Fault &&
              oout.head.outcome == BB_MECH_Outcome_Fault && oout.instance == 0 && oout.err_len == 0,
          "open: an incomplete shared header faults before the instance guard");
    memset(&rin, 0, sizeof rin);
    rin.head.size = sizeof(uint32_t);
    rin.settings = vin.settings;
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->refresh(inst, &rin, &out) == BB_MECH_Outcome_Fault &&
              out.outcome == BB_MECH_Outcome_Fault,
          "refresh: an incomplete shared header faults without replacing material");
    serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)"one", 3);
    memset(&lin, 0, sizeof lin);
    lin.head.size = sizeof(uint32_t);
    lin.lease = 42;
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->release(inst, &lin, &out) == BB_MECH_Outcome_Fault &&
              out.outcome == BB_MECH_Outcome_Fault,
          "release: an incomplete shared header faults before inspecting a lease");
    memset(&sin, 0, sizeof sin);
    sin.head.size = sizeof(uint32_t);
    sin.settings = blob("{\"name\":\"db\"}");
    memset(buf, 0xA5, sizeof buf);
    sin.secret_buf = buf;
    sin.secret_cap = sizeof buf;
    memset(&sout, 0, sizeof sout);
    sout.head.size = sizeof sout;
    CHECK(secret_ops()->resolve(inst, &sin, &sout) == BB_MECH_Outcome_Fault &&
              sout.head.outcome == BB_MECH_Outcome_Fault && sout.secret.ptr == 0,
          "resolve: an incomplete shared header faults without returning material");
    for (k = 0; k < sizeof buf; k++) {
        CHECK(buf[k] == 0xA5, "resolve: malformed shared-header control left byte %zu untouched", k);
    }
    close_instance(inst);
}

static void check_answers_like_every_other_op(void) {
    bb_secret_CheckIn check;
    struct {
        bb_mech_OutHead head;
        uint8_t tail[16];
    } wide;
    bb_mech_OutHead out;
    memset(&check, 0, sizeof check);
    check.head.size = sizeof check;
    memset(&wide, 0, sizeof wide);
    wide.head.size = (uint32_t)sizeof wide;
    CHECK(secret_ops()->check(0, &check, &wide.head) == BB_MECH_Outcome_Refused &&
              wide.head.outcome == BB_MECH_Outcome_Refused &&
              wide.head.size == sizeof(bb_mech_OutHead),
          "check writes back its own out size: %u", (unsigned)wide.head.size);
    check.head.size = sizeof(uint32_t);
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(secret_ops()->check(0, &check, &out) == BB_MECH_Outcome_Fault &&
              out.outcome == BB_MECH_Outcome_Fault,
          "check: an incomplete shared header faults, as at every other op");
}

void busbar_secret_c_reset_scratch_check(void);
int busbar_secret_c_scratch_is_cleared(void);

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

static void only_the_open_instance_is_served(void) {
    static union {
        size_t align;
        uint8_t bytes[16384];
    } foreign;
    bb_mech_RefreshIn rin;
    bb_mech_OutHead out;
    bb_secret_ResolveOut rout;
    uint8_t buf[64];
    char why[256];
    size_t k;
    int untouched = 1;
    void *inst = open_instance("{\"values\": {\"db\": \"one\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    close_instance(inst);
    memset(&rin, 0, sizeof rin);
    rin.head.size = sizeof rin;
    rin.settings = blob("{\"values\": {\"db\": \"stored-after-close\"}}");
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->refresh(inst, &rin, &out) == BB_MECH_Outcome_Fault &&
              out.outcome == BB_MECH_Outcome_Fault,
          "refresh after close is a FAULT");
    CHECK(held_copies("stored-after-close") == 0, "refresh after close kept settings nobody wipes");
    memset(buf, 0, sizeof buf);
    rout = resolve_into(inst, "{\"name\": \"db\"}", buf, sizeof buf, why, sizeof why);
    CHECK(rout.head.outcome == BB_MECH_Outcome_Fault && rout.secret.ptr == 0,
          "resolve after close is a FAULT: %u", (unsigned)rout.head.outcome);
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->close(inst, 0, &out) == BB_MECH_Outcome_Fault &&
              out.outcome == BB_MECH_Outcome_Fault,
          "a second close is a FAULT");
    inst = open_instance("{\"values\": {\"db\": \"kept\"}}");
    CHECK(inst != 0, "reopens");
    if (inst == 0) {
        return;
    }
    memset(foreign.bytes, 0xA5, sizeof foreign.bytes);
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->refresh(foreign.bytes, &rin, &out) == BB_MECH_Outcome_Fault,
          "refresh of a foreign instance is a FAULT");
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->close(foreign.bytes, 0, &out) == BB_MECH_Outcome_Fault,
          "close of a foreign instance is a FAULT");
    for (k = 0; k < sizeof foreign.bytes; k++) {
        if (foreign.bytes[k] != 0xA5) {
            untouched = 0;
        }
    }
    CHECK(untouched, "the foreign memory was written");
    serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)"kept", 4);
    close_instance(inst);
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
        snprintf(text, sizeof text, "{\"values\":{\"db\":\"%s\",\"%s\":\"n\"}}", served[k],
                 served[k]);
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
        CHECK(resolve(inst, "{\"name\":\"\xED\xA0\x80\"}", &kind, why, sizeof why) ==
                      BB_MECH_Outcome_Failed &&
                  kind == BB_SECRET_ERROR_KIND_INVALID,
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

static void a_null_buffer_with_capacity_is_the_short_answer(void) {
    char why[256];
    bb_secret_ResolveOut out;
    void *inst = open_instance("{\"values\":{\"db\":\"abc\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    out = resolve_into(inst, "{\"name\":\"db\"}", 0, 64, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Failed && out.needed == 3 &&
              out.error_kind == BB_SECRET_ERROR_KIND_UNSET && out.secret.ptr == 0 &&
              out.secret.len == 0,
          "a NULL buffer is the short answer whatever its stated capacity: %u needed %llu",
          (unsigned)out.head.outcome, (unsigned long long)out.needed);
    close_instance(inst);
}

static void the_lifecycle_ops_answer_their_records(void) {
    bb_mech_TickOut tick;
    bb_mech_CancelOut cancel;
    bb_mech_OutHead out;
    void *inst = open_instance("{\"values\":{\"db\":\"x\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    memset(&tick, 0, sizeof tick);
    tick.head.size = sizeof tick;
    tick.next_tick_ns = 7;
    CHECK(head_ops()->tick(inst, 0, &tick) == BB_MECH_Outcome_Ready &&
              tick.head.outcome == BB_MECH_Outcome_Ready && tick.next_tick_ns == 0,
          "tick is READY and asks for no further tick");
    memset(&cancel, 0, sizeof cancel);
    cancel.head.size = sizeof cancel;
    cancel.disposition = 7;
    CHECK(head_ops()->cancel(inst, 0, &cancel) == BB_MECH_Outcome_Ready &&
              cancel.head.outcome == BB_MECH_Outcome_Ready &&
              cancel.disposition == BB_SECRET_CANCEL_ABORTED,
          "cancel is READY with the ABORTED disposition");
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->retire(inst, 0, &out) == BB_MECH_Outcome_Ready &&
              out.outcome == BB_MECH_Outcome_Ready,
          "retire is READY");
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->drive(inst, 0, &out) == BB_MECH_Outcome_Ready &&
              out.outcome == BB_MECH_Outcome_Ready,
          "drive is READY");
    memset(&out, 0, sizeof out);
    out.size = sizeof out;
    CHECK(head_ops()->close(inst, 0, &out) == BB_MECH_Outcome_Ready &&
              out.outcome == BB_MECH_Outcome_Ready && held_copies("x") == 0,
          "close is READY and wipes the materials");
}

#define NOT_STRINGS_TEXT "settings: every `values` entry must be a string"
#define ONLY_VALUES_TEXT "settings: `values` is the only setting"
#define NAMES_ONLY_TEXT "c secret reference names only settings.name (fail-closed)"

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
        CHECK(resolve(inst, text, &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
                  kind == BB_SECRET_ERROR_KIND_INVALID && strcmp(why, NAMES_ONLY_TEXT) == 0,
              "an extra member holding %s is refused as extra: %u '%s'", values[k],
              (unsigned)kind, why);
    }
    close_instance(inst);
}

/* Text cut off mid-token is handed over in a heap buffer of exactly its length, with no NUL
 * after it, so a read past the end is caught by AddressSanitizer (see README). */
static void refused_exact_everywhere(const char *text) {
    size_t n = strlen(text);
    uint8_t *exact = malloc(n);
    bb_mech_ValidateIn in;
    bb_mech_OutHead out;
    uint8_t err[256];
    CHECK(exact != 0, "allocates");
    if (exact == 0) {
        return;
    }
    memcpy(exact, text, n);
    memset(&in, 0, sizeof in);
    memset(&out, 0, sizeof out);
    in.head.size = sizeof in;
    in.settings.ptr = exact;
    in.settings.len = n;
    in.settings.fmt = BB_MECH_BLOB_JSON;
    in.err_buf = err;
    in.err_cap = sizeof err;
    out.size = sizeof out;
    CHECK(head_ops()->validate(0, &in, &out) == BB_MECH_Outcome_Failed &&
              out.error.len == strlen(NOT_OBJECT_TEXT) &&
              memcmp(out.error.ptr, NOT_OBJECT_TEXT, out.error.len) == 0,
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
        CHECK(resolve(inst, text, &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
                  kind == BB_SECRET_ERROR_KIND_INVALID && strcmp(why, BAD_REFERENCE_OBJECT_TEXT) == 0,
              "a reference holding %s is malformed: %u '%s'", values[k], (unsigned)kind, why);
    }
    CHECK(resolve(inst, "{\"name\":\"d", &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID && strcmp(why, BAD_REFERENCE_OBJECT_TEXT) == 0,
          "a reference cut off inside the name is malformed: %u '%s'", (unsigned)kind, why);
    serves_bytes(inst, "{\"name\":\"db\"}", (const uint8_t *)"x", 1);
    close_instance(inst);
}

/* A blob with a length but no bytes is not an object: refused, never dereferenced. */
static void a_null_settings_pointer_with_a_length_is_refused(void) {
    bb_mech_ValidateIn vin;
    bb_mech_OutHead vout;
    bb_secret_ResolveIn rin;
    bb_secret_ResolveOut rout;
    uint8_t err[256], buf[64];
    void *inst;
    memset(&vin, 0, sizeof vin);
    memset(&vout, 0, sizeof vout);
    vin.head.size = sizeof vin;
    vin.settings.ptr = 0;
    vin.settings.len = 16;
    vin.settings.fmt = BB_MECH_BLOB_JSON;
    vin.err_buf = err;
    vin.err_cap = sizeof err;
    vout.size = sizeof vout;
    CHECK(head_ops()->validate(0, &vin, &vout) == BB_MECH_Outcome_Failed &&
              vout.error.len == strlen(NOT_OBJECT_TEXT) &&
              memcmp(vout.error.ptr, NOT_OBJECT_TEXT, vout.error.len) == 0,
          "validate refuses a NULL pointer with a length as not an object");
    inst = open_instance("{\"values\":{\"db\":\"x\"}}");
    CHECK(inst != 0, "opens for a NULL reference pointer");
    if (inst == 0) {
        return;
    }
    memset(&rin, 0, sizeof rin);
    memset(&rout, 0, sizeof rout);
    memset(buf, 0xA5, sizeof buf);
    rin.head.size = sizeof rin;
    rin.settings.ptr = 0;
    rin.settings.len = 13;
    rin.secret_buf = buf;
    rin.secret_cap = sizeof buf;
    rout.head.size = sizeof rout;
    CHECK(secret_ops()->resolve(inst, &rin, &rout) == BB_MECH_Outcome_Failed &&
              rout.error_kind == BB_SECRET_ERROR_KIND_INVALID && rout.secret.ptr == 0 &&
              rout.head.error.len == strlen("secret settings are not a JSON object") &&
              memcmp(rout.head.error.ptr, "secret settings are not a JSON object",
                     rout.head.error.len) == 0 &&
              buf[0] == 0xA5,
          "resolve refuses a NULL reference pointer with a length as not an object");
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
    CHECK(resolve(inst, long_key_text, &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID && strcmp(why, NAMES_ONLY_TEXT) == 0,
          "a long extra key before `name` is refused as extra: %u '%s'", (unsigned)kind, why);
    strcpy(long_key_text, "{\"name\":\"db\",\"");
    n = strlen(long_key_text);
    memset(long_key_text + n, 'k', 1100);
    strcpy(long_key_text + n + 1100, "\":\"db\"}");
    CHECK(resolve(inst, long_key_text, &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
              kind == BB_SECRET_ERROR_KIND_INVALID && strcmp(why, NAMES_ONLY_TEXT) == 0,
          "a long extra key after `name` is refused as extra: %u '%s'", (unsigned)kind, why);
    close_instance(inst);
}

int busbar_secret_c_plain_byte(unsigned b);

static void the_plain_byte_table_is_printable_ascii_but_quote_and_backslash(void) {
    unsigned b;
    for (b = 0; b < 256; b++) {
        int want = b >= 0x20 && b < 0x80 && b != '"' && b != '\\';
        CHECK(busbar_secret_c_plain_byte(b) == want, "byte 0x%02x: plain %d, want %d", b,
              busbar_secret_c_plain_byte(b), want);
    }
}

static int all_zero_from(const uint8_t *mem, size_t from, size_t to) {
    for (; from < to; from++) {
        if (mem[from] != 0) {
            return 0;
        }
    }
    return 1;
}

static char long_settings[6000];

static void the_kept_buffer_is_zero_past_its_settings(void) {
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
    mem = busbar_secret_c_instance(&len);
    CHECK(len == strlen(long_settings) && all_zero_from(mem, len, 8192),
          "open: the buffer past the settings is zero");
    CHECK(refresh(inst, "{\"values\": {\"db\": \"s\"}}"), "a shorter refresh is accepted");
    mem = busbar_secret_c_instance(&len);
    CHECK(len == strlen("{\"values\": {\"db\": \"s\"}}") && all_zero_from(mem, len, 8192),
          "refresh: the old tail is wiped, the whole buffer past the settings is zero");
    CHECK(refresh(inst, long_settings), "a longer refresh is accepted");
    mem = busbar_secret_c_instance(&len);
    CHECK(len == strlen(long_settings) && all_zero_from(mem, len, 8192),
          "a longer refresh leaves the buffer past it zero");
    close_instance(inst);
    mem = busbar_secret_c_instance(&len);
    CHECK(len == 0 && all_zero_from(mem, 0, 8192), "close: the whole buffer is zero");
}

static char many_names[8300];

static size_t many_names_text(size_t count, size_t again, int escaped) {
    size_t n = (size_t)snprintf(many_names, sizeof many_names, "{\"values\":{");
    size_t k;
    for (k = 0; k < count; k++) {
        n += (size_t)snprintf(many_names + n, sizeof many_names - n, "%s\"n%04u\":\"v\"",
                              k ? "," : "", (unsigned)k);
    }
    if (again < count) {
        n += (size_t)snprintf(many_names + n, sizeof many_names - n,
                              escaped ? ",\"\\u006e%04u\":\"v\"" : ",\"n%04u\":\"v\"",
                              (unsigned)again);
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
                  "name %u given again last (escaped %d) is refused: '%s'", (unsigned)again[k],
                  escaped, why);
        }
    }
}

static void plain_and_escaped_materials_decode_alike(void) {
    uint8_t buf[64];
    char why[256];
    bb_secret_ResolveOut out;
    void *inst = open_instance(
        "{\"values\": {\"raw\": \"k\xc3\xa9y \xf0\x9f\x92\xa9\", \"esc\": \"k\\u00e9y \\ud83d\\udca9\","
        " \"tail\": \"abc\\n\", \"head\": \"\\tabc\"}}");
    CHECK(inst != 0, "opens");
    if (inst == 0) {
        return;
    }
    memset(buf, 0xAA, sizeof buf);
    out = resolve_into(inst, "{\"name\": \"raw\"}", buf, sizeof buf, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == 9 &&
              memcmp(buf, "k\xc3\xa9y \xf0\x9f\x92\xa9", 9) == 0 && buf[9] == 0xAA,
          "raw UTF-8 is copied as written, and nothing past it: %s", why);
    memset(buf, 0xAA, sizeof buf);
    out = resolve_into(inst, "{\"name\": \"esc\"}", buf, sizeof buf, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == 9 &&
              memcmp(buf, "k\xc3\xa9y \xf0\x9f\x92\xa9", 9) == 0 && buf[9] == 0xAA,
          "its escaped spelling decodes to the same bytes: %s", why);
    out = resolve_into(inst, "{\"name\": \"tail\"}", buf, sizeof buf, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == 4 &&
              memcmp(buf, "abc\n", 4) == 0,
          "an escape at the end decodes: %s", why);
    out = resolve_into(inst, "{\"name\": \"head\"}", buf, sizeof buf, why, sizeof why);
    CHECK(out.head.outcome == BB_MECH_Outcome_Ready && out.secret.len == 4 &&
              memcmp(buf, "\tabc", 4) == 0,
          "an escape at the start decodes: %s", why);
    close_instance(inst);
}

static void reference_refusals_keep_their_order(void) {
    static const struct {
        const char *reference;
        const char *why;
    } cases[] = {
        { "{\"x\": 1}", "missing or non-string `name` in secret reference settings" },
        { "{\"x\": 1, \"name\": \"db\"}", "c secret reference names only settings.name (fail-closed)" },
        { "{\"name\": \"db\", \"x\": 1, \"name\": \"db\"}",
          "c secret reference names only settings.name (fail-closed)" },
        { "{\"name\": \"db\", \"name\": \"db\", \"x\": 1}",
          "c secret reference names only settings.name (fail-closed)" },
        { "{\"name\": 1, \"name\": \"db\"}",
          "c secret reference names settings.name once (fail-closed)" },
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
        CHECK(resolve(inst, cases[k].reference, &kind, why, sizeof why) == BB_MECH_Outcome_Failed &&
                  kind == BB_SECRET_ERROR_KIND_INVALID && strcmp(why, cases[k].why) == 0,
              "%s: kind=%u '%s'", cases[k].reference, kind, why);
    }
    CHECK(resolve(inst, "{\"n\\u0061me\": \"d\\u0062\"}", &kind, why, sizeof why) ==
              BB_MECH_Outcome_Ready,
          "an escaped `name` key and value resolve: '%s'", why);
    close_instance(inst);
}

int main(void) {
    a_resolve_leaves_no_copy_behind();
    a_value_over_the_buffer_is_the_short_answer();
    settings_are_judged_whole();
    references_name_only_a_non_empty_name();
    if (!refresh_and_resolve_do_not_race()) {
        return 1;
    }
    a_value_at_the_cap_is_served();
    every_kept_name_can_be_resolved();
    a_refused_refresh_keeps_the_old_values();
    a_reference_names_name_once_as_a_string();
    a_surrogate_pair_decodes_to_utf8();
    a_short_out_is_a_fault();
    instance_settings_use_the_shared_grammar();
    reference_refusals_use_the_vault_grammar();
    resolve_refuses_empty_material_in_the_shared_words();
    release_is_refused_in_the_sdk_words();
    the_statement_states_its_alias();
    a_short_out_is_a_fault_at_the_rest();
    good_shorter_refresh_replaces_material_and_clears_the_old_tail();
    prefix_and_escaped_names_resolve_their_own_material();
    names_at_and_beyond_the_existing_cap();
    settings_at_the_existing_cap_and_diagnostic_boundaries();
    depth_and_malformed_reference_diagnostics_name_the_cause();
    every_escape_class_decodes_into_the_host_buffer();
    a_second_open_keeps_the_first_instance_and_check_stays_unserved();
    input_prefixes_default_only_whole_fields();
    refused_candidates_are_not_echoed_or_kept();
    the_decoding_scratch_is_wiped();
    the_settings_cap_is_enforced_at_its_boundary();
    a_name_at_the_cap_is_served();
    an_accepted_refresh_serves_the_new_value();
    every_escape_decodes_to_its_bytes();
    a_null_in_is_a_fault();
    a_second_open_is_refused();
    nesting_is_capped();
    check_and_short_in_frames();
    check_answers_like_every_other_op();
    only_the_open_instance_is_served();
    raw_bytes_must_be_utf8();
    every_json_whitespace_separates_tokens();
    a_null_buffer_with_capacity_is_the_short_answer();
    the_lifecycle_ops_answer_their_records();
    every_json_value_type_parses_before_the_settings_rules();
    malformed_json_tokens_are_refused_as_malformed();
    a_null_settings_pointer_with_a_length_is_refused();
    a_key_longer_than_any_name_is_an_extra_member();
    the_plain_byte_table_is_printable_ascii_but_quote_and_backslash();
    the_kept_buffer_is_zero_past_its_settings();
    a_name_given_twice_among_many_is_refused();
    plain_and_escaped_materials_decode_alike();
    reference_refusals_keep_their_order();
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("secret-c unit: ok\n");
    return 0;
}
