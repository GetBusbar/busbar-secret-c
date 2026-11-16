/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Busbar Inc and contributors
 *
 * The C test host for busbar-secret-c's tests: a host written against busbar_plugin.h alone, as the
 * C-HEADER driver in busbar-plugin-abi is (no Rust, so no unsafe anywhere in these tests). It builds
 * the host's frames (a zeroed `out` stating its own size, an `in` leading with its head), calls the
 * door's table, and holds each answer to the mechanism's rules (the outcome mirrors the return value,
 * the head states the plugin's size, a resolve answer lies in the buffer it was lent). Each test file
 * includes the plugin source and then this file, so the plugin and its tests are one translation unit
 * (c-check builds each C file in tests alone).
 */
#ifndef SECRET_C_TEST_HOST_H
#define SECRET_C_TEST_HOST_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

/* What a settings judgment is asked as: `validate`, or a real `open`. */
enum { T_OPEN = 0, T_VALIDATE = 1 };

static inline const bb_secret_Ops *t_ops(void) {
    return (const bb_secret_Ops *)busbar_plugin_door()->ops;
}

/* The host's `in` head for slot `op`, of `size` bytes. */
static inline void t_in(void *in, size_t size, uint32_t op) {
    bb_mech_InHead head;
    memset(in, 0, size);
    memset(&head, 0, sizeof head);
    head.size = (uint32_t)size;
    head.op = op;
    memcpy(in, &head, sizeof head);
}

/* The host's `out`: zeroed, stating its own size. */
static inline void t_out(void *out, size_t size) {
    uint32_t n = (uint32_t)size;
    memset(out, 0, size);
    memcpy(out, &n, sizeof n);
}

static inline bb_mech_Blob t_bytes(const char *text) {
    bb_mech_Blob b;
    memset(&b, 0, sizeof b);
    b.ptr = (const uint8_t *)text;
    b.len = text ? strlen(text) : 0;
    b.fmt = BB_MECH_BLOB_JSON;
    return b;
}

/* The shared rules of every answer: the outcome mirrors the return value, the head states the size of
 * the plugin's `out`, no lease is handed, and a failure names its text. */
static inline void t_judge(const char *op, bb_mech_RawOutcome ret, const bb_mech_OutHead *head,
                           size_t out_size) {
    CHECK(head->outcome == ret, "%s: outcome %u mirrors the return value %u", op,
          (unsigned)head->outcome, (unsigned)ret);
    CHECK(ret == BB_MECH_Outcome_Fault || head->size == out_size, "%s: head.size %u is %zu", op,
          (unsigned)head->size, out_size);
    CHECK(head->lease == 0, "%s: no lease", op);
    CHECK(head->error.len <= BB_MECH_MAX_TEXT && (head->error.len == 0 || head->error.ptr != 0),
          "%s: the error text is bounded and present", op);
    CHECK((ret != BB_MECH_Outcome_Failed && ret != BB_MECH_Outcome_Refused) || head->error.len > 0,
          "%s: a failure names its text", op);
}

static inline void t_text(bb_mech_AbiStr s, char *why, size_t cap) {
    snprintf(why, cap, "%.*s", (int)s.len, s.len ? (const char *)s.ptr : "");
}

/* validate or open over exactly these settings; 1 when READY. A refusal is FAILED, its text in why. A
 * real open answers the instance (NULL otherwise) and no err_len of its own. */
static inline int t_settings(uint32_t how, bb_mech_Blob settings, void **inst, char *why, size_t cap,
                             uint8_t *seen_out, size_t seen_cap) {
    uint8_t err[256];
    bb_mech_RawOutcome ret;
    why[0] = 0;
    if (inst) {
        *inst = 0;
    }
    memset(err, 0, sizeof err);
    if (how == T_VALIDATE) {
        bb_mech_ValidateIn in;
        bb_mech_OutHead out;
        t_in(&in, sizeof in, BB_MECH_SLOT_VALIDATE);
        in.settings = settings;
        in.err_buf = err;
        in.err_cap = sizeof err;
        t_out(&out, sizeof out);
        ret = t_ops()->head.validate(0, &in, &out);
        t_judge("validate", ret, &out, sizeof out);
        t_text(out.error, why, cap);
        if (seen_out) {
            memcpy(seen_out, &out, seen_cap < sizeof out ? seen_cap : sizeof out);
        }
        CHECK(ret == BB_MECH_Outcome_Ready || ret == BB_MECH_Outcome_Failed,
              "validate answers READY or FAILED: %u", (unsigned)ret);
        return ret == BB_MECH_Outcome_Ready;
    } else {
        bb_mech_OpenIn in;
        bb_mech_OpenOut out;
        t_in(&in, sizeof in, BB_MECH_SLOT_OPEN);
        in.settings = settings;
        in.err_buf = err;
        in.err_cap = sizeof err;
        t_out(&out, sizeof out);
        ret = t_ops()->head.open(0, &in, &out);
        t_judge("open", ret, &out.head, sizeof out);
        t_text(out.head.error, why, cap);
        if (seen_out) {
            memcpy(seen_out, &out, seen_cap < sizeof out ? seen_cap : sizeof out);
        }
        CHECK(out.err_len <= sizeof err, "open: err_len is within the lent buffer");
        if (ret == BB_MECH_Outcome_Ready) {
            CHECK(out.instance != 0, "a READY open answers its instance");
            if (inst) {
                *inst = out.instance;
            }
            return 1;
        }
        CHECK(ret == BB_MECH_Outcome_Failed && out.instance == 0,
              "a refused open is FAILED with no instance: %u", (unsigned)ret);
        return 0;
    }
}

static inline bb_mech_RawOutcome t_close(void *inst) {
    bb_mech_InHead in;
    bb_mech_OutHead out;
    bb_mech_RawOutcome ret;
    t_in(&in, sizeof in, BB_MECH_SLOT_CLOSE);
    t_out(&out, sizeof out);
    ret = t_ops()->head.close(inst, &in, &out);
    t_judge("close", ret, &out, sizeof out);
    return ret;
}

/* resolve with a lent buffer of buf_cap bytes (buf may be NULL). The answer is held to
 * abi::secret::validate: READY names the buffer, flagged secret, never empty; FAILED names a kind, or
 * the short answer's `needed` above the capacity with nothing written. */
static inline bb_mech_RawOutcome t_resolve(void *inst, bb_mech_Blob reference, uint8_t *buf,
                                           size_t buf_cap, bb_secret_ResolveOut *out) {
    bb_secret_ResolveIn in;
    bb_mech_RawOutcome ret;
    t_in(&in, sizeof in, BB_SECRET_SLOT_RESOLVE);
    in.settings = reference;
    in.secret_buf = buf;
    in.secret_cap = buf_cap;
    t_out(out, sizeof *out);
    ret = t_ops()->resolve(inst, &in, out);
    t_judge("resolve", ret, &out->head, sizeof *out);
    if (ret == BB_MECH_Outcome_Ready) {
        CHECK(out->error_kind == BB_SECRET_ERROR_KIND_UNSET && out->needed == 0,
              "a READY resolve states no error kind and needs nothing");
        CHECK(out->secret.ptr == buf && out->secret.len > 0 && out->secret.len <= buf_cap,
              "a READY resolve names the lent buffer, not empty");
        CHECK(out->secret.flags & BB_MECH_BLOB_SECRET, "the material is flagged secret");
    } else if (ret == BB_MECH_Outcome_Failed) {
        CHECK(out->secret.ptr == 0, "a FAILED resolve names no material");
        if (out->needed != 0) {
            CHECK(out->needed > buf_cap && out->error_kind == BB_SECRET_ERROR_KIND_UNSET &&
                      out->needed <= BB_SECRET_MAX_SECRET_BYTES,
                  "the short answer: needed %llu above the capacity %zu, no kind",
                  (unsigned long long)out->needed, buf_cap);
        } else {
            CHECK(out->error_kind >= BB_SECRET_ERROR_KIND_NOT_FOUND &&
                      out->error_kind <= BB_SECRET_ERROR_KIND_INTERNAL,
                  "a FAILED resolve names its kind: %u", (unsigned)out->error_kind);
        }
    } else {
        CHECK(out->needed == 0, "only FAILED states needed");
    }
    return ret;
}

/* check over one reference's settings; the reason lands in why. */
static inline bb_mech_RawOutcome t_check(bb_mech_Blob reference, char *why, size_t cap) {
    uint8_t err[256];
    bb_secret_CheckIn in;
    bb_mech_OutHead out;
    bb_mech_RawOutcome ret;
    t_in(&in, sizeof in, BB_SECRET_SLOT_CHECK);
    in.settings = reference;
    in.err_buf = err;
    in.err_cap = sizeof err;
    t_out(&out, sizeof out);
    ret = t_ops()->check(0, &in, &out);
    t_judge("check", ret, &out, sizeof out);
    t_text(out.error, why, cap);
    return ret;
}

static inline int t_contains(const uint8_t *text, size_t len, const char *needle) {
    size_t n = strlen(needle), k;
    if (text == NULL || n > len) {
        return 0;
    }
    for (k = 0; k + n <= len; k++) {
        if (memcmp(text + k, needle, n) == 0) {
            return 1;
        }
    }
    return 0;
}

static inline int t_done(const char *what) {
    if (failures) {
        fprintf(stderr, "%s: %d failure(s)\n", what, failures);
        return 1;
    }
    printf("%s: ok\n", what);
    return 0;
}
#endif
