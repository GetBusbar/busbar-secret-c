/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Busbar Inc and contributors
 *
 * The C test host for busbar-secret-c's tests: a host written against busbar_plugin.h alone, as the
 * C-HEADER driver in busbar-plugin-sdk is (no Rust, so no unsafe anywhere in these tests). It owns every
 * answer buffer, poisoned rather than zeroed (the header's block is not pre-filled); its grow moves the
 * answer to a larger block, its unwritten tail poisoned too, and wipes the old one, as the host does
 * (I11), and can be told to refuse. It offers no crypto and answers every kind service FAULT:
 * the secret plugin calls neither. Each test file includes the plugin source and then this file, so the
 * plugin and its tests are one translation unit (c-check builds each C file in tests alone).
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

/* What the host saw: grows asked for, grows refused, logs, crypto and kind-service calls. */
struct t_seen {
    size_t grow_cap; /* non-zero: the answer may not grow past this many bytes (the host's max_out) */
    int grows;
    int logs;
    int crypto_calls;
    int admits;
};

static struct t_seen T_SEEN;

/* The byte every answer buffer, and every grown tail of one, holds before the plugin writes it. */
#define T_POISON 0xA5

static inline uint64_t t_clock(const void *ctx) {
    (void)ctx;
    return 0;
}
static inline bb_crypto_ret t_no_crypto(void) {
    bb_crypto_ret r = { 2 /* INVALID */, 0, { NULL, 0 } };
    T_SEEN.crypto_calls++;
    return r;
}
static inline bb_crypto_ret t_random(const void *ctx, size_t len) {
    (void)ctx;
    (void)len;
    return t_no_crypto();
}
static inline bb_crypto_ret t_crypto(const void *ctx, const bb_crypto_req *req) {
    (void)ctx;
    (void)req;
    return t_no_crypto();
}
static inline void t_log(const void *ctx, uint32_t level, uint32_t error, bb_str msg) {
    (void)ctx;
    (void)level;
    (void)error;
    (void)msg;
    T_SEEN.logs++;
}
static inline uint32_t t_log_level(const void *ctx) {
    (void)ctx;
    return BB_LOG_TRACE;
}
static inline bool t_grow(const void *ctx, bb_raw_out *o, size_t need) {
    size_t cap;
    uint8_t *b;
    (void)ctx;
    T_SEEN.grows++;
    if (need > SIZE_MAX / 2 - o->len || (T_SEEN.grow_cap && o->len + need > T_SEEN.grow_cap)) {
        return false;
    }
    cap = o->len + need > 2 * o->cap ? o->len + need : 2 * o->cap;
    if (T_SEEN.grow_cap && cap > T_SEEN.grow_cap) {
        cap = T_SEEN.grow_cap; /* never past the host's max_out, which still holds len + need */
    }
    b = calloc(cap, 1);
    if (b == NULL) {
        return false;
    }
    if (o->len) {
        memcpy(b, o->ptr, o->len);
    }
    memset(b + o->len, T_POISON, cap - o->len); /* the grown tail is not pre-filled either */
    if (o->cap) {
        memset(o->ptr, 0, o->cap);
    }
    free(o->ptr);
    o->ptr = b;
    o->cap = cap;
    return true;
}
static inline bb_deployment_id t_deployment(const void *ctx) {
    bb_deployment_id d;
    (void)ctx;
    memset(&d, 0, sizeof d);
    return d;
}
/* The one entry for a kind's own host services (core 2.0). A secret has none, so any id is a FAULT. */
static inline bb_status t_service(const void *ctx, uint64_t id, const bb_call *call, bb_raw_out *out) {
    (void)ctx;
    (void)id;
    (void)call;
    (void)out;
    T_SEEN.admits++;
    return BB_FAULT; /* a secret plugin never calls a kind service */
}

static inline const bb_host *t_host(void) {
    /* The host table states its own size and its number of entries (core 2.0); entries are only appended. */
    static const bb_host host = { (uint32_t)sizeof(bb_host), 9,       NULL,         t_clock,
                                  t_clock,                   t_random, t_crypto,     t_log,
                                  t_log_level,               t_grow,   t_deployment, t_service };
    return &host;
}

/* The calls a host makes, through the one call shape (core 2.0): a call record on the stack, numbers in head,
 * byte arguments as blobs, a plain call (session 0), the host's one clock reading in mono_ns. */
static inline bb_call t_call(const void *head, size_t head_len, const bb_bytes *blobs, size_t n) {
    bb_call call;
    memset(&call, 0, sizeof call);
    call.mono_ns = t_clock(NULL);
    call.head.ptr = head;
    call.head.len = head_len;
    call.blobs.ptr = blobs;
    call.blobs.len = n;
    return call;
}
/* resolve: no numbers; blobs[0] = the request. */
static inline bb_status t_resolve(const bb_entry *table, const void *inst, bb_bytes request,
                                  bb_raw_out *out) {
    bb_call call = t_call(NULL, 0, &request, 1);
    return table[0](inst, t_host(), &call, out);
}
/* describe: nothing in the call, no instance. */
static inline bb_status t_describe(const bb_plugin *p, bb_raw_out *out) {
    bb_call call = t_call(NULL, 0, NULL, 0);
    return p->describe(NULL, t_host(), &call, out);
}
/* open: head = flags; blobs[0] = the settings; no instance. */
static inline bb_status t_open(const bb_plugin *p, bb_bytes config, uint32_t flags, bb_raw_out *out) {
    bb_call call = t_call(&flags, sizeof flags, &config, 1);
    return p->open(NULL, t_host(), &call, out);
}

/* A fresh answer buffer of cap bytes, as the host hands every entry. The least a host hands is
 * BB_RAW_OUT_MIN (busbar_plugin.h): tests that mean "the host's first buffer" pass that, never a number.
 * The header says the block is NOT pre-filled, so it is poisoned: a zero pad or body byte the answer
 * shows is one the plugin wrote, never one the buffer happened to hold. */
static inline bb_raw_out t_out(size_t cap) {
    bb_raw_out o;
    o.len = 0;
    o.cap = cap ? cap : 1;
    o.ptr = malloc(o.cap);
    if (o.ptr == NULL) {
        exit(2);
    }
    memset(o.ptr, T_POISON, o.cap);
    return o;
}

/* The host zeroes an answer once it has read it. */
static inline void t_free(bb_raw_out *o) {
    if (o->ptr != NULL) {
        memset(o->ptr, 0, o->cap);
    }
    free(o->ptr);
    o->ptr = NULL;
    o->len = o->cap = 0;
}

static inline bb_bytes t_bytes(const char *text) {
    bb_bytes b;
    b.ptr = (const uint8_t *)text;
    b.len = text ? strlen(text) : 0;
    return b;
}

/* A resolve request as the loader writes it (encode_reference): one CONFIG record whose body is the
 * reference's `settings` bytes, padded with zeros to 8, in a block of exactly its size. Free it with
 * t_drop_request. */
static inline bb_bytes t_config_request(bb_bytes settings) {
    bb_rec_head head;
    size_t padded = (settings.len + 7u) & ~(size_t)7u;
    uint8_t *b = calloc(sizeof head + padded, 1);
    bb_bytes r;
    if (b == NULL) {
        exit(2);
    }
    head.tag = BB_TAG_CONFIG;
    head._r = 0;
    head.len = (uint32_t)settings.len;
    memcpy(b, &head, sizeof head);
    if (settings.len) {
        memcpy(b + sizeof head, settings.ptr, settings.len);
    }
    r.ptr = b;
    r.len = sizeof head + padded;
    return r;
}

/* The host zeroes a request once the call returns. */
static inline void t_drop_request(bb_bytes request) {
    uint8_t *b = (uint8_t *)(uintptr_t)request.ptr;
    if (b != NULL) {
        memset(b, 0, request.len);
    }
    free(b);
}

/* The index-th record of an answer: its tag, body and body length. 0 when there is no such record or
 * the answer is not a well-formed run of [head][body][zero pad to 8]. */
static inline int t_record(const bb_raw_out *o, size_t index, uint16_t *tag, const uint8_t **body,
                           uint32_t *len) {
    size_t at = 0, k = 0;
    while (at < o->len) {
        bb_rec_head head;
        size_t padded;
        if (o->len - at < sizeof head) {
            return 0;
        }
        memcpy(&head, o->ptr + at, sizeof head);
        padded = ((size_t)head.len + 7u) & ~(size_t)7u;
        if (head._r != 0 || padded > o->len - at - sizeof head) {
            return 0;
        }
        if (k == index) {
            *tag = head.tag;
            *body = o->ptr + at + sizeof head;
            *len = head.len;
            return 1;
        }
        at += sizeof head + padded;
        k++;
    }
    return 0;
}

/* The number of records, or (size_t)-1 when the answer is not a well-formed record run (a record's
 * pad not zero included). */
static inline size_t t_records(const bb_raw_out *o) {
    size_t at = 0, k = 0;
    while (at < o->len) {
        bb_rec_head head;
        size_t padded, p;
        if (o->len - at < sizeof head) {
            return (size_t)-1;
        }
        memcpy(&head, o->ptr + at, sizeof head);
        padded = ((size_t)head.len + 7u) & ~(size_t)7u;
        if (head._r != 0 || padded > o->len - at - sizeof head) {
            return (size_t)-1;
        }
        for (p = head.len; p < padded; p++) {
            if (o->ptr[at + sizeof head + p] != 0) {
                return (size_t)-1;
            }
        }
        at += sizeof head + padded;
        k++;
    }
    return k;
}

/* The one record of tag in an answer: 1 when there is exactly one, with its body (NULL and 0 when
 * there is none, so an optimising compiler sees them set on every path). 0 when the answer is not a
 * well-formed record run (pads included). */
static inline int t_only(const bb_raw_out *o, uint16_t tag, const uint8_t **body, uint32_t *len) {
    size_t k;
    int found = 0;
    uint16_t t;
    const uint8_t *b;
    uint32_t n;
    *body = 0;
    *len = 0;
    if (t_records(o) == (size_t)-1) {
        return 0;
    }
    for (k = 0; t_record(o, k, &t, &b, &n); k++) {
        if (t == tag) {
            found++;
            *body = b;
            *len = n;
        }
    }
    return found == 1;
}

/* A failed answer: exactly one FAIL record and nothing else; its status, code and detail (NUL-ended
 * into why). 0 when the answer is not exactly one FAIL. */
static inline int t_fail(const bb_raw_out *o, uint32_t *status, uint32_t *code, char *why, size_t cap) {
    uint16_t tag;
    const uint8_t *body;
    uint32_t len;
    bb_fail_rec f;
    why[0] = 0;
    if (t_records(o) != 1 || !t_record(o, 0, &tag, &body, &len) || tag != BB_TAG_FAIL ||
        len < sizeof f) {
        return 0;
    }
    memcpy(&f, body, sizeof f);
    *status = f.status;
    *code = f.code;
    snprintf(why, cap, "%.*s", (int)(len - sizeof f), (const char *)body + sizeof f);
    return 1;
}

/* Whether every byte of the answer buffer from `from` to its capacity is zero. */
static inline int t_zero_from(const bb_raw_out *o, size_t from) {
    size_t k;
    for (k = from; k < o->cap; k++) {
        if (o->ptr[k] != 0) {
            return 0;
        }
    }
    return 1;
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
