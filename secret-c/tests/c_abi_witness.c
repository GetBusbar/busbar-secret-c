/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Busbar Inc and contributors
 *
 * THE C ABI WITNESS, rehomed from core (crates/plugin-loader/tests/c_abi.rs) per the owner ruling
 * "core is built and tested solo": this plugin is the external C image that witnesses the C ABI.
 * c-check builds it against the header at the core revision .busbar-ref names, then runs this.
 *
 * It holds what core's witness held of the image itself: the plugin source includes only the
 * public header; its door states the header's mechanism version, the secret kind and the secret
 * kind ABI, in the door and in its Statement alike; and an opened instance answers a reference
 * with host-owned bytes, flagged secret and never leased, then closes. The loader's own refusals
 * (another kind ABI, a Statement naming another kind) are core behaviour and stay tested in core
 * against its in-tree fixtures (plugin-loader dispatch_tests).
 */
#define _POSIX_C_SOURCE 200809L
#include "busbar_plugin.h"

#include <stdio.h>
#include <string.h>

/* One translation unit with the plugin source, as unit.c builds. */
#ifndef BUSBAR_SECRET_C_UNIT
#define BUSBAR_SECRET_C_UNIT
#include "busbar_secret_c.c"
#endif

const bb_mech_Door *busbar_plugin_door(void);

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

static bb_mech_Blob json(const char *text) {
    bb_mech_Blob b;
    memset(&b, 0, sizeof b);
    b.ptr = (const uint8_t *)text;
    b.len = strlen(text);
    b.fmt = BB_MECH_BLOB_JSON;
    return b;
}

/* Every `#include` line of the plugin source names the public header and nothing else. c-check
 * runs this from the repository root. */
static void the_source_includes_only_the_public_header(void) {
    char line[1024];
    int includes = 0;
    FILE *source = fopen("secret-c/busbar_secret_c.c", "r");
    CHECK(source != 0, "the plugin source opens from the repository root");
    if (source == 0) {
        return;
    }
    while (fgets(line, sizeof line, source) != 0) {
        const char *at = line;
        while (*at == ' ' || *at == '\t') {
            at++;
        }
        if (strncmp(at, "#include", 8) != 0) {
            continue;
        }
        includes++;
        CHECK(strncmp(at, "#include \"busbar_plugin.h\"", 26) == 0,
              "the only include is the public header: %s", at);
    }
    fclose(source);
    CHECK(includes == 1, "exactly one include: %d", includes);
}

static void the_door_states_the_headers_mechanism_and_secret_kind(void) {
    const bb_mech_Door *door = busbar_plugin_door();
    CHECK(door != 0, "the image exports busbar_plugin_door");
    if (door == 0) {
        return;
    }
    CHECK(door->magic == BB_MECH_DOOR_MAGIC, "door magic");
    CHECK(door->mechanism_version == BB_MECH_MECHANISM_VERSION, "mechanism version %u",
          (unsigned)door->mechanism_version);
    CHECK(door->kind == (uint32_t)BB_MECH_KindCode_Secret, "door kind %u", (unsigned)door->kind);
    CHECK(door->kind_abi == BB_SECRET_ABI_VERSION, "door kind ABI %u", (unsigned)door->kind_abi);
    CHECK(door->statement != 0, "the door carries its Statement");
    if (door->statement == 0) {
        return;
    }
    CHECK(door->statement->kind == (uint32_t)BB_MECH_KindCode_Secret, "Statement kind %u",
          (unsigned)door->statement->kind);
    CHECK(door->statement->kind_abi == BB_SECRET_ABI_VERSION, "Statement kind ABI %u",
          (unsigned)door->statement->kind_abi);
}

static void an_instance_exchanges_host_owned_bytes(void) {
    const bb_mech_Door *door = busbar_plugin_door();
    const bb_mech_OpsHead *head = door->ops;
    const bb_secret_Ops *ops = (const bb_secret_Ops *)door->ops;
    bb_mech_OpenIn oin;
    bb_mech_OpenOut oout;
    bb_secret_ResolveIn rin;
    bb_secret_ResolveOut rout;
    bb_mech_OutHead cout_;
    uint8_t err[256];
    uint8_t bytes[64];
    void *instance;

    memset(&oin, 0, sizeof oin);
    memset(&oout, 0, sizeof oout);
    oin.head.size = sizeof oin;
    oin.settings = json("{\"values\":{\"probe\":\"c-abi-bytes\"}}");
    oin.generation = 1;
    oin.err_buf = err;
    oin.err_cap = sizeof err;
    oout.head.size = sizeof oout;
    head->open(0, &oin, &oout);
    CHECK(oout.head.outcome == BB_MECH_Outcome_Ready, "open is Ready");
    instance = oout.instance;
    CHECK(instance != 0, "open yields an instance");
    if (oout.head.outcome != BB_MECH_Outcome_Ready || instance == 0) {
        return;
    }

    memset(&rin, 0, sizeof rin);
    memset(&rout, 0, sizeof rout);
    memset(bytes, 0, sizeof bytes);
    rin.head.size = sizeof rin;
    rin.settings = json("{\"name\":\"probe\"}");
    rin.secret_buf = bytes;
    rin.secret_cap = sizeof bytes;
    rout.head.size = sizeof rout;
    ops->resolve(instance, &rin, &rout);
    CHECK(rout.head.outcome == BB_MECH_Outcome_Ready, "resolve is Ready");
    CHECK(rout.head.lease == 0, "no lease: the bytes are the host's (lease %llu)",
          (unsigned long long)rout.head.lease);
    CHECK(rout.secret.ptr == bytes, "the value is written into the host's buffer");
    CHECK(rout.secret.len == strlen("c-abi-bytes"), "the value's length %llu",
          (unsigned long long)rout.secret.len);
    CHECK((rout.secret.flags & BB_MECH_BLOB_SECRET) != 0, "the value is flagged secret");
    CHECK(memcmp(bytes, "c-abi-bytes", strlen("c-abi-bytes")) == 0, "the value's bytes");
    memset(bytes, 0, sizeof bytes);

    memset(&cout_, 0, sizeof cout_);
    cout_.size = sizeof cout_;
    head->close(instance, 0, &cout_);
    CHECK(cout_.outcome == BB_MECH_Outcome_Ready, "close is Ready");
}

int main(void) {
    the_source_includes_only_the_public_header();
    the_door_states_the_headers_mechanism_and_secret_kind();
    an_instance_exchanges_host_owned_bytes();
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("secret-c c-abi witness: ok\n");
    return 0;
}
