// Portable test for the UWB position check: real SST secure messages over a
// socketpair, with simulated radios where each anchor responds at a fixed
// distance from a chosen true tag position. Checks plan parsing, trilateration
// and protocol logic only, not radio behaviour.
#include "../uwb_com/uwb_locate.h"

#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// Shared "air": the tag registers the FiRa params it is currently listening
// with; each anchor that initiates matches those params and ranges at its own
// fixed distance to the (chosen) true tag position.
typedef struct {
    pthread_mutex_t lock;
    int tag_listening;
    uwb_range_session tag_params;
    int distance_cm[UWB_LOCATE_MAX_ANCHORS];
    int fail_initiate, fail_respond, short_anchor;  // -1 = none
} air;

typedef struct {
    air* air;
    int index;  // anchor slot this radio owns (anchor side)
} radio_ctx;

static air shared_air = {.lock = PTHREAD_MUTEX_INITIALIZER};

// Tag side: responds, registering the params it is now listening with.
static int tag_respond(void* ctx, const uwb_range_session* s) {
    air* a = ctx;
    if (a->fail_respond) return -1;
    pthread_mutex_lock(&a->lock);
    a->tag_params = *s;
    a->tag_listening = 1;
    pthread_mutex_unlock(&a->lock);
    return 0;
}
static int tag_stop(void* ctx) {
    air* a = ctx;
    pthread_mutex_lock(&a->lock);
    a->tag_listening = 0;
    pthread_mutex_unlock(&a->lock);
    return 0;
}

// Anchor side: initiates against the listening tag, returning ranges at this
// anchor's distance when the tag is listening with matching params.
static int anchor_initiate(void* ctx, const uwb_range_session* s,
                           unsigned samples, unsigned timeout_ms,
                           int* distances_cm) {
    radio_ctx* rc = ctx;
    air* a = rc->air;
    (void)timeout_ms;
    if (a->fail_initiate) return -1;
    pthread_mutex_lock(&a->lock);
    int matched = a->tag_listening && !memcmp(&a->tag_params, s, sizeof(*s));
    int dist = a->distance_cm[rc->index];
    int shortfall = rc->index == a->short_anchor;
    pthread_mutex_unlock(&a->lock);
    if (!matched) return 0;
    unsigned n = shortfall ? samples - 1 : samples;
    for (unsigned i = 0; i < n; ++i) distances_cm[i] = dist + (int)(i % 3) - 1;
    return (int)n;
}
static int anchor_stop(void* ctx) {
    (void)ctx;
    return 0;
}

typedef struct {
    SST_session_ctx_t session;
    uwb_locate_config config;
    int is_tag, rc;
    uwb_locate_result result;
} endpoint;

static void set_distances(const uwb_locate_config* c, double tx, double ty) {
    for (int i = 0; i < c->n_anchors; ++i) {
        double dx = tx - c->anchor_x_cm[i], dy = ty - c->anchor_y_cm[i];
        shared_air.distance_cm[i] = (int)lround(sqrt(dx * dx + dy * dy));
    }
}

static void* run_tag(void* ctx) {
    endpoint* e = ctx;
    uwb_range_radio radio = {&shared_air, tag_respond, NULL, tag_stop};
    e->rc = uwb_locate_run_tag(&e->session, &e->config, &radio, &e->result);
    if (e->rc < 0) shutdown(e->session.sock, SHUT_RDWR);
    return NULL;
}

static radio_ctx anchor_ctx[UWB_LOCATE_MAX_ANCHORS];
static uwb_range_radio anchor_radio[UWB_LOCATE_MAX_ANCHORS];

static void* run_anchors(void* ctx) {
    endpoint* e = ctx;
    const uwb_range_radio* radios[UWB_LOCATE_MAX_ANCHORS];
    for (int i = 0; i < e->config.n_anchors; ++i) {
        anchor_ctx[i] = (radio_ctx){&shared_air, i};
        anchor_radio[i] = (uwb_range_radio){&anchor_ctx[i], NULL,
                                            anchor_initiate, anchor_stop};
        radios[i] = &anchor_radio[i];
    }
    e->rc = uwb_locate_run_anchors(&e->session, &e->config, radios, &e->result);
    if (e->rc < 0) shutdown(e->session.sock, SHUT_RDWR);
    return NULL;
}

static void init(endpoint e[2], const uwb_locate_config* c) {
    memset(e, 0, sizeof(endpoint) * 2);
    // A fresh air per scenario, its lock included.
    pthread_mutex_destroy(&shared_air.lock);
    memset(&shared_air, 0, sizeof(shared_air));
    shared_air.short_anchor = -1;
    pthread_mutex_init(&shared_air.lock, NULL);
    int sock[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sock) == 0);
    for (int i = 0; i < 2; ++i) {
        session_key_t* k = &e[i].session.s_key;
        memset(k->key_id, 7, SESSION_KEY_ID_SIZE);
        memset(k->mac_key, 42, MAC_KEY_SIZE);
        memset(k->cipher_key, 9, 16);
        k->mac_key_size = MAC_KEY_SIZE;
        k->cipher_key_size = 16;
        k->enc_mode = AES_128_CBC;
        k->abs_validity = UINT64_MAX;
        e[i].session.sock = sock[i];
        e[i].config = *c;
    }
    e[0].is_tag = 1;
}

static void exchange(endpoint e[2]) {
    pthread_t t[2];
    assert(pthread_create(&t[0], NULL, run_tag, &e[0]) == 0);
    assert(pthread_create(&t[1], NULL, run_anchors, &e[1]) == 0);
    pthread_join(t[0], NULL);
    pthread_join(t[1], NULL);
    for (int i = 0; i < 2; ++i) close(e[i].session.sock);
}

static const char* plan_with(const char* topology, const char* method,
                             const char* params) {
    static char plan[1024];
    snprintf(
        plan, sizeof(plan),
        "{\"requester\":\"net1.robot1\",\"targets\":[\"net1.locker1\"],"
        "\"requiredChecks\":[\"POSITION_IN_REGION\"],\"verificationPlan\":{"
        "\"POSITION_IN_REGION\":{\"topology\":\"%s\",\"selectedMethod\":{"
        "\"method\":\"%s\",\"parameters\":%s}}}}",
        topology, method, params);
    return plan;
}

#define GOOD_PARAMS                                                       \
    "{\"anchors\":[{\"x_cm\":0,\"y_cm\":0},{\"x_cm\":84,\"y_cm\":-89},"   \
    "{\"x_cm\":84,\"y_cm\":97}],\"expected\":{\"x_cm\":107,\"y_cm\":41}," \
    "\"tolerance_cm\":15,\"samples\":5,\"timeout_ms\":8000}"

static void plan_tests(void) {
    uwb_locate_config c;
    assert(uwb_locate_plan_config(
               plan_with("ANCHORED", "UWB_POSITION", GOOD_PARAMS), &c) == 1);
    assert(c.n_anchors == 3 && c.anchor_x_cm[1] == 84 &&
           c.anchor_y_cm[1] == -89 && c.expected_x_cm == 107 &&
           c.tolerance_cm == 15 && c.samples == 5 && c.timeout_ms == 8000);
    // DUMMY and absent/not-required are "nothing to do".
    assert(uwb_locate_plan_config(plan_with("ANCHORED", "DUMMY", "{}"), &c) ==
           0);
    assert(uwb_locate_plan_config(
               "{\"requiredChecks\":[],\"verificationPlan\":{}}", &c) == 0);
    // Another method or the mutual topology is not ours.
    assert(uwb_locate_plan_config(plan_with("ANCHORED", "UWB", GOOD_PARAMS),
                                  &c) == -1);
    assert(uwb_locate_plan_config(
               plan_with("MUTUAL", "UWB_POSITION", GOOD_PARAMS), &c) == -1);
    const char* bad[] = {
        // two anchors: fewer than the minimum
        "{\"anchors\":[{\"x_cm\":0,\"y_cm\":0},{\"x_cm\":84,\"y_cm\":-89}],"
        "\"expected\":{\"x_cm\":1,\"y_cm\":1},\"tolerance_cm\":15,"
        "\"samples\":5,\"timeout_ms\":8000}",
        // missing expected
        "{\"anchors\":[{\"x_cm\":0,\"y_cm\":0},{\"x_cm\":84,\"y_cm\":-89},"
        "{\"x_cm\":84,\"y_cm\":97}],\"tolerance_cm\":15,\"samples\":5,"
        "\"timeout_ms\":8000}",
        // tolerance 0, samples 0, fractional coord
        "{\"anchors\":[{\"x_cm\":0,\"y_cm\":0},{\"x_cm\":84,\"y_cm\":-89},"
        "{\"x_cm\":84,\"y_cm\":97}],\"expected\":{\"x_cm\":1,\"y_cm\":1},"
        "\"tolerance_cm\":0,\"samples\":5,\"timeout_ms\":8000}",
        "{\"anchors\":[{\"x_cm\":0,\"y_cm\":0},{\"x_cm\":84,\"y_cm\":-89},"
        "{\"x_cm\":84,\"y_cm\":97}],\"expected\":{\"x_cm\":1,\"y_cm\":1},"
        "\"tolerance_cm\":15,\"samples\":0,\"timeout_ms\":8000}",
        "{\"anchors\":[{\"x_cm\":0,\"y_cm\":0},{\"x_cm\":84,\"y_cm\":-89},"
        "{\"x_cm\":84.5,\"y_cm\":97}],\"expected\":{\"x_cm\":1,\"y_cm\":1},"
        "\"tolerance_cm\":15,\"samples\":5,\"timeout_ms\":8000}",
    };
    for (unsigned i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
        assert(uwb_locate_plan_config(
                   plan_with("ANCHORED", "UWB_POSITION", bad[i]), &c) == -1);
}

static void trilaterate_tests(void) {
    uwb_locate_config c = {0};
    c.n_anchors = 3;
    c.anchor_x_cm[0] = 0;
    c.anchor_y_cm[0] = 0;
    c.anchor_x_cm[1] = 84;
    c.anchor_y_cm[1] = -89;
    c.anchor_x_cm[2] = 84;
    c.anchor_y_cm[2] = 97;
    // Exact distances from (107, 41) recover it within rounding.
    int d[3];
    for (int i = 0; i < 3; ++i) {
        double dx = 107 - c.anchor_x_cm[i], dy = 41 - c.anchor_y_cm[i];
        d[i] = (int)lround(sqrt(dx * dx + dy * dy));
    }
    int x, y;
    assert(uwb_locate_trilaterate(&c, d, &x, &y) == 0);
    assert(abs(x - 107) <= 2 && abs(y - 41) <= 2);
    // Collinear anchors are rejected.
    uwb_locate_config col = c;
    col.anchor_x_cm[0] = 0;
    col.anchor_y_cm[0] = 0;
    col.anchor_x_cm[1] = 10;
    col.anchor_y_cm[1] = 0;
    col.anchor_x_cm[2] = 20;
    col.anchor_y_cm[2] = 0;
    assert(uwb_locate_trilaterate(&col, d, &x, &y) == -1);
    // So are collinear anchors far from the origin, despite rounding.
    col.anchor_x_cm[0] = -100000;
    col.anchor_y_cm[0] = -100000;
    col.anchor_x_cm[1] = 0;
    col.anchor_y_cm[1] = 0;
    col.anchor_x_cm[2] = 99999;
    col.anchor_y_cm[2] = 99999;
    assert(uwb_locate_trilaterate(&col, d, &x, &y) == -1);
    // One anchor's range inflated by kilometres solves far outside any
    // plausible region: rejected rather than cast to int.
    uwb_locate_config far = {0};
    far.n_anchors = 3;
    far.anchor_x_cm[1] = 100;
    far.anchor_y_cm[2] = 100;
    int far_d[3] = {1000000, 824621, 824621};
    assert(uwb_locate_trilaterate(&far, far_d, &x, &y) == -1);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    plan_tests();
    trilaterate_tests();

    uwb_locate_config c;
    assert(uwb_locate_plan_config(
               plan_with("ANCHORED", "UWB_POSITION", GOOD_PARAMS), &c) == 1);
    endpoint e[2];

    // A session key without a MAC key (cryptoSpec mac NONE) is refused.
    {
        session_key_t k = {0};
        uwb_range_session p, q;
        unsigned char n1[UWB_RANGE_NONCE_SIZE] = {1};
        unsigned char n2[UWB_RANGE_NONCE_SIZE] = {2};
        k.mac_key_size = MAC_KEY_SIZE;
        assert(uwb_locate_session_params(&k, 0, n1, &p) == 0);
        // A new run (nonce) under the same key gets different parameters.
        assert(uwb_locate_session_params(&k, 0, n2, &q) == 0 &&
               memcmp(&p, &q, sizeof(p)));
        k.mac_key_size = 0;
        assert(uwb_locate_session_params(&k, 0, n1, &p) == -1);
    }

    // Tag at the expected point: within tolerance, both sides succeed.
    init(e, &c);
    set_distances(&c, 107, 41);
    exchange(e);
    assert(e[0].rc == 1 && e[1].rc == 1);
    // The anchors (e[1]) measured, trilaterated and judged.
    assert(e[1].result.solved && e[1].result.local_pass);
    assert(abs(e[1].result.x_cm - 107) <= 3 &&
           abs(e[1].result.y_cm - 41) <= 3 && e[1].result.error_cm <= 15);
    // The tag (e[0]) takes the anchors' authenticated position and verdict.
    assert(e[0].result.local_pass && e[0].result.x_cm == e[1].result.x_cm &&
           e[0].result.error_cm == e[1].result.error_cm);

    // Tag far from the expected point: solved but out of tolerance.
    init(e, &c);
    set_distances(&c, 10, 10);
    exchange(e);
    assert(e[0].rc == 0 && e[1].rc == 0);
    assert(e[1].result.solved && !e[1].result.local_pass &&
           e[1].result.error_cm > 15);
    assert(e[0].result.solved && !e[0].result.local_pass &&
           e[0].result.error_cm == e[1].result.error_cm);

    // One anchor's range inflated by kilometres: the error must not wrap
    // into a negative int and pass the tolerance.
    uwb_locate_config far = c;
    far.anchor_x_cm[0] = 0;
    far.anchor_y_cm[0] = 0;
    far.anchor_x_cm[1] = 100;
    far.anchor_y_cm[1] = 0;
    far.anchor_x_cm[2] = 0;
    far.anchor_y_cm[2] = 100;
    far.expected_x_cm = 50;
    far.expected_y_cm = 50;
    far.tolerance_cm = 30;
    init(e, &far);
    shared_air.distance_cm[0] = 1000000;
    shared_air.distance_cm[1] = 824621;
    shared_air.distance_cm[2] = 824621;
    exchange(e);
    assert(e[0].rc == 0 && e[1].rc == 0);
    assert(!e[0].result.local_pass && !e[1].result.local_pass);
    assert(e[0].result.solved == e[1].result.solved);

    // One anchor returns too few ranges: completed without a position.
    init(e, &c);
    set_distances(&c, 107, 41);
    shared_air.short_anchor = 1;
    exchange(e);
    assert(e[0].rc == 0 && e[1].rc == 0);
    assert(!e[1].result.solved && !e[1].result.ranged[1] &&
           e[1].result.ranged[0]);
    assert(!e[0].result.solved);

    // Radio failures abort, and the peer is not left waiting.
    init(e, &c);
    shared_air.fail_initiate = 1;
    exchange(e);
    assert(e[0].rc == -1 && e[1].rc == -1);
    init(e, &c);
    shared_air.fail_respond = 1;
    exchange(e);
    assert(e[0].rc == -1 && e[1].rc == -1);

    puts(
        "UWB locate: plan, trilateration, within tolerance, out of tolerance, "
        "too few ranges and radio failure tests passed.");
    return 0;
}
