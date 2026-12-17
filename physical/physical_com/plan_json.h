#ifndef SST_PHYSICAL_PLAN_JSON_H
#define SST_PHYSICAL_PLAN_JSON_H

#include <stddef.h>

/* Bounded JSON reader for Auth's verification plan, shared by every
 * physical-check method. The whole plan is tokenized once (at most
 * PLAN_JSON_MAX_TOKENS values, none more than 16 levels below the top-level
 * object); fields are then looked up only in their owning object, never by
 * substring search, and a duplicated key is an error. Keys may not contain
 * escapes, so no two spellings of one key exist. */

#define PLAN_JSON_MAX_TOKENS 512

typedef struct {
    const char *start, *end; /* the value's text, quotes included */
    int next;                /* index of the token after this value */
    char type;               /* '{', '[', '"', 'n' (number), or t/f/n */
} plan_json_token;

typedef struct {
    const char* p;
    plan_json_token t[PLAN_JSON_MAX_TOKENS];
    int count;
} plan_json;

/* The value of `name` in object token `object`: its token index, -1 when
 * absent (or `object` is not an object), -2 when the key is duplicated. */
int plan_json_field(const plan_json* j, int object, const char* name);
/* 1 when token i is the string s (no escapes), else 0. */
int plan_json_is(const plan_json* j, int i, const char* s);
/* A JSON integer (optionally negative) within [min, max]; fractions and
 * exponents reject. @return 0 or -1. */
int plan_json_int(const plan_json* j, int i, long min, long max, long* out);
/* A positive JSON number that, times `scale`, is an integer up to 1,000,000
 * (e.g. a success fraction in millionths). @return 0 or -1. */
int plan_json_scaled(const plan_json* j, int i, unsigned scale, unsigned* out);
/* An entity name string without escapes, shorter than `capacity`.
 * @return 0 or -1. */
int plan_json_name(const plan_json* j, int i, char* out, size_t capacity);

/* Tokenizes the whole of `plan`, which must be one JSON object shorter
 * than MAX_CHALLENGE_LENGTH; an unterminated challenge buffer is refused
 * without reading past it. @return 0, or -1 when malformed. */
int plan_json_parse(const char* plan, plan_json* j);

/* Parses `plan` into `j` and finds the requirement `check` (e.g. "PROXIMITY"):
 *   1: its selected method is `method` with topology `topology`; *params is
 *      that method's "parameters" token, negative when absent or duplicated
 *      (callers check that it is an object);
 *   0: `plan` is empty (no plan requires nothing), `check` is absent and
 *      not required, or the method is DUMMY;
 *  -1: malformed plan, `check` required but missing, another method,
 *      or a different topology.
 * A verification requirement names what must hold (PROXIMITY,
 * POSITION_IN_REGION, SHARED_ACOUSTIC_ENVIRONMENT, ...); each endpoint runs the
 * one method Auth selected for it, so a candidate for a different method of the
 * same requirement returns -1 and the caller tries the next candidate. */
int plan_check(const char* plan, const char* check, const char* method,
               const char* topology, plan_json* j, int* params);

#endif  // SST_PHYSICAL_PLAN_JSON_H
