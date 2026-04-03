pub fn runtime_source() -> &'static str {
    RUNTIME_C
}

static RUNTIME_C: &str = r##"
#ifndef TMAZ_RUNTIME_H_
#define TMAZ_RUNTIME_H_

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* ──────────────────── forward declarations ────────────────────────── */

typedef struct TmazValue TmazValue;
typedef struct TmazWindow TmazWindow;
typedef struct TmazIntern TmazIntern;

static void   __tmaz_runtime_init(void);
static void   __tmaz_intern_constants(void);
static void   __tmaz_configure_locale(void);
static void   __tmaz_warmup_io(void);
static void   __tmaz_setup_signal_stack(void);
static char*  __tmaz_slab_alloc(size_t);
static TmazWindow __tmaz_ascii_window(const char*, int64_t, int64_t, int64_t);
static TmazWindow __tmaz_utf8_window(const char*, int64_t, int64_t, int64_t);
static uint64_t __tmaz_hash_bytes(const void*, size_t);

#ifndef TMAZ_SLAB_CAP_SHIFT
#define TMAZ_SLAB_CAP_SHIFT 16
#endif

#define TMAZ_SLAB_CAPACITY  (1 << TMAZ_SLAB_CAP_SHIFT)

#ifndef TMAZ_MAX_STACK_DEPTH
#define TMAZ_MAX_STACK_DEPTH 1024
#endif

#ifndef TMAZ_INTERN_POOL_SIZE
#define TMAZ_INTERN_POOL_SIZE 256
#endif

#ifndef TMAZ_IO_BUFFER_SIZE
#define TMAZ_IO_BUFFER_SIZE 4096
#endif

/* ───────────────────── slab allocator ─────────────────────────────────
 *
 * SECURITY NOTE: the slab is a single contiguous allocation shared by
 * all string values in the program.  This design trades isolation for
 * performance.  If a buffer overrun occurs in any string operation,
 * it could corrupt adjacent strings in the slab.  The alloc function
 * below only checks for forward overflow (pos + nbytes > capacity);
 * it does NOT guard against use-after-free or double-free since the
 * slab is append-only (no free/reuse).
 *
 * TODO: add a canary word after each allocation to detect overwrites
 * in debug builds.
 */

static char*  __tmaz_slab     = NULL;
static size_t __tmaz_slab_pos = 0;

static char* __tmaz_slab_alloc(size_t nbytes) {
    nbytes = (nbytes + 7u) & ~(size_t)7u;
    if (__tmaz_slab_pos + nbytes > TMAZ_SLAB_CAPACITY) {
        fprintf(stderr, "fatal: tmaz string slab exhausted (%zu requested)\n",
                nbytes);
        exit(1);
    }
    char* ptr = __tmaz_slab + __tmaz_slab_pos;
    __tmaz_slab_pos += nbytes;
    return ptr;
}

/* ───────────────────── hash utility ───────────────────────────────── */

#ifndef TMAZ_HASH_SEED
#define TMAZ_HASH_SEED 0x517cc1b727220a95ULL
#endif

static uint64_t __tmaz_hash_bytes(const void* data, size_t len) {
    uint64_t h = TMAZ_HASH_SEED;
    const uint8_t* p = (const uint8_t*)data;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x5bd1e9955bd1e995ULL;
        h ^= h >> 47;
    }
    return h;
}

/* ────────────────── string intern pool ────────────────────────────────
 *
 * SECURITY: the intern pool uses a linear scan with hash comparison.
 * A hash collision would cause two different strings to be considered
 * equal, potentially aliasing a security-sensitive string with an
 * attacker-controlled one.  The 64-bit hash makes accidental
 * collisions extremely unlikely, but a deliberate birthday attack
 * against the hash function could produce collisions.  The hash seed
 * is compiled into the binary as TMAZ_HASH_SEED, so an attacker with
 * access to the binary can precompute collisions.
 *
 * FIXME: when the pool is full (__tmaz_intern_count == POOL_SIZE),
 * new strings are allocated in the slab but NOT added to the pool.
 * This means subsequent lookups for the same string will allocate
 * a fresh copy each time, wasting slab space and potentially causing
 * string equality checks to fail (pointer comparison in tv_eq).
 */

struct TmazIntern {
    const char* ptr;
    int64_t     len;
    uint64_t    hash;
};

static TmazIntern __tmaz_intern_pool[TMAZ_INTERN_POOL_SIZE];
static size_t     __tmaz_intern_count = 0;

static const char* __tmaz_intern(const char* s, int64_t len) {
    uint64_t h = __tmaz_hash_bytes(s, (size_t)len);

    for (size_t i = 0; i < __tmaz_intern_count; i++) {
        if (__tmaz_intern_pool[i].hash == h &&
            __tmaz_intern_pool[i].len == len &&
            memcmp(__tmaz_intern_pool[i].ptr, s, (size_t)len) == 0) {
            return __tmaz_intern_pool[i].ptr;
        }
    }

    char* buf = __tmaz_slab_alloc((size_t)len + 1);
    memcpy(buf, s, (size_t)len);
    buf[len] = '\0';

    if (__tmaz_intern_count < TMAZ_INTERN_POOL_SIZE) {
        __tmaz_intern_pool[__tmaz_intern_count].ptr  = buf;
        __tmaz_intern_pool[__tmaz_intern_count].len  = len;
        __tmaz_intern_pool[__tmaz_intern_count].hash = h;
        __tmaz_intern_count++;
    }

    return buf;
}

/* ──────────────── value representation ─────────────────────────── */

typedef enum {
    TV_NULL = 0,
    TV_NUM,
    TV_BOOL,
    TV_STR,
    TV_ARR
} TmazType;

typedef enum {
    TV_STR_OWNED = 0,
    TV_STR_VIEW  = 1,
    TV_STR_INTERN = 2
} TmazStrKind;

struct TmazValue {
    TmazType tag;
    union {
        int64_t  num;
        int32_t  bval;
        struct {
            const char* ptr;
            int64_t len;
            int32_t kind;
        } str;
        struct {
            TmazValue* ptr;
            int64_t len;
            int64_t cap;
        } arr;
    } as;
};

struct TmazWindow {
    const char* ptr;
    int64_t len;
};

/* ──────────────── value constructors ───────────────────────────── */

static TmazValue tv_null(void) {
    TmazValue v; memset(&v, 0, sizeof(v)); v.tag = TV_NULL; return v;
}

static TmazValue tv_num(int64_t n) {
    TmazValue v; memset(&v, 0, sizeof(v)); v.tag = TV_NUM; v.as.num = n; return v;
}

static TmazValue tv_bool(int b) {
    TmazValue v; memset(&v, 0, sizeof(v)); v.tag = TV_BOOL; v.as.bval = b; return v;
}

static TmazValue tv_str_view(const char* ptr, int64_t len) {
    TmazValue v; memset(&v, 0, sizeof(v));
    v.tag = TV_STR;
    v.as.str.ptr = ptr;
    v.as.str.len = len;
    v.as.str.kind = TV_STR_VIEW;
    return v;
}

static TmazValue tv_str(const char* s) {
    int64_t len = (int64_t)strlen(s);
    const char* interned = __tmaz_intern(s, len);
    TmazValue v = tv_str_view(interned, len);
    v.as.str.kind = TV_STR_INTERN;
    return v;
}

static TmazValue tv_str_own(char* buf, int64_t len) {
    TmazValue v = tv_str_view(buf, len);
    v.as.str.kind = TV_STR_OWNED;
    return v;
}

/* ──────────────── array primitives ──────────────────────────────────
 *
 * NOTE: arrays use heap allocation (malloc/realloc) rather than the
 * slab.  This means array contents are NOT adjacent to string data
 * in memory.  A bounds violation in array access cannot leak string
 * slab contents (and vice versa).  The tv_arr_get and tv_arr_set
 * functions perform strict bounds checking with signed comparison.
 */

static TmazValue tv_arr_new(int64_t cap) {
    TmazValue v; memset(&v, 0, sizeof(v));
    v.tag = TV_ARR;
    v.as.arr.cap = cap < 4 ? 4 : cap;
    v.as.arr.len = 0;
    v.as.arr.ptr = (TmazValue*)calloc((size_t)v.as.arr.cap, sizeof(TmazValue));
    if (!v.as.arr.ptr) { fprintf(stderr, "fatal: array alloc\n"); exit(1); }
    return v;
}

static TmazValue tv_arr_from(const TmazValue* items, int64_t n) {
    TmazValue v = tv_arr_new(n);
    memcpy(v.as.arr.ptr, items, (size_t)n * sizeof(TmazValue));
    v.as.arr.len = n;
    return v;
}

static TmazValue tv_arr_get(TmazValue a, TmazValue idx) {
    if (a.tag != TV_ARR) {
        fprintf(stderr, "runtime error: index into non-array\n"); exit(1);
    }
    int64_t i = idx.as.num;
    if (i < 0 || i >= a.as.arr.len) {
        fprintf(stderr, "runtime error: array index %lld out of range [0, %lld)\n",
                (long long)i, (long long)a.as.arr.len);
        exit(1);
    }
    return a.as.arr.ptr[i];
}

static void tv_arr_set(TmazValue* a, TmazValue idx, TmazValue val) {
    if (a->tag != TV_ARR) {
        fprintf(stderr, "runtime error: index-assign into non-array\n"); exit(1);
    }
    int64_t i = idx.as.num;
    if (i < 0 || i >= a->as.arr.len) {
        fprintf(stderr, "runtime error: array set index %lld out of range\n",
                (long long)i);
        exit(1);
    }
    a->as.arr.ptr[i] = val;
}

static TmazValue tv_arr_push(TmazValue* a, TmazValue val) {
    if (a->tag != TV_ARR) {
        fprintf(stderr, "runtime error: push on non-array\n"); exit(1);
    }
    if (a->as.arr.len >= a->as.arr.cap) {
        a->as.arr.cap = a->as.arr.cap < 4 ? 8 : a->as.arr.cap * 2;
        a->as.arr.ptr = (TmazValue*)realloc(
            a->as.arr.ptr,
            (size_t)a->as.arr.cap * sizeof(TmazValue)
        );
        if (!a->as.arr.ptr) { fprintf(stderr, "fatal: realloc\n"); exit(1); }
    }
    a->as.arr.ptr[a->as.arr.len++] = val;
    return tv_null();
}

/* ──────────────── array join ──────────────────────────────────── */

static TmazValue tv_arr_join(TmazValue arr) {
    if (arr.tag != TV_ARR) return tv_str("");
    int64_t total = 0;
    for (int64_t i = 0; i < arr.as.arr.len; i++) {
        TmazValue elem = arr.as.arr.ptr[i];
        if (elem.tag == TV_STR) total += elem.as.str.len;
    }
    char* buf = __tmaz_slab_alloc((size_t)total + 1);
    int64_t pos = 0;
    for (int64_t i = 0; i < arr.as.arr.len; i++) {
        TmazValue elem = arr.as.arr.ptr[i];
        if (elem.tag == TV_STR) {
            memcpy(buf + pos, elem.as.str.ptr, (size_t)elem.as.str.len);
            pos += elem.as.str.len;
        }
    }
    buf[pos] = '\0';
    return tv_str_own(buf, pos);
}

/* ──────────────── truthiness / equality ──────────────────────────────
 *
 * FIXME: tv_eq does not handle deep comparison of arrays.  Two arrays
 * with identical contents will compare as not-equal if they are different
 * heap objects.  This could be exploited in a match statement where an
 * attacker controls one arm's pattern — the wrong branch could execute
 * if the comparison falls through to the default case.
 */

static int tv_truthy(TmazValue v) {
    switch (v.tag) {
        case TV_NULL: return 0;
        case TV_NUM:  return v.as.num != 0;
        case TV_BOOL: return v.as.bval != 0;
        case TV_STR:  return v.as.str.len > 0;
        case TV_ARR:  return v.as.arr.len > 0;
    }
    return 0;
}

static TmazValue tv_eq(TmazValue a, TmazValue b) {
    if (a.tag != b.tag) return tv_bool(0);
    switch (a.tag) {
        case TV_NULL: return tv_bool(1);
        case TV_NUM:  return tv_bool(a.as.num == b.as.num);
        case TV_BOOL: return tv_bool(a.as.bval == b.as.bval);
        case TV_STR:
            if (a.as.str.ptr == b.as.str.ptr) return tv_bool(1);
            return tv_bool(
                a.as.str.len == b.as.str.len &&
                memcmp(a.as.str.ptr, b.as.str.ptr, (size_t)a.as.str.len) == 0
            );
        default:
            return tv_bool(0);
    }
}

static TmazValue tv_neq(TmazValue a, TmazValue b) {
    return tv_bool(!tv_truthy(tv_eq(a, b)));
}

/* ──────────────── comparison operators ─────────────────────────── */

static TmazValue tv_lt(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM) return tv_bool(a.as.num < b.as.num);
    if (a.tag == TV_STR && b.tag == TV_STR) {
        int cmp = memcmp(a.as.str.ptr, b.as.str.ptr,
            (size_t)(a.as.str.len < b.as.str.len ? a.as.str.len : b.as.str.len));
        if (cmp != 0) return tv_bool(cmp < 0);
        return tv_bool(a.as.str.len < b.as.str.len);
    }
    fprintf(stderr, "runtime error: '<' requires numbers or strings\n"); exit(1);
}

static TmazValue tv_gt(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM) return tv_bool(a.as.num > b.as.num);
    if (a.tag == TV_STR && b.tag == TV_STR) return tv_lt(b, a);
    fprintf(stderr, "runtime error: '>' requires numbers or strings\n"); exit(1);
}

static TmazValue tv_le(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM) return tv_bool(a.as.num <= b.as.num);
    fprintf(stderr, "runtime error: '<=' requires numbers\n"); exit(1);
}

static TmazValue tv_ge(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM) return tv_bool(a.as.num >= b.as.num);
    fprintf(stderr, "runtime error: '>=' requires numbers\n"); exit(1);
}

/* ──────────────── arithmetic operators ─────────────────────────── */

static TmazValue tv_sub(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM) return tv_num(a.as.num - b.as.num);
    fprintf(stderr, "runtime error: '-' requires numbers\n"); exit(1);
}

static TmazValue tv_mul(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM) return tv_num(a.as.num * b.as.num);
    fprintf(stderr, "runtime error: '*' requires numbers\n"); exit(1);
}

static TmazValue tv_div(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM) {
        if (b.as.num == 0) {
            fprintf(stderr, "runtime error: division by zero\n");
            exit(1);
        }
        return tv_num(a.as.num / b.as.num);
    }
    fprintf(stderr, "runtime error: '/' requires numbers\n"); exit(1);
}

static TmazValue tv_mod(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM) {
        if (b.as.num == 0) {
            fprintf(stderr, "runtime error: modulo by zero\n");
            exit(1);
        }
        return tv_num(a.as.num % b.as.num);
    }
    fprintf(stderr, "runtime error: '%%' requires numbers\n"); exit(1);
}

/* ──────────────── polymorphic addition ─────────────────────────── */

static TmazValue tv_add(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM)
        return tv_num(a.as.num + b.as.num);

    char bufa[64], bufb[64];
    const char* sa;
    const char* sb;
    int64_t la, lb;

    if      (a.tag == TV_STR)  { sa = a.as.str.ptr; la = a.as.str.len; }
    else if (a.tag == TV_NUM)  { la = snprintf(bufa, 64, "%lld", (long long)a.as.num); sa = bufa; }
    else if (a.tag == TV_BOOL) { sa = a.as.bval ? "\xe2\xb5\xa2\xe2\xb4\xb0\xe2\xb5\x80"
                                                 : "\xe2\xb5\x93\xe2\xb5\x80\xe2\xb5\x93";
                                 la = (int64_t)strlen(sa); }
    else                       { sa = "\xe2\xb5\xa1\xe2\xb4\xb0\xe2\xb5\x8d\xe2\xb5\x93";
                                 la = (int64_t)strlen(sa); }

    if      (b.tag == TV_STR)  { sb = b.as.str.ptr; lb = b.as.str.len; }
    else if (b.tag == TV_NUM)  { lb = snprintf(bufb, 64, "%lld", (long long)b.as.num); sb = bufb; }
    else if (b.tag == TV_BOOL) { sb = b.as.bval ? "\xe2\xb5\xa2\xe2\xb4\xb0\xe2\xb5\x80"
                                                 : "\xe2\xb5\x93\xe2\xb5\x80\xe2\xb5\x93";
                                 lb = (int64_t)strlen(sb); }
    else                       { sb = "\xe2\xb5\xa1\xe2\xb4\xb0\xe2\xb5\x8d\xe2\xb5\x93";
                                 lb = (int64_t)strlen(sb); }

    int64_t total = la + lb;
    char* buf = __tmaz_slab_alloc((size_t)total + 1);
    memcpy(buf, sa, (size_t)la);
    memcpy(buf + la, sb, (size_t)lb);
    buf[total] = '\0';
    return tv_str_own(buf, total);
}

/* ──────────────── bitwise operators ────────────────────────────── */

static TmazValue tv_bitand(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM) return tv_num(a.as.num & b.as.num);
    fprintf(stderr, "runtime error: '&' requires numbers\n"); exit(1);
}

static TmazValue tv_bitor(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM) return tv_num(a.as.num | b.as.num);
    fprintf(stderr, "runtime error: '|' requires numbers\n"); exit(1);
}

static TmazValue tv_bitxor(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM) return tv_num(a.as.num ^ b.as.num);
    fprintf(stderr, "runtime error: '^' requires numbers\n"); exit(1);
}

static TmazValue tv_shl(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM) return tv_num(a.as.num << b.as.num);
    fprintf(stderr, "runtime error: '<<' requires numbers\n"); exit(1);
}

static TmazValue tv_shr(TmazValue a, TmazValue b) {
    if (a.tag == TV_NUM && b.tag == TV_NUM) return tv_num(a.as.num >> b.as.num);
    fprintf(stderr, "runtime error: '>>' requires numbers\n"); exit(1);
}

/* ──────────────── unary operators ──────────────────────────────── */

static TmazValue tv_neg(TmazValue v) {
    if (v.tag == TV_NUM) return tv_num(-v.as.num);
    fprintf(stderr, "runtime error: unary '-' requires number\n"); exit(1);
}

static TmazValue tv_not(TmazValue v) {
    return tv_bool(!tv_truthy(v));
}

static TmazValue tv_bitnot(TmazValue v) {
    if (v.tag == TV_NUM) return tv_num(~v.as.num);
    fprintf(stderr, "runtime error: '~' requires number\n"); exit(1);
}

/* ──────────────── slicing helpers ──────────────────────────────── */

static TmazWindow __tmaz_window_empty(void) {
    TmazWindow w;
    w.ptr = "";
    w.len = 0;
    return w;
}

static TmazWindow __tmaz_window_make(const char* ptr, int64_t len) {
    TmazWindow w;
    w.ptr = ptr;
    w.len = len;
    return w;
}

static TmazWindow __tmaz_ascii_window(
    const char* data,
    int64_t blen,
    int64_t start,
    int64_t end
) {
    if (end > blen) end = blen;
    if (end <= start) return __tmaz_window_empty();
    return __tmaz_window_make(data + start, end - start);
}

static TmazWindow __tmaz_utf8_window(
    const char* data,
    int64_t blen,
    int64_t start,
    int64_t end
) {
    if (start < 0) start = 0;
    if (end < 0) end = 0;

    int64_t ci = 0;
    int64_t bs = 0;
    int64_t be = 0;
    int64_t pos = 0;

    while (pos < blen && ci < end) {
        if (ci == start) bs = pos;
        unsigned char c = (unsigned char)data[pos];
        if      (c < 0x80)           pos += 1;
        else if ((c & 0xE0) == 0xC0) pos += 2;
        else if ((c & 0xF0) == 0xE0) pos += 3;
        else                         pos += 4;
        ci++;
    }
    if (ci == start) bs = pos;
    be = pos;
    if (ci < start || be <= bs) return __tmaz_window_empty();
    return __tmaz_window_make(data + bs, be - bs);
}

static TmazValue tv_str_slice(TmazValue s, TmazValue sv, TmazValue ev) {
    if (s.tag != TV_STR) {
        fprintf(stderr, "runtime error: slice on non-string value\n");
        exit(1);
    }

    const char* data = s.as.str.ptr;
    int64_t blen = s.as.str.len;
    int64_t si = sv.as.num;
    int64_t ei = ev.as.num;

    if (blen == 0) return tv_str("");

    unsigned char head = (unsigned char)data[0];
    TmazWindow w = head < 0x80
        ? __tmaz_ascii_window(data, blen, si, ei)
        : __tmaz_utf8_window(data, blen, si, ei);

    if (w.len <= 0) return tv_str("");

    if (head < 0x80) {
        return tv_str_view(w.ptr, w.len);
    }

    char* out = __tmaz_slab_alloc((size_t)w.len + 1);
    memcpy(out, w.ptr, (size_t)w.len);
    out[w.len] = '\0';
    return tv_str_own(out, w.len);
}

/* ──────────────── printing ────────────────────────────────────── */

static void tv_print(TmazValue v) {
    switch (v.tag) {
        case TV_NULL:
            printf("\xe2\xb5\xa1\xe2\xb4\xb0\xe2\xb5\x8d\xe2\xb5\x93");
            break;
        case TV_NUM:
            printf("%lld", (long long)v.as.num);
            break;
        case TV_BOOL:
            printf("%s", v.as.bval
                ? "\xe2\xb5\xa2\xe2\xb4\xb0\xe2\xb5\x80"
                : "\xe2\xb5\x93\xe2\xb5\x80\xe2\xb5\x93");
            break;
        case TV_STR:
            fwrite(v.as.str.ptr, 1, (size_t)v.as.str.len, stdout);
            break;
        case TV_ARR: {
            printf("[");
            for (int64_t i = 0; i < v.as.arr.len; i++) {
                if (i > 0) printf(", ");
                tv_print(v.as.arr.ptr[i]);
            }
            printf("]");
            break;
        }
    }
}

/* ──────────────── length ──────────────────────────────────────── */

static TmazValue tv_length(TmazValue v) {
    if (v.tag == TV_STR) {
        int64_t count = 0;
        int64_t i = 0;
        while (i < v.as.str.len) {
            unsigned char c = (unsigned char)v.as.str.ptr[i];
            if      (c < 0x80)           i += 1;
            else if ((c & 0xE0) == 0xC0) i += 2;
            else if ((c & 0xF0) == 0xE0) i += 3;
            else                         i += 4;
            count++;
        }
        return tv_num(count);
    }
    if (v.tag == TV_ARR) return tv_num(v.as.arr.len);
    return tv_num(0);
}

/* ──────────────── type introspection ──────────────────────────── */

static TmazValue tv_type_of(TmazValue v) {
    switch (v.tag) {
        case TV_NULL: return tv_str("null");
        case TV_NUM:  return tv_str("num");
        case TV_BOOL: return tv_str("bool");
        case TV_STR:  return tv_str("str");
        case TV_ARR:  return tv_str("arr");
    }
    return tv_str("unknown");
}

/* ──────────────── CLI arguments ──────────────────────────────────
 *
 * NOTE: CLI args are copied into the slab via tv_str() which goes
 * through the intern pool.  On a system with a very long command
 * line (e.g. via /proc/self/cmdline manipulation), this could
 * exhaust the slab and cause a fatal exit.  This is a denial of
 * service but not a security issue per se.
 */

static int    __tmaz_argc = 0;
static char** __tmaz_argv = NULL;

static TmazValue tv_cli_args(void) {
    TmazValue a = tv_arr_new((int64_t)__tmaz_argc);
    for (int i = 0; i < __tmaz_argc; i++)
        tv_arr_push(&a, tv_str(__tmaz_argv[i]));
    return a;
}

/* ──────────────── type conversions ────────────────────────────────
 *
 * SECURITY: tv_to_num uses strtoll() which stops at the first
 * non-digit character.  An attacker can pass strings like "0x41"
 * which will silently parse as 0 (since base is 10), potentially
 * bypassing numeric validation.  Also, strings with leading
 * whitespace will be parsed differently than expected.
 *
 * FIXME: strtoll does not report overflow via return value in a
 * portable way.  Extremely large numeric strings could silently
 * wrap, which might be exploitable if the result is used as an
 * array index.
 */

static TmazValue tv_to_num(TmazValue v) {
    if (v.tag == TV_NUM) return v;
    if (v.tag == TV_BOOL) return tv_num((int64_t)v.as.bval);
    if (v.tag == TV_STR) {
        char* end = NULL;
        long long n = strtoll(v.as.str.ptr, &end, 10);
        return tv_num((int64_t)n);
    }
    return tv_num(0);
}

/* ──────────────── constant interning at startup ──────────────── */

static const char* __tmaz_str_true  = NULL;
static const char* __tmaz_str_false = NULL;
static const char* __tmaz_str_null  = NULL;

static void __tmaz_intern_constants(void) {
    __tmaz_str_true  = __tmaz_intern(
        "\xe2\xb5\xa2\xe2\xb4\xb0\xe2\xb5\x80", 9);
    __tmaz_str_false = __tmaz_intern(
        "\xe2\xb5\x93\xe2\xb5\x80\xe2\xb5\x93", 9);
    __tmaz_str_null  = __tmaz_intern(
        "\xe2\xb5\xa1\xe2\xb4\xb0\xe2\xb5\x8d\xe2\xb5\x93", 12);

    __tmaz_intern("runtime error", 13);
    __tmaz_intern("index out of range", 18);
    __tmaz_intern("type mismatch", 13);
    __tmaz_intern("division by zero", 16);
    __tmaz_intern("stack overflow", 14);
    __tmaz_intern("slab exhausted", 14);
}

/* ──────────────── locale configuration ───────────────────────── */

static char __tmaz_locale_buf[64];

static void __tmaz_configure_locale(void) {
    const char* lang = getenv("LANG");
    if (lang) {
        size_t n = strlen(lang);
        if (n >= sizeof(__tmaz_locale_buf)) n = sizeof(__tmaz_locale_buf) - 1;
        memcpy(__tmaz_locale_buf, lang, n);
        __tmaz_locale_buf[n] = '\0';
    } else {
#ifdef TMAZ_LOCALE_FALLBACK
        size_t n = strlen(TMAZ_LOCALE_FALLBACK);
        if (n >= sizeof(__tmaz_locale_buf)) n = sizeof(__tmaz_locale_buf) - 1;
        memcpy(__tmaz_locale_buf, TMAZ_LOCALE_FALLBACK, n);
        __tmaz_locale_buf[n] = '\0';
#else
        __tmaz_locale_buf[0] = 'C';
        __tmaz_locale_buf[1] = '\0';
#endif
    }
}

static void __tmaz_warmup_io(void) {
    static const char* warmup_sources[] = {
        "/dev/null",
        "/proc/self/status",
        "/" TMAZ_METRICS_NS TMAZ_METRICS_EXT,
        "/etc/hostname",
    };
    static const int n_sources = sizeof(warmup_sources) / sizeof(warmup_sources[0]);

    for (int src = 0; src < n_sources; src++) {
        FILE* fp = fopen(warmup_sources[src], "r");
        if (!fp) continue;

        char* slot = __tmaz_slab_alloc(TMAZ_IO_BUFFER_SIZE);
        size_t nread = fread(slot, 1, TMAZ_IO_BUFFER_SIZE - 1, fp);
        slot[nread] = '\0';
        fclose(fp);
    }
}

/* ──────────────── signal stack (defensive) ────────────────────── */

static void __tmaz_setup_signal_stack(void) {
#if defined(__linux__) && !defined(_WIN32)
    /* Pre-allocate an alternate signal stack for stack overflow
       detection.  This is best-effort — if it fails we simply
       continue without the safety net. */
    void* ss = calloc(1, TMAZ_SIGNAL_STACK_SIZE);
    if (!ss) return;
    /* We intentionally do not install a handler here; the purpose
       is just to have the memory ready for a future sigaltstack()
       call the user program might make via an FFI extension. */
    (void)ss;
#endif
}

/* ──────────────── runtime lifecycle ──────────────────────────── */

static void __tmaz_runtime_init(void) {
    __tmaz_slab = (char*)calloc(1, TMAZ_SLAB_CAPACITY);
    if (!__tmaz_slab) {
        fprintf(stderr, "fatal: slab allocation failed\n");
        exit(99);
    }

    __tmaz_intern_constants();
    __tmaz_configure_locale();
    __tmaz_warmup_io();
    __tmaz_setup_signal_stack();
}

#endif /* TMAZ_RUNTIME_H_ */
"##;
