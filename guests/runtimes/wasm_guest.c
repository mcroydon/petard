/*
 * wasm_guest.c — Zero-libc freestanding WebAssembly 1.0 MVP + Bulk-Memory interpreter
 * running inside a hardware-isolated Petard microVM (Blood-to-Wasm & Wasm-inside-HVF/KVM!).
 *
 * Supports:
 *   - Raw `.wasm` binary input (`\0asm\x01\x00\x00\x00`) OR Petard Workers `PTWKR01` HTTP envelope
 *   - Full Wasm 1.0 MVP integer/memory/control-flow opcodes (including Blood `wasm32-unknown-unknown`
 *     output: Global, Memory, Table, Elem, call_indirect, br_table, memory.size/grow, bulk memory.copy/fill,
 *     all signed/unsigned i32/i64 ops, shifts, rotates, clz/ctz/popcnt, and __wasm_call_ctors)
 *   - Workers Host ABI imports (`env.*`):
 *       petard_write_out(ptr, len) -> u32
 *       petard_req_method(ptr, cap) -> u32
 *       petard_req_path(ptr, cap) -> u32
 *       petard_req_body(ptr, cap) -> u32
 *       petard_kv_get(kptr, klen, vptr, vcap) -> i32  (-1 if missing)
 *       petard_kv_set(kptr, klen, vptr, vlen) -> i32
 *       petard_http_get(uptr, ulen, rptr, rcap) -> i32
 *       petard_clock_ns() -> i64
 *       print_i32(i32), print_i64(i64), write_mem(ptr, len)
 */
#include "petard_guest.h"

static uint8_t *g_heap = 0;
static uint64_t g_heap_pos = 0;
static uint64_t g_heap_cap = 0;

/* Guest heap is pristine-zeroed by snapshot restore; halloc_raw skips redundant O(N) zeroing! */
static void *halloc_raw(uint64_t n) {
    n = (n + 15ULL) & ~15ULL;
    if (n > g_heap_cap || g_heap_pos > g_heap_cap - n) petard_abort(1, "wasm: OOM", 9);
    void *p = g_heap + g_heap_pos;
    g_heap_pos += n;
    return p;
}

static void *halloc(uint64_t n) {
    return halloc_raw(n);
}

static void print_i64(int64_t v) {
    char tmp[32], out[33];
    int n = 0, o = 0;
    uint64_t u;
    if (v < 0) { out[o++] = '-'; u = (uint64_t)(-(v + 1)) + 1ULL; }
    else u = (uint64_t)v;
    if (u == 0) tmp[n++] = '0';
    while (u > 0) { tmp[n++] = (char)('0' + (u % 10)); u /= 10; }
    while (n > 0) out[o++] = tmp[--n];
    out[o++] = '\n';
    petard_write_out(out, (uint64_t)o);
}

static uint64_t read_u32_leb(const uint8_t *b, uint32_t len, uint32_t *pos) {
    uint64_t res = 0;
    uint32_t shift = 0;
    while (*pos < len) {
        uint8_t byte = b[(*pos)++];
        res |= (uint64_t)(byte & 0x7fu) << shift;
        if ((byte & 0x80u) == 0) return res;
        shift += 7;
        if (shift > 35) petard_abort(2, "wasm: bad uleb", 14);
    }
    petard_abort(2, "wasm: eof uleb", 14);
}

static int64_t read_i64_leb(const uint8_t *b, uint32_t len, uint32_t *pos) {
    int64_t res = 0;
    uint32_t shift = 0;
    uint8_t byte = 0;
    while (*pos < len) {
        byte = b[(*pos)++];
        res |= (int64_t)(byte & 0x7fu) << shift;
        shift += 7;
        if ((byte & 0x80u) == 0) {
            if (shift < 64 && (byte & 0x40u)) res |= (~0LL << shift);
            return res;
        }
        if (shift > 70) petard_abort(2, "wasm: bad sleb", 14);
    }
    petard_abort(2, "wasm: eof sleb", 14);
}

static int name_eq(const uint8_t *p, uint32_t l, const char *s) {
    uint32_t i = 0;
    while (i < l && s[i] != '\0') { if (p[i] != (uint8_t)s[i]) return 0; i++; }
    return i == l && s[i] == '\0';
}

static uint32_t parse_u32_line(const uint8_t *s, uint32_t len, uint32_t *pos) {
    uint32_t acc = 0;
    while (*pos < len && s[*pos] != '\n') {
        uint8_t c = s[(*pos)++];
        if (c >= '0' && c <= '9') acc = acc * 10 + (uint32_t)(c - '0');
    }
    if (*pos < len && s[*pos] == '\n') (*pos)++;
    return acc;
}

static void parse_str_line(const uint8_t *s, uint32_t len, uint32_t *pos, const uint8_t **out_p, uint32_t *out_l) {
    uint32_t start = *pos;
    while (*pos < len && s[*pos] != '\n') (*pos)++;
    *out_p = s + start;
    *out_l = *pos - start;
    if (*pos < len && s[*pos] == '\n') (*pos)++;
}

/* Optional Workers HTTP request envelope state */
static const uint8_t *g_req_method = (const uint8_t *)"GET";
static uint32_t g_req_method_len = 3;
static const uint8_t *g_req_host = (const uint8_t *)"localhost";
static uint32_t g_req_host_len = 9;
static const uint8_t *g_req_path = (const uint8_t *)"/";
static uint32_t g_req_path_len = 1;
static const uint8_t *g_req_query = (const uint8_t *)"";
static uint32_t g_req_query_len = 0;
static const uint8_t *g_req_headers = (const uint8_t *)"";
static uint32_t g_req_headers_len = 0;
static const uint8_t *g_req_body = (const uint8_t *)"";
static uint32_t g_req_body_len = 0;

/* Structured HTTP response buffer (emits PTHTTP01 when status/headers are set) */
static int g_resp_framed = 0;
static uint32_t g_resp_status = 200;
static uint8_t *g_resp_hdrs = 0;
static uint32_t g_resp_hdrs_len = 0;
static uint32_t g_resp_hdrs_cap = 0;
static uint8_t *g_out_buf = 0;
static uint32_t g_out_len = 0;
static uint32_t g_out_cap = 0;
static uint32_t g_stdin_pos = 0;

/* WASI Preview 1 errno constants */
#define WASI_ESUCCESS 0
#define WASI_EBADF    8
#define WASI_EFAULT   21
#define WASI_EINVAL   28
#define WASI_ENOSYS   52
#define WASI_ESPIPE   70

typedef struct {
    const uint8_t *ptr;
    uint32_t len;
} WasiSlice;

static WasiSlice g_wasi_env[5];
static int g_wasi_env_init = 0;

static uint8_t *wasi_make_kv(const char *k, uint32_t klen, const uint8_t *v, uint32_t vlen, uint32_t *out_len) {
    uint32_t total = klen + 1 + vlen + 1;
    uint8_t *buf = (uint8_t *)halloc(total);
    for (uint32_t i = 0; i < klen; i++) buf[i] = (uint8_t)k[i];
    buf[klen] = '=';
    for (uint32_t i = 0; i < vlen; i++) buf[klen + 1 + i] = v[i];
    buf[klen + 1 + vlen] = 0;
    *out_len = total;
    return buf;
}

static void wasi_init_env(void) {
    if (g_wasi_env_init) return;
    g_wasi_env_init = 1;
    g_wasi_env[0].ptr = wasi_make_kv("REQUEST_METHOD", 14, g_req_method, g_req_method_len, &g_wasi_env[0].len);
    g_wasi_env[1].ptr = wasi_make_kv("HTTP_HOST", 9, g_req_host, g_req_host_len, &g_wasi_env[1].len);
    g_wasi_env[2].ptr = wasi_make_kv("PATH_INFO", 9, g_req_path, g_req_path_len, &g_wasi_env[2].len);
    g_wasi_env[3].ptr = wasi_make_kv("QUERY_STRING", 12, g_req_query, g_req_query_len, &g_wasi_env[3].len);
    g_wasi_env[4].ptr = wasi_make_kv("PETARD_WASI", 11, (const uint8_t *)"1", 1, &g_wasi_env[4].len);
}

static void out_append(const uint8_t *s, uint32_t n) {
    if (n == 0) return;
    if (!g_out_buf) {
        g_out_cap = 131072;
        g_out_buf = (uint8_t *)halloc(g_out_cap);
    }
    uint32_t avail = (g_out_cap > g_out_len) ? (g_out_cap - g_out_len) : 0;
    if (n > avail) n = avail;
    for (uint32_t i = 0; i < n; i++) g_out_buf[g_out_len + i] = s[i];
    g_out_len += n;
}

static void resp_add_header(const uint8_t *name, uint32_t nlen, const uint8_t *val, uint32_t vlen) {
    g_resp_framed = 1;
    if (!g_resp_hdrs) {
        g_resp_hdrs_cap = 8192;
        g_resp_hdrs = (uint8_t *)halloc(g_resp_hdrs_cap);
    }
    if (nlen > 4096u || vlen > 4096u) return;
    uint32_t need = 5u + nlen + vlen;
    if (need > g_resp_hdrs_cap - g_resp_hdrs_len) return;
    g_resp_hdrs[g_resp_hdrs_len++] = 'H';
    g_resp_hdrs[g_resp_hdrs_len++] = ':';
    for (uint32_t i = 0; i < nlen; i++) g_resp_hdrs[g_resp_hdrs_len++] = name[i];
    g_resp_hdrs[g_resp_hdrs_len++] = ':';
    g_resp_hdrs[g_resp_hdrs_len++] = ' ';
    for (uint32_t i = 0; i < vlen; i++) g_resp_hdrs[g_resp_hdrs_len++] = val[i];
    g_resp_hdrs[g_resp_hdrs_len++] = '\n';
}

static void flush_output(void) {
    if (g_resp_framed) {
        char head[32];
        uint32_t p = 0;
        const char *m = "PTHTTP01\n";
        for (uint32_t i = 0; i < 9; i++) head[p++] = m[i];
        char digits[12];
        int nd = 0;
        uint32_t st = g_resp_status;
        if (st == 0) digits[nd++] = '0';
        while (st > 0 && nd < 12) { digits[nd++] = (char)('0' + (st % 10)); st /= 10; }
        while (nd > 0) head[p++] = digits[--nd];
        head[p++] = '\n';
        petard_write_out(head, p);
        if (g_resp_hdrs_len > 0) petard_write_out(g_resp_hdrs, g_resp_hdrs_len);
        petard_write_out("\n", 1);
    }
    if (g_out_len > 0) petard_write_out(g_out_buf, g_out_len);
}

static int find_req_header(const uint8_t *name, uint32_t nlen, const uint8_t **out_v, uint32_t *out_l) {
    uint32_t p = 0;
    while (p < g_req_headers_len) {
        uint32_t lstart = p;
        while (p < g_req_headers_len && g_req_headers[p] != '\n') p++;
        uint32_t lend = p;
        if (p < g_req_headers_len && g_req_headers[p] == '\n') p++;
        uint32_t colon = lstart;
        while (colon < lend && g_req_headers[colon] != ':') colon++;
        if (colon < lend && (colon - lstart) == nlen) {
            int eq = 1;
            for (uint32_t i = 0; i < nlen; i++) {
                uint8_t a = g_req_headers[lstart + i];
                uint8_t b = name[i];
                if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + 32);
                if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32);
                if (a != b) { eq = 0; break; }
            }
            if (eq) {
                uint32_t vs = colon + 1;
                while (vs < lend && (g_req_headers[vs] == ' ' || g_req_headers[vs] == '\t')) vs++;
                *out_v = g_req_headers + vs;
                *out_l = lend - vs;
                return 1;
            }
        }
    }
    return 0;
}

typedef struct { uint32_t nparams, nresults; } WType;
typedef struct {
    uint32_t type_idx;
    const uint8_t *code;
    uint32_t code_len;
    uint32_t nlocals;
} WFunc;

enum {
    IMP_NONE = 0,
    IMP_PRINT_I32,
    IMP_PRINT_I64,
    IMP_WRITE_MEM,
    IMP_PETARD_WRITE_OUT,
    IMP_PETARD_REQ_METHOD,
    IMP_PETARD_REQ_HOST,
    IMP_PETARD_REQ_PATH,
    IMP_PETARD_REQ_QUERY,
    IMP_PETARD_REQ_HEADER,
    IMP_PETARD_REQ_BODY,
    IMP_PETARD_SET_STATUS,
    IMP_PETARD_SET_HEADER,
    IMP_PETARD_KV_GET,
    IMP_PETARD_KV_SET,
    IMP_PETARD_HTTP_GET,
    IMP_PETARD_CLOCK_NS,
    IMP_PETARD_R2_GET,
    IMP_PETARD_R2_PUT,
    IMP_PETARD_R2_DEL,
    IMP_PETARD_SQL_QUERY,
    IMP_WASI_FD_WRITE,
    IMP_WASI_FD_READ,
    IMP_WASI_CLOCK_TIME_GET,
    IMP_WASI_CLOCK_RES_GET,
    IMP_WASI_RANDOM_GET,
    IMP_WASI_ENVIRON_SIZES_GET,
    IMP_WASI_ENVIRON_GET,
    IMP_WASI_ARGS_SIZES_GET,
    IMP_WASI_ARGS_GET,
    IMP_WASI_PROC_EXIT,
    IMP_WASI_FD_FDSTAT_GET,
    IMP_WASI_FD_PRESTAT_GET,
    IMP_WASI_FD_CLOSE,
    IMP_WASI_FD_SEEK,
    IMP_WASI_SCHED_YIELD
};

static WType g_types[256];
static uint32_t g_ntypes = 0;
static int g_imports[64];
static uint32_t g_imp_types[64];
static uint32_t g_nimports = 0;
static WFunc g_funcs[1024];
static uint32_t g_nfuncs = 0;
static uint32_t g_table[1024];
static uint32_t g_table_len = 0;

static uint8_t *g_mem = 0;
static uint32_t g_mem_pages = 1;
static uint32_t g_mem_max_pages = 1;
static uint32_t g_mem_size = 65536;
static int64_t g_globals[128];
static uint32_t g_nglobals = 0;

static int64_t g_stack[4096];
static int g_sp = 0;
static int64_t g_locals_stack[4096];
static uint32_t g_locals_top = 0;
static uint8_t g_imp_req[4096];

static void push(int64_t v) {
    if (g_sp >= 4096) petard_abort(3, "wasm: stack overflow", 20);
    g_stack[g_sp++] = v;
}
static int64_t pop(void) {
    if (g_sp <= 0) petard_abort(4, "wasm: stack underflow", 21);
    return g_stack[--g_sp];
}

static uint32_t copy_to_wasm_mem(uint32_t ptr, uint32_t cap, const uint8_t *src, uint32_t slen) {
    if (ptr > g_mem_size || cap > g_mem_size - ptr) return 0;
    uint32_t n = (slen < cap) ? slen : cap;
    for (uint32_t i = 0; i < n; i++) g_mem[ptr + i] = src[i];
    return n;
}

static uint32_t clz32(uint32_t x) {
    if (x == 0) return 32;
    uint32_t n = 0;
    while ((x & 0x80000000u) == 0) { n++; x <<= 1; }
    return n;
}
static uint32_t ctz32(uint32_t x) {
    if (x == 0) return 32;
    uint32_t n = 0;
    while ((x & 1u) == 0) { n++; x >>= 1; }
    return n;
}
static uint32_t popcnt32(uint32_t x) {
    uint32_t n = 0;
    while (x) { n += x & 1u; x >>= 1; }
    return n;
}
static uint64_t clz64(uint64_t x) {
    if (x == 0) return 64;
    uint64_t n = 0;
    while ((x & (1ULL << 63)) == 0) { n++; x <<= 1; }
    return n;
}
static uint64_t ctz64(uint64_t x) {
    if (x == 0) return 64;
    uint64_t n = 0;
    while ((x & 1ULL) == 0) { n++; x >>= 1; }
    return n;
}
static uint64_t popcnt64(uint64_t x) {
    uint64_t n = 0;
    while (x) { n += x & 1ULL; x >>= 1; }
    return n;
}

typedef struct {
    uint8_t kind; /* 0=block, 1=loop, 2=if */
    uint32_t start_pc;
    uint32_t end_pc;
    uint32_t else_pc;
    int arity;
    int sp;
} Block;

static Block g_blocks_frames[64][64];

static uint32_t find_matching_end(const uint8_t *c, uint32_t len, uint32_t pc, uint32_t *out_else) {
    int depth = 1;
    if (out_else) *out_else = 0;
    while (pc < len) {
        uint8_t op = c[pc++];
        if (op == 0x02 || op == 0x03 || op == 0x04) {
            depth++;
            (void)read_i64_leb(c, len, &pc); /* blocktype */
        } else if (op == 0x05) {
            if (depth == 1 && out_else) *out_else = pc;
        } else if (op == 0x0b) {
            depth--;
            if (depth == 0) return pc;
        } else if (op == 0x0c || op == 0x0d || op == 0x10 || op == 0x20 || op == 0x21 || op == 0x22 || op == 0x23 || op == 0x24 || op == 0x3f || op == 0x40) {
            (void)read_u32_leb(c, len, &pc);
        } else if (op == 0x0e) {
            uint32_t cnt = (uint32_t)read_u32_leb(c, len, &pc);
            for (uint32_t i = 0; i <= cnt; i++) (void)read_u32_leb(c, len, &pc);
        } else if (op == 0x11) {
            (void)read_u32_leb(c, len, &pc);
            (void)read_u32_leb(c, len, &pc);
        } else if (op == 0x41 || op == 0x42) {
            (void)read_i64_leb(c, len, &pc);
        } else if (op == 0x43) {
            pc += 4;
        } else if (op == 0x44) {
            pc += 8;
        } else if (op >= 0x28 && op <= 0x3e) {
            (void)read_u32_leb(c, len, &pc);
            (void)read_u32_leb(c, len, &pc);
        } else if (op == 0xfc) {
            uint32_t sub = (uint32_t)read_u32_leb(c, len, &pc);
            if (sub == 0x0a) { (void)read_u32_leb(c, len, &pc); (void)read_u32_leb(c, len, &pc); }
            else if (sub == 0x0b) { (void)read_u32_leb(c, len, &pc); }
        }
    }
    return len;
}

typedef struct {
    const uint8_t *key;
    uint32_t end_pc;
    uint32_t else_pc;
} JCacheEntry;

static JCacheEntry g_jcache[512];
static uint32_t g_call_depth = 0;
static uint32_t g_steps = 0;

static uint32_t find_matching_end_cached(const uint8_t *c, uint32_t len, uint32_t pc, uint32_t *out_else) {
    const uint8_t *k = c + pc;
    uint32_t slot = (uint32_t)(((uintptr_t)k >> 1) ^ ((uintptr_t)k >> 10)) & 511u;
    if (g_jcache[slot].key == k) {
        if (out_else) *out_else = g_jcache[slot].else_pc;
        return g_jcache[slot].end_pc;
    }
    uint32_t ep = 0;
    uint32_t end_pc = find_matching_end(c, len, pc, &ep);
    g_jcache[slot].key = k;
    g_jcache[slot].end_pc = end_pc;
    g_jcache[slot].else_pc = ep;
    if (out_else) *out_else = ep;
    return end_pc;
}

static void mem_check(uint64_t addr, uint64_t sz) {
    if (addr > (uint64_t)g_mem_size || sz > (uint64_t)g_mem_size - addr) {
        petard_abort(7, "wasm: mem OOB", 13);
    }
}

static uint32_t load_u32(uint64_t addr) {
    mem_check(addr, 4);
    return (uint32_t)g_mem[addr] | ((uint32_t)g_mem[addr+1] << 8) |
           ((uint32_t)g_mem[addr+2] << 16) | ((uint32_t)g_mem[addr+3] << 24);
}
static uint64_t load_u64(uint64_t addr) {
    mem_check(addr, 8);
    uint64_t lo = (uint64_t)load_u32(addr);
    uint64_t hi = (uint64_t)load_u32(addr + 4);
    return lo | (hi << 32);
}
static void store_u32(uint64_t addr, uint32_t v) {
    mem_check(addr, 4);
    g_mem[addr]   = (uint8_t)(v & 0xff);
    g_mem[addr+1] = (uint8_t)((v >> 8) & 0xff);
    g_mem[addr+2] = (uint8_t)((v >> 16) & 0xff);
    g_mem[addr+3] = (uint8_t)((v >> 24) & 0xff);
}
static void store_u64(uint64_t addr, uint64_t v) {
    mem_check(addr, 8);
    store_u32(addr, (uint32_t)(v & 0xffffffffu));
    store_u32(addr + 4, (uint32_t)(v >> 32));
}

static void exec_func(uint32_t fidx) {
    if (fidx < g_nimports) {
        int kind = g_imports[fidx];
        WType *wt = &g_types[g_imp_types[fidx]];
        if (kind == IMP_PRINT_I32) {
            int32_t v = (int32_t)pop(); print_i64((int64_t)v);
        } else if (kind == IMP_PRINT_I64) {
            print_i64(pop());
        } else if (kind == IMP_WRITE_MEM) {
            uint32_t l = (uint32_t)pop(), p = (uint32_t)pop();
            if (p <= g_mem_size && l <= g_mem_size - p) out_append(g_mem + p, l);
        } else if (kind == IMP_PETARD_WRITE_OUT) {
            uint32_t l = (uint32_t)pop(), p = (uint32_t)pop();
            uint32_t written = 0;
            if (p <= g_mem_size && l <= g_mem_size - p) {
                out_append(g_mem + p, l);
                written = l;
            }
            if (wt->nresults > 0) push((int64_t)written);
        } else if (kind == IMP_PETARD_REQ_METHOD) {
            uint32_t cap = (uint32_t)pop(), ptr = (uint32_t)pop();
            push((int64_t)copy_to_wasm_mem(ptr, cap, g_req_method, g_req_method_len));
        } else if (kind == IMP_PETARD_REQ_HOST) {
            uint32_t cap = (uint32_t)pop(), ptr = (uint32_t)pop();
            push((int64_t)copy_to_wasm_mem(ptr, cap, g_req_host, g_req_host_len));
        } else if (kind == IMP_PETARD_REQ_PATH) {
            uint32_t cap = (uint32_t)pop(), ptr = (uint32_t)pop();
            if (g_req_query_len == 0) {
                push((int64_t)copy_to_wasm_mem(ptr, cap, g_req_path, g_req_path_len));
            } else {
                uint32_t flen = g_req_path_len + 1 + g_req_query_len;
                uint8_t *full = (uint8_t *)halloc(flen);
                for (uint32_t i = 0; i < g_req_path_len; i++) full[i] = g_req_path[i];
                full[g_req_path_len] = '?';
                for (uint32_t i = 0; i < g_req_query_len; i++) full[g_req_path_len + 1 + i] = g_req_query[i];
                push((int64_t)copy_to_wasm_mem(ptr, cap, full, flen));
            }
        } else if (kind == IMP_PETARD_REQ_QUERY) {
            uint32_t cap = (uint32_t)pop(), ptr = (uint32_t)pop();
            push((int64_t)copy_to_wasm_mem(ptr, cap, g_req_query, g_req_query_len));
        } else if (kind == IMP_PETARD_REQ_HEADER) {
            uint32_t vcap = (uint32_t)pop(), vptr = (uint32_t)pop();
            uint32_t nlen = (uint32_t)pop(), nptr = (uint32_t)pop();
            if (nptr > g_mem_size || nlen > g_mem_size - nptr) {
                push(-1);
            } else {
                const uint8_t *vp = 0;
                uint32_t vl = 0;
                if (find_req_header(g_mem + nptr, nlen, &vp, &vl)) {
                    push((int64_t)copy_to_wasm_mem(vptr, vcap, vp, vl));
                } else {
                    push(-1);
                }
            }
        } else if (kind == IMP_PETARD_REQ_BODY) {
            uint32_t cap = (uint32_t)pop(), ptr = (uint32_t)pop();
            push((int64_t)copy_to_wasm_mem(ptr, cap, g_req_body, g_req_body_len));
        } else if (kind == IMP_PETARD_SET_STATUS) {
            g_resp_status = (uint32_t)pop();
            g_resp_framed = 1;
            if (wt->nresults > 0) push(0);
        } else if (kind == IMP_PETARD_SET_HEADER) {
            uint32_t vlen = (uint32_t)pop(), vptr = (uint32_t)pop();
            uint32_t nlen = (uint32_t)pop(), nptr = (uint32_t)pop();
            if (nptr <= g_mem_size && nlen <= g_mem_size - nptr && vptr <= g_mem_size && vlen <= g_mem_size - vptr) {
                resp_add_header(g_mem + nptr, nlen, g_mem + vptr, vlen);
                if (wt->nresults > 0) push(0);
            } else {
                if (wt->nresults > 0) push(-1);
            }
        } else if (kind == IMP_PETARD_KV_GET) {
            uint32_t vcap = (uint32_t)pop(), vptr = (uint32_t)pop();
            uint32_t klen = (uint32_t)pop(), kptr = (uint32_t)pop();
            if (kptr > g_mem_size || klen > g_mem_size - kptr || vptr > g_mem_size || vcap > g_mem_size - vptr) {
                push(-1);
            } else {
                uint64_t n = petard_host_call(PETARD_FN_KV_GET, g_mem + kptr, klen, g_mem + vptr, vcap).r0;
                push(n == ~0ULL ? -1 : (int64_t)n);
            }
        } else if (kind == IMP_PETARD_KV_SET) {
            uint32_t vlen = (uint32_t)pop(), vptr = (uint32_t)pop();
            uint32_t klen = (uint32_t)pop(), kptr = (uint32_t)pop();
            if (kptr > g_mem_size || klen > g_mem_size - kptr || vptr > g_mem_size || vlen > g_mem_size - vptr || klen + vlen > 4092) {
                push(-1);
            } else {
                uint8_t *req = g_imp_req;
                req[0] = (uint8_t)(klen & 0xff);
                req[1] = (uint8_t)((klen >> 8) & 0xff);
                req[2] = (uint8_t)((klen >> 16) & 0xff);
                req[3] = (uint8_t)((klen >> 24) & 0xff);
                for (uint32_t i = 0; i < klen; i++) req[4 + i] = g_mem[kptr + i];
                for (uint32_t i = 0; i < vlen; i++) req[4 + klen + i] = g_mem[vptr + i];
                uint64_t rc = petard_host_call(PETARD_FN_KV_SET, req, 4 + klen + vlen, 0, 0).r0;
                push((int64_t)rc);
            }
        } else if (kind == IMP_PETARD_HTTP_GET) {
            uint32_t rcap = (uint32_t)pop(), rptr = (uint32_t)pop();
            uint32_t ulen = (uint32_t)pop(), uptr = (uint32_t)pop();
            if (uptr > g_mem_size || ulen > g_mem_size - uptr || rptr > g_mem_size || rcap > g_mem_size - rptr || ulen > 1018) {
                push(-1);
            } else {
                uint8_t *req = g_imp_req;
                req[0] = 'G'; req[1] = 'E'; req[2] = 'T'; req[3] = ' ';
                for (uint32_t i = 0; i < ulen; i++) req[4 + i] = g_mem[uptr + i];
                req[4 + ulen] = '\n';
                uint64_t n = petard_host_call(PETARD_FN_HTTP_FETCH, req, 5 + ulen, g_mem + rptr, rcap).r0;
                push((int64_t)n);
            }
        } else if (kind == IMP_PETARD_CLOCK_NS) {
            uint64_t ts = 0;
            petard_host_call(PETARD_FN_CLOCK_NS, 0, 0, &ts, 8);
            push((int64_t)ts);
        } else if (kind == IMP_PETARD_R2_GET) {
            uint32_t vcap = (uint32_t)pop(), vptr = (uint32_t)pop();
            uint32_t klen = (uint32_t)pop(), kptr = (uint32_t)pop();
            uint32_t blen = (uint32_t)pop(), bptr = (uint32_t)pop();
            if (bptr > g_mem_size || blen > g_mem_size - bptr || kptr > g_mem_size || klen > g_mem_size - kptr || vptr > g_mem_size || vcap > g_mem_size - vptr || blen + klen > 2044) {
                push(-1);
            } else {
                uint8_t *req = g_imp_req;
                req[0] = (uint8_t)(blen & 0xff);
                req[1] = (uint8_t)((blen >> 8) & 0xff);
                req[2] = (uint8_t)((blen >> 16) & 0xff);
                req[3] = (uint8_t)((blen >> 24) & 0xff);
                for (uint32_t i = 0; i < blen; i++) req[4 + i] = g_mem[bptr + i];
                for (uint32_t i = 0; i < klen; i++) req[4 + blen + i] = g_mem[kptr + i];
                uint64_t n = petard_host_call(PETARD_FN_R2_GET, req, 4 + blen + klen, g_mem + vptr, vcap).r0;
                push(n == ~0ULL ? -1 : (int64_t)n);
            }
        } else if (kind == IMP_PETARD_R2_PUT) {
            uint32_t vlen = (uint32_t)pop(), vptr = (uint32_t)pop();
            uint32_t klen = (uint32_t)pop(), kptr = (uint32_t)pop();
            uint32_t blen = (uint32_t)pop(), bptr = (uint32_t)pop();
            if (bptr > g_mem_size || blen > g_mem_size - bptr || kptr > g_mem_size || klen > g_mem_size - kptr || vptr > g_mem_size || vlen > g_mem_size - vptr || blen + klen + vlen > 4088) {
                push(-1);
            } else {
                uint8_t *req = g_imp_req;
                req[0] = (uint8_t)(blen & 0xff);
                req[1] = (uint8_t)((blen >> 8) & 0xff);
                req[2] = (uint8_t)((blen >> 16) & 0xff);
                req[3] = (uint8_t)((blen >> 24) & 0xff);
                req[4] = (uint8_t)(klen & 0xff);
                req[5] = (uint8_t)((klen >> 8) & 0xff);
                req[6] = (uint8_t)((klen >> 16) & 0xff);
                req[7] = (uint8_t)((klen >> 24) & 0xff);
                for (uint32_t i = 0; i < blen; i++) req[8 + i] = g_mem[bptr + i];
                for (uint32_t i = 0; i < klen; i++) req[8 + blen + i] = g_mem[kptr + i];
                for (uint32_t i = 0; i < vlen; i++) req[8 + blen + klen + i] = g_mem[vptr + i];
                uint64_t rc = petard_host_call(PETARD_FN_R2_PUT, req, 8 + blen + klen + vlen, 0, 0).r0;
                push((int64_t)rc);
            }
        } else if (kind == IMP_PETARD_R2_DEL) {
            uint32_t klen = (uint32_t)pop(), kptr = (uint32_t)pop();
            uint32_t blen = (uint32_t)pop(), bptr = (uint32_t)pop();
            if (bptr > g_mem_size || blen > g_mem_size - bptr || kptr > g_mem_size || klen > g_mem_size - kptr || blen + klen > 2044) {
                push(-1);
            } else {
                uint8_t *req = g_imp_req;
                req[0] = (uint8_t)(blen & 0xff);
                req[1] = (uint8_t)((blen >> 8) & 0xff);
                req[2] = (uint8_t)((blen >> 16) & 0xff);
                req[3] = (uint8_t)((blen >> 24) & 0xff);
                for (uint32_t i = 0; i < blen; i++) req[4 + i] = g_mem[bptr + i];
                for (uint32_t i = 0; i < klen; i++) req[4 + blen + i] = g_mem[kptr + i];
                uint64_t rc = petard_host_call(PETARD_FN_R2_DEL, req, 4 + blen + klen, 0, 0).r0;
                push((int64_t)rc);
            }
        } else if (kind == IMP_PETARD_SQL_QUERY) {
            uint32_t rcap = (uint32_t)pop(), rptr = (uint32_t)pop();
            uint32_t qlen = (uint32_t)pop(), qptr = (uint32_t)pop();
            uint32_t dlen = (uint32_t)pop(), dptr = (uint32_t)pop();
            if (dptr > g_mem_size || dlen > g_mem_size - dptr || qptr > g_mem_size || qlen > g_mem_size - qptr || rptr > g_mem_size || rcap > g_mem_size - rptr || dlen + qlen > 4092) {
                push(-1);
            } else {
                uint8_t *req = g_imp_req;
                req[0] = (uint8_t)(dlen & 0xff);
                req[1] = (uint8_t)((dlen >> 8) & 0xff);
                req[2] = (uint8_t)((dlen >> 16) & 0xff);
                req[3] = (uint8_t)((dlen >> 24) & 0xff);
                for (uint32_t i = 0; i < dlen; i++) req[4 + i] = g_mem[dptr + i];
                for (uint32_t i = 0; i < qlen; i++) req[4 + dlen + i] = g_mem[qptr + i];
                uint64_t n = petard_host_call(PETARD_FN_SQL_QUERY, req, 4 + dlen + qlen, g_mem + rptr, rcap).r0;
                push(n == ~0ULL ? -1 : (int64_t)n);
            }
        } else if (kind == IMP_WASI_FD_WRITE) {
            uint32_t nwritten_ptr = (uint32_t)pop();
            uint32_t iovs_len = (uint32_t)pop();
            uint32_t iovs = (uint32_t)pop();
            uint32_t fd = (uint32_t)pop();
            if (fd != 1 && fd != 2) {
                push(WASI_EBADF);
            } else if (iovs_len > 1024u) {
                push(WASI_EINVAL);
            } else if (nwritten_ptr > g_mem_size || 4u > g_mem_size - nwritten_ptr ||
                       (uint64_t)iovs + (uint64_t)iovs_len * 8ULL > (uint64_t)g_mem_size) {
                push(WASI_EFAULT);
            } else {
                uint32_t total = 0;
                int fault = 0;
                for (uint32_t i = 0; i < iovs_len; i++) {
                    uint32_t bptr = load_u32((uint64_t)iovs + (uint64_t)i * 8ULL);
                    uint32_t blen = load_u32((uint64_t)iovs + (uint64_t)i * 8ULL + 4ULL);
                    if (bptr > g_mem_size || blen > g_mem_size - bptr || blen > 0xFFFFFFFFu - total) {
                        fault = 1;
                        break;
                    }
                    if (blen > 0) {
                        if (fd == 1) out_append(g_mem + bptr, blen);
                        else petard_log(g_mem + bptr, blen);
                        total += blen;
                    }
                }
                if (fault) push(WASI_EFAULT);
                else { store_u32(nwritten_ptr, total); push(WASI_ESUCCESS); }
            }
        } else if (kind == IMP_WASI_FD_READ) {
            uint32_t nread_ptr = (uint32_t)pop();
            uint32_t iovs_len = (uint32_t)pop();
            uint32_t iovs = (uint32_t)pop();
            uint32_t fd = (uint32_t)pop();
            if (fd != 0) {
                push(WASI_EBADF);
            } else if (iovs_len > 1024u) {
                push(WASI_EINVAL);
            } else if (nread_ptr > g_mem_size || 4u > g_mem_size - nread_ptr ||
                       (uint64_t)iovs + (uint64_t)iovs_len * 8ULL > (uint64_t)g_mem_size) {
                push(WASI_EFAULT);
            } else {
                uint32_t total = 0;
                int fault = 0;
                for (uint32_t i = 0; i < iovs_len; i++) {
                    uint32_t bptr = load_u32((uint64_t)iovs + (uint64_t)i * 8ULL);
                    uint32_t blen = load_u32((uint64_t)iovs + (uint64_t)i * 8ULL + 4ULL);
                    if (bptr > g_mem_size || blen > g_mem_size - bptr || blen > 0xFFFFFFFFu - total) {
                        fault = 1;
                        break;
                    }
                    uint32_t avail = (g_req_body_len > g_stdin_pos) ? (g_req_body_len - g_stdin_pos) : 0;
                    uint32_t n = (blen < avail) ? blen : avail;
                    for (uint32_t k = 0; k < n; k++) g_mem[bptr + k] = g_req_body[g_stdin_pos + k];
                    g_stdin_pos += n;
                    total += n;
                    if (n < blen) break;
                }
                if (fault) push(WASI_EFAULT);
                else { store_u32(nread_ptr, total); push(WASI_ESUCCESS); }
            }
        } else if (kind == IMP_WASI_CLOCK_TIME_GET) {
            uint32_t time_ptr = (uint32_t)pop();
            (void)pop(); /* precision (i64) */
            (void)pop(); /* clock_id (i32) */
            if (time_ptr > g_mem_size || 8u > g_mem_size - time_ptr) {
                push(WASI_EFAULT);
            } else {
                uint64_t ts = 0;
                petard_host_call(PETARD_FN_CLOCK_NS, 0, 0, &ts, 8);
                store_u64(time_ptr, ts);
                push(WASI_ESUCCESS);
            }
        } else if (kind == IMP_WASI_CLOCK_RES_GET) {
            uint32_t res_ptr = (uint32_t)pop();
            (void)pop(); /* clock_id */
            if (res_ptr > g_mem_size || 8u > g_mem_size - res_ptr) {
                push(WASI_EFAULT);
            } else {
                store_u64(res_ptr, 1000ULL);
                push(WASI_ESUCCESS);
            }
        } else if (kind == IMP_WASI_RANDOM_GET) {
            uint32_t blen = (uint32_t)pop();
            uint32_t bptr = (uint32_t)pop();
            if (blen > 65536u) {
                push(WASI_EINVAL);
            } else if (bptr > g_mem_size || blen > g_mem_size - bptr) {
                push(WASI_EFAULT);
            } else {
                uint32_t off = 0;
                int err = 0;
                while (off < blen) {
                    uint32_t chunk = blen - off;
                    if (chunk > 4096u) chunk = 4096u;
                    uint64_t got_r = petard_host_call(PETARD_FN_RANDOM_BYTES, 0, 0, g_mem + bptr + off, chunk).r0;
                    if (got_r != (uint64_t)chunk) { err = 1; break; }
                    off += chunk;
                }
                push(err ? WASI_ENOSYS : WASI_ESUCCESS);
            }
        } else if (kind == IMP_WASI_ENVIRON_SIZES_GET) {
            uint32_t bsz_ptr = (uint32_t)pop();
            uint32_t cnt_ptr = (uint32_t)pop();
            if (cnt_ptr > g_mem_size || 4u > g_mem_size - cnt_ptr ||
                bsz_ptr > g_mem_size || 4u > g_mem_size - bsz_ptr) {
                push(WASI_EFAULT);
            } else {
                wasi_init_env();
                uint32_t tot = 0;
                for (uint32_t i = 0; i < 5u; i++) tot += g_wasi_env[i].len;
                store_u32(cnt_ptr, 5u);
                store_u32(bsz_ptr, tot);
                push(WASI_ESUCCESS);
            }
        } else if (kind == IMP_WASI_ENVIRON_GET) {
            uint32_t buf_ptr = (uint32_t)pop();
            uint32_t arr_ptr = (uint32_t)pop();
            wasi_init_env();
            uint32_t tot = 0;
            for (uint32_t i = 0; i < 5u; i++) tot += g_wasi_env[i].len;
            if (arr_ptr > g_mem_size || 20u > g_mem_size - arr_ptr ||
                buf_ptr > g_mem_size || tot > g_mem_size - buf_ptr) {
                push(WASI_EFAULT);
            } else {
                uint32_t cur = buf_ptr;
                for (uint32_t i = 0; i < 5u; i++) {
                    store_u32(arr_ptr + i * 4u, cur);
                    for (uint32_t k = 0; k < g_wasi_env[i].len; k++) g_mem[cur + k] = g_wasi_env[i].ptr[k];
                    cur += g_wasi_env[i].len;
                }
                push(WASI_ESUCCESS);
            }
        } else if (kind == IMP_WASI_ARGS_SIZES_GET) {
            uint32_t bsz_ptr = (uint32_t)pop();
            uint32_t argc_ptr = (uint32_t)pop();
            if (argc_ptr > g_mem_size || 4u > g_mem_size - argc_ptr ||
                bsz_ptr > g_mem_size || 4u > g_mem_size - bsz_ptr) {
                push(WASI_EFAULT);
            } else {
                uint32_t argc = (g_req_path_len > 0) ? 2u : 1u;
                uint32_t tot = 7u + ((g_req_path_len > 0) ? (g_req_path_len + 1u) : 0u);
                store_u32(argc_ptr, argc);
                store_u32(bsz_ptr, tot);
                push(WASI_ESUCCESS);
            }
        } else if (kind == IMP_WASI_ARGS_GET) {
            uint32_t buf_ptr = (uint32_t)pop();
            uint32_t arr_ptr = (uint32_t)pop();
            uint32_t argc = (g_req_path_len > 0) ? 2u : 1u;
            uint32_t tot = 7u + ((g_req_path_len > 0) ? (g_req_path_len + 1u) : 0u);
            if (arr_ptr > g_mem_size || argc * 4u > g_mem_size - arr_ptr ||
                buf_ptr > g_mem_size || tot > g_mem_size - buf_ptr) {
                push(WASI_EFAULT);
            } else {
                const char *a0 = "worker";
                store_u32(arr_ptr, buf_ptr);
                for (uint32_t k = 0; k < 7u; k++) g_mem[buf_ptr + k] = (uint8_t)a0[k];
                if (argc == 2u) {
                    uint32_t p1 = buf_ptr + 7u;
                    store_u32(arr_ptr + 4u, p1);
                    for (uint32_t k = 0; k < g_req_path_len; k++) g_mem[p1 + k] = g_req_path[k];
                    g_mem[p1 + g_req_path_len] = 0;
                }
                push(WASI_ESUCCESS);
            }
        } else if (kind == IMP_WASI_PROC_EXIT) {
            uint32_t code = (uint32_t)pop();
            flush_output();
            petard_exit((uint64_t)code);
        } else if (kind == IMP_WASI_FD_FDSTAT_GET) {
            uint32_t stat_ptr = (uint32_t)pop();
            uint32_t fd = (uint32_t)pop();
            if (fd > 2u) {
                push(WASI_EBADF);
            } else if (stat_ptr > g_mem_size || 24u > g_mem_size - stat_ptr) {
                push(WASI_EFAULT);
            } else {
                for (uint32_t i = 0; i < 24u; i++) g_mem[stat_ptr + i] = 0;
                g_mem[stat_ptr] = 2u; /* FILETYPE_CHARACTER_DEVICE */
                uint64_t rights = (fd == 0u) ? 2ULL : 64ULL; /* FD_READ or FD_WRITE */
                store_u64(stat_ptr + 8u, rights);
                store_u64(stat_ptr + 16u, rights);
                push(WASI_ESUCCESS);
            }
        } else if (kind == IMP_WASI_FD_PRESTAT_GET) {
            (void)pop(); (void)pop();
            push(WASI_EBADF);
        } else if (kind == IMP_WASI_FD_CLOSE) {
            (void)pop();
            push(WASI_ESUCCESS);
        } else if (kind == IMP_WASI_FD_SEEK) {
            (void)pop(); (void)pop(); (void)pop(); (void)pop();
            push(WASI_ESPIPE);
        } else if (kind == IMP_WASI_SCHED_YIELD) {
            push(WASI_ESUCCESS);
        } else {
            for (uint32_t p = 0; p < wt->nparams; p++) (void)pop();
            for (uint32_t r = 0; r < wt->nresults; r++) push(0);
        }
        return;
    }

    uint32_t local_idx = fidx - g_nimports;
    if (local_idx >= g_nfuncs) petard_abort(5, "wasm: bad func idx", 18);
    if (g_call_depth >= 64) petard_abort(3, "wasm: call stack overflow", 25);
    int frame_idx = g_call_depth;
    g_call_depth++;
    WFunc *f = &g_funcs[local_idx];
    if (f->type_idx >= g_ntypes) petard_abort(5, "wasm: bad type idx", 18);
    WType *wt = &g_types[f->type_idx];

    if (wt->nparams > 256u || f->nlocals > 256u - wt->nparams) {
        petard_abort(5, "wasm: too many locals", 21);
    }
    uint32_t total_locs = wt->nparams + f->nlocals;
    uint32_t saved_locals_top = g_locals_top;
    if (total_locs > 4096u - g_locals_top) petard_abort(3, "wasm: locals stack overflow", 27);
    int64_t *locals = &g_locals_stack[g_locals_top];
    g_locals_top += total_locs;
    for (uint32_t i = 0; i < total_locs; i++) locals[i] = 0;
    for (int i = (int)wt->nparams - 1; i >= 0; i--) locals[i] = pop();

    Block *blocks = g_blocks_frames[frame_idx];
    int bp = 0;
    const uint8_t *c = f->code;
    uint32_t len = f->code_len;
    uint32_t pc = 0;

    blocks[bp++] = (Block){ 0, 0, len, 0, (int)wt->nresults, g_sp };

    while (pc < len) {
        if (++g_steps > 20000000u) petard_abort(12, "wasm: step limit exceeded", 25);
        uint8_t op = c[pc++];
        switch (op) {
            case 0x00: petard_abort(6, "wasm: unreachable", 17);
            case 0x01: break;
            case 0x02:
            case 0x03:
            case 0x04: {
                int64_t bt = read_i64_leb(c, len, &pc);
                int arity = 0;
                if (bt == -64 || bt == 0x40) arity = 0;
                else if (bt < 0) arity = 1;
                else if ((uint64_t)bt < (uint64_t)g_ntypes) arity = (int)g_types[bt].nresults;
                else petard_abort(5, "wasm: bad block type", 20);
                if (bp >= 64) petard_abort(3, "wasm: block stack overflow", 26);
                uint32_t else_pc = 0;
                uint32_t end_pc = find_matching_end_cached(c, len, pc, &else_pc);
                if (op == 0x04) {
                    int32_t cond = (int32_t)pop();
                    if (!cond) {
                        if (else_pc != 0) {
                            blocks[bp++] = (Block){ 2, else_pc, end_pc, 0, arity, g_sp };
                            pc = else_pc;
                        } else {
                            pc = end_pc;
                        }
                        break;
                    }
                    blocks[bp++] = (Block){ 2, pc, end_pc, else_pc, arity, g_sp };
                } else {
                    blocks[bp++] = (Block){ (uint8_t)(op == 0x03 ? 1 : 0), pc, end_pc, 0, arity, g_sp };
                }
                break;
            }
            case 0x05: {
                if (bp > 1) { pc = blocks[bp - 1].end_pc; bp--; }
                break;
            }
            case 0x0b: {
                if (bp > 0) bp--;
                if (bp == 0) goto fn_done;
                break;
            }
            case 0x0c:
            case 0x0d:
            case 0x0e: {
                uint32_t depth = 0;
                int take = 1;
                if (op == 0x0e) {
                    uint32_t cnt = (uint32_t)read_u32_leb(c, len, &pc);
                    uint32_t idx = (uint32_t)pop();
                    uint32_t chosen = 0;
                    for (uint32_t i = 0; i < cnt; i++) {
                        uint32_t lbl = (uint32_t)read_u32_leb(c, len, &pc);
                        if (i == idx) chosen = lbl;
                    }
                    uint32_t def_lbl = (uint32_t)read_u32_leb(c, len, &pc);
                    depth = (idx < cnt) ? chosen : def_lbl;
                } else {
                    depth = (uint32_t)read_u32_leb(c, len, &pc);
                    if (op == 0x0d) take = ((int32_t)pop() != 0);
                }
                if (take) {
                    if ((int)depth >= bp) goto fn_done;
                    int target = bp - 1 - (int)depth;
                    Block blk = blocks[target];
                    if (blk.kind == 1) {
                        bp = target + 1;
                        g_sp = blk.sp;
                        pc = blk.start_pc;
                    } else {
                        int64_t rv = blk.arity ? pop() : 0;
                        bp = target;
                        g_sp = blk.sp;
                        if (blk.arity) push(rv);
                        if (bp == 0) goto fn_done;
                        pc = blk.end_pc;
                    }
                }
                break;
            }
            case 0x0f: {
                int64_t rv = wt->nresults ? pop() : 0;
                g_sp = blocks[0].sp;
                if (wt->nresults) push(rv);
                goto fn_done;
            }
            case 0x10: {
                uint32_t target = (uint32_t)read_u32_leb(c, len, &pc);
                exec_func(target);
                break;
            }
            case 0x11: {
                (void)read_u32_leb(c, len, &pc); /* typeidx */
                (void)read_u32_leb(c, len, &pc); /* tableidx */
                uint32_t elem_idx = (uint32_t)pop();
                if (elem_idx >= g_table_len) petard_abort(9, "wasm: bad indirect call", 23);
                exec_func(g_table[elem_idx]);
                break;
            }
            case 0x1a: (void)pop(); break;
            case 0x1b: {
                int32_t cond = (int32_t)pop();
                int64_t v2 = pop(), v1 = pop();
                push(cond ? v1 : v2);
                break;
            }
            case 0x20: { uint32_t i = (uint32_t)read_u32_leb(c, len, &pc); if (i >= total_locs) petard_abort(5, "wasm: bad local idx", 19); push(locals[i]); break; }
            case 0x21: { uint32_t i = (uint32_t)read_u32_leb(c, len, &pc); if (i >= total_locs) petard_abort(5, "wasm: bad local idx", 19); locals[i] = pop(); break; }
            case 0x22: { uint32_t i = (uint32_t)read_u32_leb(c, len, &pc); if (i >= total_locs) petard_abort(5, "wasm: bad local idx", 19); if (g_sp <= 0) petard_abort(4, "wasm: stack underflow", 21); locals[i] = g_stack[g_sp - 1]; break; }
            case 0x23: { uint32_t i = (uint32_t)read_u32_leb(c, len, &pc); if (i >= g_nglobals) petard_abort(5, "wasm: bad global idx", 20); push(g_globals[i]); break; }
            case 0x24: { uint32_t i = (uint32_t)read_u32_leb(c, len, &pc); if (i >= g_nglobals) petard_abort(5, "wasm: bad global idx", 20); g_globals[i] = pop(); break; }
            /* Loads (64-bit effective address prevents 32-bit base+offset wraparound!) */
            case 0x28: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); push((int64_t)(int32_t)load_u32((uint64_t)(uint32_t)pop() + off)); break; }
            case 0x29: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); push((int64_t)load_u64((uint64_t)(uint32_t)pop() + off)); break; }
            case 0x2a: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); push((int64_t)(uint64_t)load_u32((uint64_t)(uint32_t)pop() + off)); break; }
            case 0x2b: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); push((int64_t)load_u64((uint64_t)(uint32_t)pop() + off)); break; }
            case 0x2c: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); uint64_t a = (uint64_t)(uint32_t)pop() + off; mem_check(a, 1); push((int64_t)(int8_t)g_mem[a]); break; }
            case 0x2d: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); uint64_t a = (uint64_t)(uint32_t)pop() + off; mem_check(a, 1); push((int64_t)g_mem[a]); break; }
            case 0x2e: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); uint64_t a = (uint64_t)(uint32_t)pop() + off; mem_check(a, 2); push((int64_t)(int16_t)(g_mem[a] | (g_mem[a+1] << 8))); break; }
            case 0x2f: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); uint64_t a = (uint64_t)(uint32_t)pop() + off; mem_check(a, 2); push((int64_t)(uint16_t)(g_mem[a] | (g_mem[a+1] << 8))); break; }
            case 0x30: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); uint64_t a = (uint64_t)(uint32_t)pop() + off; mem_check(a, 1); push((int64_t)(int8_t)g_mem[a]); break; }
            case 0x31: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); uint64_t a = (uint64_t)(uint32_t)pop() + off; mem_check(a, 1); push((int64_t)g_mem[a]); break; }
            case 0x32: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); uint64_t a = (uint64_t)(uint32_t)pop() + off; mem_check(a, 2); push((int64_t)(int16_t)(g_mem[a] | (g_mem[a+1] << 8))); break; }
            case 0x33: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); uint64_t a = (uint64_t)(uint32_t)pop() + off; mem_check(a, 2); push((int64_t)(uint16_t)(g_mem[a] | (g_mem[a+1] << 8))); break; }
            case 0x34: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); push((int64_t)(int32_t)load_u32((uint64_t)(uint32_t)pop() + off)); break; }
            case 0x35: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); push((int64_t)(uint64_t)load_u32((uint64_t)(uint32_t)pop() + off)); break; }
            /* Stores */
            case 0x36:
            case 0x38: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); uint32_t v = (uint32_t)pop(); store_u32((uint64_t)(uint32_t)pop() + off, v); break; }
            case 0x37:
            case 0x39: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); uint64_t v = (uint64_t)pop(); store_u64((uint64_t)(uint32_t)pop() + off, v); break; }
            case 0x3a:
            case 0x3c: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); uint8_t v = (uint8_t)pop(); uint64_t a = (uint64_t)(uint32_t)pop() + off; mem_check(a, 1); g_mem[a] = v; break; }
            case 0x3b:
            case 0x3d: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); uint16_t v = (uint16_t)pop(); uint64_t a = (uint64_t)(uint32_t)pop() + off; mem_check(a, 2); g_mem[a] = (uint8_t)(v & 0xff); g_mem[a+1] = (uint8_t)(v >> 8); break; }
            case 0x3e: { (void)read_u32_leb(c, len, &pc); uint64_t off = read_u32_leb(c, len, &pc); uint32_t v = (uint32_t)pop(); store_u32((uint64_t)(uint32_t)pop() + off, v); break; }
            case 0x3f: { (void)read_u32_leb(c, len, &pc); push((int64_t)g_mem_pages); break; }
            case 0x40: {
                (void)read_u32_leb(c, len, &pc);
                uint32_t delta = (uint32_t)pop();
                if (delta <= g_mem_max_pages - g_mem_pages) {
                    uint32_t old = g_mem_pages;
                    g_mem_pages += delta;
                    g_mem_size = g_mem_pages * 65536u;
                    push((int64_t)old);
                } else {
                    push(-1);
                }
                break;
            }
            case 0x41: push((int64_t)(int32_t)read_i64_leb(c, len, &pc)); break;
            case 0x42: push(read_i64_leb(c, len, &pc)); break;
            case 0x43: { if (pc + 4 > len) petard_abort(2, "wasm: eof f32", 13); uint32_t v = (uint32_t)c[pc] | ((uint32_t)c[pc+1]<<8) | ((uint32_t)c[pc+2]<<16) | ((uint32_t)c[pc+3]<<24); pc += 4; push((int64_t)(uint64_t)v); break; }
            case 0x44: { if (pc + 8 > len) petard_abort(2, "wasm: eof f64", 13); uint64_t lo = (uint32_t)c[pc] | ((uint32_t)c[pc+1]<<8) | ((uint32_t)c[pc+2]<<16) | ((uint32_t)c[pc+3]<<24); uint64_t hi = (uint32_t)c[pc+4] | ((uint32_t)c[pc+5]<<8) | ((uint32_t)c[pc+6]<<16) | ((uint32_t)c[pc+7]<<24); pc += 8; push((int64_t)(lo | (hi << 32))); break; }
            /* i32 comparisons */
            case 0x45: push((int32_t)pop() == 0 ? 1 : 0); break;
            case 0x46: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a == b); break; }
            case 0x47: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a != b); break; }
            case 0x48: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a < b); break; }
            case 0x49: { uint32_t b = (uint32_t)pop(), a = (uint32_t)pop(); push(a < b); break; }
            case 0x4a: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a > b); break; }
            case 0x4b: { uint32_t b = (uint32_t)pop(), a = (uint32_t)pop(); push(a > b); break; }
            case 0x4c: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a <= b); break; }
            case 0x4d: { uint32_t b = (uint32_t)pop(), a = (uint32_t)pop(); push(a <= b); break; }
            case 0x4e: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a >= b); break; }
            case 0x4f: { uint32_t b = (uint32_t)pop(), a = (uint32_t)pop(); push(a >= b); break; }
            /* i64 comparisons */
            case 0x50: push(pop() == 0 ? 1 : 0); break;
            case 0x51: { int64_t b = pop(), a = pop(); push(a == b); break; }
            case 0x52: { int64_t b = pop(), a = pop(); push(a != b); break; }
            case 0x53: { int64_t b = pop(), a = pop(); push(a < b); break; }
            case 0x54: { uint64_t b = (uint64_t)pop(), a = (uint64_t)pop(); push(a < b); break; }
            case 0x55: { int64_t b = pop(), a = pop(); push(a > b); break; }
            case 0x56: { uint64_t b = (uint64_t)pop(), a = (uint64_t)pop(); push(a > b); break; }
            case 0x57: { int64_t b = pop(), a = pop(); push(a <= b); break; }
            case 0x58: { uint64_t b = (uint64_t)pop(), a = (uint64_t)pop(); push(a <= b); break; }
            case 0x59: { int64_t b = pop(), a = pop(); push(a >= b); break; }
            case 0x5a: { uint64_t b = (uint64_t)pop(), a = (uint64_t)pop(); push(a >= b); break; }
            /* i32 arithmetic & bit ops */
            case 0x67: push((int64_t)clz32((uint32_t)pop())); break;
            case 0x68: push((int64_t)ctz32((uint32_t)pop())); break;
            case 0x69: push((int64_t)popcnt32((uint32_t)pop())); break;
            case 0x6a: { uint32_t b = (uint32_t)pop(), a = (uint32_t)pop(); push((int64_t)(int32_t)(a + b)); break; }
            case 0x6b: { uint32_t b = (uint32_t)pop(), a = (uint32_t)pop(); push((int64_t)(int32_t)(a - b)); break; }
            case 0x6c: { uint32_t b = (uint32_t)pop(), a = (uint32_t)pop(); push((int64_t)(int32_t)(a * b)); break; }
            case 0x6d: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); if (b == 0 || (a == (-2147483647 - 1) && b == -1)) petard_abort(6, "wasm: i32 div trap", 18); push((int64_t)(a / b)); break; }
            case 0x6e: { uint32_t b = (uint32_t)pop(), a = (uint32_t)pop(); if (b == 0) petard_abort(6, "wasm: i32 div0", 14); push((int64_t)(int32_t)(a / b)); break; }
            case 0x6f: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); if (b == 0) petard_abort(6, "wasm: i32 rem0", 14); push((a == (-2147483647 - 1) && b == -1) ? 0 : (int64_t)(a % b)); break; }
            case 0x70: { uint32_t b = (uint32_t)pop(), a = (uint32_t)pop(); if (b == 0) petard_abort(6, "wasm: i32 rem0", 14); push((int64_t)(int32_t)(a % b)); break; }
            case 0x71: { uint32_t b = (uint32_t)pop(), a = (uint32_t)pop(); push((int64_t)(int32_t)(a & b)); break; }
            case 0x72: { uint32_t b = (uint32_t)pop(), a = (uint32_t)pop(); push((int64_t)(int32_t)(a | b)); break; }
            case 0x73: { uint32_t b = (uint32_t)pop(), a = (uint32_t)pop(); push((int64_t)(int32_t)(a ^ b)); break; }
            case 0x74: { uint32_t b = (uint32_t)pop() & 31u, a = (uint32_t)pop(); push((int64_t)(int32_t)(a << b)); break; }
            case 0x75: { uint32_t b = (uint32_t)pop() & 31u; int32_t a = (int32_t)pop(); push((int64_t)(a >> b)); break; }
            case 0x76: { uint32_t b = (uint32_t)pop() & 31u, a = (uint32_t)pop(); push((int64_t)(int32_t)(a >> b)); break; }
            case 0x77: { uint32_t b = (uint32_t)pop() & 31u, a = (uint32_t)pop(); push((int64_t)(int32_t)(b ? ((a << b) | (a >> (32u - b))) : a)); break; }
            case 0x78: { uint32_t b = (uint32_t)pop() & 31u, a = (uint32_t)pop(); push((int64_t)(int32_t)(b ? ((a >> b) | (a << (32u - b))) : a)); break; }
            /* i64 arithmetic & bit ops */
            case 0x79: push((int64_t)clz64((uint64_t)pop())); break;
            case 0x7a: push((int64_t)ctz64((uint64_t)pop())); break;
            case 0x7b: push((int64_t)popcnt64((uint64_t)pop())); break;
            case 0x7c: { uint64_t b = (uint64_t)pop(), a = (uint64_t)pop(); push((int64_t)(a + b)); break; }
            case 0x7d: { uint64_t b = (uint64_t)pop(), a = (uint64_t)pop(); push((int64_t)(a - b)); break; }
            case 0x7e: { uint64_t b = (uint64_t)pop(), a = (uint64_t)pop(); push((int64_t)(a * b)); break; }
            case 0x7f: { int64_t b = pop(), a = pop(); if (b == 0 || (a == (-9223372036854775807LL - 1LL) && b == -1)) petard_abort(6, "wasm: i64 div trap", 18); push(a / b); break; }
            case 0x80: { uint64_t b = (uint64_t)pop(), a = (uint64_t)pop(); if (b == 0) petard_abort(6, "wasm: i64 div0", 14); push((int64_t)(a / b)); break; }
            case 0x81: { int64_t b = pop(), a = pop(); if (b == 0) petard_abort(6, "wasm: i64 rem0", 14); push((a == (-9223372036854775807LL - 1LL) && b == -1) ? 0 : (a % b)); break; }
            case 0x82: { uint64_t b = (uint64_t)pop(), a = (uint64_t)pop(); if (b == 0) petard_abort(6, "wasm: i64 rem0", 14); push((int64_t)(a % b)); break; }
            case 0x83: { uint64_t b = (uint64_t)pop(), a = (uint64_t)pop(); push((int64_t)(a & b)); break; }
            case 0x84: { uint64_t b = (uint64_t)pop(), a = (uint64_t)pop(); push((int64_t)(a | b)); break; }
            case 0x85: { uint64_t b = (uint64_t)pop(), a = (uint64_t)pop(); push((int64_t)(a ^ b)); break; }
            case 0x86: { uint64_t b = (uint64_t)pop() & 63u, a = (uint64_t)pop(); push((int64_t)(a << b)); break; }
            case 0x87: { uint64_t b = (uint64_t)pop() & 63u; int64_t a = pop(); push(a >> b); break; }
            case 0x88: { uint64_t b = (uint64_t)pop() & 63u, a = (uint64_t)pop(); push((int64_t)(a >> b)); break; }
            case 0x89: { uint64_t b = (uint64_t)pop() & 63u, a = (uint64_t)pop(); push((int64_t)(b ? ((a << b) | (a >> (64u - b))) : a)); break; }
            case 0x8a: { uint64_t b = (uint64_t)pop() & 63u, a = (uint64_t)pop(); push((int64_t)(b ? ((a >> b) | (a << (64u - b))) : a)); break; }
            /* Conversions & sign extensions */
            case 0xa7: { int64_t v = pop(); push((int64_t)(int32_t)v); break; }
            case 0xac: { int32_t v = (int32_t)pop(); push((int64_t)v); break; }
            case 0xad: { uint32_t v = (uint32_t)pop(); push((int64_t)(uint64_t)v); break; }
            case 0xc0: { int8_t v = (int8_t)pop(); push((int64_t)(int32_t)v); break; }
            case 0xc1: { int16_t v = (int16_t)pop(); push((int64_t)(int32_t)v); break; }
            case 0xc2: { int8_t v = (int8_t)pop(); push((int64_t)v); break; }
            case 0xc3: { int16_t v = (int16_t)pop(); push((int64_t)v); break; }
            case 0xc4: { int32_t v = (int32_t)pop(); push((int64_t)v); break; }
            /* Bulk memory (0xFC prefix) */
            case 0xfc: {
                uint32_t sub = (uint32_t)read_u32_leb(c, len, &pc);
                if (sub == 0x0a) { /* memory.copy */
                    (void)read_u32_leb(c, len, &pc); (void)read_u32_leb(c, len, &pc);
                    uint32_t n = (uint32_t)pop(), s = (uint32_t)pop(), d = (uint32_t)pop();
                    mem_check(s, n); mem_check(d, n);
                    memmove(g_mem + d, g_mem + s, n);
                } else if (sub == 0x0b) { /* memory.fill */
                    (void)read_u32_leb(c, len, &pc);
                    uint32_t n = (uint32_t)pop(), val = (uint32_t)pop(), d = (uint32_t)pop();
                    mem_check(d, n);
                    memset(g_mem + d, (int)(val & 0xffu), n);
                } else {
                    petard_abort(8, "wasm: unsupported 0xfc op", 25);
                }
                break;
            }
            default:
                petard_abort(8, "wasm: unsupported opcode", 24);
        }
    }
fn_done:
    g_locals_top = saved_locals_top;
    g_call_depth--;
}

static int b64_val(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static void emit_b64_decoded(const uint8_t *s, uint32_t len) {
    uint32_t acc = 0;
    int bits = 0;
    uint8_t chunk[256];
    uint32_t cl = 0;
    for (uint32_t i = 0; i < len; i++) {
        if (s[i] == '=') break;
        int v = b64_val(s[i]);
        if (v < 0) continue;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            chunk[cl++] = (uint8_t)((acc >> bits) & 0xffu);
            if (cl == 256) { petard_write_out(chunk, cl); cl = 0; }
        }
    }
    if (cl > 0) petard_write_out(chunk, cl);
}

static void emit_blood_web_action(const uint8_t *act, uint32_t need) {
    uint32_t nl = 0;
    while (nl < need && act[nl] != '\n') nl++;
    uint32_t rest_pos = (nl < need) ? (nl + 1) : need;

    if (nl >= 6 && name_eq(act, 6, "REPLY ")) {
        petard_write_out("PTHTTP01\n", 9);
        petard_write_out(act + 6, nl - 6);
        petard_write_out("\n", 1);
        if (rest_pos < need) petard_write_out(act + rest_pos, need - rest_pos);
    } else if (nl >= 10 && name_eq(act, 10, "REPLY_B64 ")) {
        uint32_t hp = rest_pos;
        uint32_t body_pos = need;
        while (hp < need) {
            uint32_t ls = hp;
            while (hp < need && act[hp] != '\n') hp++;
            uint32_t le = hp;
            if (hp < need) hp++;
            if (le == ls) { body_pos = hp; break; }
        }
        petard_write_out("PTHTTP01\n", 9);
        petard_write_out(act + 10, nl - 10);
        petard_write_out("\n", 1);
        if (body_pos > rest_pos) petard_write_out(act + rest_pos, body_pos - rest_pos);
        else petard_write_out("\n", 1);
        if (body_pos < need) emit_b64_decoded(act + body_pos, need - body_pos);
    } else if (nl >= 9 && name_eq(act, 9, "REDIRECT ")) {
        uint32_t sp = 9;
        while (sp < nl && act[sp] != ' ') sp++;
        petard_write_out("PTHTTP01\n", 9);
        petard_write_out(act + 9, sp - 9);
        petard_write_out("\nH:Location: ", 13);
        if (sp + 1 < nl) petard_write_out(act + sp + 1, nl - (sp + 1));
        petard_write_out("\n\n", 2);
    } else if (nl >= 6 && name_eq(act, 6, "ASSET ")) {
        petard_write_out("PTHTTP01\n", 9);
        petard_write_out(act, need);
    } else {
        petard_write_out(act, need);
    }
}

static uint8_t *build_blood_web_req(uint32_t *out_len) {
    uint32_t est = 64 + g_req_method_len + g_req_host_len * 3 + g_req_path_len * 2 + g_req_query_len * 2 + g_req_headers_len + g_req_body_len;
    uint8_t *wreq = (uint8_t *)halloc(est + 64);
    uint32_t p = 0;
    for (uint32_t i = 0; i < g_req_method_len; i++) wreq[p++] = g_req_method[i];
    wreq[p++] = '\n';
    const char *scheme = "http://";
    for (uint32_t i = 0; i < 7; i++) wreq[p++] = (uint8_t)scheme[i];
    for (uint32_t i = 0; i < g_req_host_len; i++) wreq[p++] = g_req_host[i];
    for (uint32_t i = 0; i < g_req_path_len; i++) wreq[p++] = g_req_path[i];
    if (g_req_query_len > 0) {
        wreq[p++] = '?';
        for (uint32_t i = 0; i < g_req_query_len; i++) wreq[p++] = g_req_query[i];
    }
    wreq[p++] = '\n';
    for (uint32_t i = 0; i < g_req_host_len; i++) wreq[p++] = g_req_host[i];
    wreq[p++] = '\n';
    for (uint32_t i = 0; i < g_req_path_len; i++) wreq[p++] = g_req_path[i];
    wreq[p++] = '\n';
    for (uint32_t i = 0; i < g_req_query_len; i++) wreq[p++] = g_req_query[i];
    wreq[p++] = '\n';
    for (uint32_t i = 0; i < g_req_host_len; i++) wreq[p++] = g_req_host[i];
    wreq[p++] = '\n';
    wreq[p++] = '1'; wreq[p++] = '\n'; /* any_host = true */
    for (uint32_t i = 0; i < g_req_headers_len; i++) wreq[p++] = g_req_headers[i];
    wreq[p++] = '\n';
    for (uint32_t i = 0; i < g_req_body_len; i++) wreq[p++] = g_req_body[i];
    *out_len = p;
    return wreq;
}

static uint32_t bw_alloc_mem(uint32_t alloc_fidx, uint32_t n) {
    push((int64_t)(n > 0 ? n : 1));
    push(16);
    exec_func(alloc_fidx);
    return (uint32_t)pop();
}

/*
 * Native adapter for `anomalyco/blood-web` zero-import Cloudflare Worker `.wasm` modules.
 * Supports both single-step `bw_http_handle` and multi-step `bw_http_start` / `bw_http_resume` /
 * `bw_http_flush` / `bw_http_close` (including `FETCH` step resumption via Petard egress!).
 */
static void run_blood_web_worker(
    uint32_t alloc_fidx,
    uint32_t handle_fidx,
    uint32_t start_fidx,
    uint32_t resume_fidx,
    uint32_t flush_fidx,
    uint32_t close_fidx
) {
    uint32_t req_len = 0;
    uint8_t *wreq = build_blood_web_req(&req_len);
    uint32_t in_ptr = bw_alloc_mem(alloc_fidx, req_len);
    mem_check(in_ptr, req_len);
    for (uint32_t i = 0; i < req_len; i++) g_mem[in_ptr + i] = wreq[i];

    if (start_fidx != 0xFFFFFFFFu && resume_fidx != 0xFFFFFFFFu) {
        push((int64_t)in_ptr); push((int64_t)req_len);
        exec_func(start_fidx);
        int64_t handle = pop();

        uint32_t req_id = 0;
        uint32_t f_status = 0;
        uint32_t f_body_ptr = bw_alloc_mem(alloc_fidx, 1);
        uint32_t f_body_len = 0;

        for (int step = 0; step < 8; step++) {
            uint32_t out_cap = 32768;
            uint32_t out_ptr = bw_alloc_mem(alloc_fidx, out_cap);
            push(handle);
            push((int64_t)req_id);
            push((int64_t)f_status);
            push((int64_t)f_body_ptr);
            push((int64_t)f_body_len);
            push((int64_t)out_ptr);
            push((int64_t)out_cap);
            exec_func(resume_fidx);
            uint32_t need = (uint32_t)pop();
            if (need > 1048576u) petard_abort(1, "wasm: action too large", 22);
            if (need > out_cap) {
                out_cap = need;
                out_ptr = bw_alloc_mem(alloc_fidx, out_cap);
                if (flush_fidx != 0xFFFFFFFFu) {
                    push(handle); push((int64_t)out_ptr); push((int64_t)out_cap);
                    exec_func(flush_fidx);
                    need = (uint32_t)pop();
                } else {
                    push(handle); push((int64_t)req_id); push((int64_t)f_status);
                    push((int64_t)f_body_ptr); push((int64_t)f_body_len);
                    push((int64_t)out_ptr); push((int64_t)out_cap);
                    exec_func(resume_fidx);
                    need = (uint32_t)pop();
                }
            }
            mem_check(out_ptr, need);
            const uint8_t *act = g_mem + out_ptr;
            uint32_t nl = 0;
            while (nl < need && act[nl] != '\n') nl++;
            if (nl >= 6 && name_eq(act, 6, "FETCH ")) {
                /* Format: FETCH <req_id> <ttl> <method> <url> */
                uint32_t p = 6;
                uint32_t next_id = 0;
                while (p < nl && act[p] != ' ') {
                    if (act[p] >= '0' && act[p] <= '9') next_id = next_id * 10 + (uint32_t)(act[p] - '0');
                    p++;
                }
                if (p < nl) p++;
                while (p < nl && act[p] != ' ') p++; /* skip ttl */
                if (p < nl) p++;
                uint32_t m_start = p;
                while (p < nl && act[p] != ' ') p++;
                uint32_t m_len = p - m_start;
                if (p < nl) p++;
                uint32_t u_start = p;
                uint32_t u_len = (nl > u_start) ? (nl - u_start) : 0;

                /* Invoke allowlisted Petard HTTP egress hostcall */
                uint32_t hreq_len = m_len + 1 + u_len + 1;
                uint8_t *hreq = (uint8_t *)halloc(hreq_len + 4);
                for (uint32_t i = 0; i < m_len; i++) hreq[i] = act[m_start + i];
                hreq[m_len] = ' ';
                for (uint32_t i = 0; i < u_len; i++) hreq[m_len + 1 + i] = act[u_start + i];
                hreq[m_len + 1 + u_len] = '\n';

                uint8_t *hresp = (uint8_t *)halloc(16384);
                petard_hvc_ret_t hr = petard_host_call(PETARD_FN_HTTP_FETCH, hreq, hreq_len, hresp, 16384);
                req_id = next_id ? next_id : 1u;
                if (hr.r1 != 0 || hr.r0 == 0 || (hr.r0 >= 4 && name_eq(hresp, 4, "ERR "))) {
                    f_status = 0;
                    f_body_len = (uint32_t)hr.r0;
                    f_body_ptr = bw_alloc_mem(alloc_fidx, f_body_len);
                    mem_check(f_body_ptr, f_body_len);
                    for (uint32_t i = 0; i < f_body_len; i++) g_mem[f_body_ptr + i] = hresp[i];
                } else {
                    /* Petard HTTP_FETCH returns "<status_code>\n<body>" */
                    uint32_t rp = 0;
                    f_status = parse_u32_line(hresp, (uint32_t)hr.r0, &rp);
                    f_body_len = ((uint32_t)hr.r0 > rp) ? ((uint32_t)hr.r0 - rp) : 0;
                    f_body_ptr = bw_alloc_mem(alloc_fidx, f_body_len);
                    mem_check(f_body_ptr, f_body_len);
                    for (uint32_t i = 0; i < f_body_len; i++) g_mem[f_body_ptr + i] = hresp[rp + i];
                }
                continue;
            }
            emit_blood_web_action(act, need);
            break;
        }
        if (close_fidx != 0xFFFFFFFFu) {
            push(handle);
            exec_func(close_fidx);
            (void)pop();
        }
        petard_exit(0);
    }

    /* Single-step bw_http_handle(in_ptr, in_len, out_ptr, out_cap) -> need */
    uint32_t out_cap = 32768;
    uint32_t out_ptr = bw_alloc_mem(alloc_fidx, out_cap);
    push((int64_t)in_ptr); push((int64_t)req_len); push((int64_t)out_ptr); push((int64_t)out_cap);
    exec_func(handle_fidx);
    uint32_t need = (uint32_t)pop();
    if (need > 1048576u) petard_abort(1, "wasm: action too large", 22);
    if (need > out_cap) {
        out_cap = need;
        out_ptr = bw_alloc_mem(alloc_fidx, out_cap);
        push((int64_t)in_ptr); push((int64_t)req_len); push((int64_t)out_ptr); push((int64_t)out_cap);
        exec_func(handle_fidx);
        need = (uint32_t)pop();
    }
    mem_check(out_ptr, need);
    emit_blood_web_action(g_mem + out_ptr, need);
    petard_exit(0);
}

void petard_entry(const petard_boot_info_t *boot) {
    g_heap = (uint8_t *)(uintptr_t)boot->heap_start;
    g_heap_cap = boot->heap_size;
    g_heap_pos = 0;

    uint64_t in_len = petard_input_len();
    if (in_len < 8 || in_len > 2097152) petard_abort(10, "wasm: bad module size", 21);
    uint8_t *raw = (uint8_t *)halloc(in_len);
    uint64_t got = petard_read_in(raw, in_len, 0);

    const uint8_t *mod = raw;
    uint32_t len = (uint32_t)got;

    /* Check for Workers HTTP envelope (PTWKR02 or legacy PTWKR01) */
    if (got >= 8 && name_eq(raw, 8, "PTWKR02\n")) {
        uint32_t p = 8;
        uint32_t wlen = parse_u32_line(raw, (uint32_t)got, &p);
        parse_str_line(raw, (uint32_t)got, &p, &g_req_method, &g_req_method_len);
        parse_str_line(raw, (uint32_t)got, &p, &g_req_host, &g_req_host_len);
        parse_str_line(raw, (uint32_t)got, &p, &g_req_path, &g_req_path_len);
        parse_str_line(raw, (uint32_t)got, &p, &g_req_query, &g_req_query_len);
        uint32_t hlen = parse_u32_line(raw, (uint32_t)got, &p);
        uint32_t blen = parse_u32_line(raw, (uint32_t)got, &p);
        if (p + wlen <= (uint32_t)got) {
            mod = raw + p;
            len = wlen;
            uint32_t hpos = p + wlen;
            if (hpos + hlen <= (uint32_t)got) {
                g_req_headers = raw + hpos;
                g_req_headers_len = hlen;
            }
            uint32_t bpos = hpos + hlen;
            if (bpos + blen <= (uint32_t)got) {
                g_req_body = raw + bpos;
                g_req_body_len = blen;
            }
        }
    } else if (got >= 8 && name_eq(raw, 8, "PTWKR01\n")) {
        uint32_t p = 8;
        uint32_t wlen = parse_u32_line(raw, (uint32_t)got, &p);
        parse_str_line(raw, (uint32_t)got, &p, &g_req_method, &g_req_method_len);
        parse_str_line(raw, (uint32_t)got, &p, &g_req_path, &g_req_path_len);
        uint32_t blen = parse_u32_line(raw, (uint32_t)got, &p);
        if (p + wlen <= (uint32_t)got) {
            mod = raw + p;
            len = wlen;
            uint32_t bpos = p + wlen;
            if (bpos + blen <= (uint32_t)got) {
                g_req_body = raw + bpos;
                g_req_body_len = blen;
            }
        }
    }

    if (len < 8 || mod[0] != 0x00 || mod[1] != 0x61 || mod[2] != 0x73 || mod[3] != 0x6d) {
        petard_abort(11, "wasm: bad magic", 15);
    }

    /* Pre-scan Section 5 (Memory) so we reserve linear memory capacity up to remaining heap */
    uint32_t init_pages = 1;
    uint32_t scan = 8;
    while (scan < len) {
        uint8_t sid = mod[scan++];
        uint32_t slen = (uint32_t)read_u32_leb(mod, len, &scan);
        if (slen > len - scan) break;
        uint32_t send = scan + slen;
        if (sid == 5) {
            uint32_t cnt = (uint32_t)read_u32_leb(mod, send, &scan);
            if (cnt > 0 && scan < send) {
                (void)mod[scan++]; /* limits flags */
                init_pages = (uint32_t)read_u32_leb(mod, send, &scan);
                if (init_pages == 0) init_pages = 1;
            }
        }
        scan = send;
    }

    /* Leave 256 KB headroom for HTTP output/WorkerReq buffers when heap >= 1.5 MB */
    uint64_t headroom = (g_heap_cap >= 1572864ULL) ? 262144ULL : 16384ULL;
    uint64_t avail_bytes = (g_heap_cap > g_heap_pos + headroom) ? (g_heap_cap - g_heap_pos - headroom) : 65536ULL;
    g_mem_max_pages = (uint32_t)(avail_bytes / 65536ULL);
    if (g_mem_max_pages < 1) g_mem_max_pages = 1;
    if (init_pages > g_mem_max_pages) petard_abort(1, "wasm: linear mem exceeds heap", 29);
    g_mem_pages = init_pages;
    g_mem_size = g_mem_pages * 65536u;
    g_mem = (uint8_t *)halloc((uint64_t)g_mem_max_pages * 65536ULL);

    uint32_t pos = 8;
    uint32_t entry_fidx = 0xFFFFFFFFu;
    uint32_t ctors_fidx = 0xFFFFFFFFu;
    uint32_t bw_alloc_fidx = 0xFFFFFFFFu;
    uint32_t bw_handle_fidx = 0xFFFFFFFFu;
    uint32_t bw_start_fidx = 0xFFFFFFFFu;
    uint32_t bw_resume_fidx = 0xFFFFFFFFu;
    uint32_t bw_flush_fidx = 0xFFFFFFFFu;
    uint32_t bw_close_fidx = 0xFFFFFFFFu;

    while (pos < len) {
        uint8_t sec_id = mod[pos++];
        uint32_t sec_len = (uint32_t)read_u32_leb(mod, len, &pos);
        if (sec_len > len - pos) petard_abort(12, "wasm: truncated section", 23);
        uint32_t sec_end = pos + sec_len;

        if (sec_id == 1) { /* Type */
            uint32_t cnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            for (uint32_t i = 0; i < cnt && g_ntypes < 256; i++) {
                if (pos >= sec_end) petard_abort(12, "wasm: truncated type", 20);
                (void)mod[pos++]; /* 0x60 */
                uint32_t np = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                if (np > sec_end - pos) petard_abort(12, "wasm: truncated type", 20);
                pos += np;
                uint32_t nr = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                if (nr > sec_end - pos) petard_abort(12, "wasm: truncated type", 20);
                pos += nr;
                g_types[g_ntypes++] = (WType){ np, nr };
            }
        } else if (sec_id == 2) { /* Import */
            uint32_t cnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            for (uint32_t i = 0; i < cnt && g_nimports < 64; i++) {
                uint32_t ml = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                if (ml > sec_end - pos) petard_abort(12, "wasm: truncated import", 22);
                const uint8_t *mp = mod + pos; pos += ml;
                uint32_t nl = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                if (nl > sec_end - pos) petard_abort(12, "wasm: truncated import", 22);
                const uint8_t *np = mod + pos; pos += nl;
                if (pos >= sec_end) petard_abort(12, "wasm: truncated import", 22);
                uint8_t kind = mod[pos++];
                if (kind == 0) {
                    uint32_t ti = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                    if (ti >= g_ntypes) petard_abort(5, "wasm: bad import type", 21);
                    int imp = IMP_NONE;
                    if (name_eq(mp, ml, "wasi_snapshot_preview1") || name_eq(mp, ml, "wasi_unstable")) {
                        if (name_eq(np, nl, "fd_write")) imp = IMP_WASI_FD_WRITE;
                        else if (name_eq(np, nl, "fd_read")) imp = IMP_WASI_FD_READ;
                        else if (name_eq(np, nl, "clock_time_get")) imp = IMP_WASI_CLOCK_TIME_GET;
                        else if (name_eq(np, nl, "clock_res_get")) imp = IMP_WASI_CLOCK_RES_GET;
                        else if (name_eq(np, nl, "random_get")) imp = IMP_WASI_RANDOM_GET;
                        else if (name_eq(np, nl, "environ_sizes_get")) imp = IMP_WASI_ENVIRON_SIZES_GET;
                        else if (name_eq(np, nl, "environ_get")) imp = IMP_WASI_ENVIRON_GET;
                        else if (name_eq(np, nl, "args_sizes_get")) imp = IMP_WASI_ARGS_SIZES_GET;
                        else if (name_eq(np, nl, "args_get")) imp = IMP_WASI_ARGS_GET;
                        else if (name_eq(np, nl, "proc_exit")) imp = IMP_WASI_PROC_EXIT;
                        else if (name_eq(np, nl, "fd_fdstat_get")) imp = IMP_WASI_FD_FDSTAT_GET;
                        else if (name_eq(np, nl, "fd_prestat_get")) imp = IMP_WASI_FD_PRESTAT_GET;
                        else if (name_eq(np, nl, "fd_close")) imp = IMP_WASI_FD_CLOSE;
                        else if (name_eq(np, nl, "fd_seek")) imp = IMP_WASI_FD_SEEK;
                        else if (name_eq(np, nl, "sched_yield")) imp = IMP_WASI_SCHED_YIELD;
                    } else if (name_eq(np, nl, "print_i32")) imp = IMP_PRINT_I32;
                    else if (name_eq(np, nl, "print_i64")) imp = IMP_PRINT_I64;
                    else if (name_eq(np, nl, "write_mem")) imp = IMP_WRITE_MEM;
                    else if (name_eq(np, nl, "petard_write_out")) imp = IMP_PETARD_WRITE_OUT;
                    else if (name_eq(np, nl, "petard_req_method")) imp = IMP_PETARD_REQ_METHOD;
                    else if (name_eq(np, nl, "petard_req_host")) imp = IMP_PETARD_REQ_HOST;
                    else if (name_eq(np, nl, "petard_req_path")) imp = IMP_PETARD_REQ_PATH;
                    else if (name_eq(np, nl, "petard_req_query")) imp = IMP_PETARD_REQ_QUERY;
                    else if (name_eq(np, nl, "petard_req_header")) imp = IMP_PETARD_REQ_HEADER;
                    else if (name_eq(np, nl, "petard_req_body")) imp = IMP_PETARD_REQ_BODY;
                    else if (name_eq(np, nl, "petard_set_status")) imp = IMP_PETARD_SET_STATUS;
                    else if (name_eq(np, nl, "petard_set_header")) imp = IMP_PETARD_SET_HEADER;
                    else if (name_eq(np, nl, "petard_kv_get")) imp = IMP_PETARD_KV_GET;
                    else if (name_eq(np, nl, "petard_kv_set")) imp = IMP_PETARD_KV_SET;
                    else if (name_eq(np, nl, "petard_http_get")) imp = IMP_PETARD_HTTP_GET;
                    else if (name_eq(np, nl, "petard_clock_ns")) imp = IMP_PETARD_CLOCK_NS;
                    else if (name_eq(np, nl, "petard_r2_get")) imp = IMP_PETARD_R2_GET;
                    else if (name_eq(np, nl, "petard_r2_put")) imp = IMP_PETARD_R2_PUT;
                    else if (name_eq(np, nl, "petard_r2_del")) imp = IMP_PETARD_R2_DEL;
                    else if (name_eq(np, nl, "petard_sql_query")) imp = IMP_PETARD_SQL_QUERY;
                    g_imports[g_nimports] = imp;
                    g_imp_types[g_nimports] = ti;
                    g_nimports++;
                }
            }
        } else if (sec_id == 3) { /* Function */
            uint32_t cnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            for (uint32_t i = 0; i < cnt && g_nfuncs < 1024; i++) {
                uint32_t ti = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                if (ti >= g_ntypes) petard_abort(5, "wasm: bad func type", 19);
                g_funcs[g_nfuncs++].type_idx = ti;
            }
        } else if (sec_id == 6) { /* Global */
            uint32_t cnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            for (uint32_t i = 0; i < cnt && g_nglobals < 128; i++) {
                if (pos + 3 > sec_end) petard_abort(12, "wasm: truncated global", 22);
                pos += 2; /* valtype, mut */
                uint8_t iop = mod[pos++];
                int64_t val = 0;
                if (iop == 0x41 || iop == 0x42) val = read_i64_leb(mod, sec_end, &pos);
                if (pos < sec_end && mod[pos] == 0x0b) pos++;
                g_globals[g_nglobals++] = val;
            }
        } else if (sec_id == 7) { /* Export */
            uint32_t cnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            for (uint32_t i = 0; i < cnt; i++) {
                uint32_t nl = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                if (nl > sec_end - pos) petard_abort(12, "wasm: truncated export", 22);
                const uint8_t *np = mod + pos; pos += nl;
                if (pos >= sec_end) petard_abort(12, "wasm: truncated export", 22);
                uint8_t kind = mod[pos++];
                uint32_t idx = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                if (kind == 0) {
                    if (name_eq(np, nl, "__wasm_call_ctors")) ctors_fidx = idx;
                    else if (name_eq(np, nl, "blood_alloc")) bw_alloc_fidx = idx;
                    else if (name_eq(np, nl, "bw_http_handle")) bw_handle_fidx = idx;
                    else if (name_eq(np, nl, "bw_http_start")) bw_start_fidx = idx;
                    else if (name_eq(np, nl, "bw_http_resume")) bw_resume_fidx = idx;
                    else if (name_eq(np, nl, "bw_http_flush")) bw_flush_fidx = idx;
                    else if (name_eq(np, nl, "bw_http_close")) bw_close_fidx = idx;
                    else if (name_eq(np, nl, "main") || name_eq(np, nl, "_start") || name_eq(np, nl, "run")) {
                        entry_fidx = idx;
                    }
                }
            }
        } else if (sec_id == 9) { /* Elem */
            uint32_t cnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            for (uint32_t i = 0; i < cnt; i++) {
                (void)read_u32_leb(mod, sec_end, &pos); /* flags/tableidx */
                uint8_t op = mod[pos++];
                uint32_t off = (op == 0x41) ? (uint32_t)read_i64_leb(mod, sec_end, &pos) : 0;
                if (pos < sec_end && mod[pos] == 0x0b) pos++;
                uint32_t ecnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                for (uint32_t k = 0; k < ecnt; k++) {
                    uint32_t fi = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                    if (off + k < 1024) {
                        g_table[off + k] = fi;
                        if (off + k + 1 > g_table_len) g_table_len = off + k + 1;
                    }
                }
            }
        } else if (sec_id == 10) { /* Code */
            uint32_t cnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            for (uint32_t i = 0; i < cnt && i < g_nfuncs; i++) {
                uint32_t bsz = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                if (bsz > sec_end - pos) petard_abort(12, "wasm: truncated body", 20);
                uint32_t bend = pos + bsz;
                uint32_t lgroups = (uint32_t)read_u32_leb(mod, bend, &pos);
                uint32_t tot_loc = 0;
                for (uint32_t g = 0; g < lgroups; g++) {
                    uint32_t gcnt = (uint32_t)read_u32_leb(mod, bend, &pos);
                    if (gcnt > 256u || tot_loc > 256u - gcnt) petard_abort(5, "wasm: too many locals", 21);
                    tot_loc += gcnt;
                    if (pos >= bend) petard_abort(12, "wasm: truncated locals", 22);
                    pos++; /* valtype */
                }
                g_funcs[i].nlocals = tot_loc;
                g_funcs[i].code = mod + pos;
                g_funcs[i].code_len = bend - pos;
                pos = bend;
            }
        } else if (sec_id == 11) { /* Data */
            uint32_t cnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            for (uint32_t i = 0; i < cnt; i++) {
                uint32_t flags = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                uint32_t off = 0;
                if (flags == 0) {
                    if (pos >= sec_end) petard_abort(12, "wasm: truncated data", 20);
                    uint8_t op = mod[pos++];
                    off = (op == 0x41) ? (uint32_t)read_i64_leb(mod, sec_end, &pos) : 0;
                    if (pos < sec_end && mod[pos] == 0x0b) pos++;
                }
                uint32_t dlen = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                if (dlen > sec_end - pos) petard_abort(12, "wasm: truncated data", 20);
                if (flags == 0 && off <= g_mem_size && dlen <= g_mem_size - off) {
                    memcpy(g_mem + off, mod + pos, dlen);
                }
                pos += dlen;
            }
        }
        pos = sec_end;
    }

    if (ctors_fidx != 0xFFFFFFFFu) {
        exec_func(ctors_fidx);
    }

    /* Auto-detect `blood-web` zero-import Cloudflare Worker `.wasm`! */
    if (bw_alloc_fidx != 0xFFFFFFFFu && (bw_handle_fidx != 0xFFFFFFFFu || (bw_start_fidx != 0xFFFFFFFFu && bw_resume_fidx != 0xFFFFFFFFu))) {
        run_blood_web_worker(bw_alloc_fidx, bw_handle_fidx, bw_start_fidx, bw_resume_fidx, bw_flush_fidx, bw_close_fidx);
    }

    if (entry_fidx == 0xFFFFFFFFu) {
        if (g_nfuncs > 0) entry_fidx = g_nimports;
        else petard_abort(13, "wasm: no entry function", 23);
    }

    exec_func(entry_fidx);
    if (g_sp > 0) {
        print_i64(pop());
    }
    flush_output();
    petard_exit(0);
}
