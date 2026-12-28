/*
 * wasm_guest.c — Zero-libc freestanding WebAssembly 1.0 MVP binary interpreter
 * running inside a hardware-isolated Petard microVM (Wasm-inside-HVF/KVM!).
 *
 * Input: raw standard `.wasm` binary (`\0asm\x01\x00\x00\x00`).
 * Executes exported `main` / `_start` / `run` (or function 0 if no named entry),
 * supports `env.print_i64(i64)` / `env.print_i32(i32)` / `env.write_mem(ptr, len)`
 * imports, linear memory with strict bounds checks, `i32`/`i64` arithmetic,
 * locals, globals, `block`/`loop`/`if`/`else`/`br`/`br_if`/`call`/`return`,
 * and prints the return value (if any) to Petard stdout.
 */
#include "petard_guest.h"

static uint8_t *g_heap = 0;
static uint64_t g_heap_pos = 0;
static uint64_t g_heap_cap = 0;

static void *halloc(uint64_t n) {
    n = (n + 15ULL) & ~15ULL;
    if (g_heap_pos + n > g_heap_cap) petard_abort(1, "wasm: OOM", 9);
    void *p = g_heap + g_heap_pos;
    g_heap_pos += n;
    for (uint64_t i = 0; i < n; i++) ((uint8_t *)p)[i] = 0;
    return p;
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

typedef struct { uint32_t nparams, nresults; } WType;
typedef struct {
    uint32_t type_idx;
    const uint8_t *code;
    uint32_t code_len;
    uint32_t nlocals;
} WFunc;

enum { IMP_NONE = 0, IMP_PRINT_I32, IMP_PRINT_I64, IMP_WRITE_MEM };

static WType g_types[64];
static uint32_t g_ntypes = 0;
static int g_imports[16];
static uint32_t g_imp_types[16];
static uint32_t g_nimports = 0;
static WFunc g_funcs[64];
static uint32_t g_nfuncs = 0;
static uint8_t *g_mem = 0;
static uint32_t g_mem_size = 65536;
static int64_t g_globals[32];

static int64_t g_stack[1024];
static int g_sp = 0;

static void push(int64_t v) {
    if (g_sp >= 1024) petard_abort(3, "wasm: stack overflow", 20);
    g_stack[g_sp++] = v;
}
static int64_t pop(void) {
    if (g_sp <= 0) petard_abort(4, "wasm: stack underflow", 21);
    return g_stack[--g_sp];
}

typedef struct {
    uint8_t kind; /* 0=block, 1=loop, 2=if */
    uint32_t start_pc;
    uint32_t end_pc;
    uint32_t else_pc;
    int arity;
    int sp;
} Block;

static uint32_t find_matching_end(const uint8_t *c, uint32_t len, uint32_t pc, uint32_t *out_else) {
    int depth = 1;
    if (out_else) *out_else = 0;
    while (pc < len) {
        uint8_t op = c[pc++];
        if (op == 0x02 || op == 0x03 || op == 0x04) { depth++; pc++; /* blocktype */ }
        else if (op == 0x05) { if (depth == 1 && out_else) *out_else = pc; }
        else if (op == 0x0b) { depth--; if (depth == 0) return pc; }
        else if (op == 0x0c || op == 0x0d || op == 0x10 || op == 0x20 || op == 0x21 || op == 0x22 || op == 0x23 || op == 0x24) {
            (void)read_u32_leb(c, len, &pc);
        } else if (op == 0x41 || op == 0x42) {
            (void)read_i64_leb(c, len, &pc);
        } else if (op >= 0x28 && op <= 0x3e) {
            (void)read_u32_leb(c, len, &pc);
            (void)read_u32_leb(c, len, &pc);
        }
    }
    return len;
}

static void exec_func(uint32_t fidx) {
    if (fidx < g_nimports) {
        int kind = g_imports[fidx];
        if (kind == IMP_PRINT_I32) { int32_t v = (int32_t)pop(); print_i64((int64_t)v); }
        else if (kind == IMP_PRINT_I64) { int64_t v = pop(); print_i64(v); }
        else if (kind == IMP_WRITE_MEM) {
            uint32_t l = (uint32_t)pop();
            uint32_t p = (uint32_t)pop();
            if (p <= g_mem_size && l <= g_mem_size - p) {
                petard_write_out(g_mem + p, l);
            }
        }
        return;
    }
    uint32_t local_idx = fidx - g_nimports;
    if (local_idx >= g_nfuncs) petard_abort(5, "wasm: bad func idx", 18);
    WFunc *f = &g_funcs[local_idx];
    WType *wt = &g_types[f->type_idx];

    int64_t locals[64];
    for (int i = 0; i < 64; i++) locals[i] = 0;
    for (int i = (int)wt->nparams - 1; i >= 0; i--) locals[i] = pop();

    Block blocks[64];
    int bp = 0;
    const uint8_t *c = f->code;
    uint32_t len = f->code_len;
    uint32_t pc = 0;

    /* Implicit function block */
    blocks[bp++] = (Block){ 0, 0, len, 0, (int)wt->nresults, g_sp };

    while (pc < len) {
        uint8_t op = c[pc++];
        switch (op) {
            case 0x00: petard_abort(6, "wasm: unreachable", 17);
            case 0x01: break; /* nop */
            case 0x02: /* block */
            case 0x03: /* loop */
            case 0x04: { /* if */
                uint8_t bt = c[pc++];
                int arity = (bt == 0x40) ? 0 : 1;
                uint32_t else_pc = 0;
                uint32_t end_pc = find_matching_end(c, len, pc, &else_pc);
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
            case 0x05: { /* else (reached from true branch of if) */
                if (bp > 1) {
                    pc = blocks[bp - 1].end_pc;
                    bp--;
                }
                break;
            }
            case 0x0b: { /* end */
                if (bp > 0) bp--;
                if (bp == 0) return;
                break;
            }
            case 0x0c: /* br */
            case 0x0d: { /* br_if */
                uint32_t depth = (uint32_t)read_u32_leb(c, len, &pc);
                int take = 1;
                if (op == 0x0d) take = ((int32_t)pop() != 0);
                if (take) {
                    if ((int)depth >= bp) return;
                    int target = bp - 1 - (int)depth;
                    Block blk = blocks[target];
                    if (blk.kind == 1) { /* loop: jump back to start_pc */
                        bp = target + 1;
                        g_sp = blk.sp;
                        pc = blk.start_pc;
                    } else {
                        int64_t rv = blk.arity ? pop() : 0;
                        bp = target;
                        g_sp = blk.sp;
                        if (blk.arity) push(rv);
                        if (bp == 0) return;
                        pc = blk.end_pc;
                    }
                }
                break;
            }
            case 0x0f: return; /* return */
            case 0x10: { /* call */
                uint32_t target = (uint32_t)read_u32_leb(c, len, &pc);
                exec_func(target);
                break;
            }
            case 0x1a: (void)pop(); break; /* drop */
            case 0x1b: { /* select */
                int32_t cond = (int32_t)pop();
                int64_t v2 = pop(), v1 = pop();
                push(cond ? v1 : v2);
                break;
            }
            case 0x20: { uint32_t i = (uint32_t)read_u32_leb(c, len, &pc); push(locals[i]); break; }
            case 0x21: { uint32_t i = (uint32_t)read_u32_leb(c, len, &pc); locals[i] = pop(); break; }
            case 0x22: { uint32_t i = (uint32_t)read_u32_leb(c, len, &pc); locals[i] = g_stack[g_sp - 1]; break; }
            case 0x23: { uint32_t i = (uint32_t)read_u32_leb(c, len, &pc); push(g_globals[i]); break; }
            case 0x24: { uint32_t i = (uint32_t)read_u32_leb(c, len, &pc); g_globals[i] = pop(); break; }
            case 0x28: { /* i32.load */
                (void)read_u32_leb(c, len, &pc);
                uint32_t off = (uint32_t)read_u32_leb(c, len, &pc);
                uint32_t addr = (uint32_t)pop() + off;
                if (addr + 4 > g_mem_size) petard_abort(7, "wasm: mem OOB", 13);
                uint32_t v = (uint32_t)g_mem[addr] | ((uint32_t)g_mem[addr+1] << 8) |
                             ((uint32_t)g_mem[addr+2] << 16) | ((uint32_t)g_mem[addr+3] << 24);
                push((int64_t)(int32_t)v);
                break;
            }
            case 0x36: { /* i32.store */
                (void)read_u32_leb(c, len, &pc);
                uint32_t off = (uint32_t)read_u32_leb(c, len, &pc);
                uint32_t val = (uint32_t)pop();
                uint32_t addr = (uint32_t)pop() + off;
                if (addr + 4 > g_mem_size) petard_abort(7, "wasm: mem OOB", 13);
                g_mem[addr] = (uint8_t)(val & 0xff);
                g_mem[addr+1] = (uint8_t)((val >> 8) & 0xff);
                g_mem[addr+2] = (uint8_t)((val >> 16) & 0xff);
                g_mem[addr+3] = (uint8_t)((val >> 24) & 0xff);
                break;
            }
            case 0x41: push((int64_t)(int32_t)read_i64_leb(c, len, &pc)); break; /* i32.const */
            case 0x42: push(read_i64_leb(c, len, &pc)); break; /* i64.const */
            /* i32 comparisons */
            case 0x45: push((int32_t)pop() == 0 ? 1 : 0); break;
            case 0x46: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a == b); break; }
            case 0x47: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a != b); break; }
            case 0x48: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a < b); break; }
            case 0x4a: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a > b); break; }
            case 0x4c: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a <= b); break; }
            case 0x4e: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a >= b); break; }
            /* i32 arithmetic */
            case 0x6a: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push((int32_t)(a + b)); break; }
            case 0x6b: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push((int32_t)(a - b)); break; }
            case 0x6c: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push((int32_t)(a * b)); break; }
            case 0x6d: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(b ? (a / b) : 0); break; }
            case 0x6f: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(b ? (a % b) : 0); break; }
            case 0x71: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a & b); break; }
            case 0x72: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a | b); break; }
            case 0x73: { int32_t b = (int32_t)pop(), a = (int32_t)pop(); push(a ^ b); break; }
            /* i64 comparisons & arithmetic */
            case 0x50: push(pop() == 0 ? 1 : 0); break;
            case 0x51: { int64_t b = pop(), a = pop(); push(a == b); break; }
            case 0x52: { int64_t b = pop(), a = pop(); push(a != b); break; }
            case 0x53: { int64_t b = pop(), a = pop(); push(a < b); break; }
            case 0x55: { int64_t b = pop(), a = pop(); push(a > b); break; }
            case 0x57: { int64_t b = pop(), a = pop(); push(a <= b); break; }
            case 0x59: { int64_t b = pop(), a = pop(); push(a >= b); break; }
            case 0x7c: { int64_t b = pop(), a = pop(); push(a + b); break; }
            case 0x7d: { int64_t b = pop(), a = pop(); push(a - b); break; }
            case 0x7e: { int64_t b = pop(), a = pop(); push(a * b); break; }
            case 0x7f: { int64_t b = pop(), a = pop(); push(b ? (a / b) : 0); break; }
            case 0x81: { int64_t b = pop(), a = pop(); push(b ? (a % b) : 0); break; }
            case 0xac: { int32_t v = (int32_t)pop(); push((int64_t)v); break; } /* i64.extend_i32_s */
            case 0xa7: { int64_t v = pop(); push((int64_t)(int32_t)v); break; } /* i32.wrap_i64 */
            default:
                petard_abort(8, "wasm: unsupported opcode", 24);
        }
    }
}

void petard_entry(const petard_boot_info_t *boot) {
    g_heap = (uint8_t *)(uintptr_t)boot->heap_start;
    g_heap_cap = boot->heap_size;
    g_heap_pos = 0;

    g_mem = (uint8_t *)halloc(g_mem_size);

    uint64_t in_len = petard_input_len();
    if (in_len < 8 || in_len > 262144) petard_abort(10, "wasm: bad module size", 21);
    uint8_t *mod = (uint8_t *)halloc(in_len);
    uint64_t got = petard_read_in(mod, in_len, 0);
    if (got < 8 || mod[0] != 0x00 || mod[1] != 0x61 || mod[2] != 0x73 || mod[3] != 0x6d) {
        petard_abort(11, "wasm: bad magic", 15);
    }

    uint32_t pos = 8;
    uint32_t len = (uint32_t)got;
    uint32_t entry_fidx = 0xFFFFFFFFu;

    while (pos < len) {
        uint8_t sec_id = mod[pos++];
        uint32_t sec_len = (uint32_t)read_u32_leb(mod, len, &pos);
        uint32_t sec_end = pos + sec_len;
        if (sec_end > len) petard_abort(12, "wasm: truncated section", 23);

        if (sec_id == 1) { /* Type */
            uint32_t cnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            for (uint32_t i = 0; i < cnt && g_ntypes < 64; i++) {
                (void)mod[pos++]; /* 0x60 */
                uint32_t np = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                pos += np;
                uint32_t nr = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                pos += nr;
                g_types[g_ntypes++] = (WType){ np, nr };
            }
        } else if (sec_id == 2) { /* Import */
            uint32_t cnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            for (uint32_t i = 0; i < cnt; i++) {
                uint32_t ml = (uint32_t)read_u32_leb(mod, sec_end, &pos); pos += ml;
                uint32_t nl = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                const uint8_t *np = mod + pos; pos += nl;
                uint8_t kind = mod[pos++];
                if (kind == 0) {
                    uint32_t ti = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                    int imp = IMP_NONE;
                    if (name_eq(np, nl, "print_i32")) imp = IMP_PRINT_I32;
                    else if (name_eq(np, nl, "print_i64")) imp = IMP_PRINT_I64;
                    else if (name_eq(np, nl, "write_mem")) imp = IMP_WRITE_MEM;
                    g_imports[g_nimports] = imp;
                    g_imp_types[g_nimports] = ti;
                    g_nimports++;
                }
            }
        } else if (sec_id == 3) { /* Function */
            uint32_t cnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            for (uint32_t i = 0; i < cnt && g_nfuncs < 64; i++) {
                g_funcs[g_nfuncs++].type_idx = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            }
        } else if (sec_id == 7) { /* Export */
            uint32_t cnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            for (uint32_t i = 0; i < cnt; i++) {
                uint32_t nl = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                const uint8_t *np = mod + pos; pos += nl;
                uint8_t kind = mod[pos++];
                uint32_t idx = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                if (kind == 0 && (name_eq(np, nl, "main") || name_eq(np, nl, "_start") || name_eq(np, nl, "run"))) {
                    entry_fidx = idx;
                }
            }
        } else if (sec_id == 10) { /* Code */
            uint32_t cnt = (uint32_t)read_u32_leb(mod, sec_end, &pos);
            for (uint32_t i = 0; i < cnt && i < g_nfuncs; i++) {
                uint32_t bsz = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                uint32_t bend = pos + bsz;
                uint32_t lgroups = (uint32_t)read_u32_leb(mod, bend, &pos);
                uint32_t tot_loc = 0;
                for (uint32_t g = 0; g < lgroups; g++) {
                    tot_loc += (uint32_t)read_u32_leb(mod, bend, &pos);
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
                (void)read_u32_leb(mod, sec_end, &pos); /* flags/memidx */
                uint8_t op = mod[pos++];
                uint32_t off = (op == 0x41) ? (uint32_t)read_i64_leb(mod, sec_end, &pos) : 0;
                if (mod[pos] == 0x0b) pos++;
                uint32_t dlen = (uint32_t)read_u32_leb(mod, sec_end, &pos);
                if (off <= g_mem_size && dlen <= g_mem_size - off) {
                    for (uint32_t k = 0; k < dlen; k++) g_mem[off + k] = mod[pos + k];
                }
                pos += dlen;
            }
        }
        pos = sec_end;
    }

    if (entry_fidx == 0xFFFFFFFFu) {
        if (g_nfuncs > 0) entry_fidx = g_nimports;
        else petard_abort(13, "wasm: no entry function", 23);
    }

    exec_func(entry_fidx);
    if (g_sp > 0) {
        print_i64(pop());
    }
    petard_exit(0);
}
