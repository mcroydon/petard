/*
 * lua_guest.c — Zero-libc freestanding Lua-subset VM compiled as a Petard microVM guest.
 *
 * Executes untrusted Lua scripts inside hardware-isolated ARM64/x86_64 guest memory
 * with bump-allocated heap (boot->heap_start) and Petard hypercalls for I/O & host RPCs.
 *
 * Supported Lua subset:
 *   - Variables & assignments: local x = expr; x = expr
 *   - Numbers (64-bit signed integers), booleans (true/false), nil, strings ("..." / '...')
 *   - Operators: + - * / % == ~= < <= > >= and or not .. #
 *   - Control flow: if ... then ... elseif ... else ... end, while ... do ... end,
 *                   for i = start, stop [, step] do ... end, return expr
 *   - Functions: function name(a, b, ...) ... end
 *   - Builtins: print(...), tostring(x), tonumber(x), len(s), clock_ns(), kv_set(k,v), kv_get(k)
 *   - Comments: -- line comments
 */
#include "petard_guest.h"

/* --- Freestanding bump allocator & string helpers --- */
static uint8_t *g_heap = 0;
static uint64_t g_heap_pos = 0;
static uint64_t g_heap_cap = 0;

static void *halloc(uint64_t n) {
    n = (n + 15ULL) & ~15ULL;
    if (g_heap_pos + n > g_heap_cap) {
        petard_abort(1, "lua: out of guest heap", 22);
    }
    void *p = g_heap + g_heap_pos;
    g_heap_pos += n;
    for (uint64_t i = 0; i < n; i++) ((uint8_t *)p)[i] = 0;
    return p;
}

static int s_eq(const char *a, uint32_t alen, const char *b) {
    uint32_t i = 0;
    while (i < alen && b[i] != '\0') {
        if (a[i] != b[i]) return 0;
        i++;
    }
    return i == alen && b[i] == '\0';
}

static int s_eq2(const char *a, uint32_t alen, const char *b, uint32_t blen) {
    if (alen != blen) return 0;
    for (uint32_t i = 0; i < alen; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

static uint32_t i64_to_str(int64_t v, char *buf) {
    char tmp[32];
    int n = 0;
    uint64_t u;
    int neg = 0;
    if (v < 0) {
        neg = 1;
        u = (uint64_t)(-(v + 1)) + 1ULL;
    } else {
        u = (uint64_t)v;
    }
    if (u == 0) tmp[n++] = '0';
    while (u > 0) {
        tmp[n++] = (char)('0' + (u % 10));
        u /= 10;
    }
    uint32_t out = 0;
    if (neg) buf[out++] = '-';
    while (n > 0) buf[out++] = tmp[--n];
    return out;
}

/* --- Lexer --- */
enum {
    TK_EOF = 0, TK_NUM, TK_STR, TK_IDENT,
    TK_LOCAL, TK_IF, TK_THEN, TK_ELSEIF, TK_ELSE, TK_END,
    TK_WHILE, TK_DO, TK_FOR, TK_FUNCTION, TK_RETURN,
    TK_TRUE, TK_FALSE, TK_NIL, TK_AND, TK_OR, TK_NOT,
    TK_PLUS, TK_MINUS, TK_STAR, TK_SLASH, TK_PERCENT, TK_HASH,
    TK_CONCAT, TK_EQ, TK_NE, TK_LT, TK_LE, TK_GT, TK_GE, TK_ASSIGN,
    TK_LPAREN, TK_RPAREN, TK_COMMA, TK_SEMI
};

typedef struct {
    int kind;
    const char *text;
    uint32_t len;
    int64_t num;
} Tok;

static Tok *g_toks = 0;
static uint32_t g_ntoks = 0;
static uint32_t g_pos = 0;

static int is_alpha(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int is_digit(char c) { return c >= '0' && c <= '9'; }

static void lex_all(const char *src, uint32_t len) {
    g_toks = (Tok *)halloc(sizeof(Tok) * 4096);
    g_ntoks = 0;
    uint32_t i = 0;
    while (i < len && g_ntoks < 4095) {
        char c = src[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { i++; continue; }
        if (c == '-' && i + 1 < len && src[i + 1] == '-') {
            i += 2;
            while (i < len && src[i] != '\n') i++;
            continue;
        }
        Tok *t = &g_toks[g_ntoks++];
        t->text = src + i;
        t->len = 1;
        t->num = 0;
        if (is_digit(c)) {
            int64_t v = 0;
            uint32_t s = i;
            while (i < len && is_digit(src[i])) {
                v = v * 10 + (src[i] - '0');
                i++;
            }
            t->kind = TK_NUM;
            t->len = i - s;
            t->num = v;
            continue;
        }
        if (c == '"' || c == '\'') {
            char q = c;
            i++;
            char *buf = (char *)halloc(512);
            uint32_t n = 0;
            while (i < len && src[i] != q && n < 511) {
                if (src[i] == '\\' && i + 1 < len) {
                    i++;
                    if (src[i] == 'n') buf[n++] = '\n';
                    else if (src[i] == 't') buf[n++] = '\t';
                    else buf[n++] = src[i];
                    i++;
                } else {
                    buf[n++] = src[i++];
                }
            }
            if (i < len && src[i] == q) i++;
            t->kind = TK_STR;
            t->text = buf;
            t->len = n;
            continue;
        }
        if (is_alpha(c)) {
            uint32_t s = i;
            while (i < len && (is_alpha(src[i]) || is_digit(src[i]))) i++;
            t->len = i - s;
            if (s_eq(t->text, t->len, "local")) t->kind = TK_LOCAL;
            else if (s_eq(t->text, t->len, "if")) t->kind = TK_IF;
            else if (s_eq(t->text, t->len, "then")) t->kind = TK_THEN;
            else if (s_eq(t->text, t->len, "elseif")) t->kind = TK_ELSEIF;
            else if (s_eq(t->text, t->len, "else")) t->kind = TK_ELSE;
            else if (s_eq(t->text, t->len, "end")) t->kind = TK_END;
            else if (s_eq(t->text, t->len, "while")) t->kind = TK_WHILE;
            else if (s_eq(t->text, t->len, "do")) t->kind = TK_DO;
            else if (s_eq(t->text, t->len, "for")) t->kind = TK_FOR;
            else if (s_eq(t->text, t->len, "function")) t->kind = TK_FUNCTION;
            else if (s_eq(t->text, t->len, "return")) t->kind = TK_RETURN;
            else if (s_eq(t->text, t->len, "true")) t->kind = TK_TRUE;
            else if (s_eq(t->text, t->len, "false")) t->kind = TK_FALSE;
            else if (s_eq(t->text, t->len, "nil")) t->kind = TK_NIL;
            else if (s_eq(t->text, t->len, "and")) t->kind = TK_AND;
            else if (s_eq(t->text, t->len, "or")) t->kind = TK_OR;
            else if (s_eq(t->text, t->len, "not")) t->kind = TK_NOT;
            else t->kind = TK_IDENT;
            continue;
        }
        i++;
        if (c == '+') t->kind = TK_PLUS;
        else if (c == '-') t->kind = TK_MINUS;
        else if (c == '*') t->kind = TK_STAR;
        else if (c == '/') t->kind = TK_SLASH;
        else if (c == '%') t->kind = TK_PERCENT;
        else if (c == '#') t->kind = TK_HASH;
        else if (c == '(') t->kind = TK_LPAREN;
        else if (c == ')') t->kind = TK_RPAREN;
        else if (c == ',') t->kind = TK_COMMA;
        else if (c == ';') t->kind = TK_SEMI;
        else if (c == '.' && i < len && src[i] == '.') { i++; t->kind = TK_CONCAT; t->len = 2; }
        else if (c == '=' && i < len && src[i] == '=') { i++; t->kind = TK_EQ; t->len = 2; }
        else if (c == '=') t->kind = TK_ASSIGN;
        else if (c == '~' && i < len && src[i] == '=') { i++; t->kind = TK_NE; t->len = 2; }
        else if (c == '<' && i < len && src[i] == '=') { i++; t->kind = TK_LE; t->len = 2; }
        else if (c == '<') t->kind = TK_LT;
        else if (c == '>' && i < len && src[i] == '=') { i++; t->kind = TK_GE; t->len = 2; }
        else if (c == '>') t->kind = TK_GT;
        else petard_abort(2, "lua: unexpected character", 25);
    }
    g_toks[g_ntoks].kind = TK_EOF;
}

static Tok peek(void) { return g_toks[g_pos]; }
static Tok next_tok(void) { return (g_pos < g_ntoks) ? g_toks[g_pos++] : g_toks[g_ntoks]; }
static int match(int k) { if (peek().kind == k) { g_pos++; return 1; } return 0; }
static void expect(int k) {
    if (!match(k)) petard_abort(3, "lua: syntax error", 17);
}

/* --- Runtime values & environments --- */
enum { VAL_NIL = 0, VAL_NUM, VAL_BOOL, VAL_STR };
typedef struct {
    int type;
    int64_t num;
    const char *str;
    uint32_t slen;
} Val;

static Val v_nil(void) { Val v = { VAL_NIL, 0, 0, 0 }; return v; }
static Val v_num(int64_t n) { Val v = { VAL_NUM, n, 0, 0 }; return v; }
static Val v_bool(int b) { Val v = { VAL_BOOL, b ? 1 : 0, 0, 0 }; return v; }
static Val v_str(const char *s, uint32_t l) { Val v = { VAL_STR, 0, s, l }; return v; }

static int is_truthy(Val v) {
    if (v.type == VAL_NIL) return 0;
    if (v.type == VAL_BOOL) return v.num != 0;
    return 1;
}

static Val to_str_val(Val v) {
    if (v.type == VAL_STR) return v;
    if (v.type == VAL_NIL) return v_str("nil", 3);
    if (v.type == VAL_BOOL) return v.num ? v_str("true", 4) : v_str("false", 5);
    char *b = (char *)halloc(32);
    uint32_t l = i64_to_str(v.num, b);
    return v_str(b, l);
}

typedef struct {
    const char *name;
    uint32_t nlen;
    Val val;
    int depth;
} Var;

typedef struct {
    const char *name;
    uint32_t nlen;
    const char *params[8];
    uint32_t plens[8];
    uint32_t nparams;
    uint32_t body_pos;
} Func;

static Var g_vars[256];
static uint32_t g_nvars = 0;
static Func g_funcs[64];
static uint32_t g_nfuncs = 0;
static int g_depth = 0;
static int g_returning = 0;
static Val g_ret_val;

/* Optional Workers HTTP request context populated when invoked via PTWKR01/PTWKR02 envelope */
static const char *g_req_method = "GET";
static uint32_t g_req_method_len = 3;
static const char *g_req_host = "localhost";
static uint32_t g_req_host_len = 9;
static const char *g_req_path = "/";
static uint32_t g_req_path_len = 1;
static const char *g_req_query = "";
static uint32_t g_req_query_len = 0;
static const char *g_req_headers = "";
static uint32_t g_req_headers_len = 0;
static const char *g_req_body = "";
static uint32_t g_req_body_len = 0;

/* Structured HTTP response buffer (emits PTHTTP01 framing only when status/headers are set) */
static int g_resp_framed = 0;
static uint32_t g_resp_status = 200;
static char *g_resp_hdrs = 0;
static uint32_t g_resp_hdrs_len = 0;
static uint32_t g_resp_hdrs_cap = 0;
static char *g_out_buf = 0;
static uint32_t g_out_len = 0;
static uint32_t g_out_cap = 0;

static void out_append(const char *s, uint32_t n) {
    if (n == 0) return;
    if (!g_out_buf) {
        g_out_cap = 65536;
        g_out_buf = (char *)halloc(g_out_cap);
    }
    if (g_out_len + n > g_out_cap) {
        n = (g_out_cap > g_out_len) ? (g_out_cap - g_out_len) : 0;
    }
    for (uint32_t i = 0; i < n; i++) g_out_buf[g_out_len + i] = s[i];
    g_out_len += n;
}

static void resp_add_header(const char *name, uint32_t nlen, const char *val, uint32_t vlen) {
    g_resp_framed = 1;
    if (!g_resp_hdrs) {
        g_resp_hdrs_cap = 8192;
        g_resp_hdrs = (char *)halloc(g_resp_hdrs_cap);
    }
    uint32_t need = 2 + nlen + 2 + vlen + 1;
    if (g_resp_hdrs_len + need > g_resp_hdrs_cap) return;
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

static int find_req_header(const char *name, uint32_t nlen, const char **out_v, uint32_t *out_l) {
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
                char a = g_req_headers[lstart + i];
                char b = name[i];
                if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
                if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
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

static void set_var(const char *name, uint32_t nlen, Val val, int is_local) {
    if (!is_local) {
        for (int i = (int)g_nvars - 1; i >= 0; i--) {
            if (s_eq2(g_vars[i].name, g_vars[i].nlen, name, nlen)) {
                g_vars[i].val = val;
                return;
            }
        }
    } else {
        for (int i = (int)g_nvars - 1; i >= 0; i--) {
            if (g_vars[i].depth < g_depth) break;
            if (s_eq2(g_vars[i].name, g_vars[i].nlen, name, nlen)) {
                g_vars[i].val = val;
                return;
            }
        }
    }
    if (g_nvars >= 256) petard_abort(4, "lua: too many variables", 23);
    g_vars[g_nvars].name = name;
    g_vars[g_nvars].nlen = nlen;
    g_vars[g_nvars].val = val;
    g_vars[g_nvars].depth = is_local ? g_depth : 0;
    g_nvars++;
}

static Val get_var(const char *name, uint32_t nlen) {
    for (int i = (int)g_nvars - 1; i >= 0; i--) {
        if (s_eq2(g_vars[i].name, g_vars[i].nlen, name, nlen)) {
            return g_vars[i].val;
        }
    }
    return v_nil();
}

static void pop_scope(int depth) {
    while (g_nvars > 0 && g_vars[g_nvars - 1].depth >= depth) g_nvars--;
}

/* Forward declarations */
static Val eval_expr(void);
static void exec_block(int stop1, int stop2, int stop3);

static void skip_block(void) {
    int nest = 1;
    while (peek().kind != TK_EOF && nest > 0) {
        int k = next_tok().kind;
        if (k == TK_IF || k == TK_WHILE || k == TK_FOR || k == TK_FUNCTION) nest++;
        else if (k == TK_END) nest--;
    }
}

static Val call_func(const char *name, uint32_t nlen, Val *args, uint32_t nargs) {
    if (s_eq(name, nlen, "print")) {
        for (uint32_t i = 0; i < nargs; i++) {
            if (i > 0) out_append("\t", 1);
            Val sv = to_str_val(args[i]);
            out_append(sv.str, sv.slen);
        }
        out_append("\n", 1);
        return v_nil();
    }
    if (s_eq(name, nlen, "write")) {
        for (uint32_t i = 0; i < nargs; i++) {
            Val sv = to_str_val(args[i]);
            out_append(sv.str, sv.slen);
        }
        return v_nil();
    }
    if (s_eq(name, nlen, "resp_status") && nargs >= 1) {
        g_resp_framed = 1;
        g_resp_status = (uint32_t)args[0].num;
        return v_nil();
    }
    if (s_eq(name, nlen, "resp_header") && nargs >= 2) {
        Val hn = to_str_val(args[0]);
        Val hv = to_str_val(args[1]);
        resp_add_header(hn.str, hn.slen, hv.str, hv.slen);
        return v_nil();
    }
    if (s_eq(name, nlen, "tostring")) {
        return nargs > 0 ? to_str_val(args[0]) : v_str("nil", 3);
    }
    if (s_eq(name, nlen, "tonumber")) {
        if (nargs == 0) return v_nil();
        if (args[0].type == VAL_NUM) return args[0];
        if (args[0].type == VAL_STR && args[0].slen > 0) {
            uint32_t idx = 0;
            int neg = 0;
            if (args[0].str[0] == '-') { neg = 1; idx = 1; }
            if (idx >= args[0].slen) return v_nil();
            int64_t acc = 0;
            for (; idx < args[0].slen; idx++) {
                char ch = args[0].str[idx];
                if (ch < '0' || ch > '9') return v_nil();
                acc = acc * 10 + (ch - '0');
            }
            return v_num(neg ? -acc : acc);
        }
        return v_nil();
    }
    if (s_eq(name, nlen, "req_method")) {
        return v_str(g_req_method, g_req_method_len);
    }
    if (s_eq(name, nlen, "req_host")) {
        return v_str(g_req_host, g_req_host_len);
    }
    if (s_eq(name, nlen, "req_path")) {
        if (g_req_query_len == 0) return v_str(g_req_path, g_req_path_len);
        char *full = (char *)halloc(g_req_path_len + 1 + g_req_query_len + 1);
        for (uint32_t i = 0; i < g_req_path_len; i++) full[i] = g_req_path[i];
        full[g_req_path_len] = '?';
        for (uint32_t i = 0; i < g_req_query_len; i++) full[g_req_path_len + 1 + i] = g_req_query[i];
        return v_str(full, g_req_path_len + 1 + g_req_query_len);
    }
    if (s_eq(name, nlen, "req_query")) {
        return v_str(g_req_query, g_req_query_len);
    }
    if (s_eq(name, nlen, "req_header") && nargs >= 1) {
        Val hn = to_str_val(args[0]);
        const char *vp = 0;
        uint32_t vl = 0;
        if (find_req_header(hn.str, hn.slen, &vp, &vl)) return v_str(vp, vl);
        return v_nil();
    }
    if (s_eq(name, nlen, "req_body")) {
        return v_str(g_req_body, g_req_body_len);
    }
    if (s_eq(name, nlen, "http_get") && nargs >= 1) {
        Val u = to_str_val(args[0]);
        char *req = (char *)halloc(5 + u.slen);
        req[0] = 'G'; req[1] = 'E'; req[2] = 'T'; req[3] = ' ';
        for (uint32_t i = 0; i < u.slen; i++) req[4 + i] = u.str[i];
        req[4 + u.slen] = '\n';
        char *resp = (char *)halloc(4096);
        uint64_t n = petard_host_call(PETARD_FN_HTTP_FETCH, req, 5 + u.slen, resp, 4096).r0;
        return v_str(resp, (uint32_t)n);
    }
    if (s_eq(name, nlen, "json_escape") && nargs >= 1) {
        Val sv = to_str_val(args[0]);
        char *buf = (char *)halloc(sv.slen * 2 + 1);
        uint32_t o = 0;
        for (uint32_t i = 0; i < sv.slen; i++) {
            unsigned char c = (unsigned char)sv.str[i];
            if (c == '"' || c == '\\') { buf[o++] = '\\'; buf[o++] = (char)c; }
            else if (c == '\n') { buf[o++] = '\\'; buf[o++] = 'n'; }
            else if (c == '\r') { buf[o++] = '\\'; buf[o++] = 'r'; }
            else if (c == '\t') { buf[o++] = '\\'; buf[o++] = 't'; }
            else if (c >= 32 && c < 127) { buf[o++] = (char)c; }
        }
        return v_str(buf, o);
    }
    if (s_eq(name, nlen, "len")) {
        if (nargs > 0 && args[0].type == VAL_STR) return v_num((int64_t)args[0].slen);
        return v_num(0);
    }
    if (s_eq(name, nlen, "clock_ns")) {
        uint64_t ts = 0;
        petard_host_call(PETARD_FN_CLOCK_NS, 0, 0, &ts, 8);
        return v_num((int64_t)ts);
    }
    if (s_eq(name, nlen, "kv_set") && nargs >= 2) {
        Val k = to_str_val(args[0]);
        Val v = to_str_val(args[1]);
        uint8_t *req = (uint8_t *)halloc(4 + k.slen + v.slen);
        req[0] = (uint8_t)(k.slen & 0xff);
        req[1] = (uint8_t)((k.slen >> 8) & 0xff);
        req[2] = (uint8_t)((k.slen >> 16) & 0xff);
        req[3] = (uint8_t)((k.slen >> 24) & 0xff);
        for (uint32_t i = 0; i < k.slen; i++) req[4 + i] = (uint8_t)k.str[i];
        for (uint32_t i = 0; i < v.slen; i++) req[4 + k.slen + i] = (uint8_t)v.str[i];
        petard_host_call(PETARD_FN_KV_SET, req, 4 + k.slen + v.slen, 0, 0);
        return v_bool(1);
    }
    if (s_eq(name, nlen, "kv_get") && nargs >= 1) {
        Val k = to_str_val(args[0]);
        char *buf = (char *)halloc(256);
        uint64_t n = petard_host_call(PETARD_FN_KV_GET, k.str, k.slen, buf, 256).r0;
        if (n == ~0ULL) return v_nil();
        return v_str(buf, (uint32_t)n);
    }
    if (s_eq(name, nlen, "r2_put") && nargs >= 3) {
        Val b = to_str_val(args[0]);
        Val k = to_str_val(args[1]);
        Val v = to_str_val(args[2]);
        uint8_t *req = (uint8_t *)halloc(8 + b.slen + k.slen + v.slen);
        req[0] = (uint8_t)(b.slen & 0xff); req[1] = (uint8_t)((b.slen >> 8) & 0xff);
        req[2] = (uint8_t)((b.slen >> 16) & 0xff); req[3] = (uint8_t)((b.slen >> 24) & 0xff);
        req[4] = (uint8_t)(k.slen & 0xff); req[5] = (uint8_t)((k.slen >> 8) & 0xff);
        req[6] = (uint8_t)((k.slen >> 16) & 0xff); req[7] = (uint8_t)((k.slen >> 24) & 0xff);
        for (uint32_t i = 0; i < b.slen; i++) req[8 + i] = (uint8_t)b.str[i];
        for (uint32_t i = 0; i < k.slen; i++) req[8 + b.slen + i] = (uint8_t)k.str[i];
        for (uint32_t i = 0; i < v.slen; i++) req[8 + b.slen + k.slen + i] = (uint8_t)v.str[i];
        uint64_t rc = petard_host_call(PETARD_FN_R2_PUT, req, 8 + b.slen + k.slen + v.slen, 0, 0).r0;
        return v_bool(rc == 0);
    }
    if (s_eq(name, nlen, "r2_get") && nargs >= 2) {
        Val b = to_str_val(args[0]);
        Val k = to_str_val(args[1]);
        uint8_t *req = (uint8_t *)halloc(4 + b.slen + k.slen);
        req[0] = (uint8_t)(b.slen & 0xff); req[1] = (uint8_t)((b.slen >> 8) & 0xff);
        req[2] = (uint8_t)((b.slen >> 16) & 0xff); req[3] = (uint8_t)((b.slen >> 24) & 0xff);
        for (uint32_t i = 0; i < b.slen; i++) req[4 + i] = (uint8_t)b.str[i];
        for (uint32_t i = 0; i < k.slen; i++) req[4 + b.slen + i] = (uint8_t)k.str[i];
        char *buf = (char *)halloc(4096);
        uint64_t n = petard_host_call(PETARD_FN_R2_GET, req, 4 + b.slen + k.slen, buf, 4096).r0;
        if (n == ~0ULL) return v_nil();
        return v_str(buf, (uint32_t)n);
    }
    if (s_eq(name, nlen, "r2_del") && nargs >= 2) {
        Val b = to_str_val(args[0]);
        Val k = to_str_val(args[1]);
        uint8_t *req = (uint8_t *)halloc(4 + b.slen + k.slen);
        req[0] = (uint8_t)(b.slen & 0xff); req[1] = (uint8_t)((b.slen >> 8) & 0xff);
        req[2] = (uint8_t)((b.slen >> 16) & 0xff); req[3] = (uint8_t)((b.slen >> 24) & 0xff);
        for (uint32_t i = 0; i < b.slen; i++) req[4 + i] = (uint8_t)b.str[i];
        for (uint32_t i = 0; i < k.slen; i++) req[4 + b.slen + i] = (uint8_t)k.str[i];
        uint64_t rc = petard_host_call(PETARD_FN_R2_DEL, req, 4 + b.slen + k.slen, 0, 0).r0;
        return v_bool(rc == 0);
    }
    if (s_eq(name, nlen, "sql_query") && nargs >= 2) {
        Val d = to_str_val(args[0]);
        Val q = to_str_val(args[1]);
        uint8_t *req = (uint8_t *)halloc(4 + d.slen + q.slen);
        req[0] = (uint8_t)(d.slen & 0xff); req[1] = (uint8_t)((d.slen >> 8) & 0xff);
        req[2] = (uint8_t)((d.slen >> 16) & 0xff); req[3] = (uint8_t)((d.slen >> 24) & 0xff);
        for (uint32_t i = 0; i < d.slen; i++) req[4 + i] = (uint8_t)d.str[i];
        for (uint32_t i = 0; i < q.slen; i++) req[4 + d.slen + i] = (uint8_t)q.str[i];
        char *buf = (char *)halloc(4096);
        uint64_t n = petard_host_call(PETARD_FN_SQL_QUERY, req, 4 + d.slen + q.slen, buf, 4096).r0;
        if (n == ~0ULL) return v_nil();
        return v_str(buf, (uint32_t)n);
    }
    for (uint32_t i = 0; i < g_nfuncs; i++) {
        if (s_eq2(g_funcs[i].name, g_funcs[i].nlen, name, nlen)) {
            Func *f = &g_funcs[i];
            uint32_t saved_pos = g_pos;
            int saved_ret = g_returning;
            g_returning = 0;
            g_ret_val = v_nil();
            g_depth++;
            for (uint32_t p = 0; p < f->nparams; p++) {
                Val av = (p < nargs) ? args[p] : v_nil();
                set_var(f->params[p], f->plens[p], av, 1);
            }
            g_pos = f->body_pos;
            exec_block(TK_END, TK_EOF, TK_EOF);
            Val res = g_ret_val;
            pop_scope(g_depth);
            g_depth--;
            g_returning = saved_ret;
            g_pos = saved_pos;
            return res;
        }
    }
    petard_abort(5, "lua: unknown function", 21);
}

static Val eval_primary(void) {
    Tok t = next_tok();
    if (t.kind == TK_NUM) return v_num(t.num);
    if (t.kind == TK_STR) return v_str(t.text, t.len);
    if (t.kind == TK_TRUE) return v_bool(1);
    if (t.kind == TK_FALSE) return v_bool(0);
    if (t.kind == TK_NIL) return v_nil();
    if (t.kind == TK_LPAREN) {
        Val v = eval_expr();
        expect(TK_RPAREN);
        return v;
    }
    if (t.kind == TK_IDENT) {
        if (match(TK_LPAREN)) {
            Val args[8];
            uint32_t nargs = 0;
            if (peek().kind != TK_RPAREN) {
                do {
                    if (nargs < 8) args[nargs++] = eval_expr();
                    else (void)eval_expr();
                } while (match(TK_COMMA));
            }
            expect(TK_RPAREN);
            return call_func(t.text, t.len, args, nargs);
        }
        return get_var(t.text, t.len);
    }
    petard_abort(6, "lua: expected expression", 24);
}

static Val eval_unary(void) {
    if (match(TK_MINUS)) return v_num(-eval_unary().num);
    if (match(TK_NOT)) return v_bool(!is_truthy(eval_unary()));
    if (match(TK_HASH)) {
        Val v = eval_unary();
        return v_num(v.type == VAL_STR ? (int64_t)v.slen : 0);
    }
    return eval_primary();
}

static Val eval_mul(void) {
    Val l = eval_unary();
    while (peek().kind == TK_STAR || peek().kind == TK_SLASH || peek().kind == TK_PERCENT) {
        int op = next_tok().kind;
        Val r = eval_unary();
        if (op == TK_STAR) l = v_num(l.num * r.num);
        else if (op == TK_SLASH) l = v_num(r.num != 0 ? (l.num / r.num) : 0);
        else l = v_num(r.num != 0 ? (l.num % r.num) : 0);
    }
    return l;
}

static Val eval_add(void) {
    Val l = eval_mul();
    while (peek().kind == TK_PLUS || peek().kind == TK_MINUS || peek().kind == TK_CONCAT) {
        int op = next_tok().kind;
        Val r = eval_mul();
        if (op == TK_PLUS) l = v_num(l.num + r.num);
        else if (op == TK_MINUS) l = v_num(l.num - r.num);
        else {
            Val ls = to_str_val(l), rs = to_str_val(r);
            char *buf = (char *)halloc(ls.slen + rs.slen + 1);
            for (uint32_t i = 0; i < ls.slen; i++) buf[i] = ls.str[i];
            for (uint32_t i = 0; i < rs.slen; i++) buf[ls.slen + i] = rs.str[i];
            l = v_str(buf, ls.slen + rs.slen);
        }
    }
    return l;
}

static Val eval_cmp(void) {
    Val l = eval_add();
    while (peek().kind == TK_EQ || peek().kind == TK_NE ||
           peek().kind == TK_LT || peek().kind == TK_LE ||
           peek().kind == TK_GT || peek().kind == TK_GE) {
        int op = next_tok().kind;
        Val r = eval_add();
        int res = 0;
        if (op == TK_EQ) {
            res = (l.type == r.type) &&
                  ((l.type == VAL_STR) ? s_eq2(l.str, l.slen, r.str, r.slen) : (l.num == r.num));
        } else if (op == TK_NE) {
            res = !((l.type == r.type) &&
                    ((l.type == VAL_STR) ? s_eq2(l.str, l.slen, r.str, r.slen) : (l.num == r.num)));
        } else if (op == TK_LT) res = l.num < r.num;
        else if (op == TK_LE) res = l.num <= r.num;
        else if (op == TK_GT) res = l.num > r.num;
        else res = l.num >= r.num;
        l = v_bool(res);
    }
    return l;
}

static Val eval_and(void) {
    Val l = eval_cmp();
    while (match(TK_AND)) {
        Val r = eval_cmp();
        l = is_truthy(l) ? r : l;
    }
    return l;
}

static Val eval_expr(void) {
    Val l = eval_and();
    while (match(TK_OR)) {
        Val r = eval_and();
        l = is_truthy(l) ? l : r;
    }
    return l;
}

static void exec_stmt(void) {
    if (match(TK_SEMI)) return;
    if (match(TK_LOCAL)) {
        Tok id = next_tok();
        if (id.kind != TK_IDENT) petard_abort(7, "lua: expected ident", 19);
        Val v = match(TK_ASSIGN) ? eval_expr() : v_nil();
        set_var(id.text, id.len, v, 1);
        return;
    }
    if (match(TK_RETURN)) {
        if (peek().kind != TK_END && peek().kind != TK_ELSE && peek().kind != TK_ELSEIF && peek().kind != TK_EOF) {
            g_ret_val = eval_expr();
        } else {
            g_ret_val = v_nil();
        }
        g_returning = 1;
        return;
    }
    if (match(TK_FUNCTION)) {
        Tok id = next_tok();
        if (id.kind != TK_IDENT || g_nfuncs >= 64) petard_abort(8, "lua: bad function", 17);
        Func *f = &g_funcs[g_nfuncs++];
        f->name = id.text;
        f->nlen = id.len;
        f->nparams = 0;
        expect(TK_LPAREN);
        if (peek().kind != TK_RPAREN) {
            do {
                Tok p = next_tok();
                if (f->nparams < 8) {
                    f->params[f->nparams] = p.text;
                    f->plens[f->nparams] = p.len;
                    f->nparams++;
                }
            } while (match(TK_COMMA));
        }
        expect(TK_RPAREN);
        f->body_pos = g_pos;
        skip_block();
        return;
    }
    if (match(TK_IF)) {
        int taken = 0;
        for (;;) {
            Val cond = eval_expr();
            expect(TK_THEN);
            if (!taken && is_truthy(cond)) {
                taken = 1;
                exec_block(TK_ELSEIF, TK_ELSE, TK_END);
            } else {
                int nest = 0;
                while (peek().kind != TK_EOF) {
                    int k = peek().kind;
                    if (nest == 0 && (k == TK_ELSEIF || k == TK_ELSE || k == TK_END)) break;
                    next_tok();
                    if (k == TK_IF || k == TK_WHILE || k == TK_FOR || k == TK_FUNCTION) nest++;
                    else if (k == TK_END) nest--;
                }
            }
            if (match(TK_ELSEIF)) continue;
            if (match(TK_ELSE)) {
                if (!taken) exec_block(TK_END, TK_EOF, TK_EOF);
                else skip_block();
                if (!taken) expect(TK_END);
                break;
            }
            expect(TK_END);
            break;
        }
        return;
    }
    if (match(TK_WHILE)) {
        uint32_t cond_pos = g_pos;
        for (;;) {
            g_pos = cond_pos;
            Val cond = eval_expr();
            expect(TK_DO);
            if (!is_truthy(cond)) {
                skip_block();
                break;
            }
            exec_block(TK_END, TK_EOF, TK_EOF);
            if (g_returning) break;
            expect(TK_END);
        }
        return;
    }
    if (match(TK_FOR)) {
        Tok id = next_tok();
        expect(TK_ASSIGN);
        int64_t start = eval_expr().num;
        expect(TK_COMMA);
        int64_t stop = eval_expr().num;
        int64_t step = match(TK_COMMA) ? eval_expr().num : 1;
        expect(TK_DO);
        uint32_t body_pos = g_pos;
        g_depth++;
        int64_t cur = start;
        while ((step > 0 && cur <= stop) || (step < 0 && cur >= stop)) {
            set_var(id.text, id.len, v_num(cur), 1);
            g_pos = body_pos;
            exec_block(TK_END, TK_EOF, TK_EOF);
            if (g_returning) break;
            cur += step;
        }
        pop_scope(g_depth);
        g_depth--;
        if (!g_returning) {
            g_pos = body_pos;
            skip_block();
        }
        return;
    }
    if (peek().kind == TK_IDENT && g_pos + 1 < g_ntoks && g_toks[g_pos + 1].kind == TK_ASSIGN) {
        Tok id = next_tok();
        next_tok(); /* '=' */
        Val v = eval_expr();
        set_var(id.text, id.len, v, 0);
        return;
    }
    (void)eval_expr();
}

static void exec_block(int stop1, int stop2, int stop3) {
    while (!g_returning) {
        int k = peek().kind;
        if (k == TK_EOF || k == stop1 || k == stop2 || k == stop3) break;
        exec_stmt();
    }
}

static uint32_t parse_u32_line(const char *s, uint32_t len, uint32_t *pos) {
    uint32_t acc = 0;
    while (*pos < len && s[*pos] != '\n') {
        char c = s[(*pos)++];
        if (c >= '0' && c <= '9') acc = acc * 10 + (uint32_t)(c - '0');
    }
    if (*pos < len && s[*pos] == '\n') (*pos)++;
    return acc;
}

static void parse_str_line(const char *s, uint32_t len, uint32_t *pos, const char **out_p, uint32_t *out_l) {
    uint32_t start = *pos;
    while (*pos < len && s[*pos] != '\n') (*pos)++;
    *out_p = s + start;
    *out_l = *pos - start;
    if (*pos < len && s[*pos] == '\n') (*pos)++;
}

void petard_entry(const petard_boot_info_t *boot) {
    g_heap = (uint8_t *)(uintptr_t)boot->heap_start;
    g_heap_cap = boot->heap_size;
    g_heap_pos = 0;

    uint64_t n = petard_input_len();
    if (n > 131072) n = 131072;
    char *raw = (char *)halloc(n + 1);
    uint64_t got = petard_read_in(raw, n, 0);
    raw[got] = '\0';

    const char *src = raw;
    uint32_t src_len = (uint32_t)got;

    /* Check for Workers HTTP envelope (PTWKR02 or legacy PTWKR01) */
    if (got >= 8 && s_eq(raw, 8, "PTWKR02\n")) {
        uint32_t p = 8;
        uint32_t slen = parse_u32_line(raw, (uint32_t)got, &p);
        parse_str_line(raw, (uint32_t)got, &p, &g_req_method, &g_req_method_len);
        parse_str_line(raw, (uint32_t)got, &p, &g_req_host, &g_req_host_len);
        parse_str_line(raw, (uint32_t)got, &p, &g_req_path, &g_req_path_len);
        parse_str_line(raw, (uint32_t)got, &p, &g_req_query, &g_req_query_len);
        uint32_t hlen = parse_u32_line(raw, (uint32_t)got, &p);
        uint32_t blen = parse_u32_line(raw, (uint32_t)got, &p);
        if (p + slen <= (uint32_t)got) {
            src = raw + p;
            src_len = slen;
            uint32_t hpos = p + slen;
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
    } else if (got >= 8 && s_eq(raw, 8, "PTWKR01\n")) {
        uint32_t p = 8;
        uint32_t slen = parse_u32_line(raw, (uint32_t)got, &p);
        parse_str_line(raw, (uint32_t)got, &p, &g_req_method, &g_req_method_len);
        parse_str_line(raw, (uint32_t)got, &p, &g_req_path, &g_req_path_len);
        uint32_t blen = parse_u32_line(raw, (uint32_t)got, &p);
        if (p + slen <= (uint32_t)got) {
            src = raw + p;
            src_len = slen;
            uint32_t bpos = p + slen;
            if (bpos + blen <= (uint32_t)got) {
                g_req_body = raw + bpos;
                g_req_body_len = blen;
            }
        }
    }

    lex_all(src, src_len);
    g_pos = 0;
    exec_block(TK_EOF, TK_EOF, TK_EOF);
    flush_output();
    petard_exit(0);
}
