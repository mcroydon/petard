#include "petard_guest.h"

/* Demonstrates capability-gated Host KV + Secret-Injected Allowlisted HTTP Egress.
 * Input format: HTTP URL to fetch (e.g. "http://127.0.0.1:9999/secret-check").
 */
void petard_entry(const petard_boot_info_t *boot) {
    uint8_t *heap = (uint8_t *)(uintptr_t)boot->heap_start;

    /* 1. KV SET: key="greeting", val="from-guest" */
    uint8_t *kv_req = heap;
    const char *key = "greeting";
    const char *val = "from-guest";
    uint32_t klen = 8;
    kv_req[0] = (uint8_t)(klen & 0xff);
    kv_req[1] = (uint8_t)((klen >> 8) & 0xff);
    kv_req[2] = (uint8_t)((klen >> 16) & 0xff);
    kv_req[3] = (uint8_t)((klen >> 24) & 0xff);
    for (uint32_t i = 0; i < 8; i++) kv_req[4 + i] = (uint8_t)key[i];
    for (uint32_t i = 0; i < 10; i++) kv_req[12 + i] = (uint8_t)val[i];
    petard_host_call(PETARD_FN_KV_SET, kv_req, 22, 0, 0);

    /* 2. KV GET: read back "greeting" */
    uint8_t *kv_val = heap + 256;
    uint64_t got_kv = petard_host_call(PETARD_FN_KV_GET, key, 8, kv_val, 64).r0;
    petard_print("kv=");
    petard_write_out(kv_val, got_kv);
    petard_print("|");

    /* 3. HTTP FETCH: "GET <input_url>\n" */
    uint64_t in_len = petard_input_len();
    if (in_len > 512) in_len = 512;
    uint8_t *http_req = heap + 1024;
    http_req[0] = 'G'; http_req[1] = 'E'; http_req[2] = 'T'; http_req[3] = ' ';
    uint64_t got_url = petard_read_in(http_req + 4, in_len, 0);
    http_req[4 + got_url] = '\n';

    uint8_t *http_resp = heap + 4096;
    uint64_t got_http = petard_host_call(
        PETARD_FN_HTTP_FETCH, http_req, 5 + got_url, http_resp, 4096
    ).r0;
    petard_print("http=");
    petard_write_out(http_resp, got_http);
    petard_exit(0);
}
