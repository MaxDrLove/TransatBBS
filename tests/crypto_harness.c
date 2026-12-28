/* Differential-test harness for the hand-written primitives of transat_bbs.c.
 * tests/crypto_diff.js feeds it random inputs and compares every answer with
 * OpenSSL (through node:crypto) and with the JavaScript core of index.html.
 *   cc -std=c11 -O2 -pthread -I. -o crypto_harness tests/crypto_harness.c
 * Input, one request per line (hex fields, "-" = empty):
 *   S msg                      SHA-256
 *   U msg step                 SHA-256 fed in pieces of step bytes
 *   H key msg                  HMAC-SHA256
 *   C key counter nonce msg    ChaCha20 keystream XOR
 *   P pass salt iter len       PBKDF2-HMAC-SHA256
 *   R msg                      CRC-32
 *   K msg                      CRC-16/CCITT-FALSE
 * Output: one hex line per request. */
#define main bbs_main
#include "transat_bbs.c"
#undef main

#define HMAX 8192u

static uint8_t f[3][HMAX], out[HMAX];
static size_t fl[3];

static int field(char *tok, int i)
{
    size_t n;
    if (!tok) return -1;
    if (!strcmp(tok, "-")) {
        fl[i] = 0;
        return 0;
    }
    n = strlen(tok);
    if (n % 2 || n / 2 > HMAX) return -1;
    for (size_t k = 0; k < n / 2; k++) {
        unsigned v;
        if (sscanf(tok + 2 * k, "%2x", &v) != 1) return -1;
        f[i][k] = (uint8_t)v;
    }
    fl[i] = n / 2;
    return 0;
}

static void put(const uint8_t *p, size_t n)
{
    static const char hx[] = "0123456789abcdef";
    if (n == 0) putchar('-');
    for (size_t i = 0; i < n; i++) {
        putchar(hx[p[i] >> 4]);
        putchar(hx[p[i] & 15]);
    }
    putchar('\n');
}

int main(void)
{
    static char line[6 * HMAX + 64];
    while (fgets(line, sizeof line, stdin)) {
        char *op = strtok(line, " \r\n"), *a = strtok(NULL, " \r\n"), *b = strtok(NULL, " \r\n"),
             *c = strtok(NULL, " \r\n"), *d = strtok(NULL, " \r\n");
        int bad = 0;
        if (!op) continue;
        switch (op[0]) {
        case 'S':
            if ((bad = field(a, 0)) != 0) break;
            sha256(f[0], fl[0], out);
            put(out, 32);
            break;
        case 'U': {
            sha256_ctx ctx;
            size_t step = b ? (size_t)strtoul(b, NULL, 10) : 0;
            if ((bad = field(a, 0)) != 0 || (bad = -(step == 0)) != 0) break;
            sha256_init(&ctx);
            for (size_t off = 0; off < fl[0]; off += step)
                sha256_update(&ctx, f[0] + off, fl[0] - off < step ? fl[0] - off : step);
            sha256_final(&ctx, out);
            put(out, 32);
            break;
        }
        case 'H':
            if ((bad = field(a, 0) | field(b, 1)) != 0) break;
            hmac_sha256(f[0], fl[0], f[1], fl[1], out);
            put(out, 32);
            break;
        case 'C':
            if ((bad = field(a, 0) | field(c, 1) | field(d, 2)) != 0 || !b) { bad = -1; break; }
            if (fl[0] != 32 || fl[1] != 12) { bad = -1; break; }
            chacha20_xor(f[0], (uint32_t)strtoul(b, NULL, 10), f[1], f[2], out, fl[2]);
            put(out, fl[2]);
            break;
        case 'P': {
            unsigned long iter = c ? strtoul(c, NULL, 10) : 0, len = d ? strtoul(d, NULL, 10) : 0;
            if ((bad = field(a, 0) | field(b, 1)) != 0 || iter == 0 || len == 0 || len > HMAX) { bad = -1; break; }
            pbkdf2_sha256(f[0], fl[0], f[1], fl[1], (uint32_t)iter, out, len);
            put(out, len);
            break;
        }
        case 'R':
            if ((bad = field(a, 0)) != 0) break;
            put_be32(out, crc32_ieee(f[0], fl[0]));
            put(out, 4);
            break;
        case 'K':
            if ((bad = field(a, 0)) != 0) break;
            put_be16(out, crc16_ccitt(f[0], fl[0]));
            put(out, 2);
            break;
        default:
            bad = -1;
            break;
        }
        if (bad) puts("?");
    }
    return 0;
}
