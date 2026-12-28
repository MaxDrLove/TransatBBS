/*
 * TransatBBS V1.2 -- peer-to-peer BBS prototype for slow or noisy links
 *
 * C11 + POSIX, no third-party package. Two stations only, local TCP test
 * link, 8N1 serial line, Morse telegraph line or paper telegrams. The V1.1
 * wire protocol is NOT compatible with the V1 draft (version byte 0x11).
 *
 * Build:
 *   cc -std=c11 -O2 -pthread -Wall -Wextra -o transat_bbs transat_bbs.c
 *
 * Examples:
 *   ./transat_bbs --gen-key secret.key
 *   ./transat_bbs --node eu --server 9000 --baud 1200 --noise 40 --key-file secret.key
 *   ./transat_bbs --node na --client 127.0.0.1:9000 --baud 1200 --noise 40 --key-file secret.key
 *   ./transat_bbs --node eu --serial /dev/ttyUSB0 --baud 1200 --key-file secret.key
 *   ./transat_bbs --selftest
 *
 * Frame (multi-byte integers big-endian, except ChaCha20 internal primitives):
 *   AA 55 | version(1) | type(1) | priority(1) | flags(1) | seq(4) | timestamp(4)
 *   | nonce(12) | cipher length(2) | raw length(2) | content | MAC(32) | CRC(4)
 *
 *   content = ChaCha20(enc_key, nonce, counter=1, [LZ77](plaintext))
 *   MAC     = HMAC-SHA256(mac_key, header || content)           (encrypt-then-MAC)
 *   CRC     = CRC32 IEEE(header || content || MAC)              (noise detection)
 *
 * TRANSAT-VISION (sections 16-17): grey images for very slow links, 17-byte
 * compact frames A5 5A | type/flags | stream | seq16 | len | payload | tag(8)
 * | CRC-16. Mode 1 progressive image (thumbnail first, 7 passes, selective
 * retransmission); mode 2 motion video (changed 8x8 blocks only, NACK of
 * lost frames, adaptive quality and frame size from the measured errors).
 *   ./transat_bbs ... then in the console: vision test | vision image F.pgm
 *   ./transat_bbs --vision-encode photo.ppm out.pgm --baud 50
 *
 * TRANSAT-MORSE (sections 18-19, docs/TRANSAT-MORSE.md): the spooled V1.1
 * frames leave a Morse line as compact M-frames (no length, no timestamp,
 * 8-byte tag) spelled with the 32 quickest Morse characters, protected by
 * Reed-Solomon RS(31,25) over GF(32) and sent as 5-letter groups "= ... +".
 * Text line (--morse WPM), keyed line (--ook over TCP, --keying on serial
 * modem lines) or no line at all (--paper: printed telegrams, "copy").
 *   ./transat_bbs --node eu --server 9001 --morse 20 --noise 150 --key-file secret.key
 *   ./transat_bbs --node eu --paper --key-file secret.key
 *   ./transat_bbs --key-print secret.key        (paper key sheet)
 *
 * PROTOTYPE: hand-written cryptography, not audited, no certified
 * security. See the known limitations in the documentation.
 */

#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#endif

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <io.h>
#include <direct.h>
#include <process.h>
#else
#include <arpa/inet.h>
#include <dirent.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>
#endif

#if defined(__GNUC__)
#define PRINTF_LIKE(a, b) __attribute__((format(printf, a, b)))
#else
#define PRINTF_LIKE(a, b)
#endif

/* ====================================================================
 * 0. V1.1 protocol constants
 * ==================================================================== */

#define PROTO_VERSION   0x11u
#define MAGIC0          0xAAu
#define MAGIC1          0x55u
#define HDR_LEN         30u     /* 2+1+1+1+1+4+4+12+2+2 */
#define NONCE_LEN       12u
#define KEY_LEN         32u
#define MAC_LEN         32u
#define CRC_LEN         4u
#define FRAME_OVERHEAD  (HDR_LEN + MAC_LEN + CRC_LEN)   /* 66 bytes */
#define MAX_TEXT        1024u   /* text typed at the console */
#define MAX_RAW         1100u   /* maximum plaintext of a frame */
#define MAX_FRAME       (FRAME_OVERHEAD + MAX_RAW)
#define FLAG_LZ77       0x01u
#define NPRIO           4
#define DEDUP_SIZE      4096
#define FILE_BLOCK      256u
#define FILE_MAX        (200u * 1024u)                 /* 200 KiB */
#define FILE_MAX_BLOCKS (FILE_MAX / FILE_BLOCK)        /* 800 */
#define FILE_NAME_MAX   64
#define SPOOL_MAX_FRAMES 4096u                         /* spool quota */
#define SPOOL_MAX_BYTES  (4u * 1024u * 1024u)
#define M32_ALPHABET    "ETIANSMURDHWKGVFLB5OPXCZ46JYQ372"   /* TRANSAT-MORSE letters */

/* Field offsets in the header */
#define OFF_VERSION 2
#define OFF_TYPE    3
#define OFF_PRIO    4
#define OFF_FLAGS   5
#define OFF_SEQ     6
#define OFF_TS      10
#define OFF_NONCE   14
#define OFF_CLEN    26
#define OFF_RAWLEN  28

enum frame_type {
    T_MAIL = 1, T_BULLETIN, T_ALERT, T_ALIVE, T_CHAT,
    T_FILE_META, T_FILE_BLOCK, T_FILE_END, T_ACK
};

static const char *type_name(unsigned t)
{
    switch (t) {
    case T_MAIL:       return "mail";
    case T_BULLETIN:   return "bulletin";
    case T_ALERT:      return "alert";
    case T_ALIVE:      return "alive";
    case T_CHAT:       return "chat";
    case T_FILE_META:  return "file-meta";
    case T_FILE_BLOCK: return "file-block";
    case T_FILE_END:   return "file-end";
    case T_ACK:        return "ack";
    default:           return "?";
    }
}

/* 0 = highest priority */
static uint8_t type_prio(unsigned t)
{
    switch (t) {
    case T_ALERT: case T_ACK:                      return 0;
    case T_CHAT:                                   return 1;
    case T_MAIL: case T_BULLETIN: case T_ALIVE:    return 2;
    default:                                       return 3;   /* files */
    }
}

/* ====================================================================
 * 1. Utilities
 * ==================================================================== */

static void put_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static uint16_t get_be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t get_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;         p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void secure_zero(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
}

/* Constant-time comparison (MAC) */
static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

static void to_hex(const uint8_t *in, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 15];
    }
    out[2 * n] = '\0';
}

/* System randomness for nonces, identifiers and initial seq */
static int random_bytes(void *out, size_t n)
{
    static int fd = -1;
    uint8_t *p = out;
    if (fd < 0) fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

/* ====================================================================
 * 2. CRC32 IEEE 802.3 (reflected polynomial 0xEDB88320)
 * ==================================================================== */

static uint32_t crc_table[256];
static bool crc_ready;

static uint32_t crc32_ieee(const uint8_t *d, size_t n)
{
    if (!crc_ready) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++) c = (c & 1u) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            crc_table[i] = c;
        }
        crc_ready = true;
    }
    uint32_t c = 0xFFFFFFFFu;
    while (n--) c = crc_table[(c ^ *d++) & 0xFFu] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

/* CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF) for the compact TRANSAT-VISION frames */
static uint16_t crc16_ccitt(const uint8_t *d, size_t n)
{
    uint16_t c = 0xFFFFu;
    while (n--) {
        c ^= (uint16_t)(*d++ << 8);
        for (int k = 0; k < 8; k++) c = (c & 0x8000u) ? (uint16_t)((c << 1) ^ 0x1021u) : (uint16_t)(c << 1);
    }
    return c;
}

/* ====================================================================
 * 3. SHA-256 (FIPS 180-4)
 * ==================================================================== */

typedef struct {
    uint32_t h[8];
    uint64_t total;     /* bytes processed */
    uint8_t  buf[64];
    size_t   blen;
} sha256_ctx;

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_compress(uint32_t h[8], const uint8_t blk[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = get_be32(blk + 4 * i);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void sha256_init(sha256_ctx *c)
{
    static const uint32_t iv[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    memcpy(c->h, iv, sizeof iv);
    c->total = 0;
    c->blen = 0;
}

static void sha256_update(sha256_ctx *c, const void *data, size_t n)
{
    const uint8_t *p = data;
    c->total += n;
    while (n > 0) {
        size_t take = 64 - c->blen;
        if (take > n) take = n;
        memcpy(c->buf + c->blen, p, take);
        c->blen += take;
        p += take;
        n -= take;
        if (c->blen == 64) {
            sha256_compress(c->h, c->buf);
            c->blen = 0;
        }
    }
}

static void sha256_final(sha256_ctx *c, uint8_t out[32])
{
    uint64_t bits = c->total * 8u;
    uint8_t pad = 0x80;
    sha256_update(c, &pad, 1);
    pad = 0;
    while (c->blen != 56) sha256_update(c, &pad, 1);
    uint8_t len[8];
    for (int i = 0; i < 8; i++) len[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha256_update(c, len, 8);
    for (int i = 0; i < 8; i++) put_be32(out + 4 * i, c->h[i]);
    secure_zero(c, sizeof *c);
}

static void sha256(const void *data, size_t n, uint8_t out[32])
{
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, data, n);
    sha256_final(&c, out);
}

/* ====================================================================
 * 4. HMAC-SHA256 (RFC 2104)
 * ==================================================================== */

static void hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen,
                        uint8_t out[32])
{
    uint8_t k0[64] = {0}, pad[64], inner[32];
    sha256_ctx c;
    if (klen > 64) sha256(key, klen, k0);
    else memcpy(k0, key, klen);

    for (int i = 0; i < 64; i++) pad[i] = (uint8_t)(k0[i] ^ 0x36);
    sha256_init(&c);
    sha256_update(&c, pad, 64);
    sha256_update(&c, msg, mlen);
    sha256_final(&c, inner);

    for (int i = 0; i < 64; i++) pad[i] = (uint8_t)(k0[i] ^ 0x5c);
    sha256_init(&c);
    sha256_update(&c, pad, 64);
    sha256_update(&c, inner, 32);
    sha256_final(&c, out);

    secure_zero(k0, sizeof k0);
    secure_zero(pad, sizeof pad);
}

/* ====================================================================
 * 5. ChaCha20 (RFC 8439) -- little-endian internal words
 * ==================================================================== */

#define ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))

static void chacha_qr(uint32_t *x, int a, int b, int c, int d)
{
    x[a] += x[b]; x[d] ^= x[a]; x[d] = ROTL32(x[d], 16);
    x[c] += x[d]; x[b] ^= x[c]; x[b] = ROTL32(x[b], 12);
    x[a] += x[b]; x[d] ^= x[a]; x[d] = ROTL32(x[d], 8);
    x[c] += x[d]; x[b] ^= x[c]; x[b] = ROTL32(x[b], 7);
}

static void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                           uint8_t out[64])
{
    uint32_t s[16], x[16];
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) s[4 + i] = get_le32(key + 4 * i);
    s[12] = counter;
    s[13] = get_le32(nonce);
    s[14] = get_le32(nonce + 4);
    s[15] = get_le32(nonce + 8);
    memcpy(x, s, sizeof s);
    for (int i = 0; i < 10; i++) {
        chacha_qr(x, 0, 4, 8, 12);  chacha_qr(x, 1, 5, 9, 13);
        chacha_qr(x, 2, 6, 10, 14); chacha_qr(x, 3, 7, 11, 15);
        chacha_qr(x, 0, 5, 10, 15); chacha_qr(x, 1, 6, 11, 12);
        chacha_qr(x, 2, 7, 8, 13);  chacha_qr(x, 3, 4, 9, 14);
    }
    for (int i = 0; i < 16; i++) put_le32(out + 4 * i, x[i] + s[i]);
    secure_zero(x, sizeof x);
}

/* Encryption and decryption are the same operation (keystream XOR) */
static void chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12],
                         const uint8_t *in, uint8_t *out, size_t n)
{
    uint8_t ks[64];
    for (size_t off = 0; off < n; off += 64, counter++) {
        chacha20_block(key, counter, nonce, ks);
        size_t take = n - off < 64 ? n - off : 64;
        for (size_t i = 0; i < take; i++) out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
    }
    secure_zero(ks, sizeof ks);
}

/* ====================================================================
 * 6. LZ77 (LZSS style): 4096-byte window, matches of 3 to 18 bytes
 *
 *   stream = { control byte, 8 items }...
 *   control bit i (LSB first): 0 = literal (1 byte)
 *                              1 = reference (2 bytes)
 *   reference: b0 = (dist-1) >> 4 ; b1 = ((dist-1) & 15) << 4 | (len-3)
 * ==================================================================== */

#define LZ_WINDOW 4096u
#define LZ_MIN    3u
#define LZ_MAX    18u

/* Returns the compressed size, or 0 if it would exceed cap */
static size_t lz77_compress(const uint8_t *in, size_t n, uint8_t *out, size_t cap)
{
    size_t ip = 0, op = 0;
    while (ip < n) {
        if (op + 1 > cap) return 0;
        size_t ctl = op++;
        out[ctl] = 0;
        for (unsigned bit = 0; bit < 8 && ip < n; bit++) {
            size_t best_len = 0, best_dist = 0;
            size_t maxlen = n - ip < LZ_MAX ? n - ip : LZ_MAX;
            size_t start = ip > LZ_WINDOW ? ip - LZ_WINDOW : 0;
            if (maxlen >= LZ_MIN) {
                for (size_t cand = start; cand < ip; cand++) {
                    size_t l = 0;
                    while (l < maxlen && in[cand + l] == in[ip + l]) l++;
                    if (l > best_len) {
                        best_len = l;
                        best_dist = ip - cand;
                        if (l == maxlen) break;
                    }
                }
            }
            if (best_len >= LZ_MIN) {
                if (op + 2 > cap) return 0;
                out[ctl] |= (uint8_t)(1u << bit);
                out[op++] = (uint8_t)((best_dist - 1) >> 4);
                out[op++] = (uint8_t)((((best_dist - 1) & 15u) << 4) | (best_len - LZ_MIN));
                ip += best_len;
            } else {
                if (op + 1 > cap) return 0;
                out[op++] = in[ip++];
            }
        }
    }
    return op;
}

/* Decompresses until the input is exhausted, at most cap bytes.
 * Returns the output length, or -1 if malformed. */
static long lz77_inflate(const uint8_t *in, size_t n, uint8_t *out, size_t cap)
{
    size_t ip = 0, op = 0;
    while (ip < n) {
        uint8_t ctl = in[ip++];
        for (unsigned bit = 0; bit < 8 && ip < n; bit++) {
            if (ctl & (1u << bit)) {
                if (ip + 2 > n) return -1;
                size_t dist = (((size_t)in[ip] << 4) | (size_t)(in[ip + 1] >> 4)) + 1;
                size_t len = (size_t)(in[ip + 1] & 15u) + LZ_MIN;
                ip += 2;
                if (dist > op || len > cap - op) return -1;
                for (size_t i = 0; i < len; i++, op++) out[op] = out[op - dist];
            } else {
                if (op >= cap) return -1;
                out[op++] = in[ip++];
            }
        }
    }
    return (long)op;
}

/* 0 if the stream yields exactly 'expect' bytes, -1 if malformed */
static int lz77_decompress(const uint8_t *in, size_t n, uint8_t *out, size_t expect)
{
    return lz77_inflate(in, n, out, expect) == (long)expect ? 0 : -1;
}

/* ====================================================================
 * 7. Frames: encoding, CRC then HMAC verification, opening
 * ==================================================================== */

typedef struct {
    uint8_t enc[KEY_LEN];
    uint8_t mac[KEY_LEN];
    uint8_t venc[KEY_LEN];          /* TRANSAT-VISION compact frames */
    uint8_t vmac[KEY_LEN];
    uint8_t menc[KEY_LEN];          /* TRANSAT-MORSE M-frames */
    uint8_t mmac[KEY_LEN];
    char    kc[6];                  /* TRANSAT-MORSE key check code, 5 letters */
} keys_t;

typedef struct {
    uint8_t  version, type, prio, flags;
    uint32_t seq, ts;
    uint16_t clen, rawlen;
} frame_hdr_t;

enum { FR_OK = 0, FR_CRC, FR_MAC };

/* Simple SHA-256 derivation with domain separation.
 * The two V1.1 labels are wire constants kept verbatim (they are French
 * words): changing them would break interoperability. The TRANSAT-VISION
 * and TRANSAT-MORSE labels give the compact frames keys of their own. */
static void derive_one(const char *label, const uint8_t psk[KEY_LEN], uint8_t out[KEY_LEN])
{
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, label, strlen(label));
    sha256_update(&c, psk, KEY_LEN);
    sha256_final(&c, out);
}

static void keys_derive(const uint8_t psk[KEY_LEN], keys_t *k)
{
    derive_one("TRANSAT-BBS/1.1/chiffrement", psk, k->enc);
    derive_one("TRANSAT-BBS/1.1/authentification", psk, k->mac);
    derive_one("TRANSAT-VISION/1/encryption", psk, k->venc);
    derive_one("TRANSAT-VISION/1/authentication", psk, k->vmac);
    derive_one("TRANSAT-MORSE/1/encryption", psk, k->menc);
    derive_one("TRANSAT-MORSE/1/authentication", psk, k->mmac);
    uint8_t d[KEY_LEN];
    derive_one("TRANSAT-MORSE/1/key-check", psk, d);
    uint32_t v = get_be32(d);                /* first 25 bits = 5 MORSE-32 letters */
    for (int i = 0; i < 5; i++) k->kc[i] = M32_ALPHABET[(v >> (27 - 5 * i)) & 31u];
    k->kc[5] = '\0';
    secure_zero(d, sizeof d);
}

/* Builds a complete frame into out (MAX_FRAME bytes). Returns its size. */
static size_t frame_encode(const keys_t *k, uint8_t type, uint8_t prio, uint32_t seq, uint32_t ts,
                           const uint8_t nonce[NONCE_LEN], const uint8_t *plain, size_t plen,
                           uint8_t *out)
{
    uint8_t packed[MAX_RAW];
    const uint8_t *body = plain;
    size_t blen = plen;
    uint8_t flags = 0;

    if (plen > MAX_RAW) return 0;
    if (plen >= 8) {   /* LZ77 only if the result is shorter */
        size_t c = lz77_compress(plain, plen, packed, plen - 1);
        if (c > 0) {
            body = packed;
            blen = c;
            flags |= FLAG_LZ77;
        }
    }
    out[0] = MAGIC0;
    out[1] = MAGIC1;
    out[OFF_VERSION] = PROTO_VERSION;
    out[OFF_TYPE] = type;
    out[OFF_PRIO] = prio;
    out[OFF_FLAGS] = flags;
    put_be32(out + OFF_SEQ, seq);
    put_be32(out + OFF_TS, ts);
    memcpy(out + OFF_NONCE, nonce, NONCE_LEN);
    put_be16(out + OFF_CLEN, (uint16_t)blen);
    put_be16(out + OFF_RAWLEN, (uint16_t)plen);
    chacha20_xor(k->enc, 1, nonce, body, out + HDR_LEN, blen);
    hmac_sha256(k->mac, KEY_LEN, out, HDR_LEN + blen, out + HDR_LEN + blen);
    put_be32(out + HDR_LEN + blen + MAC_LEN, crc32_ieee(out, HDR_LEN + blen + MAC_LEN));
    secure_zero(packed, sizeof packed);
    return HDR_LEN + blen + MAC_LEN + CRC_LEN;
}

/* Header plausibility check (before waiting for the rest) */
static int frame_header_parse(const uint8_t *b, frame_hdr_t *h)
{
    if (b[0] != MAGIC0 || b[1] != MAGIC1) return -1;
    h->version = b[OFF_VERSION];
    h->type = b[OFF_TYPE];
    h->prio = b[OFF_PRIO];
    h->flags = b[OFF_FLAGS];
    h->seq = get_be32(b + OFF_SEQ);
    h->ts = get_be32(b + OFF_TS);
    h->clen = get_be16(b + OFF_CLEN);
    h->rawlen = get_be16(b + OFF_RAWLEN);
    if (h->version != PROTO_VERSION) return -1;
    if (h->type < T_MAIL || h->type > T_ACK) return -1;
    if (h->prio >= NPRIO) return -1;
    if (h->flags & ~FLAG_LZ77) return -1;
    if (h->clen > MAX_RAW || h->rawlen > MAX_RAW) return -1;
    if (h->flags & FLAG_LZ77) {
        if (h->clen == 0 || h->clen >= h->rawlen) return -1;
    } else if (h->clen != h->rawlen) {
        return -1;
    }
    return 0;
}

/* CRC first (line noise), then HMAC (authenticity) */
static int frame_verify(const keys_t *k, const uint8_t *b, size_t total)
{
    size_t mac_at = total - CRC_LEN - MAC_LEN;
    uint8_t mac[MAC_LEN];
    if (crc32_ieee(b, total - CRC_LEN) != get_be32(b + total - CRC_LEN)) return FR_CRC;
    hmac_sha256(k->mac, KEY_LEN, b, mac_at, mac);
    if (!ct_equal(mac, b + mac_at, MAC_LEN)) return FR_MAC;
    return FR_OK;
}

/* Decrypt then decompress; plain must hold MAX_RAW bytes */
static int frame_open(const keys_t *k, const uint8_t *b, const frame_hdr_t *h, uint8_t *plain)
{
    uint8_t body[MAX_RAW];
    int rc = 0;
    chacha20_xor(k->enc, 1, b + OFF_NONCE, b + HDR_LEN, body, h->clen);
    if (h->flags & FLAG_LZ77) rc = lz77_decompress(body, h->clen, plain, h->rawlen);
    else memcpy(plain, body, h->clen);
    secure_zero(body, sizeof body);
    return rc;
}

/* ====================================================================
 * 8. Self-tests: ./transat_bbs --selftest
 *    FIPS 180-4, RFC 4231 and RFC 8439 vectors, CRC32 "123456789",
 *    LZ77 round trips and frame error detection.
 * ==================================================================== */

static size_t hex2bin(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = 0;
    while (hex[0] && hex[1] && n < cap) {
        unsigned v;
        if (sscanf(hex, "%2x", &v) != 1) break;
        out[n++] = (uint8_t)v;
        hex += 2;
    }
    return n;
}

static int check(const char *name, int ok)
{
    printf("  %-52s %s\n", name, ok ? "OK" : "FAILED");
    return ok ? 0 : 1;
}

static int check_hex(const char *name, const uint8_t *got, size_t n, const char *expect_hex)
{
    uint8_t exp[256];
    size_t en = hex2bin(expect_hex, exp, sizeof exp);
    return check(name, en == n && memcmp(got, exp, n) == 0);
}

static uint32_t test_rng(uint32_t *s)   /* deterministic xorshift32 for the tests */
{
    *s ^= *s << 13; *s ^= *s >> 17; *s ^= *s << 5;
    return *s;
}

static int vision_selftest(void);       /* section 16 */
static int morse_selftest(void);        /* section 18 */

static int selftest(void)
{
    int fail = 0;
    uint8_t out[1200], buf[1200], key[64], msg[256];
    size_t n;

    printf("TransatBBS V1.2 -- self-tests\n");

    fail += check("CRC32(\"123456789\") = cbf43926",
                  crc32_ieee((const uint8_t *)"123456789", 9) == 0xCBF43926u);

    sha256("", 0, out);
    fail += check_hex("SHA-256(\"\")", out, 32,
                      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    sha256("abc", 3, out);
    fail += check_hex("SHA-256(\"abc\") FIPS 180-4", out, 32,
                      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    {
        const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        sha256(m, strlen(m), out);
        fail += check_hex("SHA-256(448 bits) FIPS 180-4", out, 32,
                          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }
    {
        sha256_ctx c;
        memset(buf, 'a', 1000);
        sha256_init(&c);
        for (int i = 0; i < 1000; i++) sha256_update(&c, buf, 1000);
        sha256_final(&c, out);
        fail += check_hex("SHA-256(1,000,000 x 'a')", out, 32,
                          "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    memset(key, 0x0b, 20);
    hmac_sha256(key, 20, (const uint8_t *)"Hi There", 8, out);
    fail += check_hex("HMAC-SHA256 RFC 4231 case 1", out, 32,
                      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    hmac_sha256((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, out);
    fail += check_hex("HMAC-SHA256 RFC 4231 case 2", out, 32,
                      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
    hex2bin("000000090000004a00000000", msg, 12);
    chacha20_block(key, 1, msg, out);
    fail += check_hex("ChaCha20 block RFC 8439 2.3.2", out, 64,
                      "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                      "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e");
    {
        const char *sun = "Ladies and Gentlemen of the class of '99: If I could offer you only "
                          "one tip for the future, sunscreen would be it.";
        uint8_t nonce[12];
        hex2bin("000000000000004a00000000", nonce, 12);
        chacha20_xor(key, 1, nonce, (const uint8_t *)sun, out, strlen(sun));
        fail += check_hex("ChaCha20 encryption RFC 8439 2.4.2", out, strlen(sun),
                          "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
                          "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
                          "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
                          "5af90bbf74a35be6b40b8eedf2785e42874d");
    }

    {
        const char *motif = "TRANSAT-BBS slow link ";
        size_t len = 0;
        while (len + strlen(motif) <= 1000) { memcpy(buf + len, motif, strlen(motif)); len += strlen(motif); }
        n = lz77_compress(buf, len, out, len - 1);
        uint8_t back[1200];
        fail += check("LZ77 repetitive text: compressed", n > 0 && n < len / 4);
        fail += check("LZ77 repetitive text: round trip", n > 0 &&
                      lz77_decompress(out, n, back, len) == 0 && memcmp(back, buf, len) == 0);

        uint32_t s = 0x12345678u;
        for (size_t i = 0; i < 1000; i++) buf[i] = (uint8_t)test_rng(&s);
        n = lz77_compress(buf, 1000, out, 999);
        fail += check("LZ77 random data: not compressed", n == 0);
        n = lz77_compress(buf, 1000, out, sizeof out);
        fail += check("LZ77 random data: round trip", n > 0 &&
                      lz77_decompress(out, n, back, 1000) == 0 && memcmp(back, buf, 1000) == 0);

        int ok = 1;
        for (size_t l = 1; l <= 300 && ok; l++) {
            for (size_t i = 0; i < l; i++) buf[i] = (uint8_t)("abcab"[i % 5] + (i % 97 == 0));
            n = lz77_compress(buf, l, out, sizeof out);
            ok = n > 0 && lz77_decompress(out, n, back, l) == 0 && memcmp(back, buf, l) == 0;
        }
        fail += check("LZ77 lengths 1..300: round trip", ok);

        static const uint8_t bad[] = { 0x01, 0x00, 0x00 };   /* reference before any byte */
        fail += check("LZ77 malformed stream rejected", lz77_decompress(bad, sizeof bad, back, 3) == -1);
    }

    {
        keys_t k;
        frame_hdr_t h;
        uint8_t psk[32], nonce[12], frame[MAX_FRAME], plain[MAX_RAW];
        const char *txt = "Bonjour Bonjour Bonjour TRANSAT";
        char hex[2 * MAX_FRAME + 1];
        for (int i = 0; i < 32; i++) psk[i] = (uint8_t)i;
        for (int i = 0; i < 12; i++) nonce[i] = (uint8_t)i;
        keys_derive(psk, &k);
        n = frame_encode(&k, T_MAIL, 2, 1, 0x65000000u, nonce, (const uint8_t *)txt, strlen(txt), frame);
        fail += check("Frame: plausible header", n > 0 && frame_header_parse(frame, &h) == 0 &&
                      n == FRAME_OVERHEAD + h.clen && (h.flags & FLAG_LZ77));
        fail += check("Frame: CRC then HMAC valid", frame_verify(&k, frame, n) == FR_OK);
        fail += check("Frame: decryption + decompression", frame_open(&k, frame, &h, plain) == 0 &&
                      h.rawlen == strlen(txt) && memcmp(plain, txt, h.rawlen) == 0);
        to_hex(frame, n, hex);
        printf("  reference frame (key 00..1f, nonce 00..0b, seq 1):\n  %s\n", hex);

        frame[HDR_LEN + 3] ^= 0x10;
        fail += check("Frame: flipped bit -> CRC invalid", frame_verify(&k, frame, n) == FR_CRC);
        put_be32(frame + n - CRC_LEN, crc32_ieee(frame, n - CRC_LEN));
        fail += check("Frame: tampered content + recomputed CRC -> HMAC invalid",
                      frame_verify(&k, frame, n) == FR_MAC);
        psk[0] ^= 1;
        keys_t k2;
        keys_derive(psk, &k2);
        frame[HDR_LEN + 3] ^= 0x10;
        put_be32(frame + n - CRC_LEN, crc32_ieee(frame, n - CRC_LEN));
        fail += check("Frame: wrong key -> HMAC invalid", frame_verify(&k2, frame, n) == FR_MAC);
        frame[OFF_VERSION] = 0x01;
        fail += check("Frame: V1 version rejected", frame_header_parse(frame, &h) != 0);
    }

    fail += vision_selftest();
    fail += morse_selftest();

    printf("%s: %d failure(s)\n", fail ? "FAILURE" : "SUCCESS", fail);
    return fail;
}

/* ====================================================================
 * 9. Node state, console and logs
 * ==================================================================== */

enum link_mode { MODE_NONE, MODE_SERVER, MODE_CLIENT, MODE_SERIAL, MODE_PAPER };

typedef struct spool_item {
    struct spool_item *next;
    uint32_t seq;
    uint8_t  type, prio;
    uint16_t len;
    bool     in_flight;
    unsigned tries;
    double   sent_at;      /* end of transmission, monotonic clock */
    double   rto;          /* retransmission timeout */
    double   mair;         /* Morse airtime of the frame (s), 0 = not computed yet */
    uint8_t  frame[];      /* complete frame, already encrypted */
} spool_item_t;

typedef struct {
    bool     active;
    uint32_t id, size;
    uint16_t nblocks, received;
    int      fd;
    char     name[FILE_NAME_MAX + 1];
    char     part_path[160];
    uint8_t  got[FILE_MAX_BLOCKS / 8 + 1];
} rx_file_t;

typedef struct {
    unsigned long tx_frames, tx_retrans, tx_acks, tx_bytes;
    unsigned long rx_frames, rx_bytes, rx_acks, rx_crc, rx_mac, rx_malformed, rx_dup, rx_orphans;
    unsigned long rx_vframes;
    unsigned long m_fixed, m_erased, m_blocks_lost, m_bad, m_timeouts;   /* TRANSAT-MORSE */
} stats_t;

/* --------------------------------------------------------------------
 * TRANSAT-MORSE state (codec in section 18, line in section 19)
 * -------------------------------------------------------------------- */

#define M_MAX_SYM   2400u           /* letters of one frame, parity included */
#define M_TEXT_MAX  8192u           /* wire text of one frame, noise included */
#define M_ECHO_MAX  72u             /* received text kept for the console */

typedef struct {                    /* text parser, spec section 5 */
    bool     open, overflow, has_pend;
    size_t   n;                     /* normalised symbols stored */
    uint8_t  sym[M_MAX_SYM], era[M_MAX_SYM];
    uint8_t  cur[6], cur_era[6];    /* group being read: first 6 symbols, real length */
    size_t   cur_len;
    uint8_t  pend[6], pend_era[6];  /* last closed group (maybe the last one) */
    size_t   pend_len;
    double   last_in;
    char     echo[M_ECHO_MAX + 1];  /* text received since '=' (start only) */
    size_t   echo_len;
    bool     echo_cut, echo_space;
} mparse_t;

typedef struct {                    /* keyed-line (OOK) timing decoder */
    double   nominal, dit, t_last;
    bool     down, word_done, stuck, pat_bad;
    char     pat[8];
    unsigned plen;
} ook_t;

/* --------------------------------------------------------------------
 * TRANSAT-VISION state (codec in section 16, streams in section 17)
 * Compact frame: A5 5A | type<<4|flags | stream | seq16 | len | payload
 *                | tag(8, truncated HMAC-SHA256) | CRC-16 = 17 B overhead
 * -------------------------------------------------------------------- */

#define VMAGIC0        0xA5u
#define VMAGIC1        0x5Au
#define VHDR_LEN       7u
#define VTAG_LEN       8u
#define VCRC_LEN       2u
#define VOVERHEAD      (VHDR_LEN + VTAG_LEN + VCRC_LEN)        /* 17 bytes */
#define VMAX_PAYLOAD   240u
#define VMAX_FRAME     (VOVERHEAD + VMAX_PAYLOAD)
#define VMIN_PAYLOAD   72u            /* a chunk always holds at least one block */
#define VIS_MAX_W      128u
#define VIS_MAX_H      96u
#define VIS_MAX_BLOCKS ((VIS_MAX_W / 8u) * (VIS_MAX_H / 8u))  /* 192 blocks of 8x8 */
#define VIS_PASSES     7u
#define VIS_MAX_CHUNKS 1024u
#define VIS_HIST       32u
#define VIS_PEND       16u

enum { V_START = 1, V_DATA = 2, V_BLOCKS = 3, V_FEED = 4, V_STOP = 5 };
enum { VF_REPORT = 0x1u };                 /* sender asks for a feedback report */
enum { VK_START_OK = 1, VK_MISSING = 2, VK_COMPLETE = 3, VK_NACK = 4, VK_RESTART = 5 };
enum { VSRC_NONE, VSRC_TEST, VSRC_STREAM, VSRC_FILE };

typedef struct {                           /* 8-bit gray image, w and h multiples of 8 */
    uint16_t w, h;
    uint8_t  px[VIS_MAX_W * VIS_MAX_H];
} vimage_t;

typedef struct {
    uint32_t off;
    uint16_t len;
    uint8_t  pass, state;                  /* state: 0 to send, 1 sent, 2 resend requested */
} vchunk_t;

typedef struct {                           /* which block versions a motion frame carried */
    uint32_t seq;
    uint8_t  n;
    bool     nacked;
    uint8_t  blk[64];
    uint16_t ver[64];
} vhist_t;

typedef struct {                           /* sending side */
    bool          active, started;
    uint8_t       mode, stream, salt[4];   /* mode 1 progressive image, 2 motion */
    uint32_t      seq;                     /* next seq32 */
    uint16_t      w, h, nb, feed_seq;
    bool          feed_seen;
    char          name[FILE_NAME_MAX + 1];
    unsigned      start_tries, tail_tries;
    double        t_start, t_retry;
    vchunk_t     *chunks;                  /* mode 1 */
    uint8_t      *pool;
    unsigned      nchunks, next, resent;
    size_t        pool_len;
    int           src, fd;                 /* mode 2 */
    char          src_path[256];           /* FIFO reopened when its writer goes away */
    bool          src_fifo, src_waiting;
    double        reopen_at;
    uint8_t      *in;
    size_t        in_len, in_pos;
    double        next_frame, refresh_at, last_report;
    vimage_t      cur, sent, model;        /* camera, source of the last sent blocks, receiver model */
    float         score[VIS_MAX_BLOCKS];
    uint8_t       bq[VIS_MAX_BLOCKS];      /* quality last sent, 255 = never */
    uint16_t      ver[VIS_MAX_BLOCKS];
    vhist_t       hist[VIS_HIST];
    unsigned long frames, bytes, updates, blocks, frames_in;
    unsigned      rep_updates, rep_blocks, rep_q;
    unsigned long rep_bytes;
} vtx_t;

typedef struct {                           /* receiving side */
    bool          active, complete, have_seq;
    uint8_t       mode, stream, salt[4];
    uint32_t      max_seq;
    uint16_t      w, h, nb, nchunks, got_n, feed_seq, passes_done, top;
    char          name[FILE_NAME_MAX + 1];
    vimage_t      img;
    uint8_t       bpass[VIS_MAX_BLOCKS];
    uint8_t       got[VIS_MAX_CHUNKS / 8];
    uint16_t      pend_len[VIS_PEND];
    uint8_t       pend[VIS_PEND][VMAX_PAYLOAD];
    unsigned      npend;
    double        t_start, last_data, last_save, last_report, last_restart;
    bool          dirty, nack_again;       /* a NACK is repeated once, it can be lost too */
    uint16_t      nack[16];
    unsigned      nack_n;
    unsigned long frames, bytes, updates, blocks, lost;
    unsigned      rep_updates, rep_blocks;
} vrx_t;

typedef struct {
    char           id[17];
    char           dir[24];            /* data_ID */
    enum link_mode mode;
    char           host[128];
    char           port[8];
    const char    *serial_dev;
    unsigned       baud, noise;
    keys_t         keys;
    int            listen_fd, link_fd;
    bool           link_up, connect_warned;
    double         next_connect;
    uint32_t       next_seq;
    spool_item_t  *spool;              /* sorted by increasing seq */
    uint8_t        rx[2 * MAX_FRAME];
    size_t         rxlen;
    double         last_rx;
    uint32_t       dedup[DEDUP_SIZE];
    size_t         dedup_n, dedup_pos;
    rx_file_t      in;
    stats_t        st;
    uint64_t       noise_state;
    uint16_t       vis_w, vis_h;       /* size of the images this node sends */
    bool           vis_turn;           /* vision and spool frames alternate */
    double         vest_sent, vest_lost, vest_bytes;   /* vision data frames, losses reported by the peer */
    vtx_t          vtx;
    vrx_t          vrx;
    unsigned       wpm;                /* TRANSAT-MORSE speed (also for the paper estimates) */
    bool           morse, ook;         /* Morse line; keyed line (TCP 0x31/0x30 or modem lines) */
    int            key_line, sense_line;   /* TIOCM_* bits, 0 = none */
    bool           sense_invert, sense_level;
    size_t         spool_n, spool_bytes;
    double         m_last_act;         /* last received Morse activity (listen before talk) */
    mparse_t       mp, pp;             /* line parser, paper ("copy") parser */
    ook_t          ook_rx;
    bool           copy_hint;
    unsigned long  m_txn;              /* own transmissions (echo filter) */
    unsigned       key_line_name, sense_line_name;  /* 1 CTS 2 DSR 3 DCD 4 RTS 5 DTR */
} node_t;

/* TRANSAT-VISION entry points (sections 16 and 17) */
static bool vision_has_data(node_t *n);
static void vision_send_next(node_t *n);
static void vision_rx_frame(node_t *n, const uint8_t *b, size_t total);
static void vision_tick(node_t *n);
static void vision_source_read(node_t *n);
static void vision_close(node_t *n);
static void vision_status(const node_t *n);
static void cmd_vision(node_t *n, const char *arg);
static int vision_encode_tool(node_t *n, const char *in, const char *out);

/* TRANSAT-MORSE entry points (sections 18 and 19) */
static int morse_link_send(node_t *n, const uint8_t *frame, size_t len);
static void morse_rx_bytes(node_t *n, const uint8_t *b, size_t len);
static void morse_tick(node_t *n);
static bool morse_busy(const node_t *n);
static double morse_rto_base(node_t *n, spool_item_t *it);
static void morse_link_up(node_t *n);
static void morse_queued(node_t *n, const spool_item_t *it);
static void morse_status(const node_t *n);
static double morse_item_air(const node_t *n, const spool_item_t *it, size_t *letters);
static void cmd_telegram(node_t *n, const char *arg);
static void cmd_copy(node_t *n, const char *text);
static void key_release(void);
static int tool_tg_encode(const char *key_file, char *const *a);
static int tool_tg_decode(const char *key_file);
static int tool_key_print(const char *path);
static int tool_key_import(const char *path);
static void morse_line_desc(const node_t *n, char *out, size_t cap);
static double morse_dit(unsigned wpm);

static int g_key_fd = -1;           /* serial keying: line to release on exit */
static int g_key_bit;

static volatile sig_atomic_t g_quit;

static void on_signal(int sig)
{
    (void)sig;
    g_quit = 1;
}

static double now_mono(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void sleep_sec(double s)
{
    struct timespec ts;
    if (s <= 0) return;
    ts.tv_sec = (time_t)s;
    ts.tv_nsec = (long)((s - (double)ts.tv_sec) * 1e9);
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR && !g_quit) {}
}

static void fmt_time(uint32_t when, char out[24])
{
    time_t t = (time_t)when;
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(out, 24, "%Y-%m-%d %H:%M:%S", &tm);
}

/* --------------------------------------------------------------------
 * Console: boxed menu, ANSI colours and a small line editor.
 * On a terminal, stdin is switched to non-canonical mode so that the
 * prompt and the line being typed are redrawn below incoming messages.
 * Pipes and FIFOs keep the plain line-based console (no prompt).
 * -------------------------------------------------------------------- */

#define BOX_W   76                  /* inner width of the boxes: 78 columns */
#define PBAR_W  20                  /* width of the file progress bar */

#define A_RESET  "\033[0m"
#define A_BOLD   "\033[1m"
#define A_DIM    "\033[2m"
#define A_BOX    "\033[36m"
#define A_TITLE  "\033[1;33m"
#define A_KEY    "\033[1;33m"
#define A_LABEL  "\033[1;36m"
#define A_OK     "\033[1;32m"
#define A_BAD    "\033[1;31m"
#define A_PROMPT "\033[1;32m"

typedef struct {
    char        key;
    const char *cmd, *args, *desc, *prio;
    const char *ask;                /* what a number alone asks for, NULL = no text */
} menu_entry_t;

static const menu_entry_t MENU[] = {
    { '1', "status",   "",              "link, spool and counters",       "",       NULL },
    { '2', "mail",     "<text>",        "private message (no recipient)", "prio 2", "the message" },
    { '3', "bulletin", "<text>",        "general bulletin",               "prio 2", "the bulletin" },
    { '4', "alert",    "<text>",        "urgent alert, sent first",       "prio 0", "the alert" },
    { '5', "alive",    "<name status>", "presence registry (free text)",  "prio 2", "your name and status" },
    { '6', "chat",     "<text>",        "operator chat",                  "prio 1", "the chat line" },
    { '7', "file",     "<path>",        "send a file, max 200 KiB",       "prio 3", "the file path" },
    { '8', "help",     "",              "show this menu",                 "",       NULL },
    { '9', "vision",   "<image|video>", "progressive photo, 8x8 motion video", "shared",
      "image F.pgm, video SRC, test, show or stop" },
    { 't', "telegram", "[seq]",         "print queued frames as Morse telegrams", "paper", NULL },
    { 'r', "copy",     "<= groups +>",  "type in a received telegram",    "paper",  "the groups, from = to +" },
    { '0', "quit",     "",              "stop the node (spool is kept)",  "",       NULL },
};
#define MENU_N (sizeof MENU / sizeof MENU[0])

typedef struct {
    bool                tty;        /* stdin and stdout are terminals: editor + prompt */
    bool                color;      /* ANSI colours */
    bool                raw;        /* non-canonical mode active, restored on exit */
    bool                prompt_shown, open, ready, overflow, last_cr;
    int                 esc;        /* escape sequence: 0 none, 1 ESC, 2 CSI, 3 SS3 */
    const menu_entry_t *ask;        /* command waiting for its text, NULL = none */
    struct termios      saved;
    char                id[17];
    char                line[MAX_TEXT + 64];
    size_t              len;
    uint8_t             in[256];
    size_t              in_pos, in_len;
} console_t;

static console_t g_con;

static const char *ansi(const char *code) { return g_con.color ? code : ""; }

static size_t term_cols(void)
{
#ifdef TIOCGWINSZ
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col >= 20) return ws.ws_col;
#endif
    return 80;
}

/* Redraws "id> " or "id/cmd> " and the line being typed (its tail if too long) */
static void prompt_draw(void)
{
    char pr[48];
    if (!g_con.tty) return;
    int pl = snprintf(pr, sizeof pr, "%s%s%s> ", g_con.id, g_con.ask ? "/" : "",
                      g_con.ask ? g_con.ask->cmd : "");
    size_t cols = term_cols(), n = g_con.len;
    size_t room = cols > (size_t)pl + 12 ? cols - (size_t)pl - 2 : 10;
    const char *show = g_con.line;
    if (n > room) {
        show += n - room + 1;
        n = room - 1;
        while (n > 0 && ((uint8_t)*show & 0xC0) == 0x80) { show++; n--; }   /* UTF-8 */
    }
    size_t k = n;                       /* hide a UTF-8 character whose bytes are still arriving */
    while (k > 0 && ((uint8_t)show[k - 1] & 0xC0) == 0x80) k--;
    if (k > 0 && (uint8_t)show[k - 1] >= 0xC0) {
        uint8_t lead = (uint8_t)show[k - 1];
        if (n - (k - 1) < (size_t)(lead >= 0xF0 ? 4 : lead >= 0xE0 ? 3 : 2)) n = k - 1;
    }
    printf("\r\033[K%s%s%s%s", ansi(A_PROMPT), pr, ansi(A_RESET), show != g_con.line ? "<" : "");
    fwrite(show, 1, n, stdout);
    fflush(stdout);
    g_con.prompt_shown = true;
}

static void prompt_hide(void)
{
    if (g_con.tty && g_con.prompt_shown) {
        fputs("\r\033[K", stdout);
        g_con.prompt_shown = false;
    }
}

static void con_restore(void)
{
    if (!g_con.tty) return;
    prompt_hide();
    fflush(stdout);
    if (g_con.raw) tcsetattr(STDIN_FILENO, TCSANOW, &g_con.saved);
    g_con.raw = g_con.tty = false;
}

static void con_init(const char *id, bool no_color)
{
    const char *term = getenv("TERM"), *nc = getenv("NO_COLOR");
    bool dumb = term && !strcmp(term, "dumb");
    size_t idl = strlen(id) < sizeof g_con.id ? strlen(id) : sizeof g_con.id - 1;
    struct termios t;
    memcpy(g_con.id, id, idl);
    g_con.id[idl] = '\0';
    g_con.open = true;
    g_con.color = !no_color && !(nc && *nc) && !dumb && isatty(STDOUT_FILENO);
    if (dumb || !isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) return;
    if (tcgetattr(STDIN_FILENO, &g_con.saved) != 0) return;
    t = g_con.saved;
    t.c_lflag &= ~(tcflag_t)(ICANON | ECHO);           /* ISIG kept: Ctrl-C still stops */
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &t) != 0) return;
    g_con.tty = g_con.raw = true;
    atexit(con_restore);
}

/* Colour of a console message, chosen from its tag */
static const char *msg_color(const char *m)
{
    static const struct { const char *tag, *color; } tab[] = {
        { "!!! ALERT",   "\033[1;37;41m" }, { "[MAIL]",    "\033[1;36m" },
        { "[BULLETIN]",  "\033[1;35m" },    { "[CHAT]",    "\033[1;32m" },
        { "[ALIVE]",     "\033[32m" },      { "[file]",    "\033[35m" },
        { "[ack]",       "\033[32m" },      { "[spool]",   "\033[36m" },
        { "[link] lost", "\033[1;31m" },    { "[link]",    "\033[1;34m" },
        { "[retrans]",   "\033[33m" },      { "[rx] HMAC", "\033[1;31m" },
        { "[rx]",        "\033[33m" },      { "[error]",   "\033[1;31m" },
        { "[console]",   "\033[33m" },      { "[stop]",    "\033[1m" },
        { "[vision]",    "\033[1;96m" },    { "[morse]",   "\033[1;93m" },
        { "[paper]",     "\033[93m" },
    };
    if (*m == '\a') m++;
    for (size_t i = 0; i < sizeof tab / sizeof tab[0]; i++)
        if (!strncmp(m, tab[i].tag, strlen(tab[i].tag))) return tab[i].color;
    return "";
}

static void con(const char *fmt, ...) PRINTF_LIKE(1, 2);
static void con(const char *fmt, ...)
{
    char ts[16], msg[1600];
    time_t t = time(NULL);
    struct tm tm;
    va_list ap;
    localtime_r(&t, &tm);
    strftime(ts, sizeof ts, "%H:%M:%S", &tm);
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    const char *col = g_con.color ? msg_color(msg) : "";
    prompt_hide();
    printf("%s[%s]%s %s%s%s\n", ansi(A_DIM), ts, ansi(A_RESET), col, msg, *col ? A_RESET : "");
    prompt_draw();
    fflush(stdout);
}

static void box_rule(char c)
{
    char r[BOX_W + 1];
    memset(r, c, BOX_W);
    r[BOX_W] = '\0';
    printf("%s+%s+%s\n", ansi(A_BOX), r, ansi(A_RESET));
}

/* Top rule with a title: +== title =====+ */
static void box_title(const char *title)
{
    char r[BOX_W + 1];
    size_t tl = strlen(title), fill = tl + 4 < BOX_W ? BOX_W - tl - 4 : 0;
    memset(r, '=', fill);
    r[fill] = '\0';
    printf("%s+== %s%s%s %s+%s\n", ansi(A_BOX), ansi(A_TITLE), title, ansi(A_BOX), r, ansi(A_RESET));
}

static void box_text(const char *style, const char *text)
{
    printf("%s|%s%s%-*.*s%s%s|%s\n", ansi(A_BOX), ansi(A_RESET), ansi(style), BOX_W, BOX_W, text,
           ansi(A_RESET), ansi(A_BOX), ansi(A_RESET));
}

/* Status row: label column, then the value truncated to the box */
static void box_row(const char *label, const char *style, const char *value)
{
    printf("%s|%s  %s%-10s%s%s%-*.*s%s%s|%s\n", ansi(A_BOX), ansi(A_RESET), ansi(A_LABEL), label,
           ansi(A_RESET), ansi(style), BOX_W - 12, BOX_W - 12, value, ansi(A_RESET), ansi(A_BOX),
           ansi(A_RESET));
}

static void progress_bar(unsigned done, unsigned total, char out[PBAR_W + 1])
{
    unsigned fill = total ? done * PBAR_W / total : 0;
    for (unsigned i = 0; i < PBAR_W; i++) out[i] = i < fill ? '#' : '-';
    out[PBAR_W] = '\0';
}

/* Feeds one input byte to the editor; returns true when a line is complete */
static bool con_feed(uint8_t c)
{
    if (!g_con.raw) {                                   /* pipe or FIFO: plain lines */
        if (c == '\n') return true;
        if (g_con.len + 1 < sizeof g_con.line) g_con.line[g_con.len++] = (char)c;
        else g_con.overflow = true;
        return false;
    }
    if (g_con.esc) {                                    /* arrows, function keys: ignored */
        if (g_con.esc == 1) g_con.esc = c == '[' ? 2 : c == 'O' ? 3 : 0;
        else if (g_con.esc == 3 || (c >= 0x40 && c <= 0x7E)) g_con.esc = 0;
        return false;
    }
    bool after_cr = g_con.last_cr;
    g_con.last_cr = c == '\r';
    if (c == '\n' && after_cr) return false;            /* CR LF counts once */
    if (c == 0x04 && g_con.len == 0) {                  /* Ctrl-D: quit, or cancel a question */
        if (!g_con.ask) {
            memcpy(g_con.line, "quit", 4);
            g_con.len = 4;
            prompt_draw();
        }
        c = '\n';
    }
    if (c == '\r' || c == '\n') {
        fputs("\n", stdout);
        g_con.prompt_shown = false;
        return true;
    }
    if (c == 0x1B) {
        g_con.esc = 1;
    } else if (c == 0x7F || c == 0x08) {                /* backspace: one UTF-8 character */
        while (g_con.len > 0 && ((uint8_t)g_con.line[g_con.len - 1] & 0xC0) == 0x80) g_con.len--;
        if (g_con.len > 0) g_con.len--;
    } else if (c == 0x15) {                             /* Ctrl-U: clear the line */
        g_con.len = 0;
    } else if (c == 0x17) {                             /* Ctrl-W: previous word */
        while (g_con.len > 0 && g_con.line[g_con.len - 1] == ' ') g_con.len--;
        while (g_con.len > 0 && g_con.line[g_con.len - 1] != ' ') g_con.len--;
    } else if (c == 0x0C) {                             /* Ctrl-L: clear the screen */
        fputs("\033[H\033[2J", stdout);
    } else if (c >= 0x20 || c == '\t') {
        if (g_con.len + 1 < sizeof g_con.line) g_con.line[g_con.len++] = c == '\t' ? ' ' : (char)c;
        else fputs("\a", stdout);
    }
    prompt_draw();
    return false;
}

static void con_pump(void)
{
    while (!g_con.ready && g_con.in_pos < g_con.in_len)
        if (con_feed(g_con.in[g_con.in_pos++])) g_con.ready = true;
}

static void con_read(void)
{
    if (g_con.in_pos < g_con.in_len) {
        con_pump();
        return;
    }
    ssize_t r = read(STDIN_FILENO, g_con.in, sizeof g_con.in);
    if (r < 0) {
        if (errno != EINTR && errno != EAGAIN) g_con.open = false;
        return;
    }
    if (r == 0) {
        g_con.open = false;
        if (g_con.len > 0) g_con.ready = true;          /* last line without '\n' */
        if (!g_quit) con("[console] standard input closed; the node keeps running (Ctrl-C to stop)");
        return;
    }
    g_con.in_pos = 0;
    g_con.in_len = (size_t)r;
    con_pump();
}

/* Pause used for link pacing: keystrokes are still echoed on a terminal, but
 * a completed line is only executed later by the main loop (no re-entrancy). */
static void con_wait(double s)
{
    double end = now_mono() + s;
    while (!g_quit) {
        double left = end - now_mono();
        if (left <= 0) return;
        if (!g_con.raw || !g_con.open || g_con.ready) {
            sleep_sec(left);
            return;
        }
        struct pollfd p;
        p.fd = STDIN_FILENO;
        p.events = POLLIN;
        p.revents = 0;
        if (poll(&p, 1, (int)(left * 1000.0) + 1) > 0) {
            if (p.revents & POLLNVAL) g_con.open = false;
            else con_read();
        }
    }
}

static void die(const char *fmt, ...) PRINTF_LIKE(1, 2);
static void die(const char *fmt, ...)
{
    va_list ap;
    key_release();
    con_restore();
    fputs("transat_bbs: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

/* Console display: control characters replaced with '?' */
static void sanitize_display(const uint8_t *in, size_t n, char *out, size_t cap)
{
    size_t j = 0;
    for (size_t i = 0; i < n && j + 1 < cap; i++)
        out[j++] = (in[i] < 0x20 || in[i] == 0x7F) ? '?' : (char)in[i];
    out[j] = '\0';
}

/* Log text: control characters, DEL and backslash escaped (\xHH, \\) so
 * that printing a log never sends escape sequences to a terminal.
 * out needs 4 * n + 1 bytes. */
static void log_escape(const uint8_t *in, size_t n, char *out, size_t cap)
{
    static const char hx[] = "0123456789abcdef";
    size_t j = 0;
    for (size_t i = 0; i < n && j + 5 <= cap; i++) {
        uint8_t c = in[i];
        if (c == '\\') {
            out[j++] = '\\';
            out[j++] = '\\';
        } else if (c < 0x20 || c == 0x7F) {
            out[j++] = '\\';
            out[j++] = 'x';
            out[j++] = hx[c >> 4];
            out[j++] = hx[c & 15];
        } else {
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
}

/* Append-only text log, durable (fsync) before returning */
static void log_line(const node_t *n, const char *file, const char *fmt, ...) PRINTF_LIKE(3, 4);
static void log_line(const node_t *n, const char *file, const char *fmt, ...)
{
    char path[64], ts[24];
    va_list ap;
    snprintf(path, sizeof path, "%s/%s", n->dir, file);
    FILE *f = fopen(path, "a");
    if (!f) {
        con("[error] log %s: %s", path, strerror(errno));
        return;
    }
    fmt_time((uint32_t)time(NULL), ts);
    fprintf(f, "%s ", ts);
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    if (fflush(f) != 0 || fsync(fileno(f)) != 0) con("[error] log %s: %s", path, strerror(errno));
    fclose(f);
}

static int write_all_fd(int fd, const uint8_t *p, size_t n)
{
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* ====================================================================
 * 10. Sequence numbers and persistent spool data_ID/spool/SEQ.frm
 * ==================================================================== */

static void seq_save(const node_t *n)
{
    char path[64], tmp[64];
    snprintf(path, sizeof path, "%s/seq", n->dir);
    snprintf(tmp, sizeof tmp, "%s/seq.tmp", n->dir);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fprintf(f, "%08" PRIx32 "\n", n->next_seq);
    fflush(f);
    fsync(fileno(f));
    fclose(f);
    rename(tmp, path);
}

static void seq_load(node_t *n)
{
    char path[64];
    unsigned long v = 0;
    snprintf(path, sizeof path, "%s/seq", n->dir);
    FILE *f = fopen(path, "r");
    if (f) {
        if (fscanf(f, "%lx", &v) != 1) v = 0;
        fclose(f);
    }
    if (v == 0) {
        /* Random start: a wiped directory does not reuse seqs already seen by the peer */
        uint32_t r;
        if (random_bytes(&r, sizeof r) != 0) die("randomness unavailable (/dev/urandom)");
        v = (r & 0x3FFFFFFFu) + 1u;
    }
    n->next_seq = (uint32_t)v;
}

static uint32_t seq_alloc(node_t *n)
{
    uint32_t s = n->next_seq++;
    if (n->next_seq == 0) n->next_seq = 1;
    seq_save(n);
    return s;
}

static void spool_path(const node_t *n, uint32_t seq, char out[64])
{
    snprintf(out, 64, "%s/spool/%08" PRIx32 ".frm", n->dir, seq);
}

static int spool_write_file(const node_t *n, const spool_item_t *it)
{
    char path[64], tmp[64];
    spool_path(n, it->seq, path);
    snprintf(tmp, sizeof tmp, "%s/spool/.%08" PRIx32 ".tmp", n->dir, it->seq);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    if (write_all_fd(fd, it->frame, it->len) != 0 || fsync(fd) != 0) {
        int e = errno;
        close(fd);
        unlink(tmp);
        errno = e;
        return -1;
    }
    if (close(fd) != 0 || rename(tmp, path) != 0) {
        int e = errno;
        unlink(tmp);
        errno = e;
        return -1;
    }
    return 0;
}

static void spool_insert(node_t *n, spool_item_t *it)
{
    spool_item_t **pp = &n->spool;
    while (*pp && (*pp)->seq < it->seq) pp = &(*pp)->next;
    it->next = *pp;
    *pp = it;
    n->spool_n++;
    n->spool_bytes += it->len;
}

static bool spool_room(const node_t *n, size_t frames, size_t bytes)
{
    return n->spool_n + frames <= SPOOL_MAX_FRAMES && n->spool_bytes + bytes <= SPOOL_MAX_BYTES;
}

/* Encrypts, stores durably, then queues. Returns the item or NULL. */
static spool_item_t *spool_add(node_t *n, uint8_t type, const uint8_t *plain, size_t plen)
{
    uint8_t frame[MAX_FRAME], nonce[NONCE_LEN];
    if (!spool_room(n, 1, FRAME_OVERHEAD + plen)) {
        con("[spool] full (%zu frame(s), %zu B; limits %u frames, %u B): frame refused",
            n->spool_n, n->spool_bytes, SPOOL_MAX_FRAMES, SPOOL_MAX_BYTES);
        return NULL;
    }
    if (random_bytes(nonce, sizeof nonce) != 0) die("randomness unavailable (/dev/urandom)");
    uint32_t seq = seq_alloc(n);
    size_t len = frame_encode(&n->keys, type, type_prio(type), seq, (uint32_t)time(NULL),
                              nonce, plain, plen, frame);
    if (len == 0) return NULL;
    spool_item_t *it = calloc(1, sizeof *it + len);
    if (!it) return NULL;
    it->seq = seq;
    it->type = type;
    it->prio = type_prio(type);
    it->len = (uint16_t)len;
    memcpy(it->frame, frame, len);
    if (spool_write_file(n, it) != 0) {
        con("[error] spool write seq=%08" PRIx32 ": %s", seq, strerror(errno));
        free(it);
        return NULL;
    }
    spool_insert(n, it);
    return it;
}

/* ACK received: the frame leaves the spool (file deleted) */
static spool_item_t *spool_take(node_t *n, uint32_t seq)
{
    char path[64];
    for (spool_item_t **pp = &n->spool; *pp; pp = &(*pp)->next) {
        if ((*pp)->seq == seq) {
            spool_item_t *it = *pp;
            *pp = it->next;
            n->spool_n--;
            n->spool_bytes -= it->len;
            spool_path(n, seq, path);
            unlink(path);
            return it;
        }
    }
    return NULL;
}

/* Reload at restart: each .frm is re-validated (header + CRC) */
static void spool_load(node_t *n)
{
    char dpath[48], path[64];
    unsigned loaded = 0, bad = 0;
    snprintf(dpath, sizeof dpath, "%s/spool", n->dir);
    DIR *d = opendir(dpath);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        const char *nm = de->d_name;
        if (strlen(nm) != 12 || strcmp(nm + 8, ".frm") != 0) continue;
        if (strspn(nm, "0123456789abcdef") != 8) continue;
        snprintf(path, sizeof path, "%s/%.12s", dpath, nm);
        uint8_t buf[MAX_FRAME + 1];
        ssize_t len = -1;
        int fd = open(path, O_RDONLY | O_NOFOLLOW);
        if (fd >= 0) {
            len = read(fd, buf, sizeof buf);
            close(fd);
        }
        frame_hdr_t h;
        if (len < (ssize_t)FRAME_OVERHEAD || frame_header_parse(buf, &h) != 0 ||
            (size_t)len != FRAME_OVERHEAD + h.clen ||
            crc32_ieee(buf, (size_t)len - CRC_LEN) != get_be32(buf + len - CRC_LEN) ||
            h.seq != (uint32_t)strtoul(nm, NULL, 16)) {
            con("[spool] %s invalid, ignored", path);
            bad++;
            continue;
        }
        spool_item_t *it = calloc(1, sizeof *it + (size_t)len);
        if (!it) die("out of memory");
        it->seq = h.seq;
        it->type = h.type;
        it->prio = h.prio;
        it->len = (uint16_t)len;
        memcpy(it->frame, buf, (size_t)len);
        spool_insert(n, it);
        if (h.seq >= n->next_seq) n->next_seq = h.seq + 1;
        loaded++;
    }
    closedir(d);
    if (loaded || bad) {
        seq_save(n);
        con("[spool] %u frame(s) reloaded from %s, %u invalid", loaded, dpath, bad);
    }
}

/* ====================================================================
 * 11. Link: TCP 127.0.0.1 or 8N1 serial, simulated noise, pacing
 * ==================================================================== */

static double frame_time(const node_t *n, size_t len)
{
    return (double)len * 10.0 / (double)n->baud;      /* 8N1: 10 bits per byte */
}

/* Byte error rate p such that (1 - p)^L = good / (good + bad), L = mean
 * frame length. Solved by bisection (no libm); -1 under 8 frames. */
static double byte_error_from(double good, double bad, double meanlen)
{
    if (good + bad < 8.0 || good < 0) return -1.0;
    double s = good / (good + bad), lo = 0.0, hi = 0.5;
    unsigned len = meanlen < 1.0 ? 1u : meanlen > 2000.0 ? 2000u : (unsigned)meanlen;
    for (int it = 0; it < 40; it++) {
        double mid = (lo + hi) / 2, v = 1.0;
        for (unsigned i = 0; i < len; i++) v *= 1.0 - mid;
        if (v > s) lo = mid; else hi = mid;
    }
    return (lo + hi) / 2;
}

/* Measured byte error rate: the worse of the two directions we can observe,
 * received frames that failed their CRC, and the TRANSAT-VISION frames the
 * peer reported lost (NACK / missing chunks). -1 while too few frames. */
static double link_byte_error(const node_t *n)
{
    unsigned long good = n->st.rx_frames + n->st.rx_vframes, bad = n->st.rx_crc;
    double rx = good + bad ? byte_error_from((double)good, (double)bad, (double)n->st.rx_bytes / (double)(good + bad))
                           : -1.0;
    double tx = n->vest_sent > 0 ? byte_error_from(n->vest_sent - n->vest_lost, n->vest_lost,
                                                   n->vest_bytes / n->vest_sent) : -1.0;
    return rx > tx ? rx : tx;
}

static int set_nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    return fl < 0 ? -1 : fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void tcp_tune(int fd)
{
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    set_nonblock(fd);
}

static void link_set_up(node_t *n, int fd, const char *desc)
{
    n->link_fd = fd;
    n->link_up = true;
    n->connect_warned = false;
    n->rxlen = 0;
    n->last_rx = now_mono();
    con("[link] %s", desc);
    if (n->morse) morse_link_up(n);
}

/* In-flight frames will be retransmitted after reconnection */
static void link_close(node_t *n, const char *why)
{
    if (n->link_fd >= 0 && n->link_fd == g_key_fd) key_release();
    if (n->link_fd >= 0) close(n->link_fd);
    n->link_fd = -1;
    if (n->link_up) con("[link] lost (%s)", why);
    n->link_up = false;
    n->rxlen = 0;
    n->mp.open = false;
    for (spool_item_t *it = n->spool; it; it = it->next) it->in_flight = false;
    n->next_connect = now_mono() + 3.0;
}

static void tcp_listen(node_t *n)
{
    struct sockaddr_in sa;
    int one = 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) die("socket: %s", strerror(errno));
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)atoi(n->port));
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);      /* never 0.0.0.0 */
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0)
        die("bind 127.0.0.1:%s: %s", n->port, strerror(errno));
    if (listen(fd, 1) != 0) die("listen: %s", strerror(errno));
    set_nonblock(fd);
    n->listen_fd = fd;
    con("[link] listening on 127.0.0.1:%s (loopback only)", n->port);
}

static void tcp_accept(node_t *n)
{
    int fd = accept(n->listen_fd, NULL, NULL);
    if (fd < 0) return;
    if (n->link_up) {
        close(fd);
        con("[link] extra connection refused (two stations only)");
        return;
    }
    tcp_tune(fd);
    link_set_up(n, fd, "peer connected");
}

static void tcp_connect(node_t *n)
{
    struct addrinfo hints, *res = NULL;
    char desc[160];
    int fd = -1, err = ECONNREFUSED;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int e = getaddrinfo(n->host, n->port, &hints, &res);
    if (e != 0) {
        if (!n->connect_warned) con("[link] %s: %s", n->host, gai_strerror(e));
        n->connect_warned = true;
        return;
    }
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        err = errno;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        if (!n->connect_warned)
            con("[link] cannot connect to %s:%s (%s), retrying every 3 s",
                n->host, n->port, strerror(err));
        n->connect_warned = true;
        return;
    }
    tcp_tune(fd);
    snprintf(desc, sizeof desc, "connected to %s:%s", n->host, n->port);
    link_set_up(n, fd, desc);
}

static speed_t baud_to_speed(unsigned b)
{
    switch (b) {
    case 50:    return B50;
    case 75:    return B75;
    case 110:   return B110;
    case 150:   return B150;
    case 200:   return B200;
    case 300:   return B300;
    case 600:   return B600;
    case 1200:  return B1200;
    case 2400:  return B2400;
    case 4800:  return B4800;
    case 9600:  return B9600;
    case 19200: return B19200;
    case 38400: return B38400;
#ifdef B57600
    case 57600: return B57600;
#endif
#ifdef B115200
    case 115200: return B115200;
#endif
    default:    return B0;
    }
}

static void serial_open(node_t *n)
{
    struct termios tio;
    char desc[96];
    int fd = open(n->serial_dev, O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) {
        if (!n->connect_warned)
            con("[link] cannot open %s: %s (retrying every 3 s)",
                n->serial_dev, strerror(errno));
        n->connect_warned = true;
        return;
    }
    if (tcgetattr(fd, &tio) != 0) {
        con("[link] %s is not a serial terminal: %s", n->serial_dev, strerror(errno));
        close(fd);
        return;
    }
    /* Raw 8N1 mode, no flow control, no line processing */
    tio.c_iflag &= ~(tcflag_t)(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL |
                               IXON | IXOFF | IXANY);
    tio.c_oflag &= ~(tcflag_t)OPOST;
    tio.c_lflag &= ~(tcflag_t)(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    tio.c_cflag &= ~(tcflag_t)(CSIZE | PARENB | CSTOPB);
    tio.c_cflag |= CS8 | CLOCAL | CREAD;
    tio.c_cc[VMIN] = 0;
    tio.c_cc[VTIME] = 0;
    cfsetispeed(&tio, baud_to_speed(n->baud));
    cfsetospeed(&tio, baud_to_speed(n->baud));
    if (tcsetattr(fd, TCSANOW, &tio) != 0) {
        con("[link] cannot configure %s: %s", n->serial_dev, strerror(errno));
        close(fd);
        return;
    }
    tcflush(fd, TCIOFLUSH);
    snprintf(desc, sizeof desc, "serial port open, %u baud 8N1", n->baud);
    link_set_up(n, fd, desc);
}

/* Simulated transmit noise: one flipped bit in 'noise' bytes out of 10000 (xorshift64*) */
static uint32_t xs_rand(uint64_t *s)
{
    uint64_t x = *s;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    *s = x;
    return (uint32_t)((x * 0x2545F4914F6CDD1DULL) >> 32);
}

static uint32_t noise_rand(node_t *n)
{
    return xs_rand(&n->noise_state);
}

static void apply_noise(node_t *n, uint8_t *buf, size_t len)
{
    if (n->noise == 0) return;
    for (size_t i = 0; i < len; i++)
        if (noise_rand(n) % 10000u < n->noise) buf[i] ^= (uint8_t)(1u << (noise_rand(n) % 8u));
}

/*
 * Synchronous write paced at the requested rate (TCP) or at the hardware
 * rate (serial, tcdrain). The link is not read while sending (known V1.1
 * limitation); the console keeps echoing keystrokes meanwhile (con_wait).
 * EAGAIN: wait for POLLOUT up to 5 s, then the frame is dropped (truncated).
 */
static int link_write(node_t *n, const uint8_t *buf, size_t len)
{
    double byte_time = 10.0 / (double)n->baud, t0 = now_mono();
    size_t chunk = n->baud / 200u;                    /* about 50 ms per chunk */
    size_t off = 0;
    if (chunk == 0) chunk = 1;
    while (off < len) {
        if (g_quit) return -1;
        size_t want = len - off < chunk ? len - off : chunk;
        ssize_t w = write(n->link_fd, buf + off, want);
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd p;
                p.fd = n->link_fd;
                p.events = POLLOUT;
                p.revents = 0;
                if (poll(&p, 1, 5000) == 0) {
                    con("[link] persistent EAGAIN (5 s), frame truncated");
                    return -1;
                }
                continue;
            }
            link_close(n, strerror(errno));
            return -1;
        }
        off += (size_t)w;
        n->st.tx_bytes += (unsigned long)w;
        if (n->mode != MODE_SERIAL) con_wait(byte_time * (double)w);
    }
    if (n->mode == MODE_SERIAL) {
        con_wait(frame_time(n, len) - (now_mono() - t0));
        tcdrain(n->link_fd);
    }
    return 0;
}

static int link_send(node_t *n, const uint8_t *frame, size_t len)
{
    uint8_t buf[MAX_FRAME];
    if (!n->link_up || len > sizeof buf) return -1;
    if (n->morse) return morse_link_send(n, frame, len);
    memcpy(buf, frame, len);
    apply_noise(n, buf, len);
    return link_write(n, buf, len);
}

/* ====================================================================
 * 12. Scheduler: priorities 0 (high) to 3 (files)
 *     An unacknowledged frame blocks the following frames of equal or
 *     lower priority; a higher priority may pass between two frames.
 * ==================================================================== */

static void transmit(node_t *n, spool_item_t *it)
{
    it->in_flight = true;
    it->tries++;
    if (link_send(n, it->frame, it->len) != 0 && !n->link_up) return;
    n->st.tx_frames++;
    if (it->tries > 1) n->st.tx_retrans++;
    /* Timeout: frame + ACK, margin for a peer transmission in progress, then a
     * gentle backoff (x1.25 per retry, capped at 2 x base): on a dedicated
     * point-to-point link, losses come from noise, not from congestion. */
    double base = 1.5 + 2.5 * (frame_time(n, it->len) + frame_time(n, FRAME_OVERHEAD));
    if (n->morse) base = morse_rto_base(n, it);
    double rto = base;
    for (unsigned k = 1; k < it->tries && rto < 2.0 * base; k++) rto *= 1.25;
    it->rto = rto < 2.0 * base ? rto : 2.0 * base;
    /* Morse: random factor 1.00 to 1.25 so that the two stations never stay in step */
    if (n->morse) it->rto *= 1.0 + (double)(noise_rand(n) % 10000u) / 40000.0;
    it->sent_at = now_mono();
}

static void scheduler_tick(node_t *n)
{
    if (!n->link_up) return;
    if (n->morse && morse_busy(n)) return;              /* half duplex: listen before talk */

    for (int p = 0; p < NPRIO; p++) {
        for (spool_item_t *it = n->spool; it; it = it->next) {
            if (!it->in_flight || it->prio != p || now_mono() - it->sent_at < it->rto) continue;
            con("[retrans] seq=%08" PRIx32 " %s p%u, attempt %u",
                it->seq, type_name(it->type), it->prio, it->tries + 1);
            transmit(n, it);
            if (!n->link_up || g_quit || n->morse) return;
        }
    }

    int block = NPRIO;                                  /* highest priority in flight */
    for (spool_item_t *it = n->spool; it; it = it->next)
        if (it->in_flight && it->prio < block) block = it->prio;
    spool_item_t *best = NULL;                          /* oldest of the best level */
    for (spool_item_t *it = n->spool; it; it = it->next)
        if (!it->in_flight && it->prio < block && (!best || it->prio < best->prio)) best = it;
    /* TRANSAT-VISION frames come after alerts and chat (p0, p1) and take turns
     * with mail and files (p2, p3), so that video never starves the BBS. */
    if (best && best->prio <= 1) {
        transmit(n, best);
        return;
    }
    if (vision_has_data(n) && (!best || n->vis_turn)) {
        n->vis_turn = false;
        vision_send_next(n);
        return;
    }
    if (best) {
        transmit(n, best);
        n->vis_turn = true;
    }
}

/* ====================================================================
 * 13. Reception: CRC, HMAC, decryption, decompression, dispatch,
 *     recent deduplication, ACK; incoming file transfers
 * ==================================================================== */

static bool dedup_seen(const node_t *n, uint32_t seq)
{
    for (size_t i = 0; i < n->dedup_n; i++)
        if (n->dedup[i] == seq) return true;
    return false;
}

static void dedup_add(node_t *n, uint32_t seq)
{
    n->dedup[n->dedup_pos] = seq;
    n->dedup_pos = (n->dedup_pos + 1) % DEDUP_SIZE;
    if (n->dedup_n < DEDUP_SIZE) n->dedup_n++;
}

/* Authenticated ACK (HMAC), never spooled: seq = acknowledged frame, empty content */
static void send_ack(node_t *n, uint32_t seq)
{
    uint8_t frame[MAX_FRAME], nonce[NONCE_LEN];
    if (random_bytes(nonce, sizeof nonce) != 0) die("randomness unavailable (/dev/urandom)");
    size_t len = frame_encode(&n->keys, T_ACK, 0, seq, (uint32_t)time(NULL), nonce, NULL, 0, frame);
    if (link_send(n, frame, len) == 0) n->st.tx_acks++;
}

static void handle_ack(node_t *n, uint32_t seq)
{
    n->st.rx_acks++;
    spool_item_t *it = spool_take(n, seq);
    if (!it) return;                                    /* late or duplicate ACK */
    if (it->type == T_FILE_BLOCK) {
        unsigned left = 0;
        for (spool_item_t *s = n->spool; s; s = s->next)
            if (s->prio == 3) left++;
        if (left % 25 == 0) con("[file] block acknowledged, %u file frame(s) left", left);
    } else if (it->type == T_FILE_END) {
        con("[ack] seq=%08" PRIx32 " end of file acknowledged: outgoing transfer complete", seq);
    } else {
        con("[ack] seq=%08" PRIx32 " %s p%u acknowledged (%u attempt(s))",
            seq, type_name(it->type), it->prio, it->tries);
    }
    free(it);
}

static void sanitize_filename(const char *in, size_t n, char out[FILE_NAME_MAX + 1])
{
    size_t start = 0, j = 0;
    for (size_t i = 0; i < n; i++)
        if (in[i] == '/' || in[i] == '\\') start = i + 1;
    for (size_t i = start; i < n && j < FILE_NAME_MAX; i++) {
        char c = in[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '-' || c == '_';
        out[j++] = ok ? c : '_';
    }
    out[j] = '\0';
    if (j == 0) strcpy(out, "file");
    if (out[0] == '.') out[0] = '_';                    /* never hidden, never "." or ".." */
}

static void file_close(node_t *n)
{
    if (n->in.active) close(n->in.fd);
    n->in.active = false;
}

static void file_meta(node_t *n, const uint8_t *p, size_t len)
{
    rx_file_t *f = &n->in;
    if (len < 11 || len != 11u + p[10]) {
        n->st.rx_malformed++;
        con("[file] malformed metadata, ignored");
        return;
    }
    uint32_t id = get_be32(p), size = get_be32(p + 4);
    uint16_t nb = get_be16(p + 8);
    if (size > FILE_MAX || nb != (size + FILE_BLOCK - 1) / FILE_BLOCK) {
        con("[file] size refused (%" PRIu32 " B, limit %u B)", size, FILE_MAX);
        return;
    }
    if (f->active) {
        con("[file] transfer %s abandoned (new transfer), partial kept: %s",
            f->name, f->part_path);
        file_close(n);
    }
    memset(f, 0, sizeof *f);
    sanitize_filename((const char *)p + 11, p[10], f->name);
    int fd = -1;
    for (int k = 0; k < 100 && fd < 0; k++) {     /* an existing .part is never overwritten */
        if (k == 0) snprintf(f->part_path, sizeof f->part_path, "%s/files/%s.part", n->dir, f->name);
        else snprintf(f->part_path, sizeof f->part_path, "%s/files/%s.%d.part", n->dir, f->name, k);
        fd = open(f->part_path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (fd < 0 && errno != EEXIST) break;
    }
    if (fd < 0) {
        con("[file] cannot create %s: %s", f->part_path, strerror(errno));
        return;
    }
    f->fd = fd;
    f->id = id;
    f->size = size;
    f->nblocks = nb;
    f->active = true;
    con("[file] receiving %s (%" PRIu32 " B, %u blocks) -> %s", f->name, size, nb, f->part_path);
}

static void file_block(node_t *n, const uint8_t *p, size_t len)
{
    rx_file_t *f = &n->in;
    if (len < 6) {
        n->st.rx_malformed++;
        return;
    }
    uint32_t id = get_be32(p);
    unsigned idx = get_be16(p + 4);
    size_t dlen = len - 6;
    if (!f->active || id != f->id) {
        n->st.rx_orphans++;
        con("[file] orphan block %u (unknown transfer %08" PRIx32 "), acknowledged and ignored", idx, id);
        return;
    }
    if (idx >= f->nblocks ||
        dlen != (idx + 1u == f->nblocks ? f->size - (size_t)idx * FILE_BLOCK : FILE_BLOCK)) {
        n->st.rx_malformed++;
        con("[file] invalid block %u, ignored", idx);
        return;
    }
    if (pwrite(f->fd, p + 6, dlen, (off_t)idx * FILE_BLOCK) != (ssize_t)dlen || fsync(f->fd) != 0) {
        con("[file] write %s: %s, transfer abandoned", f->part_path, strerror(errno));
        file_close(n);
        return;
    }
    if (!(f->got[idx / 8] & (1u << (idx % 8)))) {
        f->got[idx / 8] |= (uint8_t)(1u << (idx % 8));
        f->received++;
        if (f->received * 10u / f->nblocks != (f->received - 1u) * 10u / f->nblocks) {
            char bar[PBAR_W + 1];
            progress_bar(f->received, f->nblocks, bar);
            con("[file] %s [%s] %u/%u blocks", f->name, bar, f->received, f->nblocks);
        }
    }
}

static void file_end(node_t *n, const uint8_t *p, size_t len)
{
    rx_file_t *f = &n->in;
    char final[160], hex[65];
    uint8_t digest[32], buf[4096];
    sha256_ctx c;
    off_t off = 0;
    ssize_t r;
    if (len != 4 + 32) {
        n->st.rx_malformed++;
        return;
    }
    if (!f->active || get_be32(p) != f->id) {
        n->st.rx_orphans++;
        con("[file] orphan end of transfer, acknowledged and ignored");
        return;
    }
    if (f->received != f->nblocks) {
        con("[file] %s incomplete (%u/%u blocks), partial kept: %s",
            f->name, f->received, f->nblocks, f->part_path);
        file_close(n);
        return;
    }
    sha256_init(&c);
    while ((r = pread(f->fd, buf, sizeof buf, off)) > 0) {
        sha256_update(&c, buf, (size_t)r);
        off += r;
    }
    sha256_final(&c, digest);
    to_hex(digest, 32, hex);
    fsync(f->fd);
    if (r < 0 || (uint64_t)off != f->size || !ct_equal(digest, p + 4, 32)) {
        con("[file] %s: SHA256 mismatch (%s), partial kept: %s", f->name, hex, f->part_path);
        file_close(n);
        return;
    }
    snprintf(final, sizeof final, "%s/files/%s", n->dir, f->name);
    bool placed = false;
    if (link(f->part_path, final) == 0) {               /* fails if the name already exists */
        unlink(f->part_path);
        placed = true;
    } else if (errno != EEXIST) {                       /* file system without hard links */
        struct stat st;
        if (lstat(final, &st) != 0 && rename(f->part_path, final) == 0) placed = true;
    }
    if (placed) {
        char dpath[48];
        snprintf(dpath, sizeof dpath, "%s/files", n->dir);
        int dfd = open(dpath, O_RDONLY);                /* the new name, durably (best effort) */
        if (dfd >= 0) {
            fsync(dfd);
            close(dfd);
        }
        con("[file] %s received, SHA256 ok -> %s", f->name, final);
        log_line(n, "files.log", "%s %" PRIu32 " B sha256=%s", final, f->size, hex);
    } else {
        con("[file] %s received, SHA256 ok, name already taken: kept as %s", f->name, f->part_path);
        log_line(n, "files.log", "%s %" PRIu32 " B sha256=%s (collision)", f->part_path, f->size, hex);
    }
    con("[file] SHA256 %s", hex);
    file_close(n);
}

static void show_text(node_t *n, uint8_t type, uint32_t seq, uint32_t ts, const uint8_t *p, size_t len)
{
    const char *label = "MAIL", *file = "inbox.log", *how = "sent";
    char disp[MAX_RAW + 1], when[24], esc[4 * MAX_RAW + 1];
    switch (type) {
    case T_BULLETIN: label = "BULLETIN"; file = "bulletins.log"; break;
    case T_ALERT:    label = "ALERT";    file = "alerts.log";    break;
    case T_ALIVE:    label = "ALIVE";    file = "registry.log";  break;
    case T_CHAT:     label = "CHAT";     file = "chat.log";      break;
    default: break;
    }
    if (ts == 0) {                      /* M-frames carry no timestamp: reception time */
        ts = (uint32_t)time(NULL);
        how = "received";
    }
    sanitize_display(p, len, disp, sizeof disp);
    log_escape(p, len, esc, sizeof esc);
    fmt_time(ts, when);
    if (type == T_ALERT)
        con("\a!!! ALERT !!! seq=%08" PRIx32 " %s %s: %s", seq, how, when, disp);
    else
        con("[%s] seq=%08" PRIx32 " %s %s: %s", label, seq, how, when, disp);
    log_line(n, file, "seq=%08" PRIx32 " %s=%s %s", seq, how, when, esc);
}

/* Duplicate (its ACK was lost): true if already delivered */
static bool rx_duplicate(node_t *n, uint8_t type, uint32_t seq)
{
    if (!dedup_seen(n, seq)) return false;
    n->st.rx_dup++;
    con("[rx] duplicate seq=%08" PRIx32 " (%s), acknowledged again", seq, type_name(type));
    return true;
}

/* Shared by the binary link, the Morse line and the paper telegrams: the
 * content is shown and written durably; the caller then acknowledges.
 * ts = 0: no sender timestamp (TRANSAT-MORSE). */
static void rx_deliver(node_t *n, uint8_t type, uint32_t seq, uint32_t ts, const uint8_t *p, size_t len, bool opened)
{
    if (!opened) {
        n->st.rx_malformed++;
        con("[rx] seq=%08" PRIx32 ": decompression failed, frame ignored", seq);
    } else {
        switch (type) {
        case T_FILE_META:  file_meta(n, p, len);  break;
        case T_FILE_BLOCK: file_block(n, p, len); break;
        case T_FILE_END:   file_end(n, p, len);   break;
        default:           show_text(n, type, seq, ts, p, len); break;
        }
    }
    dedup_add(n, seq);
}

static void handle_frame(node_t *n, const uint8_t *b, const frame_hdr_t *h)
{
    uint8_t plain[MAX_RAW];
    n->st.rx_frames++;
    if (h->type == T_ACK) {
        handle_ack(n, h->seq);
        return;
    }
    if (!rx_duplicate(n, h->type, h->seq)) {
        bool ok = frame_open(&n->keys, b, h, plain) == 0;
        rx_deliver(n, h->type, h->seq, h->ts ? h->ts : 1u, plain, h->rawlen, ok);
    }
    send_ack(n, h->seq);       /* after the durable writes (logs, file blocks) */
}

/* Stream parsing: find AA 55 (BBS frame) or A5 5A (TRANSAT-VISION frame),
 * plausible header, CRC, then HMAC */
static void rx_process(node_t *n)
{
    size_t pos = 0;
    while (n->link_up && n->rxlen - pos >= 2) {
        const uint8_t *b = n->rx + pos;
        size_t avail = n->rxlen - pos;
        frame_hdr_t h;
        if (b[0] == VMAGIC0 && b[1] == VMAGIC1) {
            if (avail < VHDR_LEN) break;
            unsigned vt = b[2] >> 4, vl = b[6];
            if (vt < V_START || vt > V_STOP || (b[2] & 0x0Eu) || vl > VMAX_PAYLOAD) {
                n->st.rx_malformed++;
                pos++;
                continue;
            }
            size_t vtotal = VOVERHEAD + vl;
            if (avail < vtotal) break;
            if (crc16_ccitt(b, vtotal - VCRC_LEN) != get_be16(b + vtotal - VCRC_LEN)) {
                n->st.rx_crc++;
                con("[rx] CRC invalid (%zu B vision frame), resynchronising", vtotal);
                pos++;
                continue;
            }
            vision_rx_frame(n, b, vtotal);
            if (!n->link_up) return;
            pos += vtotal;
            continue;
        }
        if (b[0] != MAGIC0 || b[1] != MAGIC1) { pos++; continue; }
        if (avail < HDR_LEN) break;
        if (frame_header_parse(b, &h) != 0) {
            n->st.rx_malformed++;
            pos++;
            continue;
        }
        size_t total = FRAME_OVERHEAD + h.clen;
        if (avail < total) break;
        int v = frame_verify(&n->keys, b, total);
        if (v == FR_CRC) {
            n->st.rx_crc++;
            con("[rx] CRC invalid (%zu B), resynchronising", total);
            pos++;
            continue;
        }
        if (v == FR_MAC) {
            n->st.rx_mac++;
            con("[rx] HMAC invalid (different key or forgery), frame rejected");
            pos += total;
            continue;
        }
        handle_frame(n, b, &h);
        if (!n->link_up) return;                        /* link_close emptied the buffer */
        pos += total;
    }
    if (!n->link_up) return;
    memmove(n->rx, n->rx + pos, n->rxlen - pos);
    n->rxlen -= pos;
}

static void link_read(node_t *n)
{
    if (n->morse) {
        uint8_t b[512];
        ssize_t r = read(n->link_fd, b, sizeof b);
        if (r > 0) {
            n->st.rx_bytes += (unsigned long)r;
            n->last_rx = now_mono();
            morse_rx_bytes(n, b, (size_t)r);
        } else if (r == 0) {
            if (n->mode != MODE_SERIAL) link_close(n, "closed by peer");
        } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            link_close(n, strerror(errno));
        }
        return;
    }
    size_t off = n->rxlen;
    if (off >= sizeof n->rx) off = n->rxlen = 0;     /* never: rx_process keeps less than one frame */
    ssize_t r = read(n->link_fd, &n->rx[off], sizeof n->rx - off);
    if (r > 0) {
        n->rxlen += (size_t)r;
        n->st.rx_bytes += (unsigned long)r;
        n->last_rx = now_mono();
        rx_process(n);
    } else if (r == 0) {
        if (n->mode != MODE_SERIAL) link_close(n, "closed by peer");
    } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        link_close(n, strerror(errno));
    }
}

/* Silence in the middle of a frame (corrupted length): skip one byte */
static void rx_gap_check(node_t *n)
{
    if (!n->link_up || n->rxlen == 0 || n->morse) return;
    if (now_mono() - n->last_rx < 2.0 + frame_time(n, 64)) return;
    memmove(n->rx, n->rx + 1, n->rxlen - 1);
    n->rxlen--;
    n->last_rx = now_mono();
    rx_process(n);
}

/* ====================================================================
 * 14. Console commands: boxed menu, numeric shortcuts, status panel
 * ==================================================================== */

static void mode_desc(const node_t *n, char *out, size_t cap)
{
    switch (n->mode) {
    case MODE_SERVER: snprintf(out, cap, "server 127.0.0.1:%s", n->port); break;
    case MODE_CLIENT: snprintf(out, cap, "client %s:%s", n->host, n->port); break;
    case MODE_SERIAL: snprintf(out, cap, "serial %s", n->serial_dev); break;
    case MODE_PAPER:  snprintf(out, cap, "paper telegrams, no line"); break;
    default:          snprintf(out, cap, "?"); break;
    }
}


/* Menu shown at start-up and by "help" or "8" */
static void cmd_help(const node_t *n)
{
    char desc[320], line[400];
    mode_desc(n, desc, sizeof desc);
    prompt_hide();
    box_rule('=');
    box_text(A_TITLE, "  TransatBBS V1.2  -  peer-to-peer BBS for slow or noisy links");
    if (n->morse || n->mode == MODE_PAPER) {
        snprintf(line, sizeof line, "  node %s  |  %s  |  key check %s", n->id, desc, n->keys.kc);
        box_text(A_BOLD, line);
        line[0] = line[1] = ' ';
        morse_line_desc(n, line + 2, sizeof line - 2);
        box_text(A_BOLD, line);
    } else {
        snprintf(line, sizeof line, "  node %s  |  %s  |  %u baud  |  noise %u/10000",
                 n->id, desc, n->baud, n->noise);
        box_text(A_BOLD, line);
    }
    box_rule('-');
    for (size_t i = 0; i < MENU_N; i++) {
        const menu_entry_t *e = &MENU[i];
        printf("%s|%s  %s%c%s  %s%-9s%s%-13s %-38s %s%-6s%s   %s|%s\n",
               ansi(A_BOX), ansi(A_RESET), ansi(A_KEY), e->key, ansi(A_RESET), ansi(A_BOLD), e->cmd,
               ansi(A_RESET), e->args, e->desc, ansi(A_DIM), e->prio, ansi(A_RESET), ansi(A_BOX),
               ansi(A_RESET));
    }
    box_rule('-');
    box_text(A_DIM, "  Type a number or a command name. A number alone asks for the text.");
    box_rule('=');
    prompt_draw();
    fflush(stdout);
}

static void cmd_status(const node_t *n)
{
    unsigned cnt[NPRIO] = {0}, total = 0, shown = 0;
    char desc[320], v[400], title[48], bar[PBAR_W + 1];
    double now = now_mono();
    for (const spool_item_t *it = n->spool; it; it = it->next) {
        cnt[it->prio]++;
        total++;
    }
    mode_desc(n, desc, sizeof desc);
    prompt_hide();
    snprintf(title, sizeof title, "STATUS  node %s", n->id);
    box_title(title);
    snprintf(v, sizeof v, "%s  |  %s  |  next seq %08" PRIx32,
             n->link_up ? "connected" : "disconnected", desc, n->next_seq);
    box_row("link", n->link_up ? A_OK : A_BAD, v);
    double ber = link_byte_error(n);
    if (n->morse || n->mode == MODE_PAPER) morse_status(n);
    else if (ber < 0) snprintf(v, sizeof v, "%u baud 8N1 | noise %u/10000 | measured errors: n/a", n->baud, n->noise);
    else snprintf(v, sizeof v, "%u baud 8N1 | noise %u/10000 | measured byte errors %.2f%%",
                  n->baud, n->noise, ber * 100.0);
    if (!n->morse && n->mode != MODE_PAPER) box_row("line", "", v);
    snprintf(v, sizeof v, "%u frame(s) [p0 Z=%u p1 O=%u p2 P=%u p3 R=%u] in %s/spool",
             total, cnt[0], cnt[1], cnt[2], cnt[3], n->dir);
    box_row("spool", "", v);
    for (const spool_item_t *it = n->spool; it; it = it->next) {
        if (!it->in_flight) continue;
        double left = it->rto - (now - it->sent_at);
        snprintf(v, sizeof v, "seq=%08" PRIx32 " %s p%u, attempt %u, retransmit in %.1f s",
                 it->seq, type_name(it->type), it->prio, it->tries, left > 0 ? left : 0.0);
        box_row(shown++ ? "" : "in flight", "", v);
    }
    if (!shown) box_row("in flight", "", "none");
    snprintf(v, sizeof v, "%lu frame(s), %lu retransmission(s), %lu ACK(s), %lu B",
             n->st.tx_frames, n->st.tx_retrans, n->st.tx_acks, n->st.tx_bytes);
    box_row("sent", "", v);
    snprintf(v, sizeof v, "%lu valid frame(s) incl. %lu ACK(s), %lu B",
             n->st.rx_frames, n->st.rx_acks, n->st.rx_bytes);
    box_row("received", "", v);
    snprintf(v, sizeof v, "CRC %lu | HMAC %lu | malformed %lu | duplicates %lu | orphans %lu",
             n->st.rx_crc, n->st.rx_mac, n->st.rx_malformed, n->st.rx_dup, n->st.rx_orphans);
    box_row("rejected", "", v);
    if (n->in.active) {
        progress_bar(n->in.received, n->in.nblocks, bar);
        snprintf(v, sizeof v, "%s [%s] %u/%u blocks", n->in.name, bar, n->in.received, n->in.nblocks);
    } else {
        strcpy(v, "none");
    }
    box_row("incoming", "", v);
    if (cnt[3]) snprintf(v, sizeof v, "%u file frame(s) queued", cnt[3]);
    else strcpy(v, "none");
    box_row("outgoing", "", v);
    vision_status(n);
    box_rule('=');
    prompt_draw();
    fflush(stdout);
}

static void cmd_text(node_t *n, uint8_t type, const char *text)
{
    size_t len = strlen(text);
    if (len == 0) {
        con("[console] missing text: %s <text>", type_name(type));
        return;
    }
    if (len > MAX_TEXT) {
        con("[console] text too long (%zu B, max %u)", len, MAX_TEXT);
        return;
    }
    spool_item_t *it = spool_add(n, type, (const uint8_t *)text, len);
    if (!it) return;
    if (it->frame[OFF_FLAGS] & FLAG_LZ77)
        con("[spool] %s seq=%08" PRIx32 " p%u queued: %zu B -> %u B LZ77, frame %u B",
            type_name(type), it->seq, it->prio, len, get_be16(it->frame + OFF_CLEN), it->len);
    else
        con("[spool] %s seq=%08" PRIx32 " p%u queued: %zu B, frame %u B",
            type_name(type), it->seq, it->prio, len, it->len);
    char esc[4 * MAX_TEXT + 1];
    log_escape((const uint8_t *)text, len, esc, sizeof esc);
    log_line(n, "sent.log", "%s seq=%08" PRIx32 " %s", type_name(type), it->seq, esc);
    if (n->morse || n->mode == MODE_PAPER) morse_queued(n, it);
}

/* Metadata, 256-byte blocks, then end with SHA256, all at priority 3 */
static void cmd_file(node_t *n, const char *path)
{
    struct stat st;
    uint8_t digest[32], pl[MAX_RAW];
    char name[FILE_NAME_MAX + 1], hex[65];
    uint32_t id;
    size_t got = 0;
    unsigned queued = 0;

    if (!*path) {
        con("[console] usage: file <path>");
        return;
    }
    if (stat(path, &st) == 0 && !S_ISREG(st.st_mode)) {   /* never block on a FIFO or a device */
        con("[file] %s: not a regular file", path);
        return;
    }
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        con("[file] %s: %s", path, strerror(errno));
        return;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        con("[file] %s: not a regular file", path);
        close(fd);
        return;
    }
    if (st.st_size > (off_t)FILE_MAX) {
        con("[file] %s: %lld B, limit 200 KiB (%u B)", path, (long long)st.st_size, FILE_MAX);
        close(fd);
        return;
    }
    size_t size = (size_t)st.st_size;
    uint8_t *data = malloc(size ? size : 1);
    if (!data) die("out of memory");
    while (got < size) {
        ssize_t r = read(fd, data + got, size - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != size) {
        con("[file] incomplete read of %s", path);
        free(data);
        return;
    }
    sha256(data, size, digest);
    to_hex(digest, 32, hex);
    if (random_bytes(&id, sizeof id) != 0) die("randomness unavailable (/dev/urandom)");
    sanitize_filename(path, strlen(path), name);
    unsigned nb = (unsigned)((size + FILE_BLOCK - 1) / FILE_BLOCK);
    size_t nl = strlen(name);
    size_t need = (size_t)nb * (FRAME_OVERHEAD + 6 + FILE_BLOCK) + 2 * FRAME_OVERHEAD + 11 + nl + 36;
    if (!spool_room(n, nb + 2u, need)) {               /* all or nothing */
        con("[file] %s: spool quota exceeded (needs %u frames, up to %zu B; spool holds %zu frame(s), "
            "%zu B; limits %u frames, %u B)", name, nb + 2u, need, n->spool_n, n->spool_bytes,
            SPOOL_MAX_FRAMES, SPOOL_MAX_BYTES);
        free(data);
        return;
    }
    bool est = n->morse || n->mode == MODE_PAPER;
    double air = 0;
    size_t letters = 0;
    spool_item_t *it;

    put_be32(pl, id);
    put_be32(pl + 4, (uint32_t)size);
    put_be16(pl + 8, (uint16_t)nb);
    pl[10] = (uint8_t)nl;
    memcpy(pl + 11, name, nl);
    bool ok = (it = spool_add(n, T_FILE_META, pl, 11 + nl)) != NULL;
    if (ok && est) air += morse_item_air(n, it, &letters);
    for (unsigned i = 0; ok && i < nb; i++) {
        size_t off = (size_t)i * FILE_BLOCK;
        size_t dl = size - off < FILE_BLOCK ? size - off : FILE_BLOCK;
        put_be32(pl, id);
        put_be16(pl + 4, (uint16_t)i);
        memcpy(pl + 6, data + off, dl);
        ok = (it = spool_add(n, T_FILE_BLOCK, pl, 6 + dl)) != NULL;
        if (ok) queued++;
        if (ok && est) air += morse_item_air(n, it, &letters);
    }
    if (ok) {
        put_be32(pl, id);
        memcpy(pl + 4, digest, 32);
        ok = (it = spool_add(n, T_FILE_END, pl, 36)) != NULL;
        if (ok && est) air += morse_item_air(n, it, &letters);
    }
    free(data);
    if (!ok) {
        con("[file] %s: incomplete spool (%u/%u blocks queued), partial entries kept",
            name, queued, nb);
        return;
    }
    con("[file] %s: %zu B, meta + %u block(s) + end queued (p3)", name, size, nb);
    con("[file] SHA256 %s", hex);
    log_line(n, "sent.log", "file %s %zu B sha256=%s", name, size, hex);
    if (est) {
        con("[morse] file %s: %u frame(s), %zu letters, about %.0f s (%.1f h) at %u WPM", name, nb + 2u,
            letters, air, air / 3600.0, n->wpm);
        if (air > 3600.0) con("[morse] warning: more than one hour of Morse for this file");
    }
}

/* Runs a menu entry; 'asked' is true when 'arg' answers an "id/cmd> " prompt */
static void run_command(node_t *n, const menu_entry_t *e, const char *arg, bool asked)
{
    if (e->ask && !*arg) {
        if (asked) {
            con("[console] cancelled");
        } else {
            g_con.ask = e;
            con("[console] %s: type %s (empty line cancels)", e->cmd, e->ask);
        }
        return;
    }
    switch (e->key) {
    case '0': g_quit = 1;                     break;
    case '1': cmd_status(n);                  break;
    case '2': cmd_text(n, T_MAIL, arg);       break;
    case '3': cmd_text(n, T_BULLETIN, arg);   break;
    case '4': cmd_text(n, T_ALERT, arg);      break;
    case '5': cmd_text(n, T_ALIVE, arg);      break;
    case '6': cmd_text(n, T_CHAT, arg);       break;
    case '7': cmd_file(n, arg);               break;
    case '9': cmd_vision(n, arg);             break;
    case 't': cmd_telegram(n, arg);           break;
    case 'r': cmd_copy(n, arg);               break;
    default:  cmd_help(n);                    break;
    }
}

/* "mail Hello", "2 Hello", or "2" then the text on the next prompt */
static void handle_command(node_t *n, char *line)
{
    const menu_entry_t *e = NULL;
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == ' ' || line[len - 1] == '\t'))
        line[--len] = '\0';
    while (*line == ' ' || *line == '\t') line++;
    if (g_con.ask && g_con.ask->key == 'r') {           /* copying a telegram, line by line */
        g_con.ask = NULL;
        cmd_copy(n, line);
        return;
    }
    if (g_con.ask) {
        e = g_con.ask;
        g_con.ask = NULL;
        run_command(n, e, line, true);
        return;
    }
    if (!*line) return;
    if (line[0] == '=') {                               /* a pasted telegram */
        cmd_copy(n, line);
        return;
    }
    if (!strncmp(line, "NR ", 3) || !strncmp(line, "ACK NR ", 7) || !strncmp(line, "TRANSAT PAPER KEY", 17)) {
        con("[paper] telegram header line, not needed: type or paste the groups from = to +");
        return;
    }
    char *arg = strchr(line, ' ');
    if (arg) {
        *arg++ = '\0';
        while (*arg == ' ') arg++;
    } else {
        arg = line + strlen(line);
    }
    const char *cmd = line;
    if (!strcmp(cmd, "exit")) cmd = "quit";
    else if (!strcmp(cmd, "?") || !strcmp(cmd, "menu")) cmd = "help";
    for (size_t i = 0; i < MENU_N && !e; i++)
        if ((cmd[0] == MENU[i].key && cmd[1] == '\0') || !strcmp(cmd, MENU[i].cmd)) e = &MENU[i];
    if (!e) {
        con("[console] unknown command: %s (8 or help shows the menu)", line);
        return;
    }
    run_command(n, e, arg, false);
}

/* Executes the lines completed by the editor, then shows the prompt again */
static void con_service(node_t *n)
{
    char line[sizeof g_con.line];
    con_pump();
    while (g_con.ready && !g_quit) {
        bool over = g_con.overflow;
        memcpy(line, g_con.line, g_con.len);
        line[g_con.len] = '\0';
        g_con.len = 0;
        g_con.ready = g_con.overflow = false;
        if (over) {
            g_con.ask = NULL;
            con("[console] line too long, ignored (max %u B of text)", MAX_TEXT);
        } else {
            handle_command(n, line);
        }
        prompt_draw();
        con_pump();
    }
}

/* ====================================================================
 * 15. Initialisation and main loop (single thread, poll)
 * ==================================================================== */

static void usage(void)
{
    fputs("TransatBBS V1.2 -- peer-to-peer BBS for slow or noisy links\n"
          "Usage:\n"
          "  transat_bbs --node ID (--server PORT | --client HOST:PORT | --serial DEVICE | --paper)\n"
          "              --key-file secret.key [--baud N] [--noise N] [--vision-size WxH] [--no-color]\n"
          "              [--morse WPM [--ook | --keying rts|dtr [--sense cts|dsr|dcd] [--sense-invert]]]\n"
          "  transat_bbs --gen-key secret.key\n"
          "  transat_bbs --vision-encode IN.pgm OUT.pgm [--baud N] [--noise N] [--vision-size WxH]\n"
          "  transat_bbs --key-file F --tg-encode TYPE SEQ SALT TEXT | --tg-decode\n"
          "  transat_bbs --key-print F | --key-import F\n"
          "  transat_bbs --selftest\n"
          "Options:\n"
          "  --node ID        identifier [A-Za-z0-9_-]{1,16}, data in data_ID/\n"
          "  --server PORT    TCP listen on 127.0.0.1 only\n"
          "  --client H:P     TCP connection to the server\n"
          "  --serial DEVICE  8N1 serial port, e.g. /dev/ttyUSB0\n"
          "  --paper          no line: frames leave as printed telegrams (telegram) and\n"
          "                   arrive typed in (copy)\n"
          "  --baud N         simulated (TCP) or real (serial) rate, default 1200 (TCP: 25..115200)\n"
          "  --noise N        corrupted bytes per 10000 sent (0..10000), default 0;\n"
          "                   Morse line: letters dropped, changed or added per 10000\n"
          "  --key-file F     pre-shared key: exactly 32 random bytes\n"
          "  --morse WPM      TRANSAT-MORSE line, 5..200 words per minute: Morse text\n"
          "                   (letters paced at WPM) with Reed-Solomon FEC\n"
          "  --ook            with --server/--client: keyed line simulation, one byte per\n"
          "                   key transition (0x31 down, 0x30 up), timing decoder\n"
          "  --keying L       with --serial: key the line with RTS or DTR (a real key/tone keyer)\n"
          "  --sense L        with --keying: line read for reception, CTS (default), DSR or DCD\n"
          "  --sense-invert   the sensed line is active low\n"
          "  --vision-size WxH size of the TRANSAT-VISION images sent, default 64x48 (max 128x96)\n"
          "  --no-color       no ANSI colours (the NO_COLOR variable does the same)\n"
          "  --gen-key F      create a new random 32-byte key file (mode 0600) and exit\n"
          "  --vision-encode I O  progressive coding of image I offline: bytes, airtime and\n"
          "                   error per pass, O = the image the receiver ends with\n"
          "  --tg-encode TYPE SEQ SALT TEXT  print the Morse wire text of one frame\n"
          "                   (TYPE mail|bulletin|alert|alive|chat|ack, SEQ hex, SALT 8 hex)\n"
          "  --tg-decode      decode Morse wire text from stdin, one result line per frame\n"
          "  --key-print F    print key F as a paper key sheet (Morse groups with FEC)\n"
          "  --key-import F   read a paper key sheet from stdin into the new key file F\n"
          "  --selftest       RFC 8439, FIPS 180-4, RFC 4231, CRC, LZ77, frame, VISION, MORSE vectors\n"
          "Console: 1-9/0 or names; 9 = vision image F.pgm | video SRC | test | show | stop\n"
          "  t = telegram [seq], r = copy (= groups +): paper telegrams, in every mode\n"
          "  video SRC reads a stream of PGM/PPM frames, e.g. a FIFO fed by a webcam:\n"
          "  mkfifo cam.fifo\n"
          "  ffmpeg -f v4l2 -i /dev/video0 -vf fps=2,scale=-2:120,format=gray -f image2pipe -c:v pgm -y cam.fifo\n",
          stderr);
}

static unsigned long parse_num(const char *opt, const char *v, unsigned long lo, unsigned long hi)
{
    char *end;
    errno = 0;
    unsigned long x = strtoul(v, &end, 10);
    if (errno || end == v || *end || x < lo || x > hi)
        die("%s: invalid value '%s' (%lu..%lu)", opt, v, lo, hi);
    return x;
}

static void read_key_raw(const char *path, uint8_t psk[KEY_LEN])
{
    struct stat st;
    int fd = open(path, O_RDONLY);
    if (fd < 0) die("key %s: %s", path, strerror(errno));
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) die("key %s: not a regular file", path);
    if (st.st_size != (off_t)KEY_LEN)
        die("key %s: %lld bytes, exactly 32 are required (create one with --gen-key FILE)",
            path, (long long)st.st_size);
    if (st.st_mode & 077)
        fprintf(stderr, "transat_bbs: warning: %s is readable by group or others (chmod 600)\n", path);
    if (read(fd, psk, KEY_LEN) != (ssize_t)KEY_LEN) die("cannot read key %s", path);
    close(fd);
}

static void load_key(const char *path, keys_t *k)
{
    uint8_t psk[KEY_LEN];
    read_key_raw(path, psk);
    keys_derive(psk, k);
    secure_zero(psk, sizeof psk);
}

static void make_dir(const char *p)
{
    if (mkdir(p, 0700) != 0 && errno != EEXIST) die("mkdir %s: %s", p, strerror(errno));
}

/* --gen-key: 32 random bytes in a new file created with mode 0600 */
static void gen_key(const char *path)
{
    uint8_t psk[KEY_LEN];
    if (random_bytes(psk, sizeof psk) != 0) die("randomness unavailable (/dev/urandom)");
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) die("key %s: %s", path, strerror(errno));
    bool ok = write(fd, psk, KEY_LEN) == (ssize_t)KEY_LEN && fsync(fd) == 0;
    keys_t k;
    keys_derive(psk, &k);
    secure_zero(psk, sizeof psk);
    if (close(fd) != 0 || !ok) {
        unlink(path);
        die("cannot write key %s", path);
    }
    printf("32-byte key written to %s (mode 0600), key check %s.\n"
           "Copy it to the other station out of band and never publish it.\n", path, k.kc);
    secure_zero(&k, sizeof k);
}

int main(int argc, char **argv)
{
    static node_t node;
    node_t *n = &node;
    const char *key_file = NULL, *venc_in = NULL, *venc_out = NULL, *keying = NULL, *sense = NULL;
    char path[48], **tg_enc = NULL;
    bool no_color = false, tg_dec = false, paper = false;

    n->baud = 1200;
    n->listen_fd = -1;
    n->link_fd = -1;
    n->vis_w = 64;
    n->vis_h = 48;
    n->vtx.fd = -1;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--selftest")) return selftest() ? 1 : 0;
        if (!strcmp(a, "--help") || !strcmp(a, "-h")) { usage(); return 0; }
        if (!strcmp(a, "--no-color")) { no_color = true; continue; }
        if (!strcmp(a, "--gen-key")) {
            if (i + 1 >= argc) die("--gen-key: file name expected");
            gen_key(argv[i + 1]);
            return 0;
        }
        if (!strcmp(a, "--key-print") || !strcmp(a, "--key-import")) {
            if (i + 1 >= argc) die("%s: file name expected", a);
            return !strcmp(a, "--key-print") ? tool_key_print(argv[i + 1]) : tool_key_import(argv[i + 1]);
        }
        if (!strcmp(a, "--tg-encode")) {
            if (i + 4 >= argc) die("--tg-encode: TYPE SEQ SALT TEXT expected");
            tg_enc = argv + i + 1;
            i += 4;
            continue;
        }
        if (!strcmp(a, "--tg-decode")) { tg_dec = true; continue; }
        if (!strcmp(a, "--ook")) { n->ook = true; continue; }
        if (!strcmp(a, "--sense-invert")) { n->sense_invert = true; continue; }
        if (!strcmp(a, "--paper")) {
            if (n->mode != MODE_NONE) die("only one mode among --server, --client, --serial, --paper");
            n->mode = MODE_PAPER;
            paper = true;
            continue;
        }
        if (!strcmp(a, "--vision-encode")) {
            if (i + 2 >= argc) die("--vision-encode: IN.pgm OUT.pgm expected");
            venc_in = argv[++i];
            venc_out = argv[++i];
            continue;
        }
        if (i + 1 >= argc) { usage(); die("unknown option or missing value: %s", a); }
        const char *v = argv[++i];
        if (!strcmp(a, "--node")) {
            size_t l = strlen(v);
            if (l < 1 || l > 16 || strspn(v, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != l)
                die("--node: identifier [A-Za-z0-9_-]{1,16} expected");
            memcpy(n->id, v, l + 1);
        } else if (!strcmp(a, "--server") || !strcmp(a, "--client") || !strcmp(a, "--serial")) {
            if (n->mode != MODE_NONE) die("only one mode among --server, --client, --serial, --paper");
            if (!strcmp(a, "--server")) {
                n->mode = MODE_SERVER;
                snprintf(n->port, sizeof n->port, "%lu", parse_num(a, v, 1, 65535));
            } else if (!strcmp(a, "--client")) {
                const char *colon = strrchr(v, ':');
                if (!colon || colon == v || (size_t)(colon - v) >= sizeof n->host)
                    die("--client: HOST:PORT expected");
                memcpy(n->host, v, (size_t)(colon - v));
                n->host[colon - v] = '\0';
                n->mode = MODE_CLIENT;
                snprintf(n->port, sizeof n->port, "%lu", parse_num(a, colon + 1, 1, 65535));
            } else {
                n->mode = MODE_SERIAL;
                n->serial_dev = v;
            }
        } else if (!strcmp(a, "--baud")) {
            n->baud = (unsigned)parse_num(a, v, 25, 115200);
        } else if (!strcmp(a, "--vision-size")) {
            unsigned w = 0, h = 0;
            char extra;
            if (sscanf(v, "%ux%u%c", &w, &h, &extra) != 2 || w < 8 || h < 8 || w % 8 || h % 8 ||
                w > VIS_MAX_W || h > VIS_MAX_H)
                die("--vision-size: WxH expected, multiples of 8, max %ux%u", VIS_MAX_W, VIS_MAX_H);
            n->vis_w = (uint16_t)w;
            n->vis_h = (uint16_t)h;
        } else if (!strcmp(a, "--noise")) {
            n->noise = (unsigned)parse_num(a, v, 0, 10000);
        } else if (!strcmp(a, "--key-file")) {
            key_file = v;
        } else if (!strcmp(a, "--morse")) {
            n->wpm = (unsigned)parse_num(a, v, 5, 200);
            n->morse = true;
        } else if (!strcmp(a, "--keying")) {
            keying = v;
        } else if (!strcmp(a, "--sense")) {
            sense = v;
        } else {
            usage();
            die("unknown option: %s", a);
        }
    }
    if (venc_in) return vision_encode_tool(n, venc_in, venc_out);
    if (tg_enc || tg_dec) {
        if (!key_file) die("--tg-encode and --tg-decode need --key-file");
        return tg_enc ? tool_tg_encode(key_file, tg_enc) : tool_tg_decode(key_file);
    }
    if (!n->id[0] || n->mode == MODE_NONE || !key_file) {
        usage();
        die("--node, a mode (--server, --client, --serial or --paper) and --key-file are required");
    }
    if (paper && (n->ook || keying || sense || n->sense_invert)) die("--paper has no line: --ook and --keying are not used");
    if (paper && !n->wpm) n->wpm = 20;                  /* --morse WPM only sets the airtime estimates */
    if (paper) n->morse = false;
    if ((n->ook || keying || sense || n->sense_invert) && !n->morse)
        die("--ook, --keying, --sense and --sense-invert need --morse WPM");
    if (n->ook && n->mode == MODE_SERIAL) die("--ook simulates a keyed line over TCP; on --serial use --keying rts|dtr");
    if (keying && n->mode != MODE_SERIAL) die("--keying needs --serial (use --ook over TCP)");
    if ((sense || n->sense_invert) && !keying) die("--sense and --sense-invert need --keying");
    if (keying) {
#if defined(TIOCMGET) && defined(TIOCMBIS) && defined(TIOCMBIC) && defined(TIOCM_RTS) && defined(TIOCM_DTR) && \
    defined(TIOCM_CTS) && defined(TIOCM_DSR) && defined(TIOCM_CAR)
        if (!strcmp(keying, "rts"))      { n->key_line = TIOCM_RTS; n->key_line_name = 4; }
        else if (!strcmp(keying, "dtr")) { n->key_line = TIOCM_DTR; n->key_line_name = 5; }
        else die("--keying: rts or dtr expected");
        if (!sense || !strcmp(sense, "cts")) { n->sense_line = TIOCM_CTS; n->sense_line_name = 1; }
        else if (!strcmp(sense, "dsr"))      { n->sense_line = TIOCM_DSR; n->sense_line_name = 2; }
        else if (!strcmp(sense, "dcd"))      { n->sense_line = TIOCM_CAR; n->sense_line_name = 3; }
        else die("--sense: cts, dsr or dcd expected");
        n->ook = true;
#else
        die("--keying: modem control lines (TIOCMGET/TIOCMBIS) are not available on this system");
#endif
    }
    if (n->mode == MODE_SERIAL && baud_to_speed(n->baud) == B0)
        die("--baud %u: unsupported serial speed (50, 75, 110, 150, 200, 300, 1200, 9600...)", n->baud);

    load_key(key_file, &n->keys);
    snprintf(n->dir, sizeof n->dir, "data_%.16s", n->id);
    make_dir(n->dir);
    snprintf(path, sizeof path, "%.*s/spool", (int)sizeof n->dir - 1, n->dir);
    make_dir(path);
    snprintf(path, sizeof path, "%.*s/files", (int)sizeof n->dir - 1, n->dir);
    make_dir(path);
    snprintf(path, sizeof path, "%.*s/vision", (int)sizeof n->dir - 1, n->dir);
    make_dir(path);
    if (random_bytes(&n->noise_state, sizeof n->noise_state) != 0) die("randomness unavailable (/dev/urandom)");
    n->noise_state |= 1u;

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);
    atexit(key_release);

    con_init(n->id, no_color);
    cmd_help(n);
    seq_load(n);
    spool_load(n);
    if (n->mode == MODE_SERVER) tcp_listen(n);

    while (!g_quit) {
        struct pollfd pf[4];
        int np = 0, i_in = -1, i_link = -1, i_lst = -1, i_vid = -1;

        if (!n->link_up && n->mode != MODE_SERVER && n->mode != MODE_PAPER && now_mono() >= n->next_connect) {
            if (n->mode == MODE_CLIENT) tcp_connect(n);
            else serial_open(n);
            if (!n->link_up) n->next_connect = now_mono() + 3.0;
        }
        vision_tick(n);
        scheduler_tick(n);
        con_service(n);                       /* lines typed while a frame was being sent */
        if (g_quit) break;

        if (g_con.open)    { pf[np].fd = STDIN_FILENO; pf[np].events = POLLIN; pf[np].revents = 0; i_in = np++; }
        if (n->link_up)    { pf[np].fd = n->link_fd;   pf[np].events = POLLIN; pf[np].revents = 0; i_link = np++; }
        if (n->listen_fd >= 0) { pf[np].fd = n->listen_fd; pf[np].events = POLLIN; pf[np].revents = 0; i_lst = np++; }
        if (n->vtx.src == VSRC_STREAM && n->vtx.fd >= 0) {
            pf[np].fd = n->vtx.fd; pf[np].events = POLLIN; pf[np].revents = 0; i_vid = np++;
        }

        int wait_ms = 100;
        if (n->morse && n->ook && n->link_up) {              /* keyed line: gap timers, sense polling */
            double dit_ms = 1000.0 * morse_dit(n->wpm);
            wait_ms = (int)(n->mode == MODE_SERIAL ? dit_ms / 10 : dit_ms / 4);
            if (wait_ms < 2) wait_ms = 2;
            if (wait_ms > (n->mode == MODE_SERIAL ? 20 : 100)) wait_ms = n->mode == MODE_SERIAL ? 20 : 100;
        }
        int r = poll(pf, (nfds_t)np, wait_ms);
        if (r < 0) {
            if (errno == EINTR) continue;
            die("poll: %s", strerror(errno));
        }
        if (i_lst >= 0 && (pf[i_lst].revents & POLLIN)) tcp_accept(n);
        if (i_link >= 0 && n->link_up && pf[i_link].revents) {
            if (pf[i_link].revents & POLLIN) link_read(n);
            else link_close(n, "hang-up");
        }
        if (i_vid >= 0 && pf[i_vid].revents) vision_source_read(n);
        if (i_in >= 0 && pf[i_in].revents) {
            con_read();
            con_service(n);
        }
        rx_gap_check(n);
        morse_tick(n);
    }
    key_release();
    con_restore();

    unsigned left = 0;
    for (spool_item_t *it = n->spool; it;) {
        spool_item_t *next = it->next;
        free(it);
        it = next;
        left++;
    }
    if (n->in.active)
        con("[file] incoming transfer %s interrupted, partial kept: %s (resume not reliable)",
            n->in.name, n->in.part_path);
    file_close(n);
    vision_close(n);
    if (n->link_fd >= 0) close(n->link_fd);
    if (n->listen_fd >= 0) close(n->listen_fd);
    secure_zero(&n->keys, sizeof n->keys);
    con("[stop] node %s stopped, %u frame(s) kept in %s/spool", n->id, left, n->dir);
    return 0;
}

/* ====================================================================
 * 16. TRANSAT-VISION codec: progressive passes and 8x8 intra blocks
 *     Gray 8-bit images, sides multiples of 8 (max 128 x 96 = 192 blocks).
 *     Pass 0    4-bit mean of every 8x8 block: the thumbnail.
 *     Pass 1-3  means of 4x4 cells, 2x2 cells, then pixels, each one
 *               predicted from its parent cell, residual step 32.
 *     Pass 4-6  per-pixel refinement with steps 16, 8 and 4.
 *     Residuals: zero runs and values in Exp-Golomb codes (run-length +
 *     entropy coding). Encoder and decoder update the same reconstruction,
 *     so every pass refines exactly what the receiver displays.
 *     Motion mode codes each changed block "intra" (passes 0-3 of that
 *     block) with an adaptive step: 48, 32, 16 or 8 (quality 0 to 3).
 * ==================================================================== */

static const uint8_t VIS_CELL[VIS_PASSES] = { 8, 4, 2, 1, 1, 1, 1 };
static const uint8_t VIS_STEP[VIS_PASSES] = { 16, 32, 32, 32, 16, 8, 4 };
static const uint8_t VIS_QSTEP[4] = { 48, 32, 16, 8 };
static const char *const VIS_PASS_DESC[VIS_PASSES] = {
    "thumbnail, 8x8 means", "4x4 detail", "2x2 detail", "full resolution",
    "refinement, step 16", "refinement, step 8", "refinement, step 4 (best)"
};

typedef struct { uint8_t *buf; size_t cap, bit; bool err; } bitw_t;
typedef struct { const uint8_t *buf; size_t len, bit; bool err; } bitr_t;

static void bw_put(bitw_t *w, uint32_t v, unsigned nbits)
{
    while (nbits-- > 0) {
        size_t byte = w->bit >> 3;
        if (byte >= w->cap) { w->err = true; return; }
        if ((w->bit & 7u) == 0) w->buf[byte] = 0;
        if ((v >> nbits) & 1u) w->buf[byte] |= (uint8_t)(0x80u >> (w->bit & 7u));
        w->bit++;
    }
}

static void bw_ue(bitw_t *w, uint32_t v)                /* Exp-Golomb, order 0 */
{
    uint32_t x = v + 1;
    unsigned nb = 0;
    while ((x >> nb) > 1u) nb++;
    bw_put(w, 0, nb);
    bw_put(w, x, nb + 1);
}

static void bw_copy(bitw_t *w, const bitw_t *src)
{
    for (size_t i = 0; i < src->bit; i++) bw_put(w, (src->buf[i >> 3] >> (7u - (i & 7u))) & 1u, 1);
}

static uint32_t br_get(bitr_t *r, unsigned nbits)
{
    uint32_t v = 0;
    while (nbits-- > 0) {
        if (r->bit >= r->len * 8) { r->err = true; return 0; }
        v = (v << 1) | ((r->buf[r->bit >> 3] >> (7u - (r->bit & 7u))) & 1u);
        r->bit++;
    }
    return v;
}

static uint32_t br_ue(bitr_t *r)
{
    unsigned nb = 0;
    for (;;) {
        uint32_t b = br_get(r, 1);
        if (r->err) return 0;
        if (b) break;
        if (++nb > 20) { r->err = true; return 0; }
    }
    return ((1u << nb) | br_get(r, nb)) - 1u;
}

/* Residual list: ue(zero run), then the next non-zero value (+v -> 2v-2, -v -> 2v-1) */
static void vis_put_list(bitw_t *w, const int *q, unsigned n)
{
    unsigned pos = 0;
    while (pos < n) {
        unsigned run = 0;
        while (pos + run < n && q[pos + run] == 0) run++;
        bw_ue(w, run);
        pos += run;
        if (pos == n) break;
        int v = q[pos++];
        bw_ue(w, v > 0 ? (uint32_t)(2 * v - 2) : (uint32_t)(-2 * v - 1));
    }
}

static int vis_get_list(bitr_t *r, int *q, unsigned n)
{
    unsigned pos = 0;
    while (pos < n) {
        uint32_t run = br_ue(r);
        if (r->err || run > n - pos) return -1;
        for (uint32_t i = 0; i < run; i++) q[pos++] = 0;
        if (pos == n) break;
        uint32_t u = br_ue(r);
        if (r->err || u > 510) return -1;
        q[pos++] = (u & 1u) ? -(int)((u + 1) / 2) : (int)(u / 2 + 1);
    }
    return 0;
}

static int vis_quant(int d, int step)
{
    return d >= 0 ? (d + step / 2) / step : -((-d + step / 2) / step);
}

static uint8_t clamp_u8(int v) { return (uint8_t)(v < 0 ? 0 : v > 255 ? 255 : v); }

/* Codes (w != NULL, from orig) or decodes (r != NULL) pass 'pass' of block b;
 * rec is updated the same way on both sides. */
static int vis_block_pass(vimage_t *rec, const vimage_t *orig, unsigned b, unsigned pass, int step,
                          bitw_t *w, bitr_t *r)
{
    unsigned W = rec->w, bx = (b % (W / 8u)) * 8u, by = (b / (W / 8u)) * 8u;
    unsigned cell = VIS_CELL[pass], nc = 8u / cell, ncell = nc * nc, shift = 0;
    int q[64];
    while ((1u << shift) < cell * cell) shift++;
    if (pass == 0) {
        uint32_t v;
        if (w) {
            unsigned sum = 0;
            for (unsigned y = 0; y < 8; y++)
                for (unsigned x = 0; x < 8; x++) sum += orig->px[(by + y) * W + bx + x];
            v = ((sum + 32u) >> 6) >> 4;
            bw_put(w, v, 4);
        } else {
            v = br_get(r, 4);
            if (r->err) return -1;
        }
        for (unsigned y = 0; y < 8; y++) memset(rec->px + (by + y) * W + bx, (int)(v * 16u + 8u), 8);
        return 0;
    }
    if (w) {
        for (unsigned c = 0; c < ncell; c++) {
            unsigned cx = bx + (c % nc) * cell, cy = by + (c / nc) * cell, sum = 0;
            for (unsigned y = 0; y < cell; y++)
                for (unsigned x = 0; x < cell; x++) sum += orig->px[(cy + y) * W + cx + x];
            int target = (int)((sum + ((cell * cell) >> 1)) >> shift);
            q[c] = vis_quant(target - rec->px[cy * W + cx], step);
        }
        vis_put_list(w, q, ncell);
    } else if (vis_get_list(r, q, ncell) != 0) {
        return -1;
    }
    for (unsigned c = 0; c < ncell; c++) {
        unsigned cx = bx + (c % nc) * cell, cy = by + (c / nc) * cell;
        uint8_t v = clamp_u8(rec->px[cy * W + cx] + q[c] * step);
        for (unsigned y = 0; y < cell; y++) memset(rec->px + (cy + y) * W + cx, v, cell);
    }
    return 0;
}

/* Motion mode: one block coded on its own (passes 0-3) at quality q */
static int vis_block_intra(vimage_t *rec, const vimage_t *orig, unsigned b, unsigned q, bitw_t *w, bitr_t *r)
{
    for (unsigned p = 0; p < 4; p++)
        if (vis_block_pass(rec, orig, b, p, VIS_QSTEP[q & 3u], w, r) != 0) return -1;
    return 0;
}

/* Progressive image: every pass is cut into chunks of at most maxpay bytes:
 * index(2) pass(1) first block(1) count(1), then the bits of 'count'
 * consecutive blocks. A chunk can be decoded once its blocks have
 * received the previous passes. Returns the number of chunks (0: error). */
static unsigned vis_prog_build(const vimage_t *img, unsigned maxpay, vchunk_t **chunks_out,
                               uint8_t **pool_out, size_t *pool_len)
{
    static vimage_t rec;
    unsigned nb = (img->w / 8u) * (img->h / 8u), nchunks = 0, cap_chunks = 64;
    size_t cap_pool = 4096, used = 0;
    vchunk_t *ch = malloc(cap_chunks * sizeof *ch);
    uint8_t *pool = malloc(cap_pool), blkbuf[160], cur[VMAX_PAYLOAD];
    if (!ch || !pool || maxpay < VMIN_PAYLOAD || maxpay > VMAX_PAYLOAD) goto fail;
    rec.w = img->w;
    rec.h = img->h;
    memset(rec.px, 0, sizeof rec.px);
    for (unsigned p = 0; p < VIS_PASSES; p++) {
        bitw_t cw = { cur + 5, VMAX_PAYLOAD - 5, 0, false };
        unsigned first = 0, count = 0;
        for (unsigned b = 0; b <= nb; b++) {
            bitw_t bw = { blkbuf, sizeof blkbuf, 0, false };
            if (b < nb) {
                vis_block_pass(&rec, img, b, p, VIS_STEP[p], &bw, NULL);
                if (bw.err) goto fail;
            }
            if (count > 0 && (b == nb || 5 + (cw.bit + bw.bit + 7) / 8 > maxpay)) {
                size_t len = 5 + (cw.bit + 7) / 8;
                if (nchunks >= VIS_MAX_CHUNKS || cw.err) goto fail;
                if (nchunks == cap_chunks) {
                    vchunk_t *nc = realloc(ch, 2 * cap_chunks * sizeof *ch);
                    if (!nc) goto fail;
                    ch = nc;
                    cap_chunks *= 2;
                }
                if (used + len > cap_pool) {
                    uint8_t *np = realloc(pool, 2 * cap_pool);
                    if (!np) goto fail;
                    pool = np;
                    cap_pool *= 2;
                }
                put_be16(cur, (uint16_t)nchunks);
                cur[2] = (uint8_t)p;
                cur[3] = (uint8_t)first;
                cur[4] = (uint8_t)count;
                memcpy(pool + used, cur, len);
                ch[nchunks].off = (uint32_t)used;
                ch[nchunks].len = (uint16_t)len;
                ch[nchunks].pass = (uint8_t)p;
                ch[nchunks].state = 0;
                used += len;
                nchunks++;
                count = 0;
                cw.bit = 0;
            }
            if (b == nb) break;
            if (count == 0) first = b;
            bw_copy(&cw, &bw);
            count++;
        }
    }
    *chunks_out = ch;
    *pool_out = pool;
    *pool_len = used;
    return nchunks;
fail:
    free(ch);
    free(pool);
    return 0;
}

/* Applies one chunk: 2 applied, 1 duplicate, 0 waits for a previous pass, -1 malformed */
static int vis_prog_apply(vimage_t *img, uint8_t *bpass, unsigned nb, const uint8_t *p, size_t len)
{
    if (len < 5) return -1;
    unsigned pass = p[2], first = p[3], count = p[4];
    if (pass >= VIS_PASSES || count == 0 || first + count > nb) return -1;
    for (unsigned b = first; b < first + count; b++)
        if (bpass[b] < pass) return 0;
    if (bpass[first] > pass) return 1;
    bitr_t r = { p + 5, len - 5, 0, false };
    for (unsigned b = first; b < first + count; b++) {
        if (bpass[b] != pass || vis_block_pass(img, NULL, b, pass, VIS_STEP[pass], NULL, &r) != 0) return -1;
        bpass[b]++;
    }
    return 2;
}

static unsigned vis_tri(uint32_t t, uint32_t period)          /* triangle wave 0..1000 */
{
    uint32_t p = t % period;
    return p < period / 2 ? p * 2000u / period : (period - p) * 2000u / period;
}

/* Synthetic test card at t milliseconds: gradient, checker corner, grey
 * scale, bouncing ball and a square blinking every second. */
static void vis_test_card(vimage_t *im, uint32_t t)
{
    unsigned W = im->w, H = im->h, r = H / 7u < 3u ? 3u : H / 7u;
    for (unsigned y = 0; y < H; y++)
        for (unsigned x = 0; x < W; x++) {
            int v = 40 + (int)(x * 140u / W) + (int)(y * 60u / H);
            if (y < H / 4u && x >= W * 3u / 4u && ((x / 2u + y / 2u) & 1u)) v = 230;
            if (y >= H - 4u) v = (int)(x * 8u / W) * 32;
            im->px[y * W + x] = clamp_u8(v);
        }
    unsigned cx = r + vis_tri(t, 7000) * (W - 2u * r) / 1000u;
    unsigned cy = r + vis_tri(t + 1234u, 5000) * (H - 4u - 2u * r) / 1000u;
    for (unsigned y = cy - r; y <= cy + r && y < H; y++)
        for (unsigned x = cx - r; x <= cx + r && x < W; x++) {
            int dx = (int)x - (int)cx, dy = (int)y - (int)cy;
            unsigned d2 = (unsigned)(dx * dx + dy * dy);
            if (d2 <= r * r) im->px[y * W + x] = d2 > (r - 1u) * (r - 1u) ? 20 : 250;
        }
    if ((t / 1000u) % 2u == 0)
        for (unsigned y = 4; y < 10 && y < H; y++)
            for (unsigned x = 4; x < 10 && x < W; x++) im->px[y * W + x] = 0;
}

/* --- Compact frames ------------------------------------------------- */

static void vnonce(uint8_t out[NONCE_LEN], unsigned type, unsigned stream, const uint8_t salt[4], uint32_t seq32)
{
    out[0] = 'T';
    out[1] = 'V';
    out[2] = (uint8_t)type;
    out[3] = (uint8_t)stream;
    memcpy(out + 4, salt, 4);
    put_be32(out + 8, seq32);
}

/* tag = HMAC-SHA256(vmac, header || seq32 || [salt] || payload), first 8 bytes.
 * The stream salt binds data, stop and feedback frames to their stream
 * (V_START carries it in its payload; RESTART feedback uses a zero salt). */
static void vtag(const keys_t *k, const uint8_t *f, uint32_t seq32, const uint8_t salt[4], uint8_t tag[VTAG_LEN])
{
    uint8_t m[VHDR_LEN + 8 + VMAX_PAYLOAD], mac[32];
    unsigned type = f[2] >> 4, len = f[6];
    size_t ml = VHDR_LEN;
    memcpy(m, f, VHDR_LEN);
    put_be32(m + ml, seq32);
    ml += 4;
    if (type != V_START) {
        memcpy(m + ml, salt, 4);
        ml += 4;
    }
    memcpy(m + ml, f + VHDR_LEN, len);
    ml += len;
    hmac_sha256(k->vmac, KEY_LEN, m, ml, mac);
    memcpy(tag, mac, VTAG_LEN);
}

/* Builds a compact frame; payload bytes from enc_from on are encrypted */
static size_t vframe_encode(const keys_t *k, unsigned type, unsigned flags, unsigned stream, uint32_t seq32,
                            const uint8_t salt[4], const uint8_t *pay, size_t plen, size_t enc_from,
                            uint8_t *out)
{
    uint8_t nonce[NONCE_LEN];
    if (plen > VMAX_PAYLOAD) return 0;
    out[0] = VMAGIC0;
    out[1] = VMAGIC1;
    out[2] = (uint8_t)(type << 4 | (flags & 0x0Fu));
    out[3] = (uint8_t)stream;
    put_be16(out + 4, (uint16_t)seq32);
    out[6] = (uint8_t)plen;
    if (plen) memcpy(out + VHDR_LEN, pay, plen);
    if (enc_from < plen) {
        vnonce(nonce, type, stream, salt, seq32);
        chacha20_xor(k->venc, 1, nonce, pay + enc_from, out + VHDR_LEN + enc_from, plen - enc_from);
    }
    vtag(k, out, seq32, salt, out + VHDR_LEN + plen);
    put_be16(out + VHDR_LEN + plen + VTAG_LEN, crc16_ccitt(out, VHDR_LEN + plen + VTAG_LEN));
    return VOVERHEAD + plen;
}

static bool vframe_auth(const keys_t *k, const uint8_t *f, uint32_t seq32, const uint8_t salt[4])
{
    uint8_t tag[VTAG_LEN];
    vtag(k, f, seq32, salt, tag);
    return ct_equal(tag, f + VHDR_LEN + f[6], VTAG_LEN);
}

static void vframe_open(const keys_t *k, const uint8_t *f, uint32_t seq32, const uint8_t salt[4],
                        size_t enc_from, uint8_t *plain)
{
    uint8_t nonce[NONCE_LEN];
    size_t len = f[6];
    memcpy(plain, f + VHDR_LEN, len);
    if (enc_from < len) {
        vnonce(nonce, f[2] >> 4, f[3], salt, seq32);
        chacha20_xor(k->venc, 1, nonce, f + VHDR_LEN + enc_from, plain + enc_from, len - enc_from);
    }
}

/* Receiver side: rebuilds seq32 from the 16 bits on the wire, closest to max */
static uint32_t vseq_extend(uint32_t max, uint16_t s16)
{
    uint32_t c = (max & 0xFFFF0000u) | s16;
    if (c + 0x8000u < max) c += 0x10000u;
    else if (c > max + 0x8000u && c >= 0x10000u) c -= 0x10000u;
    return c;
}

static long pnm_parse(const uint8_t *d, size_t n, unsigned *w, unsigned *h, uint8_t **out);   /* section 17 */
static void vis_fit(const uint8_t *g, unsigned sw, unsigned sh, vimage_t *dst);

static int vision_selftest(void)
{
    static vimage_t img, img2, rec, rec2, model, dec;
    uint8_t buf[256], bpass[VIS_MAX_BLOCKS], bpass2[VIS_MAX_BLOCKS], digest[32];
    char hex[2 * VMAX_FRAME + 1];
    int fail = 0, ok = 1;
    vchunk_t *ch = NULL;
    uint8_t *pool = NULL;
    size_t plen = 0;

    fail += check("CRC-16/CCITT(\"123456789\") = 29b1",
                  crc16_ccitt((const uint8_t *)"123456789", 9) == 0x29B1u);
    {
        static const uint32_t vals[] = { 0, 1, 2, 3, 7, 8, 63, 64, 255, 1000, 65535 };
        bitw_t w = { buf, sizeof buf, 0, false };
        for (size_t i = 0; i < sizeof vals / sizeof vals[0]; i++) bw_ue(&w, vals[i]);
        bitr_t r = { buf, (w.bit + 7) / 8, 0, false };
        for (size_t i = 0; i < sizeof vals / sizeof vals[0]; i++) ok &= br_ue(&r) == vals[i];
        fail += check("VISION: Exp-Golomb round trip", ok && !w.err && !r.err);
    }

    img.w = rec.w = rec2.w = 64;
    img.h = rec.h = rec2.h = 48;
    vis_test_card(&img, 0);
    unsigned nb = 48, nc = vis_prog_build(&img, 120, &ch, &pool, &plen), thumb = 0;
    ok = nc > 0;
    for (unsigned i = 0; i < nc; i++) {
        ok &= ch[i].len <= 120;
        if (ch[i].pass == 0) thumb += ch[i].len;
    }
    fail += check("VISION: 7 passes cut into chunks <= 120 B", ok);
    fail += check("VISION: thumbnail 8x6 in one 29-B chunk", nc > 0 && ch[0].pass == 0 && thumb == 29);

    memset(rec.px, 0, sizeof rec.px);
    memset(bpass, 0, sizeof bpass);
    ok = nc > 0;
    for (unsigned i = 0; i < nc && ok; i++) ok = vis_prog_apply(&rec, bpass, nb, pool + ch[i].off, ch[i].len) == 2;
    int maxerr = 0;
    for (unsigned i = 0; i < 64u * 48u; i++) {
        int e = abs((int)rec.px[i] - (int)img.px[i]);
        if (e > maxerr) maxerr = e;
    }
    fail += check("VISION: progressive decode, error <= 2 grey levels", ok && maxerr <= 2);

    memset(rec2.px, 0, sizeof rec2.px);
    memset(bpass2, 0, sizeof bpass2);
    {
        bool done[VIS_MAX_CHUNKS] = { false };
        unsigned left = nc, rounds = 0;
        while (left > 0 && rounds++ < 20)
            for (unsigned i = nc; i-- > 0;)
                if (!done[i] && vis_prog_apply(&rec2, bpass2, nb, pool + ch[i].off, ch[i].len) == 2) {
                    done[i] = true;
                    left--;
                }
        fail += check("VISION: chunks in reverse order -> same image",
                      left == 0 && memcmp(rec.px, rec2.px, sizeof rec.px) == 0);
    }

    img2.w = model.w = dec.w = 64;
    img2.h = model.h = dec.h = 48;
    vis_test_card(&img2, 1500);
    {
        unsigned changed = 0;
        for (unsigned b = 0; b < nb; b++) {
            unsigned bx = (b % 8u) * 8u, by = (b / 8u) * 8u, sad = 0;
            for (unsigned y = 0; y < 8; y++)
                for (unsigned x = 0; x < 8; x++)
                    sad += (unsigned)abs((int)img2.px[(by + y) * 64 + bx + x] - (int)img.px[(by + y) * 64 + bx + x]);
            if (sad >= 5u * 64u) changed++;
        }
        snprintf((char *)buf, sizeof buf, "VISION: 8x8 change detection (%u of 48 blocks)", changed);
        fail += check((const char *)buf, changed > 0 && changed < nb / 3);
    }
    ok = 1;
    for (unsigned q = 0; q < 4 && ok; q++) {
        uint8_t bits[2048];
        bitw_t w = { bits, sizeof bits, 0, false };
        for (unsigned b = 0; b < nb; b++) vis_block_intra(&model, &img2, b, q, &w, NULL);
        bitr_t r = { bits, (w.bit + 7) / 8, 0, false };
        for (unsigned b = 0; b < nb && ok; b++) ok = vis_block_intra(&dec, NULL, b, q, NULL, &r) == 0;
        ok = ok && !w.err && memcmp(model.px, dec.px, 64u * 48u) == 0;
    }
    fail += check("VISION: intra blocks q0-q3 decode = sender model", ok);

    {
        keys_t k;
        uint8_t psk[32], frame[VMAX_FRAME], plain[VMAX_PAYLOAD];
        static const uint8_t salt[4] = { 1, 2, 3, 4 };
        for (int i = 0; i < 32; i++) psk[i] = (uint8_t)i;
        keys_derive(psk, &k);
        size_t l0 = nc ? ch[0].len : 0;
        size_t fl = vframe_encode(&k, V_DATA, VF_REPORT, 0x42, 7, salt, pool, l0, 0, frame);
        vframe_open(&k, frame, 7, salt, 0, plain);
        fail += check("VISION frame: 17-B overhead, CRC-16 then HMAC valid",
                      l0 > 0 && fl == VOVERHEAD + l0 && crc16_ccitt(frame, fl - 2) == get_be16(frame + fl - 2) &&
                      vframe_auth(&k, frame, 7, salt) && memcmp(plain, pool, l0) == 0);
        to_hex(frame, fl, hex);
        printf("  vision frame reference (key 00..1f, stream 42, seq 7, salt 01020304):\n  %s\n", hex);
        fail += check("VISION frame: seq replayed 65536 later -> tag invalid", !vframe_auth(&k, frame, 7 + 0x10000u, salt));
        frame[VHDR_LEN + 2] ^= 0x04;
        fail += check("VISION frame: flipped bit -> CRC-16 invalid", crc16_ccitt(frame, fl - 2) != get_be16(frame + fl - 2));
        put_be16(frame + fl - 2, crc16_ccitt(frame, fl - 2));
        fail += check("VISION frame: tampered + recomputed CRC -> tag invalid", !vframe_auth(&k, frame, 7, salt));
        fail += check("VISION: seq16 extension across a wrap",
                      vseq_extend(0x1FFFEu, 0x0003u) == 0x20003u && vseq_extend(0x20003u, 0xFFFEu) == 0x1FFFEu);
    }
    {
        static const char p2[] = "P2 # comment\n3 1\n# another one\n100\n100 0 50\n";
        static const uint8_t p5[] = "P5\n2 1\n65535\n\xff\xff\x80\x00";
        static const uint8_t p6[] = "P6\n2 1\n255\n\xff\x00\x00\x00\x00\xff";
        uint8_t *g = NULL;
        unsigned w = 0, h = 0;
        long u = pnm_parse((const uint8_t *)p2, sizeof p2 - 1, &w, &h, &g);
        ok = u > 0 && w == 3 && h == 1 && g[0] == 255 && g[1] == 0 && g[2] == 128;
        free(g);
        g = NULL;
        u = pnm_parse(p5, sizeof p5 - 1, &w, &h, &g);
        ok &= u == (long)sizeof p5 - 1 && g && g[0] == 255 && g[1] == 128;
        free(g);
        g = NULL;
        u = pnm_parse(p6, sizeof p6 - 1, &w, &h, &g);
        ok &= u == (long)sizeof p6 - 1 && g && g[0] == 77 && g[1] == 29;
        free(g);
        g = NULL;
        ok &= pnm_parse(p6, sizeof p6 - 2, &w, &h, &g) == 0 && pnm_parse((const uint8_t *)"P7\n", 3, &w, &h, &g) < 0 &&
              pnm_parse((const uint8_t *)"P5\n0 4\n255\n", 11, &w, &h, &g) < 0;
        fail += check("VISION: PGM/PPM parser (P2, 16-bit P5, P6, truncated, invalid)", ok);
        static uint8_t src[32 * 16];
        for (unsigned y = 0; y < 16; y++)
            for (unsigned x = 0; x < 32; x++) src[y * 32 + x] = (uint8_t)(x < 16 ? 200 : 60);
        img2.w = 8;
        img2.h = 8;
        vis_fit(src, 32, 16, &img2);
        fail += check("VISION: centre crop 2:1 -> 1:1 and area average",
                      img2.px[0] == 200 && img2.px[3] == 200 && img2.px[4] == 60 && img2.px[63] == 60);
    }
    sha256(pool, plen, digest);
    to_hex(digest, 32, hex);
    printf("  vision reference (64x48 test card, 120-B chunks): %u chunks, %zu B, sha256\n  %s\n", nc, plen, hex);
    free(ch);
    free(pool);
    return fail;
}

/* ====================================================================
 * 17. TRANSAT-VISION streams: start, progressive chunks, motion blocks,
 *     selective retransmission, sources and display
 *     Mode 1  progressive image: chunks pass by pass; the receiver
 *             reports missing chunks at the end of each pass (selective
 *             retransmission) and confirms the complete image.
 *     Mode 2  motion: 8x8 blocks compared with what was last sent,
 *             unchanged blocks skipped, the most changed sent first,
 *             lost frames re-mark their blocks (never stale data),
 *             periodic refresh and quality upgrades when the link is idle.
 * ==================================================================== */

#define VIS_REFRESH 120.0                 /* seconds between full refreshes (mode 2) */
#define VIS_CHANGE  5                     /* mean absolute change of a block, grey levels */

static unsigned vis_blocks_of(unsigned w, unsigned h) { return (w / 8u) * (h / 8u); }

/* Payload size: about 4 s of airtime, and under noise the size that
 * maximises L / (L + 17) x (1 - p)^(L + 17) for the measured byte error rate */
static unsigned vision_payload_size(const node_t *n)
{
    double p = link_byte_error(n), best_g = -1.0;
    unsigned cap = (unsigned)((double)n->baud / 10.0 * 4.0), best = VMIN_PAYLOAD;
    if (cap < VMIN_PAYLOAD) cap = VMIN_PAYLOAD;
    if (cap > VMAX_PAYLOAD) cap = VMAX_PAYLOAD;
    if (p < 0) p = (double)n->noise / 10000.0;
    for (unsigned L = VMIN_PAYLOAD; L <= cap; L += 8) {
        double ok = 1.0;
        for (unsigned i = 0; i < L + VOVERHEAD; i++) ok *= 1.0 - p;
        double g = (double)L / (double)(L + VOVERHEAD) * ok;
        if (g > best_g) {
            best_g = g;
            best = L;
        }
    }
    return best;
}

static double vision_rto(const node_t *n, size_t a, size_t b)
{
    return 1.5 + 2.5 * (frame_time(n, a) + frame_time(n, b));
}

static void vsend(node_t *n, unsigned type, unsigned flags, const uint8_t *pay, size_t plen, size_t enc_from)
{
    vtx_t *v = &n->vtx;
    uint8_t frame[VMAX_FRAME];
    size_t len = vframe_encode(&n->keys, type, flags, v->stream, v->seq, v->salt, pay, plen, enc_from, frame);
    v->seq++;
    if (link_send(n, frame, len) == 0) {
        v->frames++;
        v->bytes += len;
        v->rep_bytes += len;
        if (type == V_DATA || type == V_BLOCKS) {      /* loss statistics, sliding */
            if (n->vest_sent >= 64.0) {
                n->vest_sent /= 2;
                n->vest_lost /= 2;
                n->vest_bytes /= 2;
            }
            n->vest_sent += 1.0;
            n->vest_bytes += (double)len;
        }
    }
}

/* V_STOP is not acknowledged: two copies, so that one lost frame does not
 * leave the receiver waiting for a stream that has ended */
static void vsend_stop(node_t *n)
{
    vsend(n, V_STOP, 0, NULL, 0, 0);
    if (n->link_up) vsend(n, V_STOP, 0, NULL, 0, 0);
}

static void vrx_feed(node_t *n, unsigned stream, const uint8_t salt[4], unsigned kind, const uint8_t *extra,
                     size_t elen)
{
    uint8_t pay[64], frame[VMAX_FRAME];
    if (elen > sizeof pay - 1) elen = sizeof pay - 1;
    pay[0] = (uint8_t)kind;
    if (elen) memcpy(pay + 1, extra, elen);
    n->vrx.feed_seq++;
    size_t len = vframe_encode(&n->keys, V_FEED, 0, stream, n->vrx.feed_seq, salt, pay, 1 + elen, 1 + elen, frame);
    link_send(n, frame, len);
}

static void vtx_free(vtx_t *v)
{
    free(v->chunks);
    free(v->pool);
    free(v->in);
    if (v->fd >= 0) close(v->fd);
    v->chunks = NULL;
    v->pool = NULL;
    v->in = NULL;
    v->fd = -1;
    v->active = false;
    v->src = VSRC_NONE;
}

static void vtx_new_ids(vtx_t *v)
{
    uint8_t r[5];
    if (random_bytes(r, sizeof r) != 0) die("randomness unavailable (/dev/urandom)");
    v->stream = r[0];
    memcpy(v->salt, r + 1, 4);
    v->seq = 1;
    v->started = false;
    v->feed_seen = false;
    v->start_tries = 0;
    v->tail_tries = 0;
    v->t_retry = 0;
}

static void vtx_open(node_t *n, unsigned mode, const char *name)
{
    vtx_t *v = &n->vtx;
    if (v->active && n->link_up) vsend_stop(n);
    vtx_free(v);
    memset(v, 0, sizeof *v);
    v->fd = -1;
    v->active = true;
    v->mode = (uint8_t)mode;
    v->w = n->vis_w;
    v->h = n->vis_h;
    v->nb = (uint16_t)vis_blocks_of(v->w, v->h);
    v->cur.w = v->sent.w = v->model.w = v->w;
    v->cur.h = v->sent.h = v->model.h = v->h;
    memset(v->bq, 255, sizeof v->bq);
    snprintf(v->name, sizeof v->name, "%s", name);
    v->t_start = v->last_report = now_mono();
    v->refresh_at = v->t_start + VIS_REFRESH;
    vtx_new_ids(v);
}

static void vtx_close(node_t *n)
{
    vtx_free(&n->vtx);
}

static void vis_detect(node_t *n)
{
    vtx_t *v = &n->vtx;
    for (unsigned b = 0; b < v->nb; b++) {
        if (v->bq[b] == 255) {                   /* never sent: reference image */
            if (v->score[b] < 100.0f) v->score[b] = 100.0f;
            continue;
        }
        unsigned bx = (b % (v->w / 8u)) * 8u, by = (b / (v->w / 8u)) * 8u, sad = 0;
        for (unsigned y = 0; y < 8; y++)
            for (unsigned x = 0; x < 8; x++) {
                size_t i = (size_t)(by + y) * v->w + bx + x;
                sad += (unsigned)abs((int)v->cur.px[i] - (int)v->sent.px[i]);
            }
        if (sad >= VIS_CHANGE * 64u) {
            float s = 10.0f + (float)sad / 64.0f;
            if (v->score[b] < s) v->score[b] = s;
        }
    }
}

static void vis_copy_block(vimage_t *dst, const vimage_t *src, unsigned b)
{
    unsigned bx = (b % (dst->w / 8u)) * 8u, by = (b / (dst->w / 8u)) * 8u;
    for (unsigned y = 0; y < 8; y++) memcpy(dst->px + (by + y) * dst->w + bx, src->px + (by + y) * src->w + bx, 8);
}

/* Motion frame: most changed blocks first, quality chosen from the backlog.
 * Entry: block(8 bits) quality(2 bits) intra bits. Score > 0.3 = changed or
 * refresh, 0.25 = quality upgrade of an unchanged block. */
static size_t vis_motion_build(node_t *n, uint8_t *pay, unsigned maxpay, vhist_t *h)
{
    static const unsigned est[4] = { 10, 14, 22, 34 };   /* bytes per block, rough */
    static vimage_t scratch;
    vtx_t *v = &n->vtx;
    uint8_t blkbuf[200];
    unsigned backlog = 0, q = 3, count = 0;
    for (unsigned b = 0; b < v->nb; b++)
        if (v->score[b] > 0.3f) backlog++;
    while (q > 0 && (double)(backlog * est[q]) * 10.0 / (double)n->baud > 6.0) q--;
    scratch.w = v->w;
    scratch.h = v->h;
    bitw_t w = { pay + 2, VMAX_PAYLOAD - 2, 0, false };
    h->n = 0;
    while (count < 64) {
        int best = -1;
        for (unsigned b = 0; b < v->nb; b++)
            if (v->score[b] > 0 && (best < 0 || v->score[b] > v->score[best])) best = (int)b;
        if (best < 0) break;
        unsigned bq = q, lim = maxpay - 2u;
        if (v->score[best] <= 0.3f) bq = v->bq[best] + 1u;             /* upgrade */
        else if (v->score[best] <= 0.6f && v->bq[best] <= 3) bq = v->bq[best];   /* refresh */
        if (bq > 3) {
            v->score[best] = 0;
            continue;
        }
        bitw_t bw = { blkbuf, sizeof blkbuf, 0, false };
        for (;;) {
            bw.bit = 0;
            bw.err = false;
            bw_put(&bw, (uint32_t)best, 8);
            bw_put(&bw, bq, 2);
            vis_block_intra(&scratch, &v->cur, (unsigned)best, bq, &bw, NULL);
            if (!bw.err && (w.bit + bw.bit + 7) / 8 <= lim) break;
            if (count > 0) break;
            if (bq == 0) {                          /* a lone block may use a full frame */
                lim = VMAX_PAYLOAD - 2u;
                break;
            }
            bq--;                                   /* a lone block that does not fit */
        }
        if (bw.err || (w.bit + bw.bit + 7) / 8 > lim) break;
        bw_copy(&w, &bw);
        vis_copy_block(&v->model, &scratch, (unsigned)best);
        vis_copy_block(&v->sent, &v->cur, (unsigned)best);
        v->bq[best] = (uint8_t)bq;
        v->ver[best]++;
        v->score[best] = 0;
        h->blk[h->n] = (uint8_t)best;
        h->ver[h->n] = v->ver[best];
        h->n++;
        count++;
    }
    if (!count) return 0;
    pay[0] = (uint8_t)count;
    pay[1] = (uint8_t)q;
    v->rep_q = q;
    return 2 + (w.bit + 7) / 8;
}

static bool vision_has_data(node_t *n)
{
    vtx_t *v = &n->vtx;
    double now = now_mono();
    if (!v->active || !n->link_up) return false;
    if (!v->started) return now >= v->t_retry;
    if (v->mode == 1) {
        if (v->next < v->nchunks) return true;
        for (unsigned i = 0; i < v->nchunks; i++)
            if (v->chunks[i].state == 2) return true;
        return now >= v->t_retry;
    }
    for (unsigned b = 0; b < v->nb; b++)
        if (v->score[b] > 0) return true;
    return false;
}

static void vision_send_next(node_t *n)
{
    vtx_t *v = &n->vtx;
    uint8_t pay[VMAX_PAYLOAD];
    double now = now_mono();
    if (!v->started) {                          /* VSTART: salt in clear, then encrypted */
        size_t nl = strlen(v->name);
        memcpy(pay, v->salt, 4);
        pay[4] = v->mode;
        pay[5] = (uint8_t)(v->w / 8u);
        pay[6] = (uint8_t)(v->h / 8u);
        put_be16(pay + 7, (uint16_t)v->nchunks);
        pay[9] = (uint8_t)nl;
        memcpy(pay + 10, v->name, nl);
        vsend(n, V_START, 0, pay, 10 + nl, 4);
        v->start_tries++;
        v->t_retry = now + vision_rto(n, VOVERHEAD + 10 + nl, VOVERHEAD + 1);
        return;
    }
    if (v->mode == 1) {
        int pick = -1;
        bool resend = false, report = false;
        for (unsigned i = 0; i < v->nchunks && pick < 0; i++)
            if (v->chunks[i].state == 2) pick = (int)i;
        if (pick >= 0) {
            resend = true;
            report = true;
            for (unsigned i = (unsigned)pick + 1; i < v->nchunks; i++)
                if (v->chunks[i].state == 2) report = false;      /* not the end of the batch */
        } else if (v->next < v->nchunks) {
            pick = (int)v->next++;
            report = v->next == v->nchunks || v->chunks[v->next].pass != v->chunks[pick].pass;
        } else {
            pick = (int)v->nchunks - 1;              /* everything sent: ask again for a report */
            resend = report = true;
            v->tail_tries++;
        }
        vchunk_t *c = &v->chunks[pick];
        c->state = 1;
        vsend(n, V_DATA, report ? VF_REPORT : 0, v->pool + c->off, c->len, 0);
        if (resend) v->resent++;
        if (report) v->t_retry = now + vision_rto(n, VOVERHEAD + c->len, VOVERHEAD + 51);
        if (report && !resend)
            con("[vision] %s: pass %u/%u sent (%s), %u/%u chunks", v->name, c->pass + 1u, VIS_PASSES,
                VIS_PASS_DESC[c->pass], v->next, v->nchunks);
        return;
    }
    vhist_t *h = &v->hist[v->seq % VIS_HIST];
    size_t len = vis_motion_build(n, pay, vision_payload_size(n), h);
    if (!len) return;
    h->seq = v->seq;
    h->nacked = false;
    v->updates++;
    v->blocks += h->n;
    v->rep_updates++;
    v->rep_blocks += h->n;
    vsend(n, V_BLOCKS, 0, pay, len, 0);
}

/* Sender: feedback from the receiver */
static void vtx_feedback(node_t *n, const uint8_t *p, size_t len)
{
    vtx_t *v = &n->vtx;
    if (len < 1) return;
    v->tail_tries = 0;
    switch (p[0]) {
    case VK_START_OK:
        if (!v->started) {
            v->started = true;
            v->t_retry = 0;
            con("[vision] receiver ready (stream %02x), sending %s", v->stream, v->name);
        }
        break;
    case VK_MISSING: {
        unsigned k = 0;
        for (size_t i = 3; i + 1 < len; i += 2) {
            unsigned idx = get_be16(p + i);
            if (idx < v->nchunks && v->chunks[idx].state == 1) {
                v->chunks[idx].state = 2;
                k++;
            }
        }
        if (k && n->vest_lost + k <= n->vest_sent) n->vest_lost += k;
        if (k) con("[vision] %s: receiver misses %u chunk(s), selective retransmission", v->name, k);
        break;
    }
    case VK_COMPLETE:
        if (v->mode == 1) {
            con("[vision] %s delivered: %ux%u, %u chunks, %lu B on the line, %u resent, %.1f s",
                v->name, v->w, v->h, v->nchunks, v->bytes, v->resent, now_mono() - v->t_start);
            log_line(n, "sent.log", "vision image %s %ux%u %u chunks %lu B", v->name, v->w, v->h,
                     v->nchunks, v->bytes);
            vtx_close(n);
        }
        break;
    case VK_NACK: {
        unsigned k = 0;
        for (size_t i = 1; i + 1 < len; i += 2) {
            uint32_t s = vseq_extend(v->seq - 1, get_be16(p + i));
            vhist_t *h = &v->hist[s % VIS_HIST];
            if (h->seq != s) continue;
            if (!h->nacked && n->vest_lost + 1.0 <= n->vest_sent) n->vest_lost += 1.0;
            h->nacked = true;
            for (unsigned j = 0; j < h->n; j++)
                if (v->ver[h->blk[j]] == h->ver[j] && v->score[h->blk[j]] < 50.0f) {
                    v->score[h->blk[j]] = 50.0f;            /* current content, never the stale one */
                    k++;
                }
        }
        if (k) con("[vision] %u block(s) of lost frame(s) marked for resending", k);
        break;
    }
    case VK_RESTART:
        con("[vision] the receiver lost the stream, restarting %s", v->name);
        vtx_new_ids(v);
        if (v->mode == 1) {
            for (unsigned i = 0; i < v->nchunks; i++) v->chunks[i].state = 0;
            v->next = 0;
        } else {
            memset(v->bq, 255, sizeof v->bq);
            for (unsigned b = 0; b < v->nb; b++) v->score[b] = 100.0f;
        }
        break;
    default:
        break;
    }
}

/* --- Receiver ------------------------------------------------------- */

/* Saves a PGM in data_ID/vision: "last" is replaced atomically, a final
 * image never overwrites an existing file (O_EXCL, numbered suffixes). */
static void pgm_save(const node_t *n, const char *name, const vimage_t *im, bool final)
{
    char path[200], tmp[210], hdr[32];
    int fd = -1;
    if (final) {
        for (int i = 0; i < 100 && fd < 0; i++) {
            if (i == 0) snprintf(path, sizeof path, "%s/vision/%s.pgm", n->dir, name);
            else snprintf(path, sizeof path, "%s/vision/%s.%d.pgm", n->dir, name, i);
            fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
            if (fd < 0 && errno != EEXIST) break;
        }
    } else {
        snprintf(path, sizeof path, "%s/vision/%s.pgm", n->dir, name);
        snprintf(tmp, sizeof tmp, "%s.tmp", path);
        fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    }
    if (fd < 0) {
        if (final) con("[error] vision image %s not saved: %s", name, strerror(errno));
        return;
    }
    int hl = snprintf(hdr, sizeof hdr, "P5\n%u %u\n255\n", im->w, im->h);
    bool ok = write_all_fd(fd, (const uint8_t *)hdr, (size_t)hl) == 0 &&
              write_all_fd(fd, im->px, (size_t)im->w * im->h) == 0;
    if (close(fd) != 0) ok = false;
    if (final) {
        if (ok) con("[vision] image saved: %s", path);
        else unlink(path);
    } else if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
    }
}

/* Terminal preview: two pixel rows per line (upper half block), 256-colour greys */
static void vis_preview(const vimage_t *im, const char *title)
{
    static const char ramp[] = " .:-=+*#%@";
    unsigned sc = im->w > 64 ? 2u : 1u, cols = im->w / sc;
    prompt_hide();
    box_title(title);
    for (unsigned y = 0; y < im->h; y += 2u * sc) {
        printf("%s|%s  ", ansi(A_BOX), ansi(A_RESET));
        for (unsigned x = 0; x < cols; x++) {
            unsigned top = im->px[y * im->w + x * sc];
            unsigned bot = y + sc < im->h ? im->px[(y + sc) * im->w + x * sc] : top;
            if (g_con.color) printf("\033[38;5;%um\033[48;5;%um\xE2\x96\x80", 232u + top * 24u / 256u,
                                    232u + bot * 24u / 256u);
            else putchar(ramp[((top + bot) / 2u) * 10u / 256u]);
        }
        printf("%s%*s%s|%s\n", ansi(A_RESET), (int)(BOX_W - 2 - cols), "", ansi(A_BOX), ansi(A_RESET));
    }
    box_rule('=');
    prompt_draw();
    fflush(stdout);
}

static void vrx_report(node_t *n, unsigned idx)
{
    vrx_t *r = &n->vrx;
    uint8_t list[2 + 48];
    unsigned k = 0, top = idx > r->top ? idx : r->top;
    if (r->complete) {
        vrx_feed(n, r->stream, r->salt, VK_COMPLETE, NULL, 0);
        return;
    }
    put_be16(list, r->got_n);
    for (unsigned i = 0; i <= top && i < r->nchunks && k < 24; i++)
        if (!(r->got[i / 8] & (1u << (i % 8)))) {
            put_be16(list + 2 + 2 * k, (uint16_t)i);
            k++;
        }
    if (k) vrx_feed(n, r->stream, r->salt, VK_MISSING, list, 2 + 2 * k);
}

static void vrx_progress(node_t *n)
{
    vrx_t *r = &n->vrx;
    char title[96];
    unsigned done = VIS_PASSES;
    for (unsigned b = 0; b < r->nb; b++)
        if (r->bpass[b] < done) done = r->bpass[b];
    while (r->passes_done < done) {
        unsigned k = r->passes_done++;
        con("[vision] %s: pass %u/%u complete (%s), %lu B received", r->name, k + 1, VIS_PASSES,
            VIS_PASS_DESC[k], r->bytes);
        if (k == 0 || k == 3 || k == VIS_PASSES - 1) {
            snprintf(title, sizeof title, "VISION  %s  pass %u/%u  %ux%u", r->name, k + 1, VIS_PASSES, r->w, r->h);
            vis_preview(&r->img, title);
        }
        pgm_save(n, "last", &r->img, false);
    }
    if (!r->complete && r->passes_done == VIS_PASSES && r->got_n == r->nchunks) {
        char base[FILE_NAME_MAX + 1];
        r->complete = true;
        sanitize_filename(r->name, strlen(r->name), base);
        char *dot = strrchr(base, '.');
        if (dot && dot != base) *dot = '\0';
        con("[vision] %s received: %ux%u, %u chunks, %lu B in %.1f s", r->name, r->w, r->h, r->nchunks,
            r->bytes, now_mono() - r->t_start);
        pgm_save(n, base, &r->img, true);
        log_line(n, "vision.log", "image %s %ux%u %u chunks %lu B", r->name, r->w, r->h, r->nchunks, r->bytes);
    }
}

static void vrx_drain(node_t *n)
{
    vrx_t *r = &n->vrx;
    bool progress = true;
    while (progress) {
        progress = false;
        for (unsigned i = 0; i < r->npend; i++) {
            int rc = vis_prog_apply(&r->img, r->bpass, r->nb, r->pend[i], r->pend_len[i]);
            if (rc == 0) continue;
            r->npend--;
            r->pend_len[i] = r->pend_len[r->npend];
            memcpy(r->pend[i], r->pend[r->npend], r->pend_len[i]);
            progress = true;
            break;
        }
    }
}

static void vrx_chunk(node_t *n, const uint8_t *p, size_t len, unsigned flags)
{
    vrx_t *r = &n->vrx;
    unsigned idx = len >= 5 ? get_be16(p) : 0xFFFFu;
    if (idx >= r->nchunks) {
        n->st.rx_malformed++;
        return;
    }
    if (idx > r->top) r->top = (uint16_t)idx;
    if (!(r->got[idx / 8] & (1u << (idx % 8)))) {
        int rc = vis_prog_apply(&r->img, r->bpass, r->nb, p, len);
        if (rc < 0) {
            n->st.rx_malformed++;
            con("[vision] malformed chunk %u ignored", idx);
        } else if (rc == 0 && r->npend < VIS_PEND) {        /* waits for an earlier pass */
            memcpy(r->pend[r->npend], p, len);
            r->pend_len[r->npend++] = (uint16_t)len;
            r->got[idx / 8] |= (uint8_t)(1u << (idx % 8));
            r->got_n++;
        } else if (rc > 0) {
            r->got[idx / 8] |= (uint8_t)(1u << (idx % 8));
            r->got_n++;
            if (rc == 2) {
                r->dirty = true;
                vrx_drain(n);
                vrx_progress(n);
            }
        }
    }
    if (flags & VF_REPORT) vrx_report(n, idx);
}

static void vrx_blocks(node_t *n, const uint8_t *p, size_t len)
{
    vrx_t *r = &n->vrx;
    unsigned count = len >= 2 ? p[0] : 0;
    bitr_t br = { p + 2, len >= 2 ? len - 2 : 0, 0, false };
    for (unsigned i = 0; i < count; i++) {
        unsigned b = br_get(&br, 8), q = br_get(&br, 2);
        if (br.err || b >= r->nb || vis_block_intra(&r->img, NULL, b, q, NULL, &br) != 0) {
            n->st.rx_malformed++;
            con("[vision] malformed block update ignored");
            break;
        }
        r->blocks++;
        r->rep_blocks++;
    }
    r->updates++;
    r->rep_updates++;
    r->dirty = true;
}

static void vision_rx_frame(node_t *n, const uint8_t *b, size_t total)
{
    vrx_t *r = &n->vrx;
    vtx_t *v = &n->vtx;
    unsigned type = b[2] >> 4, flags = b[2] & 0x0Fu, stream = b[3], len = b[6];
    uint16_t s16 = get_be16(b + 4);
    const uint8_t *pay = b + VHDR_LEN;
    uint8_t plain[VMAX_PAYLOAD];
    double now = now_mono();
    (void)total;
    n->st.rx_vframes++;

    if (type == V_FEED) {
        static const uint8_t zero[4] = { 0, 0, 0, 0 };
        if (!v->active || stream != v->stream) return;
        if (!vframe_auth(&n->keys, b, s16, v->salt) &&
            !(len >= 1 && pay[0] == VK_RESTART && vframe_auth(&n->keys, b, s16, zero))) {
            n->st.rx_mac++;
            con("[rx] HMAC invalid (vision feedback), rejected");
            return;
        }
        if (v->feed_seen && (uint16_t)(s16 - v->feed_seq) - 1u >= 0x8000u) return;   /* replay */
        v->feed_seen = true;
        v->feed_seq = s16;
        vtx_feedback(n, pay, len);
        return;
    }
    if (type == V_START) {
        if (len < 10 || !vframe_auth(&n->keys, b, s16, pay)) {
            n->st.rx_mac++;
            con("[rx] HMAC invalid (vision start), rejected");
            return;
        }
        vframe_open(&n->keys, b, s16, pay, 4, plain);
        unsigned mode = plain[4], wb = plain[5], hb = plain[6], nch = get_be16(plain + 7), nl = plain[9];
        if ((mode != 1 && mode != 2) || wb < 1 || wb > VIS_MAX_W / 8u || hb < 1 || hb > VIS_MAX_H / 8u ||
            nl > len - 10 || nl > FILE_NAME_MAX || nch > VIS_MAX_CHUNKS || (mode == 1 && nch == 0)) {
            n->st.rx_malformed++;
            return;
        }
        if (r->active && r->stream == stream && memcmp(r->salt, pay, 4) == 0) {
            if (s16 > r->max_seq) r->max_seq = s16;
            vrx_feed(n, stream, r->salt, VK_START_OK, NULL, 0);   /* our answer was lost */
            return;
        }
        if (r->active && r->mode == 1 && !r->complete) con("[vision] incomplete image %s abandoned", r->name);
        unsigned w = wb * 8u, h = hb * 8u;
        if (mode == 1 || r->img.w != w || r->img.h != h) {
            memset(r->img.px, 0, sizeof r->img.px);
            r->img.w = (uint16_t)w;
            r->img.h = (uint16_t)h;
        }
        r->active = true;
        r->complete = false;
        r->mode = (uint8_t)mode;
        r->stream = (uint8_t)stream;
        memcpy(r->salt, pay, 4);
        r->have_seq = true;
        r->max_seq = s16;
        r->w = (uint16_t)w;
        r->h = (uint16_t)h;
        r->nb = (uint16_t)vis_blocks_of(w, h);
        r->nchunks = (uint16_t)nch;
        r->got_n = r->top = r->passes_done = 0;
        r->npend = 0;
        memset(r->bpass, 0, sizeof r->bpass);
        memset(r->got, 0, sizeof r->got);
        r->frames = r->bytes = r->updates = r->blocks = r->lost = 0;
        r->rep_updates = r->rep_blocks = 0;
        r->nack_n = 0;
        r->nack_again = false;
        r->t_start = r->last_data = r->last_report = now;
        memcpy(r->name, plain + 10, nl);
        r->name[nl] = '\0';
        for (char *c = r->name; *c; c++)
            if ((unsigned char)*c < 0x20 || *c == 0x7F) *c = '?';
        if (mode == 1)
            con("[vision] incoming image %s, %ux%u, %u chunks in %u progressive passes", r->name, w, h, nch, VIS_PASSES);
        else
            con("[vision] incoming video %s, %ux%u, 8x8 motion blocks -> %s/vision/last.pgm", r->name, w, h, n->dir);
        vrx_feed(n, stream, r->salt, VK_START_OK, NULL, 0);
        return;
    }
    if (!r->active || r->stream != stream) {
        static const uint8_t zero[4] = { 0, 0, 0, 0 };
        if (type == V_STOP) return;                  /* second copy, or a stream we never had */
        if (now - r->last_restart > 3.0) {
            r->last_restart = now;
            vrx_feed(n, stream, zero, VK_RESTART, NULL, 0);
        }
        return;
    }
    uint32_t seq32 = vseq_extend(r->max_seq, s16);
    if (!vframe_auth(&n->keys, b, seq32, r->salt)) {
        n->st.rx_mac++;
        con("[rx] HMAC invalid (vision frame), rejected");
        return;
    }
    if (seq32 <= r->max_seq) {                 /* every frame has a new seq: replay */
        n->st.rx_dup++;
        return;
    }
    if (type == V_STOP) {
        con("[vision] %s: stream closed by the sender (%lu update(s) received)", r->name, r->updates);
        pgm_save(n, "last", &r->img, false);
        r->active = false;
        return;
    }
    if (type == V_BLOCKS && seq32 > r->max_seq + 1u) {       /* lost frames: NACK their seq */
        uint16_t lost[16];
        unsigned k = 0;
        for (uint32_t s = r->max_seq + 1u; s < seq32 && k < 16; s++) lost[k++] = (uint16_t)s;
        for (unsigned i = 0; i < r->nack_n && r->nack_again && k < 16; i++) lost[k++] = r->nack[i];
        memcpy(r->nack, lost, sizeof lost);
        r->nack_n = k;
        r->nack_again = true;
        r->lost += seq32 - r->max_seq - 1u;
    } else if (type == V_BLOCKS && r->nack_again) {
        r->nack_again = false;                              /* second and last copy */
    } else {
        r->nack_n = 0;
    }
    if (r->nack_n) {
        uint8_t list[32];
        for (unsigned i = 0; i < r->nack_n; i++) put_be16(list + 2 * i, r->nack[i]);
        vrx_feed(n, stream, r->salt, VK_NACK, list, 2 * r->nack_n);
        if (!r->nack_again) r->nack_n = 0;
    }
    if (seq32 > r->max_seq) r->max_seq = seq32;
    vframe_open(&n->keys, b, seq32, r->salt, 0, plain);
    r->frames++;
    r->bytes += len;
    r->last_data = now;
    if (type == V_DATA && r->mode == 1) vrx_chunk(n, plain, len, flags);
    else if (type == V_BLOCKS && r->mode == 2) vrx_blocks(n, plain, len);
    else n->st.rx_malformed++;
}

/* --- Sources: PGM/PPM files and streams ------------------------------ */

/* Parses one P2, P5 or P6 image at the start of d. Returns the bytes used,
 * 0 if more data is needed, -1 if invalid. *out: malloc'd grey pixels. */
static long pnm_parse(const uint8_t *d, size_t n, unsigned *w, unsigned *h, uint8_t **out)
{
    unsigned v[3];
    size_t i = 2;
    if (n < 2) return 0;
    if (d[0] != 'P' || (d[1] != '2' && d[1] != '5' && d[1] != '6')) return -1;
    for (int k = 0; k < 3; k++) {
        for (;;) {
            if (i >= n) return 0;
            if (d[i] == '#') {
                while (i < n && d[i] != '\n') i++;
                continue;
            }
            if (isspace(d[i])) { i++; continue; }
            break;
        }
        if (!isdigit(d[i])) return -1;
        unsigned x = 0;
        while (i < n && isdigit(d[i])) {
            x = x * 10u + (unsigned)(d[i] - '0');
            if (x > 65535) return -1;
            i++;
        }
        if (i >= n) return 0;
        v[k] = x;
    }
    unsigned W = v[0], H = v[1], maxv = v[2];
    if (!W || !H || W > 4096 || H > 4096 || !maxv) return -1;
    if (!isspace(d[i])) return -1;
    i++;
    size_t np = (size_t)W * H;
    uint8_t *g = malloc(np);
    if (!g) return -1;
    if (d[1] == '2') {
        for (size_t j = 0; j < np; j++) {
            while (i < n && isspace(d[i])) i++;
            if (i >= n) { free(g); return 0; }
            if (!isdigit(d[i])) { free(g); return -1; }
            unsigned x = 0;
            while (i < n && isdigit(d[i])) { x = x * 10u + (unsigned)(d[i] - '0'); if (x > 65535) x = 65535; i++; }
            if (i >= n && j + 1 < np) { free(g); return 0; }
            g[j] = (uint8_t)(((x > maxv ? maxv : x) * 255u + maxv / 2u) / maxv);
        }
    } else {
        unsigned bpc = maxv > 255 ? 2u : 1u, ch = d[1] == '6' ? 3u : 1u;
        if (n - i < np * ch * bpc) { free(g); return 0; }
        for (size_t j = 0; j < np; j++) {
            unsigned c[3];
            for (unsigned k = 0; k < ch; k++) {
                c[k] = bpc == 2 ? (unsigned)(d[i] << 8 | d[i + 1]) : d[i];
                i += bpc;
                if (c[k] > maxv) c[k] = maxv;
                c[k] = (c[k] * 255u + maxv / 2u) / maxv;
            }
            g[j] = (uint8_t)(ch == 3 ? (77u * c[0] + 150u * c[1] + 29u * c[2] + 128u) >> 8 : c[0]);
        }
    }
    *w = W;
    *h = H;
    *out = g;
    return (long)i;
}

/* Centre crop to the aspect ratio of dst, then area average (or nearest pixel) */
static void vis_fit(const uint8_t *g, unsigned sw, unsigned sh, vimage_t *dst)
{
    unsigned dw = dst->w, dh = dst->h, cw = sw, ch = sh;
    if ((unsigned long)sw * dh > (unsigned long)sh * dw) cw = (unsigned)((unsigned long)sh * dw / dh);
    else ch = (unsigned)((unsigned long)sw * dh / dw);
    if (!cw) cw = 1;
    if (!ch) ch = 1;
    unsigned x0 = (sw - cw) / 2u, y0 = (sh - ch) / 2u;
    for (unsigned y = 0; y < dh; y++)
        for (unsigned x = 0; x < dw; x++) {
            unsigned sx0 = x0 + x * cw / dw, sx1 = x0 + (x + 1u) * cw / dw;
            unsigned sy0 = y0 + y * ch / dh, sy1 = y0 + (y + 1u) * ch / dh;
            if (sx1 <= sx0) sx1 = sx0 + 1u;
            if (sy1 <= sy0) sy1 = sy0 + 1u;
            unsigned long sum = 0, cnt = 0;
            for (unsigned yy = sy0; yy < sy1; yy++)
                for (unsigned xx = sx0; xx < sx1; xx++) {
                    sum += g[(size_t)yy * sw + xx];
                    cnt++;
                }
            dst->px[y * dw + x] = (uint8_t)((sum + cnt / 2u) / cnt);
        }
}

static void vis_new_frame(node_t *n, const uint8_t *g, unsigned w, unsigned h)
{
    vis_fit(g, w, h, &n->vtx.cur);
    n->vtx.frames_in++;
    vis_detect(n);
}

static uint8_t *read_file(const char *path, size_t max, size_t *len)
{
    struct stat st;
    if (stat(path, &st) != 0) return NULL;
    if (!S_ISREG(st.st_mode)) {                /* never block on a FIFO or a device */
        errno = EINVAL;
        return NULL;
    }
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return NULL;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (size_t)st.st_size > max) {
        close(fd);
        errno = EFBIG;
        return NULL;
    }
    uint8_t *d = malloc((size_t)st.st_size);
    size_t got = 0;
    while (d && got < (size_t)st.st_size) {
        ssize_t r = read(fd, d + got, (size_t)st.st_size - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (!d || got != (size_t)st.st_size) {
        free(d);
        return NULL;
    }
    *len = got;
    return d;
}

static const char *base_name(const char *path)
{
    const char *s = strrchr(path, '/');
    return s ? s + 1 : path;
}

static void vision_start_image(node_t *n, const char *path)
{
    size_t len = 0;
    unsigned w, h;
    uint8_t *g = NULL, *d = read_file(path, 64u << 20, &len);
    if (!d) {
        con("[vision] %s: %s", path, strerror(errno));
        return;
    }
    long used = pnm_parse(d, len, &w, &h, &g);
    free(d);
    if (used <= 0) {
        con("[vision] %s: not a PGM/PPM image (P2, P5 or P6)", path);
        return;
    }
    char name[FILE_NAME_MAX + 1];
    sanitize_filename(base_name(path), strlen(base_name(path)), name);
    vtx_open(n, 1, name);
    vtx_t *v = &n->vtx;
    vis_fit(g, w, h, &v->cur);
    free(g);
    unsigned maxpay = vision_payload_size(n);
    v->nchunks = vis_prog_build(&v->cur, maxpay, &v->chunks, &v->pool, &v->pool_len);
    if (!v->nchunks) {
        con("[vision] %s: encoding failed", path);
        vtx_close(n);
        return;
    }
    unsigned raw = (unsigned)v->w * v->h;
    double airtime = frame_time(n, v->pool_len + (size_t)v->nchunks * VOVERHEAD);
    con("[vision] image %s %ux%u -> %ux%u grey: %u chunks (max %u B) in %u passes, %zu B (raw %u B, %.1f:1), "
        "about %.0f s at %u baud", name, w, h, v->w, v->h, v->nchunks, maxpay, VIS_PASSES, v->pool_len, raw,
        (double)raw / (double)v->pool_len, airtime, n->baud);
}

static void vision_start_motion(node_t *n, int src, const char *name, int fd, uint8_t *data, size_t len)
{
    vtx_open(n, 2, name);
    vtx_t *v = &n->vtx;
    v->src = src;
    v->fd = fd;
    v->in = data;
    v->in_len = len;
    v->next_frame = now_mono();
    memset(v->cur.px, 0, sizeof v->cur.px);
    con("[vision] video %s %ux%u: 8x8 blocks, changed blocks only, refresh every %.0f s", name, v->w, v->h,
        VIS_REFRESH);
}

static void vision_start_video(node_t *n, const char *path)
{
    struct stat st;
    char name[FILE_NAME_MAX + 1];
    /* stat() the path first: fstat() on a non-blocking FIFO reader can hang
     * on some POSIX layers (seen on Cygwin) */
    if (stat(path, &st) != 0) {
        con("[vision] %s: %s", path, strerror(errno));
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        con("[vision] %s: is a directory", path);
        return;
    }
    sanitize_filename(base_name(path), strlen(base_name(path)), name);
    if (S_ISREG(st.st_mode)) {
        size_t len = 0;
        uint8_t *d = read_file(path, 64u << 20, &len);
        if (!d) {
            con("[vision] %s: %s", path, strerror(errno));
            return;
        }
        vision_start_motion(n, VSRC_FILE, name, -1, d, len);
        con("[vision] %s is a file: frames replayed in a loop, 2 per second", path);
    } else {
        int fd = open(path, O_RDONLY | O_NONBLOCK);
        uint8_t *buf = fd >= 0 ? malloc(1u << 20) : NULL;
        if (!buf) {
            con("[vision] %s: %s", path, strerror(fd < 0 ? errno : ENOMEM));
            if (fd >= 0) close(fd);
            return;
        }
        vision_start_motion(n, VSRC_STREAM, name, fd, buf, 0);
        snprintf(n->vtx.src_path, sizeof n->vtx.src_path, "%s", path);
        n->vtx.src_fifo = S_ISFIFO(st.st_mode);
        con("[vision] reading PGM/PPM frames from %s (FIFO, pipe or device)", path);
    }
}

/* Stream source (FIFO): parses every complete frame, the newest one wins */
static void vision_source_read(node_t *n)
{
    vtx_t *v = &n->vtx;
    if (v->src != VSRC_STREAM || v->fd < 0) return;
    if (v->in_len == (1u << 20)) v->in_len = 0;                /* no frame in 1 MiB: start again */
    ssize_t r = read(v->fd, v->in + v->in_len, (1u << 20) - v->in_len);
    if (r > 0) {
        v->src_waiting = false;
        v->in_len += (size_t)r;
        size_t pos = 0;
        for (;;) {
            unsigned w, h;
            uint8_t *g = NULL;
            long used = pnm_parse(v->in + pos, v->in_len - pos, &w, &h, &g);
            if (used == 0) break;
            if (used < 0) {
                pos++;
                continue;
            }
            vis_new_frame(n, g, w, h);
            free(g);
            pos += (size_t)used;
        }
        memmove(v->in, v->in + pos, v->in_len - pos);
        v->in_len -= pos;
    } else if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return;
    } else if (r == 0 && v->src_fifo) {                /* writer gone: wait for the next one */
        close(v->fd);
        v->fd = -1;
        v->in_len = 0;
        v->reopen_at = now_mono() + 1.0;
        if (!v->src_waiting)
            con("[vision] %s: no writer (%lu frame(s) so far), waiting; the last image stays on air",
                v->src_path, v->frames_in);
        v->src_waiting = true;
    } else {
        con("[vision] video source closed after %lu frame(s); the last image stays on air", v->frames_in);
        close(v->fd);
        v->fd = -1;
        v->src = VSRC_NONE;
    }
}

static void vis_file_frame(node_t *n)
{
    vtx_t *v = &n->vtx;
    for (int tries = 0; tries < 2; tries++) {
        while (v->in_pos < v->in_len) {
            unsigned w, h;
            uint8_t *g = NULL;
            long used = pnm_parse(v->in + v->in_pos, v->in_len - v->in_pos, &w, &h, &g);
            if (used <= 0) {
                if (used == 0) break;
                v->in_pos++;
                continue;
            }
            v->in_pos += (size_t)used;
            vis_new_frame(n, g, w, h);
            free(g);
            return;
        }
        v->in_pos = 0;                                     /* loop */
    }
    con("[vision] %s: no PGM/PPM frame found, video stopped", v->name);
    v->src = VSRC_NONE;
}

static void vision_status(const node_t *n)
{
    const vtx_t *v = &n->vtx;
    const vrx_t *r = &n->vrx;
    char s[400];
    if (!v->active) {
        strcpy(s, "none");
    } else if (!v->started) {
        snprintf(s, sizeof s, "%s %ux%u: waiting for the receiver (start sent %u time(s))", v->name, v->w,
                 v->h, v->start_tries);
    } else if (v->mode == 1) {
        snprintf(s, sizeof s, "%s %ux%u: %u/%u chunks sent, %u resent, %lu B", v->name, v->w, v->h, v->next,
                 v->nchunks, v->resent, v->bytes);
    } else {
        snprintf(s, sizeof s, "%s %ux%u: %lu update(s), %lu block(s), %lu B, %lu frame(s) in", v->name, v->w,
                 v->h, v->updates, v->blocks, v->bytes, v->frames_in);
    }
    box_row("vision tx", "", s);
    if (!r->img.w) {
        strcpy(s, "none");
    } else if (r->mode == 1) {
        snprintf(s, sizeof s, "%s %ux%u: pass %u/%u, %u/%u chunks, %lu B%s", r->name, r->w, r->h, r->passes_done,
                 VIS_PASSES, r->got_n, r->nchunks, r->bytes, r->complete ? ", complete" : "");
    } else {
        snprintf(s, sizeof s, "%s %ux%u: %lu update(s), %lu block(s), %lu lost frame(s)%s", r->name, r->w, r->h,
                 r->updates, r->blocks, r->lost, r->active ? "" : ", ended");
    }
    box_row("vision rx", "", s);
}

static void vision_tick(node_t *n)
{
    vtx_t *v = &n->vtx;
    vrx_t *r = &n->vrx;
    double now = now_mono();
    if (v->active) {
        if (!v->started && v->start_tries >= 10 && now >= v->t_retry) {
            con("[vision] no answer from the receiver, %s abandoned", v->name);
            vtx_close(n);
        } else if (v->mode == 1 && v->tail_tries >= 20 && now >= v->t_retry) {
            con("[vision] %s: no report from the receiver, transfer abandoned", v->name);
            vtx_close(n);
        } else if (v->mode == 2) {
            if (v->src == VSRC_TEST && now >= v->next_frame) {
                vis_test_card(&v->cur, (uint32_t)((now - v->t_start) * 1000.0));
                v->frames_in++;
                vis_detect(n);
                v->next_frame = now + 0.5;
            } else if (v->src == VSRC_FILE && now >= v->next_frame) {
                vis_file_frame(n);
                v->next_frame = now + 0.5;
            } else if (v->src == VSRC_STREAM && v->fd < 0 && now >= v->reopen_at) {
                v->fd = open(v->src_path, O_RDONLY | O_NONBLOCK);
                if (v->fd < 0) {
                    con("[vision] %s: %s, video source stopped", v->src_path, strerror(errno));
                    v->src = VSRC_NONE;
                }
            }
            bool busy = false;
            for (unsigned b = 0; b < v->nb && !busy; b++) busy = v->score[b] > 0;
            if (now >= v->refresh_at) {
                for (unsigned b = 0; b < v->nb; b++)
                    if (v->score[b] <= 0) v->score[b] = 0.5f;
                v->refresh_at = now + VIS_REFRESH;
            } else if (!busy && v->started) {
                for (unsigned b = 0; b < v->nb; b++)
                    if (v->bq[b] < 3) v->score[b] = 0.25f;
            }
            if (v->rep_updates && now - v->last_report >= 10.0) {
                con("[vision] tx %s: %u update(s), %u block(s) (%.0f%% of the image per update), %lu B, q%u",
                    v->name, v->rep_updates, v->rep_blocks,
                    100.0 * v->rep_blocks / ((double)v->rep_updates * v->nb), v->rep_bytes, v->rep_q);
                v->rep_updates = v->rep_blocks = 0;
                v->rep_bytes = 0;
                v->last_report = now;
            }
        }
    }
    if (r->dirty && now - r->last_save >= 1.0) {
        pgm_save(n, "last", &r->img, false);
        r->dirty = false;
        r->last_save = now;
    }
    if (r->active && r->mode == 2 && r->rep_updates && now - r->last_report >= 10.0) {
        con("[vision] rx %s: %u update(s), %u block(s) (%.0f%% of the image per update), %lu lost frame(s)",
            r->name, r->rep_updates, r->rep_blocks, 100.0 * r->rep_blocks / ((double)r->rep_updates * r->nb), r->lost);
        r->rep_updates = r->rep_blocks = 0;
        r->last_report = now;
    }
}

static void vision_close(node_t *n)
{
    if (n->vtx.active && n->link_up) vsend_stop(n);
    vtx_close(n);
    if (n->vrx.dirty) pgm_save(n, "last", &n->vrx.img, false);
}

static void cmd_vision(node_t *n, const char *arg)
{
    char word[16];
    if (n->morse || n->mode == MODE_PAPER) {
        con("[vision] refused: TRANSAT-VISION needs a binary 8N1 link, not a %s line",
            n->morse ? "Morse" : "paper");
        return;
    }
    size_t wl = strcspn(arg, " ");
    const char *rest = arg + wl;
    while (*rest == ' ') rest++;
    snprintf(word, sizeof word, "%.*s", (int)(wl < 15 ? wl : 15), arg);
    if (!strcmp(word, "image") && *rest) {
        vision_start_image(n, rest);
    } else if (!strcmp(word, "video") && *rest) {
        vision_start_video(n, rest);
    } else if (!strcmp(word, "test")) {
        vision_start_motion(n, VSRC_TEST, "test-card", -1, NULL, 0);
    } else if (!strcmp(word, "stop")) {
        if (!n->vtx.active) {
            con("[vision] nothing is being sent");
            return;
        }
        con("[vision] %s stopped", n->vtx.name);
        if (n->link_up) vsend_stop(n);
        vtx_close(n);
    } else if (!strcmp(word, "show")) {
        char title[96];
        if (n->vrx.img.w) {
            snprintf(title, sizeof title, "VISION rx  %s  %ux%u", n->vrx.name, n->vrx.w, n->vrx.h);
            vis_preview(&n->vrx.img, title);
        }
        if (n->vtx.active && n->vtx.mode == 2) {
            snprintf(title, sizeof title, "VISION tx source  %s  %ux%u", n->vtx.name, n->vtx.w, n->vtx.h);
            vis_preview(&n->vtx.cur, title);
        }
        if (!n->vrx.img.w && !(n->vtx.active && n->vtx.mode == 2)) con("[vision] no image yet");
    } else if (!strcmp(word, "size") && *rest) {
        unsigned w = 0, h = 0;
        char extra;
        if (sscanf(rest, "%ux%u%c", &w, &h, &extra) != 2 || w < 8 || h < 8 || w % 8 || h % 8 ||
            w > VIS_MAX_W || h > VIS_MAX_H) {
            con("[console] vision size: WxH, multiples of 8, max %ux%u", VIS_MAX_W, VIS_MAX_H);
            return;
        }
        n->vis_w = (uint16_t)w;
        n->vis_h = (uint16_t)h;
        con("[vision] next streams: %ux%u (%u blocks of 8x8)", w, h, vis_blocks_of(w, h));
    } else {
        con("[console] vision: image FILE.pgm | video SRC | test | show | stop | size WxH");
    }
}

/* --vision-encode IN OUT: offline progressive coding of one image with the
 * chunk size used at --baud/--noise; prints the bytes, airtime and error of
 * every pass and writes OUT = the image the receiver displays at the end. */
static int vision_encode_tool(node_t *n, const char *in, const char *out)
{
    static vimage_t img, rec;
    size_t len = 0, cum = 0, line = 0;
    unsigned w, h;
    uint8_t *g = NULL, *d = read_file(in, 64u << 20, &len), bpass[VIS_MAX_BLOCKS];
    if (!d) die("%s: %s", in, strerror(errno));
    long used = pnm_parse(d, len, &w, &h, &g);
    free(d);
    if (used <= 0) die("%s: not a PGM/PPM image (P2, P5 or P6)", in);
    img.w = rec.w = n->vis_w;
    img.h = rec.h = n->vis_h;
    vis_fit(g, w, h, &img);
    free(g);
    unsigned maxpay = vision_payload_size(n), nb = vis_blocks_of(img.w, img.h), npx = (unsigned)img.w * img.h;
    vchunk_t *ch = NULL;
    uint8_t *pool = NULL;
    size_t plen = 0;
    unsigned nc = vis_prog_build(&img, maxpay, &ch, &pool, &plen);
    if (!nc) die("%s: encoding failed", in);
    memset(bpass, 0, sizeof bpass);
    printf("TRANSAT-VISION %s: %ux%u -> %ux%u grey (raw %u B), chunks <= %u B, %u baud\n", in, w, h, img.w,
           img.h, npx, maxpay, n->baud);
    printf("  pass  content                     chunks  bytes  total  on line*  airtime*  mean err  max err\n");
    for (unsigned p = 0; p < VIS_PASSES; p++) {
        unsigned k = 0, maxe = 0;
        size_t b = 0;
        unsigned long sum = 0;
        for (unsigned i = 0; i < nc; i++) {
            if (ch[i].pass != p) continue;
            if (vis_prog_apply(&rec, bpass, nb, pool + ch[i].off, ch[i].len) != 2) die("%s: decoding error", in);
            k++;
            b += ch[i].len;
        }
        for (unsigned i = 0; i < npx; i++) {
            unsigned e = (unsigned)abs((int)rec.px[i] - (int)img.px[i]);
            sum += e;
            if (e > maxe) maxe = e;
        }
        cum += b;
        line += b + (size_t)k * VOVERHEAD;
        printf("  %u/%u   %-27s %6u %6zu %6zu %9zu %7.1f s %9.1f %8u\n", p + 1, VIS_PASSES, VIS_PASS_DESC[p], k, b,
               cum, line, frame_time(n, line), (double)sum / npx, maxe);
    }
    printf("  * cumulative, 17-B compact frame overhead, 8N1 (10 bits per byte), no loss or feedback\n");
    free(ch);
    free(pool);
    FILE *f = fopen(out, "wb");
    if (!f) die("%s: %s", out, strerror(errno));
    fprintf(f, "P5\n%u %u\n255\n", rec.w, rec.h);
    bool ok = fwrite(rec.px, 1, npx, f) == npx;
    if (fclose(f) != 0 || !ok) die("cannot write %s", out);
    printf("  receiver image written to %s\n", out);
    return 0;
}

/* ====================================================================
 * 18. TRANSAT-MORSE codec: MORSE-32, Reed-Solomon GF(32), M-frames
 *     M-frame: type<<4|prio<<2|Z<<1 | seq(4) | ACK: tag(4)
 *                                            | DATA: salt(4) | cipher | tag(8)
 *     bytes -> 5-bit letters -> RS(31,25) blocks -> "= GGGGG GGGGG ... +"
 * ==================================================================== */

#define M_ACK_LEN    9u
#define M_DATA_MIN   17u
#define M_MAX_BYTES  1300u          /* more than 2400 letters can carry */
#define M_BLOCK      31u
#define M_BLOCK_DATA 25u
#define M_PARITY     6u

/* Self-test vectors, key = bytes 00..1f (see morse_selftest) */
#define RS_G_EXPECT    "TBJ7Y74"
#define RS_P_EXPECT    "6MT2AI"
#define M_HELLO_EXPECT "= AEEEE ETHEN TEMTE YGS5U HWIQ2 TQVAN MEMLX WKFCP HLJ7U IP4 +\n"
#define M_ACK_EXPECT   "= 5EEEE ETHRE 5A54R XRULH Z +\n"
#define M_KC_EXPECT    "MCXYC"

enum { MR_OK = 0, MR_FEC, MR_LENGTH, MR_FORMAT, MR_TAG, MR_LZ77 };
static const char *const MR_NAME[] = { "ok", "fec", "length", "format", "tag", "lz77" };

static const char *const M32_CODE[32] = {
    ".", "-", "..", ".-", "-.", "...", "--", "..-", ".-.", "-..", "....", ".--", "-.-", "--.",
    "...-", "..-.", ".-..", "-...", ".....", "---", ".--.", "-..-", "-.-.", "--..", "....-",
    "-....", ".---", "-.--", "--.-", "...--", "--...", "..---"
};

static const struct { char ch; const char *code; } M_EXTRA[] = {
    { '=', "-...-" }, { '+', ".-.-." }, { '?', "..--.." }, { '0', "-----" }, { '1', ".----" },
    { '8', "---.." }, { '9', "----." }, { '/', "-..-." }, { '.', ".-.-.-" }, { ',', "--..--" },
};
#define M_EXTRA_N (sizeof M_EXTRA / sizeof M_EXTRA[0])

typedef struct { unsigned fixed, erased, lost, bad_block, blocks; } mfec_t;

typedef struct {
    uint8_t  type, prio, z;
    uint32_t seq;
    size_t   len;                   /* plaintext */
} mframe_t;

static int m32_value(int c)
{
    const char *p;
    if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
    if (c <= 0 || c > 0x7E || !(p = strchr(M32_ALPHABET, c))) return -1;
    return (int)(p - M32_ALPHABET);
}

static const char *morse_code_of(int c)
{
    int v = m32_value(c);
    if (v >= 0) return M32_CODE[v];
    for (size_t i = 0; i < M_EXTRA_N; i++)
        if (M_EXTRA[i].ch == c) return M_EXTRA[i].code;
    return NULL;
}

/* Character of a dit/dah pattern, 0 if unknown */
static char morse_char_of(const char *pat, size_t len)
{
    for (unsigned v = 0; v < 32; v++)
        if (strlen(M32_CODE[v]) == len && !memcmp(M32_CODE[v], pat, len)) return M32_ALPHABET[v];
    for (size_t i = 0; i < M_EXTRA_N; i++)
        if (strlen(M_EXTRA[i].code) == len && !memcmp(M_EXTRA[i].code, pat, len)) return M_EXTRA[i].ch;
    return 0;
}

/* Duration in dits, gaps between elements included, letter gap excluded */
static unsigned morse_dits(const char *code)
{
    unsigned d = 0;
    for (size_t i = 0; code[i]; i++) d += (code[i] == '-' ? 3u : 1u) + (i ? 1u : 0u);
    return d;
}

/* Airtime of a wire text in dits: character + letter gap, 4 more per space, 7 per newline */
static unsigned long morse_text_dits(const char *t, size_t len)
{
    unsigned long d = 0;
    for (size_t i = 0; i < len; i++) {
        const char *code = morse_code_of((unsigned char)t[i]);
        if (code) d += morse_dits(code) + 3u;
        else if (t[i] == ' ') d += 4u;
        else if (t[i] == '\n') d += 7u;
    }
    return d;
}

static double morse_dit(unsigned wpm)
{
    return 1.2 / (double)(wpm ? wpm : 20u);
}

/* Bytes -> 5-bit values, most significant bit first, zero padding */
static size_t m32_from_bytes(const uint8_t *b, size_t n, uint8_t *v)
{
    size_t L = (8 * n + 4) / 5;
    for (size_t i = 0; i < L; i++) {
        unsigned x = 0;
        for (unsigned k = 0; k < 5; k++) {
            size_t bit = i * 5 + k;
            x = (x << 1) | (bit < 8 * n ? (b[bit >> 3] >> (7u - (bit & 7u))) & 1u : 0u);
        }
        v[i] = (uint8_t)x;
    }
    return L;
}

/* Returns the byte count, -1 impossible letter count, -2 non-zero padding */
static long m32_to_bytes(const uint8_t *v, size_t L, uint8_t *b, size_t cap)
{
    size_t n = 5 * L / 8;
    if ((8 * n + 4) / 5 != L || n > cap) return -1;
    memset(b, 0, n);
    for (size_t bit = 0; bit < 5 * L; bit++) {
        unsigned x = (v[bit / 5] >> (4u - bit % 5)) & 1u;
        if (bit < 8 * n) b[bit >> 3] |= (uint8_t)(x << (7u - (bit & 7u)));
        else if (x) return -2;
    }
    return (long)n;
}

/* --- GF(32), x^5 + x^2 + 1, alpha = 2 --- */

static uint8_t gf_exp[62], gf_log[32];

static void gf_init(void)
{
    static bool done;
    unsigned x = 1;
    if (done) return;
    for (unsigned i = 0; i < 31; i++) {
        gf_exp[i] = gf_exp[i + 31] = (uint8_t)x;
        gf_log[x] = (uint8_t)i;
        x <<= 1;
        if (x & 32u) x ^= 0x25u;
    }
    done = true;
}

static uint8_t gf_mul(uint8_t a, uint8_t b) { return a && b ? gf_exp[gf_log[a] + gf_log[b]] : 0; }
static uint8_t gf_inv(uint8_t a) { return gf_exp[(31u - gf_log[a]) % 31u]; }     /* a != 0 */
static uint8_t gf_alpha(unsigned e) { return gf_exp[e % 31u]; }

static uint8_t gf_eval(const uint8_t *p, unsigned deg, uint8_t x)   /* p[i]: coefficient of x^i */
{
    uint8_t r = 0;
    for (unsigned i = deg + 1; i-- > 0;) r = (uint8_t)(gf_mul(r, x) ^ p[i]);
    return r;
}

/* g(x) = (x + a)(x + a^2)...(x + a^6), g[i] = coefficient of x^i */
static void rs_generator(uint8_t g[M_PARITY + 1])
{
    gf_init();
    memset(g, 0, M_PARITY + 1);
    g[0] = 1;
    for (unsigned i = 1; i <= M_PARITY; i++) {
        uint8_t r = gf_alpha(i);
        for (unsigned j = i; j > 0; j--) g[j] = (uint8_t)(g[j - 1] ^ gf_mul(g[j], r));
        g[0] = gf_mul(g[0], r);
    }
}

/* Parity p0..p5 = m(x) x^6 mod g(x), p0 = coefficient of x^5 */
static void rs_parity(const uint8_t *m, size_t k, uint8_t p[M_PARITY])
{
    uint8_t g[M_PARITY + 1], reg[M_PARITY] = {0};
    rs_generator(g);
    for (size_t j = 0; j < k; j++) {
        uint8_t fb = (uint8_t)(m[j] ^ reg[M_PARITY - 1]);
        for (unsigned i = M_PARITY - 1; i > 0; i--) reg[i] = (uint8_t)(reg[i - 1] ^ gf_mul(fb, g[i]));
        reg[0] = gf_mul(fb, g[0]);
    }
    for (unsigned i = 0; i < M_PARITY; i++) p[i] = reg[M_PARITY - 1 - i];
}

/* S_i = c(a^i), i = 1..6, with c(x) = sum c_j x^(n-1-j); true if any is non-zero */
static bool rs_syndromes(const uint8_t *c, size_t n, uint8_t s[M_PARITY + 1])
{
    bool nz = false;
    s[0] = 0;
    for (unsigned i = 1; i <= M_PARITY; i++) {
        uint8_t a = gf_alpha(i), v = 0;
        for (size_t j = 0; j < n; j++) v = (uint8_t)(gf_mul(v, a) ^ c[j]);
        s[i] = v;
        if (v) nz = true;
    }
    return nz;
}

/* Errors and erasures (2e + f <= 6) in one block of n = k + 6 letters:
 * Berlekamp-Massey initialised with the erasure locator, Chien search over
 * the block positions only, Forney. Returns 0 (block corrected) or -1. */
static int rs_decode(uint8_t *c, size_t n, const uint8_t *era, unsigned *fixed, unsigned *erased)
{
    enum { PD = 10 };
    uint8_t s[M_PARITY + 1], lam[PD] = {1}, b[PD], t[PD], om[M_PARITY], w[M_BLOCK];
    unsigned f = 0, L, deg = 0, roots = 0, fx = 0;
    gf_init();
    if (n < M_PARITY + 1 || n > M_BLOCK) return -1;
    for (size_t j = 0; j < n; j++) f += era[j] ? 1u : 0u;
    if (f > M_PARITY) return -1;
    if (!rs_syndromes(c, n, s)) {
        *erased += f;
        return 0;
    }
    for (size_t j = 0; j < n; j++) {                    /* Gamma(x) = prod (1 + X_j x) */
        if (!era[j]) continue;
        uint8_t X = gf_alpha((unsigned)(n - 1 - j));
        for (unsigned i = PD - 1; i > 0; i--) lam[i] ^= gf_mul(lam[i - 1], X);
    }
    memcpy(b, lam, PD);
    L = f;
    for (unsigned r = f + 1; r <= M_PARITY; r++) {
        uint8_t d = 0;
        for (unsigned i = 0; i < r; i++) d ^= gf_mul(lam[i], s[r - i]);
        if (d) {
            for (unsigned i = 0; i < PD; i++) t[i] = (uint8_t)(lam[i] ^ (i ? gf_mul(d, b[i - 1]) : 0));
            if (2 * L <= r + f - 1) {
                uint8_t di = gf_inv(d);
                L = r + f - L;
                for (unsigned i = 0; i < PD; i++) b[i] = gf_mul(di, lam[i]);
            } else {
                memmove(b + 1, b, PD - 1);
                b[0] = 0;
            }
            memcpy(lam, t, PD);
        } else {
            memmove(b + 1, b, PD - 1);
            b[0] = 0;
        }
    }
    if (2 * L > M_PARITY + f) return -1;               /* 2e + f > 6 */
    for (unsigned i = 0; i < PD; i++)
        if (lam[i]) deg = i;
    for (unsigned i = 0; i < M_PARITY; i++) {           /* Omega = S(x) Lambda(x) mod x^6 */
        om[i] = 0;
        for (unsigned j = 0; j <= i; j++) om[i] ^= gf_mul(lam[j], s[i - j + 1]);
    }
    memcpy(w, c, n);
    for (size_t j = 0; j < n; j++) {
        uint8_t xinv = gf_alpha(31u - (unsigned)(n - 1 - j) % 31u);
        if (gf_eval(lam, deg, xinv)) continue;
        roots++;
        uint8_t dv = 0, xp = 1, x2 = gf_mul(xinv, xinv);   /* Lambda'(x): odd terms */
        for (unsigned i = 1; i <= deg; i += 2) {
            dv ^= gf_mul(lam[i], xp);
            xp = gf_mul(xp, x2);
        }
        if (!dv) return -1;
        uint8_t mag = gf_mul(gf_eval(om, M_PARITY - 1, xinv), gf_inv(dv));
        w[j] ^= mag;
        if (!era[j] && mag) fx++;
    }
    if (roots != deg || rs_syndromes(w, n, s)) return -1;
    memcpy(c, w, n);
    *fixed += fx;
    *erased += f;
    return 0;
}

/* Bytes -> letter stream: blocks of up to 25 data letters, each followed by 6 parity letters */
static size_t m_fec_encode(const uint8_t *bytes, size_t nb, uint8_t *sym, size_t cap)
{
    uint8_t let[M_MAX_SYM];
    size_t T = 0;
    if ((8 * nb + 4) / 5 > sizeof let) return 0;
    size_t L = m32_from_bytes(bytes, nb, let);
    for (size_t off = 0; off < L; off += M_BLOCK_DATA) {
        size_t k = L - off < M_BLOCK_DATA ? L - off : M_BLOCK_DATA;
        if (T + k + M_PARITY > cap) return 0;
        memcpy(sym + T, let + off, k);
        rs_parity(let + off, k, sym + T + k);
        T += k + M_PARITY;
    }
    return T;
}

/* Letter stream (erasures marked in era) -> bytes. Returns an MR_ code. */
static int m_fec_decode(uint8_t *sym, const uint8_t *era, size_t T, uint8_t *bytes, size_t cap, size_t *nb,
                        mfec_t *r)
{
    uint8_t let[M_MAX_SYM];
    size_t rem = T % M_BLOCK, L = 0;
    memset(r, 0, sizeof *r);
    *nb = 0;
    if (T == 0 || T > M_MAX_SYM || (rem > 0 && rem <= M_PARITY)) return MR_LENGTH;
    size_t data = T / M_BLOCK * M_BLOCK_DATA + (rem ? rem - M_PARITY : 0);
    if ((8 * (5 * data / 8) + 4) / 5 != data) return MR_LENGTH;
    for (size_t off = 0; off < T;) {
        size_t n = T - off < M_BLOCK ? T - off : M_BLOCK;
        r->blocks++;
        if (rs_decode(sym + off, n, era + off, &r->fixed, &r->erased) != 0) {
            r->lost++;
            if (!r->bad_block) r->bad_block = r->blocks;
        }
        memcpy(let + L, sym + off, n - M_PARITY);
        L += n - M_PARITY;
        off += n;
    }
    if (r->lost) return MR_FEC;
    long got = m32_to_bytes(let, L, bytes, cap);
    if (got == -2) return MR_FORMAT;
    if (got < 0) return MR_LENGTH;
    *nb = (size_t)got;
    return MR_OK;
}

static void m_nonce(uint8_t nonce[NONCE_LEN], const uint8_t salt[4], uint32_t seq)
{
    memcpy(nonce, salt, 4);
    put_be32(nonce + 4, seq);
    memcpy(nonce + 8, "MORS", 4);
}

/* V1.1 frame (spool or ACK) -> M-frame. Same salt, so every repeat is identical. */
static size_t mframe_from_v11(const keys_t *k, const uint8_t *f, size_t len, uint8_t *m)
{
    frame_hdr_t h;
    uint8_t tag[MAC_LEN], nonce[NONCE_LEN], body[MAX_RAW];
    if (len < FRAME_OVERHEAD || frame_header_parse(f, &h) != 0 || len != FRAME_OVERHEAD + h.clen) return 0;
    m[0] = (uint8_t)(h.type << 4 | type_prio(h.type) << 2);
    put_be32(m + 1, h.seq);
    if (h.type == T_ACK) {
        hmac_sha256(k->mmac, KEY_LEN, m, 5, tag);
        memcpy(m + 5, tag, 4);
        return M_ACK_LEN;
    }
    if (h.flags & FLAG_LZ77) m[0] |= 0x02u;
    chacha20_xor(k->enc, 1, f + OFF_NONCE, f + HDR_LEN, body, h.clen);
    memcpy(m + 5, f + OFF_NONCE, 4);
    m_nonce(nonce, m + 5, h.seq);
    chacha20_xor(k->menc, 1, nonce, body, m + 9, h.clen);
    hmac_sha256(k->mmac, KEY_LEN, m, 9u + h.clen, tag);
    memcpy(m + 9 + h.clen, tag, 8);
    secure_zero(body, sizeof body);
    return M_DATA_MIN + h.clen;
}

/* Checks, authenticates, decrypts and inflates an M-frame; plain holds MAX_RAW bytes */
static int mframe_open(const keys_t *k, const uint8_t *m, size_t len, mframe_t *o, uint8_t *plain)
{
    uint8_t tag[MAC_LEN], nonce[NONCE_LEN], body[MAX_RAW];
    memset(o, 0, sizeof *o);
    if (len == 0) return MR_LENGTH;
    o->type = m[0] >> 4;
    o->prio = (m[0] >> 2) & 3u;
    o->z = (m[0] >> 1) & 1u;
    if ((m[0] & 1u) || o->type < T_MAIL || o->type > T_ACK || o->prio != type_prio(o->type)) return MR_FORMAT;
    if (o->type == T_ACK) {
        if (len != M_ACK_LEN || o->z) return MR_FORMAT;
        o->seq = get_be32(m + 1);
        hmac_sha256(k->mmac, KEY_LEN, m, 5, tag);
        return ct_equal(tag, m + 5, 4) ? MR_OK : MR_TAG;
    }
    if (len < M_DATA_MIN) return MR_FORMAT;
    size_t clen = len - M_DATA_MIN;
    if (o->z && clen == 0) return MR_FORMAT;
    if (clen > MAX_RAW) return MR_LENGTH;
    o->seq = get_be32(m + 1);
    hmac_sha256(k->mmac, KEY_LEN, m, 9 + clen, tag);
    if (!ct_equal(tag, m + 9 + clen, 8)) return MR_TAG;
    m_nonce(nonce, m + 5, o->seq);
    chacha20_xor(k->menc, 1, nonce, m + 9, body, clen);
    if (o->z) {
        long r = lz77_inflate(body, clen, plain, MAX_RAW);
        secure_zero(body, sizeof body);
        if (r < 0) return MR_LZ77;
        o->len = (size_t)r;
    } else {
        memcpy(plain, body, clen);
        secure_zero(body, sizeof body);
        o->len = clen;
    }
    return MR_OK;
}

/* V1.1 frame -> letters of its M-frame; returns the letter count or 0 */
static size_t m_frame_symbols(const keys_t *k, const uint8_t *f, size_t len, uint8_t *sym)
{
    uint8_t m[M_MAX_BYTES];
    size_t ml = mframe_from_v11(k, f, len, m);
    return ml ? m_fec_encode(m, ml, sym, M_MAX_SYM) : 0;
}

/* "= " + groups of 5 + " +\n"; per_line > 0 wraps every per_line groups (telegrams) */
static size_t m_wire_text(const uint8_t *sym, size_t T, unsigned per_line, char *out, size_t cap)
{
    size_t o = 0;
    if (T == 0 || cap < T + T / 5 + 8) return 0;
    out[o++] = '=';
    out[o++] = ' ';
    for (size_t i = 0; i < T; i++) {
        if (i && i % 5 == 0) out[o++] = per_line && (i / 5) % per_line == 0 ? '\n' : ' ';
        out[o++] = M32_ALPHABET[sym[i] & 31u];
    }
    out[o++] = ' ';
    out[o++] = '+';
    out[o++] = '\n';
    out[o] = '\0';
    return o;
}

/* --- Text parser (spec section 5) --- */

static void mp_reset(mparse_t *p)
{
    p->open = p->overflow = p->has_pend = false;
    p->n = p->cur_len = p->pend_len = 0;
    p->echo_len = 0;
    p->echo[0] = '\0';
    p->echo_cut = p->echo_space = false;
}

static void mp_append(mparse_t *p, const uint8_t *v, const uint8_t *e, size_t k)
{
    if (p->overflow || p->n + k > M_MAX_SYM) {
        p->overflow = true;
        return;
    }
    memcpy(p->sym + p->n, v, k);
    memcpy(p->era + p->n, e, k);
    p->n += k;
}

/* A group followed by another one: 5 symbols, or 5 erasures (resynchronisation) */
static void mp_commit_pend(mparse_t *p)
{
    static const uint8_t zero[5] = {0}, ones[5] = {1, 1, 1, 1, 1};
    if (!p->has_pend) return;
    if (p->pend_len == 5) mp_append(p, p->pend, p->pend_era, 5);
    else mp_append(p, zero, ones, 5);
    p->has_pend = false;
}

static void mp_end_group(mparse_t *p)
{
    if (p->cur_len == 0) return;
    mp_commit_pend(p);
    memcpy(p->pend, p->cur, sizeof p->pend);
    memcpy(p->pend_era, p->cur_era, sizeof p->pend_era);
    p->pend_len = p->cur_len;
    p->has_pend = true;
    p->cur_len = 0;
}

static void mp_echo(mparse_t *p, char c)
{
    if (c == ' ') {
        p->echo_space = p->echo_len > 0;
        return;
    }
    size_t need = p->echo_space ? 2 : 1;
    if (p->echo_len + need > M_ECHO_MAX) {
        p->echo_cut = true;
        return;
    }
    if (p->echo_space) p->echo[p->echo_len++] = ' ';
    p->echo[p->echo_len++] = c;
    p->echo[p->echo_len] = '\0';
    p->echo_space = false;
}

/* One input character. Returns 1 when '+' closes a frame (p->sym, p->era,
 * p->n; p->overflow = invalid length), -1 when '=' dropped a partial frame. */
static int mp_feed(mparse_t *p, int c, double now)
{
    if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
    if (c == '=') {
        bool partial = p->open && (p->n || p->has_pend || p->cur_len);
        mp_reset(p);
        p->open = true;
        p->last_in = now;
        mp_echo(p, '=');
        return partial ? -1 : 0;
    }
    if (!p->open) return 0;
    if (c == ' ' || (c >= '\t' && c <= '\r')) {
        p->last_in = now;
        mp_end_group(p);
        mp_echo(p, ' ');
        return 0;
    }
    if (c == '+') {
        mp_end_group(p);
        if (!p->has_pend || p->pend_len > 5) p->overflow = true;
        else mp_append(p, p->pend, p->pend_era, p->pend_len);
        p->has_pend = false;
        p->open = false;
        if (p->n == 0) p->overflow = true;
        return 1;
    }
    if (c < 0x21 || c > 0x7E) return 0;                 /* other control bytes, non-ASCII */
    int v = m32_value(c);
    if (p->cur_len < sizeof p->cur) {
        p->cur[p->cur_len] = (uint8_t)(v < 0 ? 0 : v);
        p->cur_era[p->cur_len] = v < 0;
    }
    if (p->cur_len < 1000) p->cur_len++;
    p->last_in = now;
    mp_echo(p, (char)c);
    return 0;
}

/* Frame closed by the parser -> M-frame bytes. Returns an MR_ code. */
static int mp_frame_bytes(mparse_t *p, uint8_t *m, size_t cap, size_t *ml, mfec_t *r)
{
    memset(r, 0, sizeof *r);
    *ml = 0;
    if (p->overflow) return MR_LENGTH;
    return m_fec_decode(p->sym, p->era, p->n, m, cap, ml, r);
}

/* --- Keyed line (OOK) timing decoder --- */

static void ook_init(ook_t *o, unsigned wpm, double now)
{
    memset(o, 0, sizeof *o);
    o->nominal = o->dit = morse_dit(wpm);
    o->t_last = now;
    o->word_done = true;
}

static size_t ook_letter(ook_t *o, char *out)
{
    char c = o->pat_bad ? 0 : morse_char_of(o->pat, o->plen);
    o->plen = 0;
    o->pat_bad = false;
    o->word_done = false;
    *out = c ? c : '?';
    return 1;
}

/* Gap timers (letter end, word end) and stuck key. out holds 2 characters. */
static size_t ook_poll(ook_t *o, double now, char *out)
{
    size_t k = 0;
    double gap = now - o->t_last;
    if (o->down) {
        if (!o->stuck && gap > 8.0 * o->dit) {
            o->stuck = true;
            o->plen = 0;
            o->pat_bad = false;
            o->word_done = false;
            out[k++] = '?';
        }
        return k;
    }
    if ((o->plen || o->pat_bad) && gap >= 2.0 * o->dit) k += ook_letter(o, out + k);
    if (!o->word_done && !o->plen && !o->pat_bad && gap >= 5.0 * o->dit) {
        out[k++] = ' ';
        o->word_done = true;
    }
    return k;
}

/* Key transition at 'now'. out holds 2 characters. */
static size_t ook_edge(ook_t *o, bool down, double now, char *out)
{
    size_t k = 0;
    if (down == o->down) return 0;
    if (down) {
        k = ook_poll(o, now, out);
        o->down = true;
        o->stuck = false;
        o->t_last = now;
        return k;
    }
    double mark = now - o->t_last;
    o->down = false;
    o->t_last = now;
    if (o->stuck) {
        o->stuck = false;
        return 0;
    }
    if (mark > 8.0 * o->dit) {                          /* idle or stuck line */
        o->plen = 0;
        o->pat_bad = false;
        o->word_done = false;
        out[k++] = '?';
        return k;
    }
    char el = mark < 2.0 * o->dit ? '.' : '-';
    double est = el == '.' ? mark : mark / 3.0;
    o->dit += (est - o->dit) / 4.0;
    if (o->dit < 0.5 * o->nominal) o->dit = 0.5 * o->nominal;
    if (o->dit > 2.0 * o->nominal) o->dit = 2.0 * o->nominal;
    if (o->plen < 7) o->pat[o->plen++] = el;
    else o->pat_bad = true;
    return 0;
}

/* --- Simulated Morse noise: per character, whitespace excluded --- */

static size_t m_noise(uint64_t *rng, unsigned rate, const char *in, size_t n, char *out, size_t cap)
{
    size_t o = 0;
    for (size_t i = 0; i < n && o + 3 < cap; i++) {
        const char *code = morse_code_of((unsigned char)in[i]);
        if (!code || rate == 0 || xs_rand(rng) % 10000u >= rate) {
            out[o++] = in[i];
            continue;
        }
        size_t len = strlen(code);
        unsigned r = xs_rand(rng) % 100u;
        if (r < 60) {                                   /* one element flipped */
            char pat[8], c;
            size_t k = xs_rand(rng) % len;
            memcpy(pat, code, len);
            pat[k] = pat[k] == '.' ? '-' : '.';
            c = morse_char_of(pat, len);
            out[o++] = c ? c : '?';
        } else if (r < 80) {
            out[o++] = '?';
        } else if (r >= 90 && len > 1) {                /* split in two; 80-89: dropped */
            size_t k = 1 + xs_rand(rng) % (len - 1);
            char a = morse_char_of(code, k), b = morse_char_of(code + k, len - k);
            out[o++] = a ? a : '?';
            out[o++] = b ? b : '?';
        }
    }
    out[o] = '\0';
    return o;
}

/* --- Paper key: psk || CRC-16/CCITT-FALSE, as an M-frame byte string --- */

#define PKEY_LEN (KEY_LEN + 2u)

static size_t paper_key_text(const uint8_t psk[KEY_LEN], char *out, size_t cap, size_t *groups)
{
    uint8_t pl[PKEY_LEN], sym[128];
    memcpy(pl, psk, KEY_LEN);
    put_be16(pl + KEY_LEN, crc16_ccitt(psk, KEY_LEN));
    size_t T = m_fec_encode(pl, sizeof pl, sym, sizeof sym);
    secure_zero(pl, sizeof pl);
    *groups = (T + 4) / 5;
    size_t len = m_wire_text(sym, T, 6, out, cap);
    secure_zero(sym, sizeof sym);
    return len;
}

/* Parser frame -> key. Returns an MR_ code (MR_FORMAT: not 34 bytes or bad CRC). */
static int paper_key_decode(mparse_t *p, uint8_t psk[KEY_LEN], mfec_t *r)
{
    uint8_t m[M_MAX_BYTES];
    size_t ml;
    int rc = mp_frame_bytes(p, m, sizeof m, &ml, r);
    if (rc == MR_OK && (ml != PKEY_LEN || crc16_ccitt(m, KEY_LEN) != get_be16(m + KEY_LEN))) rc = MR_FORMAT;
    if (rc == MR_OK) memcpy(psk, m, KEY_LEN);
    secure_zero(m, sizeof m);
    secure_zero(p->sym, sizeof p->sym);
    return rc;
}

/* --- Self-tests --- */

/* Feeds a whole text; *got = frames closed; the last one stays in p */
static unsigned mp_feed_text(mparse_t *p, const char *t, size_t len)
{
    unsigned got = 0;
    for (size_t i = 0; i < len; i++)
        if (mp_feed(p, (unsigned char)t[i], 0.0) == 1) got++;
    return got;
}

/* Wire text -> opened frame; returns an MR_ code */
static int m_text_open(const keys_t *k, const char *t, size_t len, mframe_t *o, uint8_t *plain, mfec_t *r)
{
    static mparse_t p;
    uint8_t m[M_MAX_BYTES];
    size_t ml;
    mp_reset(&p);
    memset(r, 0, sizeof *r);
    if (mp_feed_text(&p, t, len) != 1) return MR_LENGTH;
    int rc = mp_frame_bytes(&p, m, sizeof m, &ml, r);
    return rc == MR_OK ? mframe_open(k, m, ml, o, plain) : rc;
}

/* Synthetic keying of a text, timings with +-jitter, through the OOK decoder */
static size_t ook_synth(const char *t, size_t len, unsigned wpm, unsigned jitter_pct, uint32_t *rng,
                        char *out, size_t cap)
{
    ook_t o;
    double dit = morse_dit(wpm), now = 1.0;
    size_t k = 0;
    char tmp[4];
    ook_init(&o, wpm, now);
#define OOK_STEP(units) do { double j_ = 1.0 + ((double)(test_rng(rng) % 2001u) - 1000.0) / 1000.0 * \
                                 (double)jitter_pct / 100.0; now += (units) * dit * j_; } while (0)
#define OOK_OUT(nc) do { for (size_t q_ = 0; q_ < (nc) && k + 1 < cap; q_++) out[k++] = tmp[q_]; } while (0)
    for (size_t i = 0; i < len; i++) {
        const char *code = morse_code_of((unsigned char)t[i]);
        if (!code) {
            OOK_STEP(t[i] == ' ' ? 4.0 : 7.0);
            continue;
        }
        for (size_t e = 0; code[e]; e++) {
            OOK_OUT(ook_edge(&o, true, now, tmp));
            OOK_STEP(code[e] == '-' ? 3.0 : 1.0);
            OOK_OUT(ook_edge(&o, false, now, tmp));
            OOK_STEP(1.0);
            OOK_OUT(ook_poll(&o, now, tmp));
        }
        OOK_STEP(2.0);
        OOK_OUT(ook_poll(&o, now, tmp));
    }
    now += 20 * dit;
    OOK_OUT(ook_poll(&o, now, tmp));
#undef OOK_STEP
#undef OOK_OUT
    out[k] = '\0';
    return k;
}

static int morse_selftest(void)
{
    static const unsigned DITS[32] = { 1, 3, 3, 5, 5, 5, 7, 7, 7, 7, 7, 9, 9, 9, 9, 9,
                                       9, 9, 9, 11, 11, 11, 11, 11, 11, 11, 13, 13, 13, 13, 13, 15 };
    static uint8_t sym[M_MAX_SYM];
    static char txt[M_TEXT_MAX], noisy[M_TEXT_MAX];
    static mparse_t p;
    int fail = 0;
    bool ok = true;
    uint8_t psk[KEY_LEN], buf[M_MAX_BYTES], plain[MAX_RAW], frame[MAX_FRAME], nonce[NONCE_LEN], v[64];
    uint32_t rng = 0x4D4F5253u;
    keys_t k;
    mframe_t o;
    mfec_t r;
    size_t len, T;

    printf("TRANSAT-MORSE\n");
    gf_init();
    for (unsigned i = 0; i < 32; i++) {
        if (morse_dits(M32_CODE[i]) != DITS[i] || m32_value(M32_ALPHABET[i]) != (int)i ||
            morse_char_of(M32_CODE[i], strlen(M32_CODE[i])) != M32_ALPHABET[i]) ok = false;
        for (unsigned j = 0; j < i; j++)
            if (!strcmp(M32_CODE[i], M32_CODE[j])) ok = false;
    }
    for (size_t i = 0; i < M_EXTRA_N; i++)
        if (morse_char_of(M_EXTRA[i].code, strlen(M_EXTRA[i].code)) != M_EXTRA[i].ch ||
            m32_value(M_EXTRA[i].ch) >= 0) ok = false;
    for (size_t n = 0; n <= 40 && ok; n++) {
        uint8_t in[40], back[40];
        for (size_t i = 0; i < n; i++) in[i] = (uint8_t)test_rng(&rng);
        size_t L = m32_from_bytes(in, n, v);
        ok = L == (8 * n + 4) / 5 && m32_to_bytes(v, L, back, sizeof back) == (long)n && !memcmp(in, back, n);
        if (ok && L && (8 * n) % 5) {                   /* padding bit set -> rejected */
            v[L - 1] |= 1;
            ok = m32_to_bytes(v, L, back, sizeof back) == -2;
        }
    }
    ok = ok && m32_to_bytes(v, 3, buf, sizeof buf) == -1;   /* 3 letters: impossible count */
    fail += check("MORSE-32: table, durations, byte round trips", ok);

    uint8_t g[M_PARITY + 1], cw[M_BLOCK], cw0[M_BLOCK], e0[M_BLOCK] = {0};
    rs_generator(g);
    ok = true;
    for (unsigned i = 1; i <= M_PARITY; i++)
        if (gf_eval(g, M_PARITY, gf_alpha(i))) ok = false;
    for (unsigned i = 0; i <= M_PARITY; i++) v[i] = g[M_PARITY - i];
    for (unsigned i = 0; i <= M_PARITY; i++) txt[i] = M32_ALPHABET[v[i]];
    txt[M_PARITY + 1] = '\0';
    fail += check("RS GF(32): g(x) roots a^1..a^6, g = " RS_G_EXPECT, ok && !strcmp(txt, RS_G_EXPECT));
    for (unsigned i = 0; i < M_BLOCK_DATA; i++) cw[i] = (uint8_t)i;
    rs_parity(cw, M_BLOCK_DATA, cw + M_BLOCK_DATA);
    for (unsigned i = 0; i < M_PARITY; i++) txt[i] = M32_ALPHABET[cw[M_BLOCK_DATA + i]];
    txt[M_PARITY] = '\0';
    ok = !rs_syndromes(cw, M_BLOCK, buf) && !strcmp(txt, RS_P_EXPECT);
    for (unsigned i = 0; i < M_BLOCK && ok; i++) {      /* brute force: c(a^j) = 0 for j = 1..6 */
        for (unsigned j = 1; j <= M_PARITY; j++) {
            uint8_t s = 0;
            for (unsigned q = 0; q < M_BLOCK; q++) s ^= gf_mul(cw[q], gf_alpha(j * (M_BLOCK - 1 - q)));
            if (s) ok = false;
        }
    }
    fail += check("RS(31,25) parity of 0..24 = " RS_P_EXPECT, ok);
    memcpy(cw0, cw, sizeof cw);

    static const struct { size_t n; unsigned errs, eras; int expect; } RC[] = {
        { 31, 3, 0, 0 }, { 31, 0, 6, 0 }, { 31, 2, 2, 0 }, { 16, 3, 0, 0 }, { 16, 0, 6, 0 },
        { 16, 2, 2, 0 }, { 31, 0, 7, -1 }, { 7, 1, 4, 0 },
    };
    for (size_t t = 0; t < sizeof RC / sizeof RC[0]; t++) {
        char name[64];
        unsigned trials = 50, good = 0;
        size_t n = RC[t].n;
        for (unsigned trial = 0; trial < trials; trial++) {
            uint8_t c[M_BLOCK], ref[M_BLOCK], er[M_BLOCK] = {0};
            unsigned fx = 0, fe = 0, pos[M_BLOCK], np = 0;
            for (size_t i = 0; i < n - M_PARITY; i++) ref[i] = (uint8_t)(test_rng(&rng) & 31u);
            rs_parity(ref, n - M_PARITY, ref + n - M_PARITY);
            memcpy(c, ref, n);
            while (np < RC[t].errs + RC[t].eras) {      /* distinct positions */
                unsigned q = test_rng(&rng) % (unsigned)n, dup = 0;
                for (unsigned i = 0; i < np; i++) dup |= pos[i] == q;
                if (!dup) pos[np++] = q;
            }
            for (unsigned i = 0; i < np; i++) {
                if (i < RC[t].errs) c[pos[i]] ^= (uint8_t)(1u + test_rng(&rng) % 31u);
                else { er[pos[i]] = 1; c[pos[i]] = 0; }
            }
            int rc = rs_decode(c, n, er, &fx, &fe);
            if (RC[t].expect == 0 && rc == 0 && !memcmp(c, ref, n) && fx == RC[t].errs && fe == RC[t].eras) good++;
            if (RC[t].expect != 0 && rc != 0) good++;
        }
        snprintf(name, sizeof name, "RS n=%zu: %u error(s) + %u erasure(s) %s", n, RC[t].errs, RC[t].eras,
                 RC[t].expect ? "-> failure" : "corrected");
        fail += check(name, good == trials);
    }
    memcpy(cw, cw0, sizeof cw);
    unsigned fx = 0, fe = 0;
    ok = rs_decode(cw, M_BLOCK, e0, &fx, &fe) == 0 && fx == 0 && fe == 0;
    {                                                   /* 4 errors: never silently accepted as 0..24 */
        uint8_t c[M_BLOCK];
        memcpy(c, cw0, sizeof c);
        c[0] ^= 1; c[5] ^= 2; c[10] ^= 3; c[20] ^= 4;
        int rc = rs_decode(c, M_BLOCK, e0, &fx, &fe);
        ok = ok && (rc != 0 || memcmp(c, cw0, M_BLOCK) != 0);
    }
    fail += check("RS: clean block, 4 errors never give the original", ok);

    for (unsigned i = 0; i < KEY_LEN; i++) psk[i] = (uint8_t)i;
    keys_derive(psk, &k);
    memcpy(nonce, "\x01\x02\x03\x04\0\0\0\0\0\0\0\0", NONCE_LEN);
    len = frame_encode(&k, T_MAIL, type_prio(T_MAIL), 0x2a, 0, nonce, (const uint8_t *)"HELLO", 5, frame);
    T = m_frame_symbols(&k, frame, len, sym);
    len = m_wire_text(sym, T, 0, txt, sizeof txt);
    fail += check("M-frame vector (mail 2a, salt 01020304, HELLO)", len && !strcmp(txt, M_HELLO_EXPECT));
    ok = m_text_open(&k, txt, len, &o, plain, &r) == MR_OK && o.type == T_MAIL && o.seq == 0x2a && o.z == 0 &&
         o.len == 5 && !memcmp(plain, "HELLO", 5);
    fail += check("M-frame opened: mail seq 2a HELLO", ok);
    len = frame_encode(&k, T_ACK, 0, 0x2a, 12345, nonce, NULL, 0, frame);
    T = m_frame_symbols(&k, frame, len, sym);
    len = m_wire_text(sym, T, 0, txt, sizeof txt);
    fail += check("M-ACK vector (seq 2a), 21 letters", T == 21 && len && !strcmp(txt, M_ACK_EXPECT));
    ok = m_text_open(&k, txt, len, &o, plain, &r) == MR_OK && o.type == T_ACK && o.seq == 0x2a;
    txt[2] = txt[2] == 'E' ? 'T' : 'E';                  /* 1 error: corrected */
    ok = ok && m_text_open(&k, txt, len, &o, plain, &r) == MR_OK && r.fixed == 1;
    fail += check("M-ACK opened, 1 wrong letter corrected", ok);
    fail += check("key check of key 00..1f = " M_KC_EXPECT, !strcmp(k.kc, M_KC_EXPECT));
    {                                                   /* spec section 8: 21-byte mail = 79 letters */
        const char *m21 = "Qx7#kP2@vL9!wZ4$hT6&m";
        len = frame_encode(&k, T_MAIL, 2, 1, 0, nonce, (const uint8_t *)m21, 21, frame);
        T = m_frame_symbols(&k, frame, len, sym);
        fail += check("21-byte mail: 79 letters", T == 79);
    }

    {                                                   /* group resync: a letter lost in group 3 */
        len = frame_encode(&k, T_BULLETIN, 2, 0x1234, 0, nonce, (const uint8_t *)"Resync test, group lost", 23,
                           frame);
        T = m_frame_symbols(&k, frame, len, sym);
        len = m_wire_text(sym, T, 0, txt, sizeof txt);
        memmove(txt + 14, txt + 15, len - 14);          /* "= GGGGG GGGGG G.GGG" */
        len--;
        ok = m_text_open(&k, txt, len, &o, plain, &r) == MR_OK && o.seq == 0x1234 && r.erased == 5 &&
             o.len == 23 && !memcmp(plain, "Resync test, group lost", 23);
        txt[32] = '?';                                  /* and an explicit erasure */
        ok = ok && m_text_open(&k, txt, len, &o, plain, &r) == MR_OK && r.erased == 6;
        fail += check("parser: dropped letter -> group of 5 erasures", ok);
    }

    {                                                   /* noisy line: 0.5% of the characters hit */
        uint64_t nr = 0x9E3779B97F4A7C15ULL;
        unsigned decoded = 0, wrong = 0;
        for (unsigned f = 0; f < 200; f++) {
            uint8_t msg[120];
            size_t ml = 10 + test_rng(&rng) % 100u;
            for (size_t i = 0; i < ml; i++) msg[i] = (uint8_t)(32u + test_rng(&rng) % 95u);
            nonce[0] = (uint8_t)f;
            len = frame_encode(&k, T_MAIL, 2, f + 1, 0, nonce, msg, ml, frame);
            T = m_frame_symbols(&k, frame, len, sym);
            len = m_wire_text(sym, T, 0, txt, sizeof txt);
            len = m_noise(&nr, 50, txt, len, noisy, sizeof noisy);
            if (m_text_open(&k, noisy, len, &o, plain, &r) != MR_OK) continue;
            if (o.seq == f + 1 && o.len == ml && !memcmp(plain, msg, ml)) decoded++;
            else wrong++;
        }
        snprintf(txt, 64, "noisy line 0.5%%: %u/200 frames decoded, %u wrong", decoded, wrong);
        fail += check(txt, decoded >= 190 && wrong == 0);
    }

    {                                                   /* paper key with 2 wrong letters */
        uint8_t back[KEY_LEN];
        size_t groups;
        len = paper_key_text(psk, txt, sizeof txt, &groups);
        txt[3] = txt[3] == 'E' ? 'T' : 'E';
        txt[40] = txt[40] == 'Q' ? 'J' : 'Q';
        mp_reset(&p);
        ok = len && groups == 15 && mp_feed_text(&p, txt, len) == 1 && paper_key_decode(&p, back, &r) == MR_OK &&
             !memcmp(back, psk, KEY_LEN) && r.fixed == 2;
        fail += check("paper key: 73 letters, 2 wrong letters corrected", ok);
    }

    {                                                   /* keyed line, 20 WPM, +-20 % jitter */
        static char dec[M_TEXT_MAX];
        len = frame_encode(&k, T_ALERT, 0, 0xbeef, 0, nonce, (const uint8_t *)"Keyed line test", 15, frame);
        T = m_frame_symbols(&k, frame, len, sym);
        len = m_wire_text(sym, T, 0, txt, sizeof txt);
        size_t dl = ook_synth(txt, len, 20, 20, &rng, dec, sizeof dec);
        ok = m_text_open(&k, dec, dl, &o, plain, &r) == MR_OK && o.seq == 0xbeef && o.len == 15 &&
             !memcmp(plain, "Keyed line test", 15);
        fail += check("OOK decoder: 20 WPM, +-20% timing jitter", ok);
    }
    secure_zero(&k, sizeof k);
    return fail;
}

/* ====================================================================
 * 19. TRANSAT-MORSE line: text and keyed (OOK) Morse, telegrams, paper key
 *     The spool keeps V1.1 frames; link_send turns each one into an
 *     M-frame wire text when it leaves (and ACKs into M-ACKs).
 * ==================================================================== */

static const char *const PREC_WORD[NPRIO] = { "FLASH", "IMMEDIATE", "PRIORITY", "ROUTINE" };
#define PREC_LETTER "ZOPR"

/* Key up and forget the line (exit, die, link closed) */
static void key_release(void)
{
#if defined(TIOCMBIC)
    if (g_key_fd >= 0 && g_key_bit) {
        int b = g_key_bit;
        ioctl(g_key_fd, TIOCMBIC, &b);
    }
#endif
    g_key_fd = -1;
}

static int m_sense(const node_t *n)
{
#if defined(TIOCMGET)
    int bits = 0;
    if (ioctl(n->link_fd, TIOCMGET, &bits) != 0) return -1;
    return ((bits & n->sense_line) != 0) != n->sense_invert;
#else
    (void)n;
    return -1;
#endif
}

/* Unpaced write; EAGAIN: wait for POLLOUT up to 5 s */
static int m_write_raw(node_t *n, const uint8_t *b, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(n->link_fd, b + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd p;
                p.fd = n->link_fd;
                p.events = POLLOUT;
                p.revents = 0;
                if (poll(&p, 1, 5000) == 0) {
                    con("[link] persistent EAGAIN (5 s), Morse frame truncated");
                    return -1;
                }
                continue;
            }
            link_close(n, strerror(errno));
            return -1;
        }
        off += (size_t)w;
        n->st.tx_bytes += (unsigned long)w;
    }
    return 0;
}

static int m_key(node_t *n, bool down)
{
    if (n->mode == MODE_SERIAL) {
#if defined(TIOCMBIS) && defined(TIOCMBIC)
        int b = n->key_line;
        return ioctl(n->link_fd, down ? TIOCMBIS : TIOCMBIC, &b) == 0 ? 0 : -1;
#else
        return -1;
#endif
    }
    uint8_t c = down ? 0x31u : 0x30u;
    return m_write_raw(n, &c, 1);
}

static void m_wait_until(double t)
{
    double left = t - now_mono();
    if (left > 0) con_wait(left);
}

/* Text line: each character written at its start, then its Morse duration */
static int m_send_text(node_t *n, const char *t, size_t len)
{
    double dit = morse_dit(n->wpm), t0 = now_mono();
    unsigned long at = 0;
    for (size_t i = 0; i < len; i++) {
        if (g_quit || !n->link_up) return -1;
        if (m_write_raw(n, (const uint8_t *)t + i, 1) != 0) return -1;
        at += morse_text_dits(t + i, 1);
        m_wait_until(t0 + (double)at * dit);
    }
    if (n->mode == MODE_SERIAL && n->link_up) tcdrain(n->link_fd);
    return 0;
}

/* Keyed line timing. Some systems oversleep by tens of milliseconds (virtual
 * machines, timer coalescing: 40 ms on average and up to 85 ms measured on a
 * macOS CI runner, against a 48 ms dit at 25 WPM). The key sleeps until a
 * learnt margin before each edge, then yields until the edge itself. */
static double g_key_slack = 0.002;

static void key_slack_learn(double over)
{
    double s = over * 1.25 + 0.0005;
    if (s > 0.25) s = 0.25;
    if (s > g_key_slack) {
        g_key_slack = s;                                /* grow at once */
    } else {
        g_key_slack *= 0.99;                            /* shrink slowly */
        if (g_key_slack < s) g_key_slack = s;
        if (g_key_slack < 0.001) g_key_slack = 0.001;
    }
}

static void key_calibrate(void)
{
    g_key_slack = 0.001;
    for (int i = 0; i < 6 && !g_quit; i++) {
        double t0 = now_mono();
        sleep_sec(0.01);
        key_slack_learn(now_mono() - t0 - 0.01);
    }
}

static void m_wait_precise(double t)
{
    double left = t - now_mono();
    if (left > g_key_slack) {
        double want = left - g_key_slack, t0 = now_mono();
        con_wait(want);
        key_slack_learn(now_mono() - t0 - want);
    }
    while (!g_quit && now_mono() < t) sched_yield();
}

/* Keyed line: one transition per key down / key up, no wait after the last
 * element. Each element and gap is timed from the actual previous edge, so a
 * late edge never shortens the next element. */
static int m_send_keyed(node_t *n, const char *t, size_t len)
{
    double dit = morse_dit(n->wpm), edge = now_mono(), gap = 0.0;
    for (size_t i = 0; i < len; i++) {
        const char *code = morse_code_of((unsigned char)t[i]);
        if (!code) {
            gap += (t[i] == ' ' ? 4.0 : t[i] == '\n' ? 7.0 : 0.0) * dit;
            continue;
        }
        for (size_t e = 0; code[e]; e++) {
            m_wait_precise(edge + gap);
            if (g_quit || !n->link_up || m_key(n, true) != 0) return -1;
            edge = now_mono();
            m_wait_precise(edge + (code[e] == '-' ? 3.0 : 1.0) * dit);
            if (!n->link_up || m_key(n, false) != 0) return -1;
            edge = now_mono();
            gap = dit;
        }
        gap = 3.0 * dit;
    }
    return 0;
}

/* After an own transmission: what came in meanwhile on a keyed line is our
 * echo or a collision, so it is discarded and the decoder starts afresh. */
static void m_after_tx(node_t *n)
{
    double now = now_mono();
    n->m_txn++;
    if (!n->link_up) return;
    if (n->ook) {
        if (n->mode == MODE_SERIAL) {
            int s = m_sense(n);
            if (s >= 0) n->sense_level = s;
        } else {
            uint8_t junk[256];
            while (read(n->link_fd, junk, sizeof junk) > 0) {}
        }
        mp_reset(&n->mp);
        ook_init(&n->ook_rx, n->wpm, now);
        n->ook_rx.down = n->mode == MODE_SERIAL && n->sense_level;
    } else if (n->mp.open) {
        n->mp.last_in = now;                            /* its text was waiting in the buffers */
    }
    n->m_last_act = now;
}

/* One console line: head, then the wire text cut at a group with "...", then tail */
static void m_show(const char *head, const char *text, const char *tail)
{
    char body[96];
    size_t hl = strlen(head), tl = strlen(tail), xl = strcspn(text, "\n");
    size_t room = hl + tl + 2 < 67 - 20 ? 67 - hl - tl - 2 : 20;
    if (xl <= room) {
        snprintf(body, sizeof body, "%.*s", (int)xl, text);
    } else {
        bool plus = xl >= 1 && text[xl - 1] == '+';
        size_t cut = room - (plus ? 6 : 4);
        while (cut > 2 && text[cut] != ' ') cut--;
        snprintf(body, sizeof body, "%.*s ...%s", (int)cut, text, plus ? " +" : "");
    }
    con("%s %s%s%s", head, body, tl ? " " : "", tail);
}

static int morse_link_send(node_t *n, const uint8_t *frame, size_t len)
{
    static uint8_t sym[M_MAX_SYM];
    static char text[M_TEXT_MAX], noisy[M_TEXT_MAX];
    char head[48];
    frame_hdr_t h;
    size_t T = m_frame_symbols(&n->keys, frame, len, sym);
    if (!T || frame_header_parse(frame, &h) != 0) return -1;
    size_t tl = m_wire_text(sym, T, 0, text, sizeof text);
    if (h.type == T_ACK) snprintf(head, sizeof head, "[morse] tx ack seq=%08" PRIx32 ":", h.seq);
    else snprintf(head, sizeof head, "[morse] tx seq=%08" PRIx32 " %s:", h.seq, type_name(h.type));
    m_show(head, text, "");
    const char *out = text;
    if (n->noise) {
        tl = m_noise(&n->noise_state, n->noise, text, tl, noisy, sizeof noisy);
        out = noisy;
    }
    int rc = n->ook ? m_send_keyed(n, out, tl) : m_send_text(n, out, tl);
    m_after_tx(n);
    return rc;
}

static double m_text_air(const node_t *n, const uint8_t *frame, size_t len, size_t *letters)
{
    static uint8_t sym[M_MAX_SYM];
    static char text[M_TEXT_MAX];
    size_t T = m_frame_symbols(&n->keys, frame, len, sym);
    size_t tl = m_wire_text(sym, T, 0, text, sizeof text);
    if (letters) *letters += T;
    return (double)morse_text_dits(text, tl) * morse_dit(n->wpm);
}

static double morse_item_air(const node_t *n, const spool_item_t *it, size_t *letters)
{
    return m_text_air(n, it->frame, it->len, letters);
}

static double m_ack_air(const node_t *n, uint32_t seq)
{
    uint8_t frame[MAX_FRAME], nonce[NONCE_LEN] = {0};
    size_t len = frame_encode(&n->keys, T_ACK, 0, seq, 0, nonce, NULL, 0, frame);
    return m_text_air(n, frame, len, NULL);
}

/* rto = 3 + 2 airtime(ACK) + airtime(frame), cached per spool item */
static double morse_rto_base(node_t *n, spool_item_t *it)
{
    if (it->mair <= 0) it->mair = 3.0 + 2.0 * m_ack_air(n, it->seq) + morse_item_air(n, it, NULL);
    return it->mair;
}

/* Listen before talk */
static bool morse_busy(const node_t *n)
{
    const ook_t *o = &n->ook_rx;
    if (n->mp.open) return true;
    if (n->ook && ((o->down && !o->stuck) || o->plen || o->pat_bad)) return true;
    return now_mono() - n->m_last_act < 10.0 * morse_dit(n->wpm);
}

static bool spool_has(const node_t *n, uint32_t seq)
{
    for (const spool_item_t *it = n->spool; it; it = it->next)
        if (it->seq == seq) return true;
    return false;
}

static void m_print_plain(const char *text)
{
    prompt_hide();
    fputs(text, stdout);
    prompt_draw();
    fflush(stdout);
}

static void m_append_durable(const node_t *n, const char *name, const char *text)
{
    char path[64];
    snprintf(path, sizeof path, "%s/%s", n->dir, name);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    bool ok = fd >= 0 && write_all_fd(fd, (const uint8_t *)text, strlen(text)) == 0 && fsync(fd) == 0;
    if (fd >= 0 && close(fd) != 0) ok = false;
    if (!ok) con("[error] cannot append to %s: %s", path, strerror(errno));
}

/* ACK telegram for the paper line: printed, kept in telegrams.txt, and sent on the line if any */
static void paper_ack(node_t *n, uint32_t seq)
{
    uint8_t frame[MAX_FRAME], nonce[NONCE_LEN] = {0}, sym[64];
    char text[160], all[256];
    size_t len = frame_encode(&n->keys, T_ACK, 0, seq, 0, nonce, NULL, 0, frame);
    size_t T = m_frame_symbols(&n->keys, frame, len, sym);
    if (!T || !m_wire_text(sym, T, 6, text, sizeof text)) return;
    snprintf(all, sizeof all, "ACK NR %08" PRIX32 " KC %s\n%s", seq, n->keys.kc, text);
    con("[paper] ACK telegram to send back (also appended to %s/telegrams.txt):", n->dir);
    m_print_plain(all);
    m_append_durable(n, "telegrams.txt", all);
    if (n->link_up) send_ack(n, seq);
}

/* A frame closed by a parser: FEC, M-frame checks, then the V1.1 delivery path */
static void morse_frame_in(node_t *n, mparse_t *p, bool paper)
{
    static uint8_t m[M_MAX_BYTES];
    uint8_t plain[MAX_RAW];
    char fec[64], echo[M_ECHO_MAX + 8];
    const char *tag = paper ? "[paper]" : "[morse]";
    mfec_t r;
    mframe_t f;
    size_t ml;
    int rc = mp_frame_bytes(p, m, sizeof m, &ml, &r);
    n->st.m_fixed += r.fixed;
    n->st.m_erased += r.erased;
    n->st.m_blocks_lost += r.lost;
    if (rc == MR_OK) rc = mframe_open(&n->keys, m, ml, &f, plain);
    if (rc == MR_FEC) snprintf(fec, sizeof fec, "(FEC: block %u of %u lost)", r.bad_block, r.blocks);
    else if (r.fixed || r.erased) snprintf(fec, sizeof fec, "(FEC fixed %u, erased %u)", r.fixed, r.erased);
    else snprintf(fec, sizeof fec, "(no error)");
    if (!paper) {
        snprintf(echo, sizeof echo, "%s%s +", p->echo, p->echo_cut ? " ..." : "");
        m_show("[morse] rx", echo, fec);
    } else if (rc == MR_OK && (r.fixed || r.erased)) {
        con("[paper] FEC corrected %u letter(s), %u erasure(s)", r.fixed, r.erased);
    }
    if (rc != MR_OK && rc != MR_LZ77) {
        const char *after = paper ? "ask for a repeat" : "the sender will repeat it";
        n->st.m_bad++;
        switch (rc) {
        case MR_FEC:
            con("%s %s: too many errors in block %u of %u, %s", tag, paper ? "telegram unreadable" : "frame lost",
                r.bad_block, r.blocks, after);
            break;
        case MR_LENGTH:
            con("%s %s: wrong number of letters (group lost or added?), %s", tag,
                paper ? "telegram unreadable" : "frame lost", after);
            break;
        case MR_FORMAT:
            con("%s %s: invalid M-frame header, %s", tag, paper ? "telegram rejected" : "frame lost", after);
            break;
        default:
            con("%s authentication failed: other key? (our key check %s)", tag, n->keys.kc);
            break;
        }
        return;
    }
    n->st.rx_frames++;
    if (f.type == T_ACK) {
        bool known = spool_has(n, f.seq);
        handle_ack(n, f.seq);
        if (paper && !known)
            con("[paper] ACK seq=%08" PRIx32 ": not in the spool (already acknowledged)", f.seq);
        return;
    }
    if (!rx_duplicate(n, f.type, f.seq)) rx_deliver(n, f.type, f.seq, 0, plain, f.len, rc == MR_OK);
    secure_zero(plain, sizeof plain);
    if (paper) paper_ack(n, f.seq);
    else send_ack(n, f.seq);                            /* right after the '+' */
}

/* Characters from the line (text, or decoded from the key) */
static void m_line_chars(node_t *n, const char *c, size_t k, double now)
{
    for (size_t i = 0; i < k && n->link_up; i++) {
        int r = mp_feed(&n->mp, (unsigned char)c[i], now);
        if (r == -1) n->st.m_bad++;
        if (r == 1) morse_frame_in(n, &n->mp, false);
    }
}

static void morse_rx_bytes(node_t *n, const uint8_t *b, size_t len)
{
    double now = now_mono();
    unsigned long txn = n->m_txn;
    char out[4];
    if (n->ook && n->mode == MODE_SERIAL) return;      /* keyed through the modem lines */
    for (size_t i = 0; i < len && n->link_up && (!n->ook || n->m_txn == txn); i++) {
        if (!n->ook) {
            n->m_last_act = now;
            m_line_chars(n, (const char *)b + i, 1, now);
        } else if (b[i] == 0x31u || b[i] == 0x30u) {
            n->m_last_act = now;
            m_line_chars(n, out, ook_edge(&n->ook_rx, b[i] == 0x31u, now, out), now);
        }
    }
}

/* Main loop: keyed-line gap timers, sense line, frame timeout */
static void morse_tick(node_t *n)
{
    char out[4];
    if (!n->morse || !n->link_up) return;
    double now = now_mono();
    if (n->ook) {
        if (n->mode == MODE_SERIAL) {
            int s = m_sense(n);
            if (s >= 0 && (s != 0) != n->sense_level) {
                n->sense_level = s != 0;
                n->m_last_act = now;
                m_line_chars(n, out, ook_edge(&n->ook_rx, n->sense_level, now, out), now);
            }
        }
        m_line_chars(n, out, ook_poll(&n->ook_rx, now, out), now);
    }
    double limit = 40.0 * morse_dit(n->wpm);
    if (limit < 30.0) limit = 30.0;
    if (n->mp.open && now - n->mp.last_in > limit) {
        n->st.m_timeouts++;
        con("[morse] incomplete frame dropped: no + for %.0f s", limit);
        mp_reset(&n->mp);
    }
}

static const char *m_kind(const node_t *n, char *buf, size_t cap)
{
    static const char *const LN[] = { "?", "CTS", "DSR", "DCD", "RTS", "DTR" };
    if (!n->ook) return "text";
    if (n->mode != MODE_SERIAL) return "keyed (OOK over TCP)";
    snprintf(buf, cap, "keyed %s, sense %s%s", LN[n->key_line_name], LN[n->sense_line_name],
             n->sense_invert ? " inverted" : "");
    return buf;
}

static void morse_line_desc(const node_t *n, char *out, size_t cap)
{
    char kb[48];
    if (n->mode == MODE_PAPER) {
        snprintf(out, cap, "Morse telegrams on paper | airtime estimates at %u WPM", n->wpm);
        return;
    }
    snprintf(out, cap, "Morse %u WPM %s | ~%.1f bit/s | noise %u/10000 chars", n->wpm, m_kind(n, kb, sizeof kb),
             5.0 * n->wpm / (12.74 * 1.2), n->noise);
}

static void morse_status(const node_t *n)
{
    char v[200], kb[48];
    if (n->mode == MODE_PAPER) {
        snprintf(v, sizeof v, "paper telegrams, no line | estimates at %u WPM", n->wpm);
        box_row("line", "", v);
        snprintf(v, sizeof v, "key check %s", n->keys.kc);
    } else {
        snprintf(v, sizeof v, "Morse %u WPM %s | ~%.1f bit/s", n->wpm, m_kind(n, kb, sizeof kb),
                 5.0 * n->wpm / (12.74 * 1.2));
        box_row("line", "", v);
        snprintf(v, sizeof v, "noise %u/10000 chars | key check %s", n->noise, n->keys.kc);
    }
    box_row("morse", "", v);
    snprintf(v, sizeof v, "FEC: %lu letter(s) fixed, %lu erasure(s), %lu block(s) lost",
             n->st.m_fixed, n->st.m_erased, n->st.m_blocks_lost);
    box_row("", "", v);
    snprintf(v, sizeof v, "%lu frame(s) dropped, %lu timeout(s)", n->st.m_bad, n->st.m_timeouts);
    box_row("", "", v);
}

static void morse_link_up(node_t *n)
{
    char kb[48];
    double now = now_mono();
    mp_reset(&n->mp);
    ook_init(&n->ook_rx, n->wpm, now);
    n->m_last_act = now;
    if (n->ook) key_calibrate();
    if (n->ook && n->mode == MODE_SERIAL) {
        g_key_fd = n->link_fd;
        g_key_bit = n->key_line;
        m_key(n, false);
        int s = m_sense(n);
        if (s < 0) con("[morse] cannot read the modem lines of %s: %s", n->serial_dev, strerror(errno));
        n->sense_level = s > 0;
        n->ook_rx.down = n->sense_level;
    }
    con("[morse] %s line, %u WPM, key check %s (compare it with the other station)",
        m_kind(n, kb, sizeof kb), n->wpm, n->keys.kc);
}

static void morse_queued(node_t *n, const spool_item_t *it)
{
    size_t letters = 0;
    double air = morse_item_air(n, it, &letters);
    con("[morse] seq=%08" PRIx32 ": %zu letters, about %.0f s at %u WPM", it->seq, letters, air, n->wpm);
}

static void m_type_upper(unsigned type, char out[16])
{
    snprintf(out, 16, "%s", type_name(type));
    for (char *p = out; *p; p++) *p = (char)toupper((unsigned char)*p);
}

/* Writes data_ID/NAME atomically: tmp file, fsync, rename (mode 0600) */
static int m_write_atomic(const node_t *n, const char *name, const char *data, size_t len)
{
    char path[64], tmp[72];
    snprintf(path, sizeof path, "%s/%s", n->dir, name);
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    bool ok = write_all_fd(fd, (const uint8_t *)data, len) == 0 && fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    int dfd = open(n->dir, O_RDONLY);
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
    return 0;
}

/* "telegram [seq]": queued frames as telegrams; all of them go to outbox.txt */
static void cmd_telegram(node_t *n, const char *arg)
{
    static uint8_t sym[M_MAX_SYM];
    static char text[M_TEXT_MAX];
    char head[96], tn[16], *end;
    uint32_t want = 0;
    bool one = *arg != '\0';
    unsigned count = 0, shown = 0;
    size_t groups_all = 0, cap = 4096, used = 0;
    double air = 0;
    if (one) {
        size_t hl = strspn(arg, "0123456789abcdefABCDEF");
        unsigned long v = strtoul(arg, &end, 16);
        if (hl < 1 || hl > 8 || arg[hl] != '\0' || *end) {
            con("[console] usage: telegram [seq in hex, e.g. 2a]");
            return;
        }
        want = (uint32_t)v;
    }
    char *all = malloc(cap);
    if (!all) die("out of memory");
    all[0] = '\0';
    for (const spool_item_t *it = n->spool; it; it = it->next) {
        size_t T = m_frame_symbols(&n->keys, it->frame, it->len, sym);
        if (!T || !m_wire_text(sym, T, 6, text, sizeof text)) continue;
        m_type_upper(it->type, tn);
        snprintf(head, sizeof head, "NR %08" PRIX32 " %c %s %s GR %zu KC %s\n", it->seq, PREC_LETTER[it->prio],
                 PREC_WORD[it->prio], tn, (T + 4) / 5, n->keys.kc);
        size_t need = strlen(head) + strlen(text) + 2;
        while (used + need >= cap) {
            char *bigger = realloc(all, cap * 2);
            if (!bigger) die("out of memory");
            all = bigger;
            cap *= 2;
        }
        used += (size_t)snprintf(all + used, cap - used, "%s%s\n", head, text);
        count++;
        if (one && it->seq != want) continue;
        shown++;
        groups_all += (T + 4) / 5;
        air += m_text_air(n, it->frame, it->len, NULL);
        prompt_hide();
        printf("%s%s\n", head, text);
    }
    prompt_draw();
    fflush(stdout);
    if (m_write_atomic(n, "outbox.txt", all, used) != 0)
        con("[error] cannot write %s/outbox.txt: %s", n->dir, strerror(errno));
    free(all);
    if (one && !shown) {
        con("[paper] seq=%08" PRIx32 " is not in the spool", want);
        return;
    }
    if (!count) {
        con("[paper] spool empty: no telegram (%s/outbox.txt emptied)", n->dir);
        return;
    }
    if (air < 120.0)
        con("[paper] %u telegram(s), %zu group(s), about %.0f s of Morse at %u WPM", shown, groups_all,
            air, n->wpm);
    else
        con("[paper] %u telegram(s), %zu group(s), about %.1f min of Morse at %u WPM", shown, groups_all,
            air / 60.0, n->wpm);
    con("[paper] %u queued telegram(s) written to %s/outbox.txt; they stay queued until their ACK", count, n->dir);
}

/* "copy": groups typed or pasted, over several lines while the telegram is open */
static void cmd_copy(node_t *n, const char *text)
{
    const menu_entry_t *me = NULL;
    double now = now_mono();
    bool was_open = n->pp.open;
    unsigned frames = 0;
    for (size_t i = 0; i < MENU_N; i++)
        if (MENU[i].key == 'r') me = &MENU[i];
    if (!strcmp(text, "cancel") || !strcmp(text, "CANCEL")) {
        con(n->pp.open ? "[paper] copy cancelled, partial telegram dropped" : "[console] cancelled");
        mp_reset(&n->pp);
        return;
    }
    if (!*text && !was_open) {
        con("[console] cancelled");
        return;
    }
    for (const char *c = text; ; c++) {
        int r = mp_feed(&n->pp, *c ? (unsigned char)*c : '\n', now);
        if (r == -1) con("[paper] new = before +: the partial telegram was dropped");
        if (r == 1) {
            frames++;
            morse_frame_in(n, &n->pp, true);
        }
        if (!*c) break;
    }
    if (n->pp.open) {
        g_con.ask = me;
        if (!was_open) con("[paper] telegram open: type the next lines up to + (cancel aborts)");
    } else if (!frames) {
        con("[paper] no telegram found: copy the groups from = to +");
    }
}

/* --- Offline tools --- */

static int tool_tg_encode(const char *key_file, char *const *a)
{
    static const uint8_t TYPES[] = { T_MAIL, T_BULLETIN, T_ALERT, T_ALIVE, T_CHAT, T_ACK };
    static uint8_t sym[M_MAX_SYM];
    static char text[M_TEXT_MAX];
    uint8_t frame[MAX_FRAME], nonce[NONCE_LEN] = {0}, type = 0;
    keys_t k;
    size_t hl = strspn(a[1], "0123456789abcdefABCDEF"), len;
    for (size_t i = 0; i < sizeof TYPES; i++)
        if (!strcmp(a[0], type_name(TYPES[i]))) type = TYPES[i];
    if (!type) die("--tg-encode: TYPE must be mail, bulletin, alert, alive, chat or ack");
    if (hl < 1 || hl > 8 || a[1][hl]) die("--tg-encode: SEQ must be 1 to 8 hex digits");
    uint32_t seq = (uint32_t)strtoul(a[1], NULL, 16);
    read_key_raw(key_file, frame);
    keys_derive(frame, &k);
    secure_zero(frame, KEY_LEN);
    if (type == T_ACK) {
        len = frame_encode(&k, T_ACK, 0, seq, 0, nonce, NULL, 0, frame);
    } else {
        size_t tl = strlen(a[3]);
        if (strlen(a[2]) != 8 || strspn(a[2], "0123456789abcdefABCDEF") != 8 || hex2bin(a[2], nonce, 4) != 4)
            die("--tg-encode: SALT must be exactly 8 hex digits");
        if (tl > MAX_RAW) die("--tg-encode: TEXT longer than %u bytes", MAX_RAW);
        len = frame_encode(&k, type, type_prio(type), seq, 0, nonce, (const uint8_t *)a[3], tl, frame);
    }
    size_t T = m_frame_symbols(&k, frame, len, sym);
    if (!T || !m_wire_text(sym, T, 0, text, sizeof text)) die("--tg-encode: encoding failed");
    fputs(text, stdout);
    secure_zero(&k, sizeof k);
    return 0;
}

static void tg_print(const keys_t *k, mparse_t *p)
{
    static uint8_t m[M_MAX_BYTES];
    uint8_t plain[MAX_RAW];
    char disp[MAX_RAW + 1], hex[65];
    mfec_t r;
    mframe_t f;
    size_t ml;
    int rc = mp_frame_bytes(p, m, sizeof m, &ml, &r);
    if (rc == MR_OK) rc = mframe_open(k, m, ml, &f, plain);
    if (rc != MR_OK) {
        printf("BAD reason=%s\n", MR_NAME[rc]);
    } else if (f.type == T_ACK) {
        printf("ACK seq=%08" PRIx32 " fixed=%u erased=%u\n", f.seq, r.fixed, r.erased);
    } else {
        printf("MSG type=%s prio=%u seq=%08" PRIx32 " z=%u len=%zu fixed=%u erased=%u ", type_name(f.type),
               f.prio, f.seq, f.z, f.len, r.fixed, r.erased);
        if (f.type <= T_CHAT) {
            sanitize_display(plain, f.len, disp, sizeof disp);
            printf("text=%s\n", disp);
        } else {
            uint8_t d[32];
            sha256(plain, f.len, d);
            to_hex(d, 32, hex);
            printf("sha256=%s\n", hex);
        }
    }
    secure_zero(plain, sizeof plain);
}

static int tool_tg_decode(const char *key_file)
{
    static mparse_t p;
    uint8_t psk[KEY_LEN];
    keys_t k;
    int c;
    read_key_raw(key_file, psk);
    keys_derive(psk, &k);
    secure_zero(psk, sizeof psk);
    mp_reset(&p);
    while ((c = getchar()) != EOF)
        if (mp_feed(&p, c, 0.0) == 1) tg_print(&k, &p);
    fflush(stdout);
    secure_zero(&k, sizeof k);
    return 0;
}

static int tool_key_print(const char *path)
{
    uint8_t psk[KEY_LEN];
    char text[256];
    size_t groups;
    keys_t k;
    read_key_raw(path, psk);
    keys_derive(psk, &k);
    if (!paper_key_text(psk, text, sizeof text, &groups)) die("--key-print: encoding failed");
    secure_zero(psk, sizeof psk);
    printf("TRANSAT PAPER KEY KC %s GR %zu\n%s", k.kc, groups, text);
    printf("SECRET: carry this sheet sealed, burn it once imported.\n"
           "Import: transat_bbs --key-import NEW.key, then type the groups and Ctrl-D.\n"
           "Both stations must then show key check %s.\n", k.kc);
    secure_zero(text, sizeof text);
    secure_zero(&k, sizeof k);
    return 0;
}

static int tool_key_import(const char *path)
{
    static mparse_t p;
    uint8_t psk[KEY_LEN];
    mfec_t r;
    keys_t k;
    int c, rc = -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) die("--key-import: %s: %s (an existing key is never overwritten)", path, strerror(errno));
    mp_reset(&p);
    memset(&r, 0, sizeof r);
    while (rc < 0 && (c = getchar()) != EOF)
        if (mp_feed(&p, c, 0.0) == 1) rc = paper_key_decode(&p, psk, &r);
    if (rc != MR_OK) {
        close(fd);
        unlink(path);
        if (rc < 0) die("--key-import: no key found on standard input (groups from = to +)");
        if (rc == MR_FEC) die("--key-import: key unreadable, too many errors in block %u of %u", r.bad_block, r.blocks);
        die("--key-import: key unreadable (%s)", rc == MR_FORMAT ? "not a key or bad CRC" : "wrong number of letters");
    }
    bool ok = write(fd, psk, KEY_LEN) == (ssize_t)KEY_LEN && fsync(fd) == 0;
    if (close(fd) != 0 || !ok) {
        unlink(path);
        secure_zero(psk, sizeof psk);
        die("cannot write key %s", path);
    }
    keys_derive(psk, &k);
    secure_zero(psk, sizeof psk);
    printf("key written to %s, key check %s\n", path, k.kc);
    if (r.fixed || r.erased) printf("FEC corrected %u letter(s), %u erasure(s)\n", r.fixed, r.erased);
    secure_zero(&k, sizeof k);
    return 0;
}
