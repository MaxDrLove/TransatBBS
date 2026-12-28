/*
 * TransatBBS V1.4 -- peer-to-peer BBS prototype for slow or noisy links
 *
 * C11 + POSIX, no third-party package. Two stations per line, local TCP test
 * link, 8N1 serial line, Morse telegraph line or paper telegrams. The V1.1
 * wire protocol is NOT compatible with the V1 draft (version byte 0x11).
 *
 * Build:
 *   cc -std=c11 -O2 -pthread -Wall -Wextra -o transat_bbs transat_bbs.c
 * With the optional script engine (Lua 5.4, vendored in third_party/lua; "make" does this):
 *   cc -std=c99 -O2 -DLUA_USE_POSIX -c -o lua_one.o third_party/lua/lua_one.c
 *   cc -std=c11 -O2 -pthread -Wall -Wextra -DTRANSAT_LUA -Ithird_party/lua/src \
 *      -o transat_bbs transat_bbs.c lua_one.o -lm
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
 * TRANSAT-NET (section 20, docs/TRANSAT-NET.md): --peer ID gives each
 * direction of a line its own keys, SHA-256(label || psk || from || 00 || to),
 * so a frame or an ACK cannot be reflected or replayed the other way. A
 * message may be routed ("mail @na Hello", flag 0x02, plaintext header
 * ttl | origin | dest). A relay office runs one process per line; the
 * processes hand routed messages to each other through data_ID/outbox/
 * (custody: a frame is acknowledged once it is durable at the next hop).
 * The sequence numbers accepted from the peer are kept in data_ID/seen
 * (4096-frame replay window that survives a restart; console: resync).
 *   ./transat_bbs --node eu --peer r1 --server 9000 --key-file east.key
 *   ./transat_bbs --node r1 --peer eu --client 127.0.0.1:9000 --key-file east.key --forward data_r2
 *   ./transat_bbs --node r2 --peer na --server 9001 --key-file west.key --forward data_r1
 *   ./transat_bbs --node na --peer r2 --client 127.0.0.1:9001 --key-file west.key
 *   then on eu: mail @na Hello across the office     (alert @* ...: every station)
 *
 * TRANSAT-VAULT (section 21, docs/TRANSAT-VAULT.md): a passphrase seals the
 * key file (PBKDF2-HMAC-SHA256, 100-byte file "TBK1"), and a station started
 * with a sealed key keeps what it stores encrypted and authenticated: logs
 * (data_ID/NAME.log.tbv, one record per line), received files and images
 * (NAME.tbv, random access while the blocks arrive), relay hand-offs.
 * The passphrase is typed without echo or read from --pass-file FILE.
 *   ./transat_bbs --gen-key secret.key --seal
 *   ./transat_bbs --node eu --peer na --server 9000 --key-file secret.key
 *   then in the console: read inbox 5 | export guide.txt /tmp/guide.txt
 *   ./transat_bbs --node eu --key-file secret.key --vault-read inbox 20
 *   ./transat_bbs --key-seal old.key sealed.key   (--key-unseal: the reverse)
 *   ./transat_bbs --line-test --serial /dev/ttyUSB0 --keying rts   (field check
 *   of a keyed line: modem lines, loopback plug, timing of the edges)
 *
 * TRANSAT-WEB (section 22, docs/TRANSAT-WEB.md): light pages over the slow
 * link. A page is 1 to 4096 bytes of text in a line-based markup (headings,
 * lists, quotations, links, preformatted blocks), published in
 * data_ID/www/NAME.gmi. Frame type 10 (web-get) asks for a page, type 11
 * (web-page) carries it in parts of 512 bytes with a CRC-16 of the whole
 * page; both are ordinary spooled frames, routed or not, on every kind of
 * line. Received pages are kept in data_ID/web/STATION/NAME.gmi (sealed
 * files in a vault). --web PORT serves the station page to a browser on this
 * machine (HTTP on 127.0.0.1 only, no JavaScript): status, last messages, a
 * form to send, the pages.
 *   in the console: page publish index home.gmi | page get @na index
 *                   page send @* notice | page show na/index | page
 *   ./transat_bbs --node eu --peer na --server 9000 --key-file secret.key --web 8080
 *
 * TRANSAT-SCRIPT (section 23, docs/TRANSAT-SCRIPT.md): --script FILE runs
 * one Lua 5.4 script in a sandbox (no io, no os.execute, instruction and
 * memory limits): events on_message, on_tick, on_page_request..., functions
 * bbs.send, bbs.page_publish, bbs.read, bbs.write... Only in a binary built
 * with -DTRANSAT_LUA (see Build); examples in scripts/.
 *   ./transat_bbs --node na --peer eu --client 127.0.0.1:9000 --key-file secret.key --script scripts/autoreply.lua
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

#if defined(TRANSAT_LUA)            /* optional script engine, docs/TRANSAT-SCRIPT.md */
#include <setjmp.h>
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
#endif

#if defined(__GNUC__)
#define PRINTF_LIKE(a, b) __attribute__((format(printf, a, b)))
#define NOINLINE __attribute__((noinline))
#else
#define PRINTF_LIKE(a, b)
#define NOINLINE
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
#define FLAG_ROUTED     0x02u   /* TRANSAT-NET: the plaintext starts with a routing header */
#define FLAG_MASK       (FLAG_LZ77 | FLAG_ROUTED)
#define ID_MAX          16u     /* station identifier [A-Za-z0-9_-]{1,16} */
#define ROUTE_HDR_MAX   (2u + 2u * ID_MAX)              /* 34 bytes */
#define TTL_DEFAULT     7u
#define TTL_MAX         15u
#define FWD_MAX         8u      /* --forward entries */
#define FWD_DIR_MAX     100u    /* longest --forward directory name */
#define HOF_MAX         (MAX_RAW + 64u)                 /* largest hand-off entry accepted */
#define HOF_NAME_MAX    48u     /* "%016llx-%s-%08x.hof" is at most 46 characters */
#define SEEN_WINDOW     4096u   /* replay window, in sequence numbers */
#define SEEN_COMPACT    (64u * 1024u)                   /* journal size that triggers a rewrite */
#define SEQ_AHEAD_MAX   4000u   /* sender: numbering never further ahead of the oldest unacknowledged frame */
#define PASS_MIN        8u      /* TRANSAT-VAULT passphrase, bytes */
#define PASS_MAX        255u
#define VAULT_ITER      200000u /* PBKDF2 iterations of new files */
#define VAULT_ITER_MIN  1000u   /* accepted when reading */
#define VAULT_ITER_MAX  10000000u
#define VSALT_LEN       16u
#define SKEY_LEN        100u    /* sealed key file: "TBK1" | iterations | salt | nonce | ct(32) | tag(32) */
#define VID_LEN         56u     /* data_ID/vault.id: "TBS1" | iterations | salt | check(32) */
#define VLOG_MAX        8192u   /* longest line of a log record */
#define VLOG_TAG        16u
#define VLOG_OVERHEAD   (2u + NONCE_LEN + VLOG_TAG)     /* len | nonce | ... | tag */
#define VFILE_HDR       (4u + NONCE_LEN)                /* "TBF1" | nonce */
#define VFILE_OVERHEAD  (VFILE_HDR + MAC_LEN)
#define HOF_SEALED_MIN  (5u + NONCE_LEN + 1u + MAC_LEN) /* "TBH1" 01 | nonce | type | tag */
#define NPRIO           4
#define FILE_BLOCK      256u
#define FILE_MAX        (200u * 1024u)                 /* 200 KiB */
#define FILE_MAX_BLOCKS (FILE_MAX / FILE_BLOCK)        /* 800 */
#define FILE_NAME_MAX   64
#define SPOOL_MAX_FRAMES 4096u                         /* spool quota */
#define SPOOL_MAX_BYTES  (4u * 1024u * 1024u)
#define M32_ALPHABET    "ETIANSMURDHWKGVFLB5OPXCZ46JYQ372"   /* TRANSAT-MORSE letters */
#define WEB_NAME_MAX    24u     /* TRANSAT-WEB page name [a-z0-9_-]{1,24} */
#define WEB_PAGE_MAX    4096u   /* bytes of a page */
#define WEB_PART        512u    /* bytes of a part; the last part holds the rest */
#define WEB_PARTS_MAX   (WEB_PAGE_MAX / WEB_PART)       /* 8 */
#define WEB_PART_LEN    (6u + WEB_NAME_MAX + WEB_PART)  /* longest web-page plaintext */
#define WEB_ASM_MAX     4u      /* pages assembled at a time */
#define WEB_CACHE_MAX   (1024u * 1024u)                 /* received pages kept, in total */
#define WEB_CONN_MAX    4u      /* gateway (--web): connections served at a time */
#define WEB_REQ_MAX     8192u   /* request head + body */
#define WEB_REQ_TIME    5.0     /* seconds a request may take to arrive */
#define WEB_TOKEN_LEN   32u     /* session token of the forms, hex */
#define SCRIPT_STEPS    10000000    /* TRANSAT-SCRIPT: VM instructions per event call */
#define SCRIPT_MEM_MAX  (16u * 1024u * 1024u)           /* memory of the script */
#define SCRIPT_RATE     30u     /* bbs.send: messages per minute */
#define SCRIPT_FILE_MAX (64u * 1024u)                   /* a file of data_ID/script/ */
#define SCRIPT_NAME_MAX 32u     /* its name [A-Za-z0-9._-]{1,32} */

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
    T_FILE_META, T_FILE_BLOCK, T_FILE_END, T_ACK,
    T_WEB_GET, T_WEB_PAGE           /* TRANSAT-WEB: 10 asks for a page, 11 carries one part of it */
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
    case T_WEB_GET:    return "web-get";
    case T_WEB_PAGE:   return "web-page";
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
    case T_WEB_GET:                                return 2;
    default:                                       return 3;   /* files, pages */
    }
}

/* The frame types of the wire: 1..11 */
static bool type_valid(unsigned t) { return t >= T_MAIL && t <= T_WEB_PAGE; }

/* A data frame: spooled, acknowledged, routed or not (every type but the ACK) */
static bool type_data(unsigned t) { return type_valid(t) && t != T_ACK; }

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

/* Zeroes key material and plaintext in a way the compiler cannot remove */
static void secure_zero(void *p, size_t n)
{
#if defined(__GNUC__)
    memset(p, 0, n);
    __asm__ __volatile__("" : : "r"(p) : "memory");     /* the memory is "read" here: the memset stays */
#else
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
#endif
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

/* One round on the working variables v[0..7] = a..h. They are not moved:
 * their roles rotate from one round to the next. */
#define SHA256_ROUND(a, b, c, d, e, f, g, hh, i) do { \
    uint32_t t1 = v[hh] + (ROR32(v[e], 6) ^ ROR32(v[e], 11) ^ ROR32(v[e], 25)) + \
                  ((v[e] & v[f]) ^ (~v[e] & v[g])) + K256[i] + w[i]; \
    uint32_t t2 = (ROR32(v[a], 2) ^ ROR32(v[a], 13) ^ ROR32(v[a], 22)) + \
                  ((v[a] & v[b]) ^ (v[a] & v[c]) ^ (v[b] & v[c])); \
    v[d] += t1; \
    v[hh] = t1 + t2; \
} while (0)

static void sha256_compress(uint32_t h[8], const uint8_t blk[64])
{
    uint32_t w[64], v[8];                               /* schedule; working variables a..h */
    for (int i = 0; i < 16; i++) w[i] = get_be32(blk + 4 * i);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    for (int i = 0; i < 8; i++) v[i] = h[i];
    for (int i = 0; i < 64; i += 8) {
        SHA256_ROUND(0, 1, 2, 3, 4, 5, 6, 7, i);
        SHA256_ROUND(7, 0, 1, 2, 3, 4, 5, 6, i + 1);
        SHA256_ROUND(6, 7, 0, 1, 2, 3, 4, 5, i + 2);
        SHA256_ROUND(5, 6, 7, 0, 1, 2, 3, 4, i + 3);
        SHA256_ROUND(4, 5, 6, 7, 0, 1, 2, 3, i + 4);
        SHA256_ROUND(3, 4, 5, 6, 7, 0, 1, 2, i + 5);
        SHA256_ROUND(2, 3, 4, 5, 6, 7, 0, 1, i + 6);
        SHA256_ROUND(1, 2, 3, 4, 5, 6, 7, 0, i + 7);
    }
    for (int i = 0; i < 8; i++) h[i] += v[i];
    secure_zero(w, sizeof w);                           /* both hold message (or key) material */
    secure_zero(v, sizeof v);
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
 * 4. HMAC-SHA256 (RFC 2104) and PBKDF2-HMAC-SHA256 (RFC 8018)
 * ==================================================================== */

typedef struct {
    sha256_ctx in;          /* inner hash, key ^ ipad already absorbed */
    uint8_t    opad[64];    /* key ^ opad */
} hmac_ctx;

static void hmac_init(hmac_ctx *c, const uint8_t *key, size_t klen)
{
    uint8_t k0[64] = {0}, pad[64];
    if (klen > 64) sha256(key, klen, k0);
    else memcpy(k0, key, klen);
    for (int i = 0; i < 64; i++) {
        pad[i] = (uint8_t)(k0[i] ^ 0x36);
        c->opad[i] = (uint8_t)(k0[i] ^ 0x5c);
    }
    sha256_init(&c->in);
    sha256_update(&c->in, pad, 64);
    secure_zero(k0, sizeof k0);
    secure_zero(pad, sizeof pad);
}

static void hmac_update(hmac_ctx *c, const void *data, size_t n)
{
    sha256_update(&c->in, data, n);
}

static void hmac_final(hmac_ctx *c, uint8_t out[32])
{
    uint8_t inner[32];
    sha256_ctx o;
    sha256_final(&c->in, inner);
    sha256_init(&o);
    sha256_update(&o, c->opad, 64);
    sha256_update(&o, inner, 32);
    sha256_final(&o, out);
    secure_zero(inner, sizeof inner);
    secure_zero(c, sizeof *c);
}

static void hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen,
                        uint8_t out[32])
{
    hmac_ctx c;
    hmac_init(&c, key, klen);
    hmac_update(&c, msg, mlen);
    hmac_final(&c, out);
}

/* PBKDF2 (RFC 8018 section 5.2), any output length. The two pad blocks of
 * the passphrase are compressed once; every further iteration is then two
 * compressions of a 32-byte message (TRANSAT-VAULT section 1). */
static void pbkdf2_sha256(const uint8_t *pass, size_t plen, const uint8_t *salt, size_t slen, uint32_t iter,
                          uint8_t *out, size_t olen)
{
    hmac_ctx base, c;
    sha256_ctx o;
    uint32_t hi[8], ho[8], st[8];
    uint8_t u[32], t[32], blk[64], be[4];
    hmac_init(&base, pass, plen);
    memcpy(hi, base.in.h, sizeof hi);
    sha256_init(&o);
    sha256_update(&o, base.opad, 64);
    memcpy(ho, o.h, sizeof ho);
    secure_zero(&o, sizeof o);
    memset(blk, 0, sizeof blk);
    blk[32] = 0x80;
    blk[62] = 0x03;                                     /* (64 + 32) bytes = 768 bits */
    for (uint32_t i = 1; olen > 0; i++) {
        size_t take = olen < 32 ? olen : 32;
        c = base;
        put_be32(be, i);
        hmac_update(&c, salt, slen);
        hmac_update(&c, be, sizeof be);
        hmac_final(&c, u);
        memcpy(t, u, sizeof t);
        for (uint32_t k = 1; k < iter; k++) {
            memcpy(blk, u, 32);
            memcpy(st, hi, sizeof st);
            sha256_compress(st, blk);
            for (int j = 0; j < 8; j++) put_be32(blk + 4 * j, st[j]);
            memcpy(st, ho, sizeof st);
            sha256_compress(st, blk);
            for (int j = 0; j < 8; j++) put_be32(u + 4 * j, st[j]);
            for (int j = 0; j < 32; j++) t[j] ^= u[j];
        }
        memcpy(out, t, take);
        out += take;
        olen -= take;
    }
    secure_zero(&base, sizeof base);
    secure_zero(hi, sizeof hi);
    secure_zero(ho, sizeof ho);
    secure_zero(st, sizeof st);
    secure_zero(u, sizeof u);
    secure_zero(t, sizeof t);
    secure_zero(blk, sizeof blk);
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
    secure_zero(s, sizeof s);                           /* the initial state holds the key */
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

typedef struct {                    /* the keys of ONE direction of a line */
    uint8_t enc[KEY_LEN];
    uint8_t mac[KEY_LEN];
    uint8_t venc[KEY_LEN];          /* TRANSAT-VISION compact frames */
    uint8_t vmac[KEY_LEN];
    uint8_t menc[KEY_LEN];          /* TRANSAT-MORSE M-frames */
    uint8_t mmac[KEY_LEN];
    char    kc[6];                  /* key check code, 5 letters (the same in both directions) */
} keys_t;

typedef struct {
    uint8_t  version, type, prio, flags;
    uint32_t seq, ts;
    uint16_t clen, rawlen;
} frame_hdr_t;

enum { FR_OK = 0, FR_CRC, FR_MAC };

#define ID_ALPHABET "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"

/* Station identifier [A-Za-z0-9_-]{1,16}, given as len bytes */
static bool id_valid(const char *s, size_t len)
{
    if (len < 1 || len > ID_MAX) return false;
    for (size_t i = 0; i < len; i++)
        if (s[i] == '\0' || !strchr(ID_ALPHABET, s[i])) return false;
    return true;
}

/* Simple SHA-256 derivation with domain separation.
 * The two V1.1 labels are wire constants kept verbatim (they are French
 * words): changing them would break interoperability. The TRANSAT-VISION
 * and TRANSAT-MORSE labels give the compact frames keys of their own.
 * TRANSAT-NET: with the two station names, SHA-256(label || psk || a || 00 || b);
 * without them (a = NULL) the V1.2 form SHA-256(label || psk). */
static void derive_one(const char *label, const uint8_t psk[KEY_LEN], const char *a, const char *b,
                       uint8_t out[KEY_LEN])
{
    static const uint8_t sep = 0;
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, label, strlen(label));
    sha256_update(&c, psk, KEY_LEN);
    if (a && b) {
        sha256_update(&c, a, strlen(a));
        sha256_update(&c, &sep, 1);
        sha256_update(&c, b, strlen(b));
    }
    sha256_final(&c, out);
}

/* Key check code: the two names in ascending byte order, so that both
 * stations show the same 5 letters; NULL names give the V1.2 code. */
static void key_check(const uint8_t psk[KEY_LEN], const char *a, const char *b, char kc[6])
{
    uint8_t d[KEY_LEN];
    bool swap = a && b && strcmp(a, b) > 0;
    derive_one("TRANSAT-MORSE/1/key-check", psk, swap ? b : a, swap ? a : b, d);
    uint32_t v = get_be32(d);                /* first 25 bits = 5 MORSE-32 letters */
    for (int i = 0; i < 5; i++) kc[i] = M32_ALPHABET[(v >> (27 - 5 * i)) & 31u];
    kc[5] = '\0';
    secure_zero(d, sizeof d);
}

/* Keys of the direction from -> to (both NULL: the V1.2 keys, the same both ways) */
static void keys_derive_dir(const uint8_t psk[KEY_LEN], const char *from, const char *to, keys_t *k)
{
    derive_one("TRANSAT-BBS/1.1/chiffrement", psk, from, to, k->enc);
    derive_one("TRANSAT-BBS/1.1/authentification", psk, from, to, k->mac);
    derive_one("TRANSAT-VISION/1/encryption", psk, from, to, k->venc);
    derive_one("TRANSAT-VISION/1/authentication", psk, from, to, k->vmac);
    derive_one("TRANSAT-MORSE/1/encryption", psk, from, to, k->menc);
    derive_one("TRANSAT-MORSE/1/authentication", psk, from, to, k->mmac);
    key_check(psk, from, to, k->kc);
}

static void keys_derive(const uint8_t psk[KEY_LEN], keys_t *k)
{
    keys_derive_dir(psk, NULL, NULL, k);
}

/* Sending and receiving keys of station own on its line to peer.
 * No peer (NULL or ""): both sets are the V1.2 keys. */
static void keys_pair(const uint8_t psk[KEY_LEN], const char *own, const char *peer, keys_t *tx, keys_t *rx)
{
    bool bound = own && peer && *own && *peer;
    keys_derive_dir(psk, bound ? own : NULL, bound ? peer : NULL, tx);
    keys_derive_dir(psk, bound ? peer : NULL, bound ? own : NULL, rx);
}

/* Builds a complete frame into out (MAX_FRAME bytes). Returns its size.
 * extra: FLAG_ROUTED when plain starts with a routing header, else 0. */
static size_t frame_encode_flags(const keys_t *k, uint8_t type, uint8_t prio, uint8_t extra, uint32_t seq,
                                 uint32_t ts, const uint8_t nonce[NONCE_LEN], const uint8_t *plain,
                                 size_t plen, uint8_t *out)
{
    uint8_t packed[MAX_RAW];
    const uint8_t *body = plain;
    size_t blen = plen;
    uint8_t flags = extra & FLAG_ROUTED;

    if (plen > MAX_RAW) return 0;
    if (type == T_ACK) flags = 0;      /* ACKs are never routed */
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

static size_t frame_encode(const keys_t *k, uint8_t type, uint8_t prio, uint32_t seq, uint32_t ts,
                           const uint8_t nonce[NONCE_LEN], const uint8_t *plain, size_t plen,
                           uint8_t *out)
{
    return frame_encode_flags(k, type, prio, 0, seq, ts, nonce, plain, plen, out);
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
    if (!type_valid(h->type)) return -1;
    if (h->prio >= NPRIO) return -1;
    if (h->flags & ~FLAG_MASK) return -1;
    if (h->type == T_ACK && (h->flags & FLAG_ROUTED)) return -1;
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

/* --- TRANSAT-NET routing header (spec section 3.2), first bytes of a routed plaintext:
 *     ttl<<4 | olen-1,  0<<4 | dlen-1,  origin,  dest ("*" = every station) --- */

typedef struct {
    uint8_t ttl;
    size_t  hlen;                       /* header bytes before the body */
    char    origin[ID_MAX + 1], dest[ID_MAX + 1];
    char    via[ID_MAX + 1];            /* sibling process that handed the message over, "" = the line */
} route_t;

static bool route_all(const char *dest) { return dest[0] == '*' && dest[1] == '\0'; }

/* Writes the header (at most ROUTE_HDR_MAX bytes); returns its length, 0 if a name is invalid */
static size_t route_put(uint8_t *out, unsigned ttl, const char *origin, const char *dest)
{
    size_t ol = strlen(origin), dl = strlen(dest);
    if (ttl > TTL_MAX || !id_valid(origin, ol) || !(route_all(dest) || id_valid(dest, dl))) return 0;
    out[0] = (uint8_t)(ttl << 4 | (ol - 1));
    out[1] = (uint8_t)(dl - 1);
    memcpy(out + 2, origin, ol);
    memcpy(out + 2 + ol, dest, dl);
    return 2 + ol + dl;
}

/* Returns 0, or -1 when the header is malformed */
static int route_parse(const uint8_t *p, size_t len, route_t *r)
{
    memset(r, 0, sizeof *r);
    if (len < 2 || (p[1] & 0xF0u)) return -1;
    size_t ol = (p[0] & 15u) + 1u, dl = (p[1] & 15u) + 1u;
    if (len < 2 + ol + dl) return -1;
    const char *o = (const char *)p + 2, *d = o + ol;
    if (!id_valid(o, ol) || !((dl == 1 && d[0] == '*') || id_valid(d, dl))) return -1;
    r->ttl = p[0] >> 4;
    r->hlen = 2 + ol + dl;
    memcpy(r->origin, o, ol);
    memcpy(r->dest, d, dl);
    return 0;
}

/* --- TRANSAT-NET replay window (spec section 5): newest accepted seq and
 *     one bit for each of newest-4095 .. newest, serial arithmetic --- */

typedef struct {
    bool     have;                      /* false: no state yet, everything is new */
    uint32_t newest;
    uint8_t  bits[SEEN_WINDOW / 8];     /* bit seq % 4096 */
} seen_t;

enum { SEEN_NEW = 0, SEEN_DUP, SEEN_REPLAY };

/* Serial arithmetic: a is ahead of b when (int32)(a - b) > 0 */
static bool seq_ahead(uint32_t a, uint32_t b)
{
    return (uint32_t)(a - b - 1u) < 0x7FFFFFFFu;
}

static int seen_check(const seen_t *s, uint32_t seq)
{
    if (!s->have || seq_ahead(seq, s->newest)) return SEEN_NEW;
    if (s->newest - seq >= SEEN_WINDOW) return SEEN_REPLAY;
    return (s->bits[(seq % SEEN_WINDOW) / 8] >> (seq % 8)) & 1u ? SEEN_DUP : SEEN_NEW;
}

/* Records an accepted seq (seen_check said SEEN_NEW); the window slides when seq is ahead */
static void seen_mark(seen_t *s, uint32_t seq)
{
    if (!s->have) {
        memset(s->bits, 0, sizeof s->bits);
        s->have = true;
        s->newest = seq;
    } else if (seq_ahead(seq, s->newest)) {
        uint32_t step = seq - s->newest;
        if (step >= SEEN_WINDOW) {
            memset(s->bits, 0, sizeof s->bits);
        } else {
            for (uint32_t i = 1; i <= step; i++) {
                uint32_t q = s->newest + i;
                s->bits[(q % SEEN_WINDOW) / 8] &= (uint8_t)~(1u << (q % 8));
            }
        }
        s->newest = seq;
    } else if (s->newest - seq >= SEEN_WINDOW) {
        return;
    }
    s->bits[(seq % SEEN_WINDOW) / 8] |= (uint8_t)(1u << (seq % 8));
}

/* Journal image (big-endian seqs in acceptance order) -> state. A trailing
 * partial entry is ignored; returns the bytes used. */
static size_t seen_apply(seen_t *s, const uint8_t *j, size_t len)
{
    size_t off = 0;
    for (; off + 4 <= len; off += 4) {
        uint32_t seq = get_be32(j + off);
        if (seen_check(s, seq) == SEEN_NEW) seen_mark(s, seq);
    }
    return off;
}

/* State -> compact journal image, oldest first; out holds 4 * SEEN_WINDOW bytes */
static size_t seen_dump(const seen_t *s, uint8_t *out)
{
    size_t len = 0;
    if (!s->have) return 0;
    for (uint32_t back = SEEN_WINDOW; back-- > 0;) {
        uint32_t seq = s->newest - back;
        if (!((s->bits[(seq % SEEN_WINDOW) / 8] >> (seq % 8)) & 1u)) continue;
        put_be32(out + len, seq);
        len += 4;
    }
    return len;
}

/* ====================================================================
 * 8. Self-tests: ./transat_bbs --selftest
 *    FIPS 180-4, RFC 4231 and RFC 8439 vectors, CRC32 "123456789",
 *    LZ77 round trips and frame error detection; then the VISION, MORSE,
 *    NET, VAULT, WEB and SCRIPT groups (sections 16, 18, 20, 21, 22 and 23).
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
static int net_selftest(void);          /* section 20 */
static int vault_selftest(void);        /* section 21 */
static int web_selftest(void);          /* section 22 */
static int script_selftest(void);       /* section 23 */

static int selftest(void)
{
    int fail = 0;
    uint8_t out[1200], buf[1200], key[64], msg[256];
    size_t n;

    printf("TransatBBS V1.4 -- self-tests\n");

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
        const char *txt = "Hello Hello Hello TRANSAT";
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
    fail += net_selftest();
    fail += vault_selftest();
    fail += web_selftest();
    fail += script_selftest();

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
    char     origin[ID_MAX + 1];    /* routed transfer: where it comes from */
    char     part_path[160];
    bool     sealed;                /* TRANSAT-VAULT: the partial file is a sealed file ("TBF1") */
    uint8_t  nonce[NONCE_LEN];
    uint8_t  got[FILE_MAX_BLOCKS / 8 + 1];
} rx_file_t;

typedef struct {
    unsigned long tx_frames, tx_retrans, tx_acks, tx_bytes;
    unsigned long rx_frames, rx_bytes, rx_acks, rx_crc, rx_mac, rx_malformed, rx_dup, rx_orphans;
    unsigned long rx_replay;
    unsigned long rx_vframes;
    unsigned long m_fixed, m_erased, m_blocks_lost, m_bad, m_timeouts;   /* TRANSAT-MORSE */
    unsigned long r_forwarded, r_delivered, r_noroute, r_hops, r_loops, r_bad;   /* TRANSAT-NET */
    unsigned long w_pages, w_served, w_dropped, w_requests;     /* TRANSAT-WEB: pages received, pages sent, gateway */
} stats_t;

typedef struct {                    /* TRANSAT-VAULT: the keys of one data directory (spec sections 3 and 4) */
    bool     open;                  /* false: clear station, nothing below is used */
    bool     created;               /* vault.id was written by this process */
    uint32_t iter;                  /* PBKDF2 iterations of its vault.id */
    uint8_t  lenc[KEY_LEN], lmac[KEY_LEN];      /* log records */
    uint8_t  fenc[KEY_LEN], fmac[KEY_LEN];      /* sealed files */
    uint8_t  henc[KEY_LEN], hmac[KEY_LEN];      /* hand-off entries of its outbox */
} vault_t;

typedef struct {                    /* --forward [ID[,ID...]=]DIR (TRANSAT-NET section 4.1) */
    const char *ids;                /* "na,zz"; NULL = default route */
    char        dir[FWD_DIR_MAX + 1];   /* data directory of the sibling process */
    bool        sealed;             /* DIR is a vault: entries are sealed with its hand-off keys */
    uint8_t     henc[KEY_LEN], hmac[KEY_LEN];
} fwd_t;

typedef struct {                    /* TRANSAT-WEB: a page being assembled (spec section 4), memory only */
    bool          used;
    char          station[ID_MAX + 1], name[WEB_NAME_MAX + 1];
    uint16_t      crc;              /* CRC-16 of the whole page, from its parts */
    uint8_t       parts, got;       /* got: bit i = part i is here */
    uint16_t      last_len;         /* bytes of the last part */
    unsigned long stamp;            /* when it was last fed: the oldest is dropped for a fifth page */
    uint8_t       data[WEB_PAGE_MAX];
} wasm_t;

enum { WC_FREE = 0, WC_READ, WC_WRITE, WC_DRAIN };

typedef struct {                    /* TRANSAT-WEB gateway: one HTTP connection (spec section 5) */
    int      state;                 /* WC_READ: request arriving; WC_WRITE: response leaving; WC_DRAIN: closing */
    int      fd;                    /* -1 = no socket (self-tests, fuzzer) */
    int      pi;                    /* its place in the poll set of this turn, -1 = none */
    double   deadline;
    size_t   len;                   /* request bytes received */
    char    *out;                   /* response, allocated */
    size_t   out_len, out_off;
    uint8_t  in[WEB_REQ_MAX];
} wconn_t;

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

#define HEARD_MAX 16
typedef struct {
    char id[ID_MAX + 1], last[24], reported[24], status[MAX_RAW + 1];
    uint8_t type;
} heard_t;

typedef struct {
    char           id[17];
    char           dir[24];            /* data_ID */
    enum link_mode mode;
    char           host[128];
    char           port[8];
    const char    *serial_dev;
    unsigned       baud, noise;
    char           peer[ID_MAX + 1];   /* station at the other end of the line, "" = not bound (V1.2 keys) */
    keys_t         ktx, krx;           /* sending keys (own -> peer), receiving keys (peer -> own) */
    vault_t        vault;              /* TRANSAT-VAULT: open when the key file is sealed */
    char           dest[ID_MAX + 1];   /* default destination of the messages, "" = not routed */
    unsigned       ttl;                /* hop limit of the routed messages sent from here */
    fwd_t          fwd[FWD_MAX];       /* relay office: forwarding table */
    unsigned       nfwd;
    uint32_t       hof_count;          /* hand-off entries written */
    double         outbox_at;          /* next scan of data_ID/outbox */
    bool           outbox_held, outbox_warned;
    bool           vault_warned;       /* a forwarding target turned out to be a vault (clear station) */
    unsigned long  relay_blocks;       /* file blocks forwarded (reported every 25) */
    int            listen_fd, link_fd;
    bool           link_up, connect_warned;
    double         next_connect;
    uint32_t       next_seq;
    spool_item_t  *spool;              /* sorted by increasing seq */
    uint8_t        rx[2 * MAX_FRAME];
    size_t         rxlen;
    double         last_rx;
    seen_t         seen;               /* replay window of the peer's sequence numbers */
    heard_t        heard[HEARD_MAX];   /* local text deliveries, most recent first */
    size_t         heard_n;
    char           ignored[HEARD_MAX][ID_MAX + 1];  /* .ignore: chat and alive not shown */
    unsigned long  ignored_hidden[HEARD_MAX];
    size_t         ignored_n;
    char           trace_to[ID_MAX + 1];  /* .trace: station whose answer is awaited, "" = none */
    double         trace_at;
    double         started_at;
    int            seen_fd;            /* journal data_ID/seen, -1 = not open */
    size_t         seen_bytes;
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
    wasm_t         wasm[WEB_ASM_MAX];  /* TRANSAT-WEB: pages being assembled */
    unsigned long  wasm_clock;
    int            web_fd;             /* gateway (--web): listening socket, -1 = none */
    unsigned       web_port;
    int            web_pi;             /* its place in the poll set of this turn */
    char           web_token[WEB_TOKEN_LEN + 1];    /* session token of the forms */
    wconn_t        wc[WEB_CONN_MAX];
    time_t         tick_at;            /* TRANSAT-SCRIPT: second of the last on_tick */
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
static int tool_tg_encode(const node_t *n, const char *key_file, char *const *a);
static int tool_tg_decode(const node_t *n, const char *key_file);
static int tool_key_print(const node_t *n, const char *path);
static int tool_key_import(const node_t *n, const char *path, bool seal);
static void morse_line_desc(const node_t *n, char *out, size_t cap);
static double morse_dit(unsigned wpm);
static size_t tg_web_body(uint8_t type, const char *text, uint8_t *out);   /* section 22 */

/* TRANSAT-NET entry points (section 20) */
static bool relay_in(node_t *n, uint8_t type, uint32_t seq, uint32_t ts, const uint8_t *p, size_t len);
static void relay_start(node_t *n);
static void relay_tick(node_t *n);
static void relay_status(const node_t *n);
static void fwd_add(node_t *n, char *arg);
static unsigned route_plan(const node_t *n, const char *dest, unsigned sel[FWD_MAX], bool *line);
static bool route_handoff(node_t *n, const unsigned *sel, unsigned k, uint8_t type, const uint8_t *pl, size_t len,
                          const char **why);
static void g7_clock(size_t i, time_t t, char out[32]);

/* TRANSAT-VAULT entry points (section 21) */
static void vault_log_append(const node_t *n, const char *name, const char *line, size_t len);
static void vfile_header(const uint8_t nonce[NONCE_LEN], uint8_t hdr[VFILE_HDR]);
static void vfile_xor(const vault_t *v, const uint8_t nonce[NONCE_LEN], uint64_t pos, const uint8_t *in,
                      uint8_t *out, size_t len);
static void vfile_mac_init(const vault_t *v, hmac_ctx *c, const uint8_t hdr[VFILE_HDR]);
static size_t vfile_seal(const vault_t *v, const uint8_t *plain, size_t len, uint8_t *out);
static size_t hof_seal(const uint8_t henc[KEY_LEN], const uint8_t hmac[KEY_LEN], const uint8_t nonce[NONCE_LEN],
                       uint8_t type, const uint8_t *plain, size_t plen, uint8_t *out);
static int hof_open(const vault_t *v, const uint8_t *e, size_t len, uint8_t *type, uint8_t *plain, size_t *plen);
static void vault_forward(node_t *n, fwd_t *f);
static void vault_status(const node_t *n);
static void cmd_read(const node_t *n, const char *arg);
static void cmd_export(const node_t *n, const char *arg);
static void pass_wipe(void);

/* TRANSAT-WEB entry points (section 22) */
static void web_get_in(node_t *n, uint32_t seq, const uint8_t *p, size_t len, const route_t *rt);
static void web_page_in(node_t *n, uint32_t seq, const uint8_t *p, size_t len, const route_t *rt);
static void cmd_page(node_t *n, const char *arg);
static bool operator_command(node_t *n, const char *cmd, const char *arg);
static void web_status(const node_t *n);
static void web_start(node_t *n);
static void web_stop(node_t *n);
static int web_poll_set(node_t *n, struct pollfd *pf);
static void web_poll_done(node_t *n, const struct pollfd *pf);

/* TRANSAT-SCRIPT entry points (section 23); they do nothing in a build without the script engine */
static void script_start(node_t *n, const char *file);
static void script_stop(node_t *n);
static void script_tick(node_t *n);
static void script_on_link(node_t *n, bool up);
static void script_on_message(node_t *n, uint8_t type, uint32_t seq, uint32_t ts, const uint8_t *p, size_t len,
                              const route_t *rt);
static void script_on_file(node_t *n, const char *name, uint32_t size, const char *sha_hex, const char *origin);
static void script_on_ack(node_t *n, uint32_t seq, uint8_t type);
static void script_on_page(node_t *n, const char *station, const char *name, const uint8_t *text, size_t len);
static bool script_on_page_request(node_t *n, const char *name, const char *from, uint8_t *text, size_t *len);
static bool script_on_command(node_t *n, const char *line);
static void cmd_script(node_t *n, const char *arg);

static int g_key_fd = -1;           /* serial keying: line to release on exit */
static int g_key_bit;

/* TRANSAT-VAULT passphrase: read once (terminal or --pass-file), wiped once
 * the key and the vaults are open. The iteration counts are variables for
 * the tests only (tests/fuzz.c lowers them). */
static const char *g_pass_file;
static uint8_t  g_pass[PASS_MAX + 1];
static size_t   g_pass_len;         /* 0 = not read yet */
static uint32_t g_vault_iter = VAULT_ITER;          /* new sealed keys and new vaults */
static uint32_t g_vault_iter_max = VAULT_ITER_MAX;  /* largest count accepted when reading */

enum { VE_OK = 0, VE_FORMAT, VE_ITER, VE_PASS };    /* sealed key file, vault.id */

static void pass_get(bool confirm);
static void key_write_new(const char *path, const uint8_t psk[KEY_LEN], bool seal, const char *opt);
static int skey_open(const uint8_t f[SKEY_LEN], const uint8_t *pass, size_t plen, uint8_t psk[KEY_LEN]);
static void vault_start(node_t *n, bool sealed);
static void vault_banner(const node_t *n);
static int tool_key_seal(const node_t *n, const char *in, const char *out, bool seal);
static int tool_vault(node_t *n, const char *key_file, const char *box, const char *count, const char *name,
                      const char *path);
static int tool_line_test(node_t *n, bool expect_loop);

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
    { 's', "resync",   "",              "forget the peer's replay window",  "",       NULL },
    { 'l', "read",     "[box] [n]",     "last entries of a log (inbox, sent...)", "",    NULL },
    { 'x', "export",   "<name> <path>", "write a received file in clear", "",       "the file name, then the new path" },
    { 'p', "page",     "[get|show..]",  "light pages: publish, get, send, show", "prio 3", NULL },
    { 'k', "script",   "[reload]",      "station script (Lua): state, reload", "",    NULL },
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
        { "[paper]",     "\033[93m" },      { "[relay]",   "\033[1;94m" },
        { "[vault]",     "\033[1;95m" },    { "[read]",    "\033[36m" },
        { "[export]",    "\033[35m" },      { "[page]",    "\033[1;36m" },
        { "[web]",       "\033[36m" },      { "[script]",  "\033[1;33m" },
    };
    if (*m == '\a') m++;
    for (size_t i = 0; i < sizeof tab / sizeof tab[0]; i++)
        if (!strncmp(m, tab[i].tag, strlen(tab[i].tag))) return tab[i].color;
    return "";
}

/* Self-tests of the script engine: the console lines are collected here instead of being shown */
static char  *g_con_sink;
static size_t g_con_sink_len, g_con_sink_cap;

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
    if (g_con_sink) {
        size_t ml = strlen(msg);
        if (g_con_sink_len + ml + 2 <= g_con_sink_cap) {
            memcpy(g_con_sink + g_con_sink_len, msg, ml);
            g_con_sink_len += ml;
            g_con_sink[g_con_sink_len++] = '\n';
            g_con_sink[g_con_sink_len] = '\0';
        }
        return;
    }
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
    secure_zero(g_pass, sizeof g_pass);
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

/* Append-only log, durable (fsync) before returning: a text line, or in a
 * vault one sealed record of data_ID/NAME.tbv (TRANSAT-VAULT section 3.3) */
static void log_line(const node_t *n, const char *file, const char *fmt, ...) PRINTF_LIKE(3, 4);
static void log_line(const node_t *n, const char *file, const char *fmt, ...)
{
    char path[64], ts[24];
    va_list ap;
    fmt_time((uint32_t)time(NULL), ts);
    if (n->vault.open) {
        static char line[VLOG_MAX + 1];
        int k = snprintf(line, sizeof line, "%s ", ts);
        va_start(ap, fmt);
        vsnprintf(line + k, sizeof line - (size_t)k, fmt, ap);
        va_end(ap);
        vault_log_append(n, file, line, strlen(line));
        secure_zero(line, sizeof line);
        return;
    }
    snprintf(path, sizeof path, "%s/%s", n->dir, file);
    FILE *f = fopen(path, "a");
    if (!f) {
        con("[error] log %s: %s", path, strerror(errno));
        return;
    }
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

/* Sender side of the replay window (TRANSAT-NET section 5): the last of
 * 'frames' new sequence numbers starting at next stays at most
 * SEQ_AHEAD_MAX ahead of the oldest unacknowledged frame. */
static bool seq_window_ok(uint32_t next, uint32_t oldest, size_t frames)
{
    return frames <= SEQ_AHEAD_MAX && (uint32_t)(next - oldest) <= SEQ_AHEAD_MAX - (uint32_t)frames + 1u;
}

/* The oldest unacknowledged frame: the one furthest behind the next seq (serial arithmetic) */
static bool spool_oldest(const node_t *n, uint32_t *oldest)
{
    uint32_t far = 0;
    for (const spool_item_t *it = n->spool; it; it = it->next) {
        uint32_t back = n->next_seq - it->seq;
        if (back >= far) {
            far = back;
            *oldest = it->seq;
        }
    }
    return n->spool != NULL;
}

static bool spool_window(const node_t *n, size_t frames)
{
    uint32_t oldest = 0;
    return !spool_oldest(n, &oldest) || seq_window_ok(n->next_seq, oldest, frames);
}

/* Encrypts, stores durably, then queues. Returns the item or NULL.
 * flags: FLAG_ROUTED when plain starts with a routing header, else 0. */
static spool_item_t *spool_add(node_t *n, uint8_t type, uint8_t flags, const uint8_t *plain, size_t plen)
{
    uint8_t frame[MAX_FRAME], nonce[NONCE_LEN];
    uint32_t oldest = 0;
    if (!spool_room(n, 1, FRAME_OVERHEAD + plen)) {
        con("[spool] full (%zu frame(s), %zu B; limits %u frames, %u B): frame refused",
            n->spool_n, n->spool_bytes, SPOOL_MAX_FRAMES, SPOOL_MAX_BYTES);
        return NULL;
    }
    if (spool_oldest(n, &oldest) && !seq_window_ok(n->next_seq, oldest, 1)) {
        con("[spool] seq=%08" PRIx32 " is still not acknowledged and the numbering is %u ahead of it (limit %u, "
            "replay window of the other station): frame refused", oldest, (unsigned)(n->next_seq - oldest),
            SEQ_AHEAD_MAX);
        return NULL;
    }
    if (random_bytes(nonce, sizeof nonce) != 0) die("randomness unavailable (/dev/urandom)");
    uint32_t seq = seq_alloc(n);
    size_t len = frame_encode_flags(&n->ktx, type, type_prio(type), flags, seq, (uint32_t)time(NULL),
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

/* Reload at restart: each .frm is re-validated (header + CRC). A frame whose
 * HMAC does not verify with the current sending key was sealed for another
 * peer or with another key: it is set aside as SEQ.frm.old (TRANSAT-NET 2). */
static void spool_load(node_t *n)
{
    char dpath[48], path[64], old[72];
    unsigned loaded = 0, bad = 0, aside = 0;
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
        if (h.seq >= n->next_seq) n->next_seq = h.seq + 1;
        if (frame_verify(&n->ktx, buf, (size_t)len) != FR_OK) {
            snprintf(old, sizeof old, "%s.old", path);
            if (rename(path, old) != 0) con("[error] spool %s: %s", path, strerror(errno));
            aside++;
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
        loaded++;
    }
    closedir(d);
    if (loaded || bad || aside) seq_save(n);
    if (loaded || bad) con("[spool] %u frame(s) reloaded from %s, %u invalid", loaded, dpath, bad);
    if (aside)
        con("[spool] %u frame(s) sealed with other keys (other key file, --node or --peer) set aside "
            "as %s/SEQ.frm.old: not sent", aside, dpath);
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
    script_on_link(n, true);
}

/* In-flight frames will be retransmitted after reconnection */
static void link_close(node_t *n, const char *why)
{
    bool was_up = n->link_up;
    if (n->link_fd >= 0 && n->link_fd == g_key_fd) key_release();
    if (n->link_fd >= 0) close(n->link_fd);
    n->link_fd = -1;
    if (n->link_up) con("[link] lost (%s)", why);
    n->link_up = false;
    n->rxlen = 0;
    n->mp.open = false;
    for (spool_item_t *it = n->spool; it; it = it->next) it->in_flight = false;
    n->next_connect = now_mono() + 3.0;
    if (was_up) script_on_link(n, false);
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

/* --- Replay window of the peer's sequence numbers (TRANSAT-NET section 5),
 *     kept across restarts in the journal data_ID/seen: big-endian 32-bit
 *     seqs in acceptance order, appended and fsynced before the ACK --- */

static void seen_close(node_t *n)
{
    if (n->seen_fd >= 0) close(n->seen_fd);
    n->seen_fd = -1;
}

/* Compaction: the journal is rewritten atomically with the seqs still in the window */
static int seen_rewrite(node_t *n)
{
    static uint8_t img[4 * SEEN_WINDOW];
    char path[64], tmp[64];
    size_t len = seen_dump(&n->seen, img);
    snprintf(path, sizeof path, "%s/seen", n->dir);
    snprintf(tmp, sizeof tmp, "%s/seen.tmp", n->dir);
    seen_close(n);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    bool ok = write_all_fd(fd, img, len) == 0 && fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    if (!ok || rename(tmp, path) != 0) {
        int e = errno;
        unlink(tmp);
        errno = e;
        return -1;
    }
    int dfd = open(n->dir, O_RDONLY);
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
    n->seen_bytes = len;
    return 0;
}

/* Start: newest and the window are rebuilt from the journal (a trailing
 * partial entry is ignored), then the journal is compacted */
static void seen_load(node_t *n)
{
    char path[64];
    uint8_t buf[4096];
    size_t have = 0, entries = 0;
    ssize_t r;
    bool whole = true;
    memset(&n->seen, 0, sizeof n->seen);
    n->seen_fd = -1;
    n->seen_bytes = 0;
    snprintf(path, sizeof path, "%s/seen", n->dir);
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        if (errno != ENOENT) con("[error] replay journal %s: %s", path, strerror(errno));
        return;
    }
    while ((r = read(fd, buf + have, sizeof buf - have)) != 0) {
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) {
            con("[error] replay journal %s: %s", path, strerror(errno));
            whole = false;
            break;
        }
        have += (size_t)r;
        size_t used = seen_apply(&n->seen, buf, have);
        entries += used / 4;
        memmove(buf, buf + used, have - used);
        have -= used;
    }
    close(fd);
    if (whole && seen_rewrite(n) != 0) con("[error] replay journal %s: %s", path, strerror(errno));
    if (n->seen.have)
        con("[rx] replay window reloaded from %s: newest seq=%08" PRIx32 " (%zu entr%s)", path, n->seen.newest,
            entries, entries == 1 ? "y" : "ies");
}

/* A new frame was accepted: window, then journal (durable before the ACK) */
static void seen_record(node_t *n, uint32_t seq)
{
    char path[64];
    uint8_t be[4];
    seen_mark(&n->seen, seq);
    snprintf(path, sizeof path, "%s/seen", n->dir);
    if (n->seen_bytes >= SEEN_COMPACT) {
        if (seen_rewrite(n) != 0) con("[error] replay journal %s: %s", path, strerror(errno));
        return;                                         /* the rewrite holds seq already */
    }
    if (n->seen_fd < 0) n->seen_fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    put_be32(be, seq);
    if (n->seen_fd < 0 || write_all_fd(n->seen_fd, be, sizeof be) != 0 || fsync(n->seen_fd) != 0) {
        con("[error] replay journal %s: %s (seq=%08" PRIx32 " is remembered until the node stops)", path,
            strerror(errno), seq);
        seen_close(n);
        return;
    }
    n->seen_bytes += sizeof be;
}

/* Console "resync": the state is forgotten, in memory and on disk */
static void seen_forget(node_t *n)
{
    char path[64];
    snprintf(path, sizeof path, "%s/seen", n->dir);
    seen_close(n);
    memset(&n->seen, 0, sizeof n->seen);
    n->seen_bytes = 0;
    if (unlink(path) != 0 && errno != ENOENT) con("[error] replay journal %s: %s", path, strerror(errno));
    con("[rx] resync: replay window forgotten (memory and %s); the next frame of the other station is "
        "accepted whatever its seq", path);
}

/* Authenticated ACK (HMAC), never spooled: seq = acknowledged frame, empty content */
static void send_ack(node_t *n, uint32_t seq)
{
    uint8_t frame[MAX_FRAME], nonce[NONCE_LEN];
    if (random_bytes(nonce, sizeof nonce) != 0) die("randomness unavailable (/dev/urandom)");
    size_t len = frame_encode(&n->ktx, T_ACK, 0, seq, (uint32_t)time(NULL), nonce, NULL, 0, frame);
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
            if (s->type >= T_FILE_META && s->type <= T_FILE_END) left++;
        if (left % 25 == 0) con("[file] block acknowledged, %u file frame(s) left", left);
    } else if (it->type == T_FILE_END) {
        con("[ack] seq=%08" PRIx32 " end of file acknowledged: outgoing transfer complete", seq);
    } else {
        con("[ack] seq=%08" PRIx32 " %s p%u acknowledged (%u attempt(s))",
            seq, type_name(it->type), it->prio, it->tries);
    }
    uint8_t type = it->type;
    free(it);
    script_on_ack(n, seq, type);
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

static void file_meta(node_t *n, const uint8_t *p, size_t len, const route_t *rt)
{
    rx_file_t *f = &n->in;
    char from[32] = "";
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
    f->sealed = n->vault.open;                          /* TRANSAT-VAULT: NAME.tbv.part, a sealed file */
    const char *ext = f->sealed ? ".tbv" : "";
    int fd = -1;
    for (int k = 0; k < 100 && fd < 0; k++) {     /* an existing .part is never overwritten */
        if (k == 0) snprintf(f->part_path, sizeof f->part_path, "%s/files/%s%s.part", n->dir, f->name, ext);
        else snprintf(f->part_path, sizeof f->part_path, "%s/files/%s.%d%s.part", n->dir, f->name, k, ext);
        fd = open(f->part_path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (fd < 0 && errno != EEXIST) break;
    }
    if (fd < 0) {
        con("[file] cannot create %s: %s", f->part_path, strerror(errno));
        return;
    }
    if (f->sealed) {
        uint8_t hdr[VFILE_HDR];
        if (random_bytes(f->nonce, sizeof f->nonce) != 0) die("randomness unavailable (/dev/urandom)");
        vfile_header(f->nonce, hdr);
        if (pwrite(fd, hdr, sizeof hdr, 0) != (ssize_t)sizeof hdr) {
            con("[file] cannot write %s: %s", f->part_path, strerror(errno));
            close(fd);
            unlink(f->part_path);
            return;
        }
    }
    f->fd = fd;
    f->id = id;
    f->size = size;
    f->nblocks = nb;
    f->active = true;
    if (rt) {
        memcpy(f->origin, rt->origin, sizeof f->origin);
        snprintf(from, sizeof from, " from %s", rt->origin);
    }
    con("[file] receiving %s%s (%" PRIu32 " B, %u blocks) -> %s", f->name, from, size, nb, f->part_path);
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
    uint8_t enc[FILE_BLOCK];
    const uint8_t *data = p + 6;
    off_t at = (off_t)idx * FILE_BLOCK;
    if (f->sealed) {                    /* keystream byte = plaintext position: any block order */
        vfile_xor(&n->vault, f->nonce, (uint64_t)idx * FILE_BLOCK, data, enc, dlen);
        data = enc;
        at += (off_t)VFILE_HDR;
    }
    if (pwrite(f->fd, data, dlen, at) != (ssize_t)dlen || fsync(f->fd) != 0) {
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
    char final[160], hex[65], from[32] = "";
    uint8_t digest[32], buf[4096], tag[MAC_LEN] = {0};
    sha256_ctx c;
    hmac_ctx hm;
    off_t off = 0, base = f->sealed ? (off_t)VFILE_HDR : 0;
    ssize_t r;
    bool head = true;
    memset(&hm, 0, sizeof hm);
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
    if (f->sealed) {                    /* the tag covers what is on the disk: "F" | header | ciphertext */
        uint8_t hdr[VFILE_HDR], want[VFILE_HDR];
        vfile_header(f->nonce, want);
        head = pread(f->fd, hdr, sizeof hdr, 0) == (ssize_t)sizeof hdr && !memcmp(hdr, want, sizeof hdr);
        vfile_mac_init(&n->vault, &hm, want);
    }
    sha256_init(&c);
    while ((r = pread(f->fd, buf, sizeof buf, base + off)) > 0) {
        if (f->sealed) {
            hmac_update(&hm, buf, (size_t)r);
            vfile_xor(&n->vault, f->nonce, (uint64_t)off, buf, buf, (size_t)r);
        }
        sha256_update(&c, buf, (size_t)r);
        off += r;
    }
    sha256_final(&c, digest);
    if (f->sealed) {
        hmac_final(&hm, tag);
        secure_zero(buf, sizeof buf);
    }
    to_hex(digest, 32, hex);
    fsync(f->fd);
    if (r < 0 || !head || (uint64_t)off != f->size || !ct_equal(digest, p + 4, 32)) {
        con("[file] %s: SHA256 mismatch (%s), partial kept: %s", f->name, hex, f->part_path);
        file_close(n);
        return;
    }
    if (f->sealed && (pwrite(f->fd, tag, sizeof tag, base + off) != (ssize_t)sizeof tag || fsync(f->fd) != 0)) {
        con("[file] write %s: %s, partial kept", f->part_path, strerror(errno));
        file_close(n);
        return;
    }
    snprintf(final, sizeof final, "%s/files/%s%s", n->dir, f->name, f->sealed ? ".tbv" : "");
    bool placed = false;
    if (link(f->part_path, final) == 0) {               /* fails if the name already exists */
        unlink(f->part_path);
        placed = true;
    } else if (errno != EEXIST) {                       /* file system without hard links */
        struct stat st;
        if (lstat(final, &st) != 0 && rename(f->part_path, final) == 0) placed = true;
    }
    if (f->origin[0]) snprintf(from, sizeof from, " from=%s", f->origin);
    if (placed) {
        char dpath[48];
        snprintf(dpath, sizeof dpath, "%s/files", n->dir);
        int dfd = open(dpath, O_RDONLY);                /* the new name, durably (best effort) */
        if (dfd >= 0) {
            fsync(dfd);
            close(dfd);
        }
        con("[file] %s received, SHA256 ok -> %s", f->name, final);
        log_line(n, "files.log", "%s %" PRIu32 " B sha256=%s%s", final, f->size, hex, from);
    } else {
        con("[file] %s received, SHA256 ok, name already taken: kept as %s", f->name, f->part_path);
        log_line(n, "files.log", "%s %" PRIu32 " B sha256=%s (collision)%s", f->part_path, f->size, hex, from);
    }
    con("[file] SHA256 %s", hex);
    file_close(n);
    script_on_file(n, f->name, f->size, hex, f->origin);
}

/* " from eu", " from eu to all", " from eu via r1" (console) or " from=eu to=na" (logs) */
static void route_words(const route_t *rt, bool log, char *out, size_t cap)
{
    out[0] = '\0';
    if (!rt) return;
    if (log)
        snprintf(out, cap, " from=%s to=%s%s%s", rt->origin, rt->dest, rt->via[0] ? " via=" : "", rt->via);
    else
        snprintf(out, cap, " from %s%s%s%s", rt->origin, route_all(rt->dest) ? " to all" : "",
                 rt->via[0] ? " via " : "", rt->via);
}

/* Origin of delivered text: routed origin, else the bound peer, else "?" */
static const char *text_origin(const node_t *n, const route_t *rt)
{
    return rt ? rt->origin : n->peer[0] ? n->peer : "?";
}

static int ignore_find(const node_t *n, const char *id)
{
    for (size_t i = 0; i < n->ignored_n; i++)
        if (!strcmp(n->ignored[i], id)) return (int)i;
    return -1;
}

/* Use local reception time even for delayed telegrams. Only ALIVE is public
 * status text: never copy mail, alerts or chat bodies into the roster. */
static void heard_update(node_t *n, const route_t *rt, uint8_t type, const char *disp)
{
    const char *id = text_origin(n, rt);
    size_t i = 0;
    heard_t h = {0};
    while (i < n->heard_n && strcmp(n->heard[i].id, id)) i++;
    if (i < n->heard_n) h = n->heard[i];
    else if (n->heard_n < HEARD_MAX) n->heard_n++;
    else i--;
    memmove(n->heard + 1, n->heard, i * sizeof h);
    strcpy(h.id, id);
    fmt_time((uint32_t)time(NULL), h.last);
    h.type = type;
    if (type == T_ALIVE) {
        strcpy(h.reported, h.last);
        strcpy(h.status, disp);
    }
    n->heard[0] = h;
}

static void show_text(node_t *n, uint8_t type, uint32_t seq, uint32_t ts, const uint8_t *p, size_t len,
                      const route_t *rt)
{
    const char *label = "MAIL", *file = "inbox.log", *how = "sent";
    char disp[MAX_RAW + 1], when[24], esc[4 * MAX_RAW + 1], who[80], wlog[80];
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
    heard_update(n, rt, type, disp);
    int ig = type == T_CHAT || type == T_ALIVE ? ignore_find(n, text_origin(n, rt)) : -1;
    log_escape(p, len, esc, sizeof esc);
    fmt_time(ts, when);
    route_words(rt, false, who, sizeof who);
    route_words(rt, true, wlog, sizeof wlog);
    if (ig >= 0)                        /* .ignore: logged and acknowledged, not shown */
        n->ignored_hidden[ig]++;
    else if (type == T_ALERT)
        con("\a!!! ALERT !!! seq=%08" PRIx32 "%s %s %s: %s", seq, who, how, when, disp);
    else
        con("[%s] seq=%08" PRIx32 "%s %s %s: %s", label, seq, who, how, when, disp);
    log_line(n, file, "seq=%08" PRIx32 "%s %s=%s %s", seq, wlog, how, when, esc);
    script_on_message(n, type, seq, ts, p, len, rt);
}

/* Replay window (TRANSAT-NET section 5). SEEN_NEW: deliver, record, acknowledge.
 * SEEN_DUP: its ACK was lost, acknowledge again. SEEN_REPLAY: no ACK. */
static int rx_seen(node_t *n, uint8_t type, uint32_t seq)
{
    int s = seen_check(&n->seen, seq);
    if (s == SEEN_DUP) {
        n->st.rx_dup++;
        con("[rx] duplicate seq=%08" PRIx32 " (%s), acknowledged again", seq, type_name(type));
    } else if (s == SEEN_REPLAY) {
        n->st.rx_replay++;
        con("[rx] seq=%08" PRIx32 " is older than the replay window (newest %08" PRIx32 "): rejected as a "
            "replay. If the other station lost its data directory, type: resync", seq, n->seen.newest);
    }
    return s;
}

/* Shared by the binary link, the Morse line, the paper telegrams and the
 * relay hand-offs: the content is shown and written durably.
 * ts = 0: no sender timestamp (TRANSAT-MORSE). rt: routed message, p is its body. */
static void rx_deliver(node_t *n, uint8_t type, uint32_t seq, uint32_t ts, const uint8_t *p, size_t len,
                       bool opened, const route_t *rt)
{
    if (!opened) {
        n->st.rx_malformed++;
        con("[rx] seq=%08" PRIx32 ": decompression failed, frame ignored", seq);
        return;
    }
    switch (type) {
    case T_FILE_META:  file_meta(n, p, len, rt); break;
    case T_FILE_BLOCK: file_block(n, p, len);    break;
    case T_FILE_END:   file_end(n, p, len);      break;
    case T_WEB_GET:    web_get_in(n, seq, p, len, rt);  break;
    case T_WEB_PAGE:   web_page_in(n, seq, p, len, rt); break;
    default:           show_text(n, type, seq, ts, p, len, rt); break;
    }
}

/* A new authentic data frame: local delivery, or the routing rules of
 * TRANSAT-NET 3.4. Returns true when the frame is to be acknowledged; it is
 * then recorded as seen. false: a hand-off could not be written, the frame
 * is neither recorded nor acknowledged and the sender will repeat it. */
static bool rx_accept(node_t *n, uint8_t type, bool routed, uint32_t seq, uint32_t ts, const uint8_t *p,
                      size_t len, bool opened)
{
    if (routed && opened) {
        if (!relay_in(n, type, seq, ts, p, len)) return false;
    } else {
        rx_deliver(n, type, seq, ts, p, len, opened, NULL);
    }
    seen_record(n, seq);
    return true;
}

static void handle_frame(node_t *n, const uint8_t *b, const frame_hdr_t *h)
{
    uint8_t plain[MAX_RAW];
    n->st.rx_frames++;
    if (h->type == T_ACK) {
        handle_ack(n, h->seq);
        return;
    }
    int s = rx_seen(n, h->type, h->seq);
    if (s == SEEN_REPLAY) return;
    if (s == SEEN_NEW) {
        bool ok = frame_open(&n->krx, b, h, plain) == 0;
        bool ack = rx_accept(n, h->type, (h->flags & FLAG_ROUTED) != 0, h->seq, h->ts ? h->ts : 1u, plain,
                             h->rawlen, ok);
        secure_zero(plain, sizeof plain);
        if (!ack) return;
    }
    send_ack(n, h->seq);       /* after the durable writes (logs, file blocks, hand-offs, journal) */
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
        int v = frame_verify(&n->krx, b, total);
        if (v == FR_CRC) {
            n->st.rx_crc++;
            con("[rx] CRC invalid (%zu B), resynchronising", total);
            pos++;
            continue;
        }
        if (v == FR_MAC) {
            n->st.rx_mac++;
            con("[rx] HMAC invalid (other key, or other --node/--peer names), frame rejected");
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
    box_text(A_TITLE, "  TransatBBS V1.4  -  peer-to-peer BBS for slow or noisy links");
    if (n->morse || n->mode == MODE_PAPER) {
        snprintf(line, sizeof line, "  node %s  |  %s  |  key check %s", n->id, desc, n->ktx.kc);
        box_text(A_BOLD, line);
        line[0] = line[1] = ' ';
        morse_line_desc(n, line + 2, sizeof line - 2);
        box_text(A_BOLD, line);
    } else {
        snprintf(line, sizeof line, "  node %s  |  %s  |  %u baud  |  noise %u/10000",
                 n->id, desc, n->baud, n->noise);
        box_text(A_BOLD, line);
    }
    if (n->peer[0] || n->dest[0] || n->nfwd) {          /* TRANSAT-NET */
        snprintf(line, sizeof line, "  peer %s  |  key check %s  |  dest %s  |  ttl %u  |  forward %u",
                 n->peer[0] ? n->peer : "none", n->ktx.kc, n->dest[0] ? n->dest : "none", n->ttl, n->nfwd);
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
    box_text(A_DIM, "  Party line: .away [reason] | .back | .me <action> | .who | .seen ID");
    box_text(A_DIM, "  Network: .bots | .bottree | .botinfo [@ID] | .uptime | .motd [@ID]");
    box_text(A_DIM, "  Messages: .note @ID <text> | .banner <text> (all stations)");
    box_text(A_DIM, "  More: .msg @ID <text> | .whois ID | .ignore ID | .trace [@ID] | .help");
    box_text(A_DIM, "  Routed: mail @na Hello | alert @* Storm | file @na F | @- = not routed");
    box_text(A_DIM, "  Pages: page publish index F.gmi | page get @na index | page show na/index");
    box_text(A_DIM, n->vault.open ? "  Vault: read inbox 5 | read sent | export guide.txt copy.txt (decrypted)"
                                  : "  Logs: read inbox 5 | read sent | export guide.txt copy.txt");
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
    if (n->peer[0]) snprintf(v, sizeof v, "%s | direction-bound keys | key check %s", n->peer, n->ktx.kc);
    else snprintf(v, sizeof v, "none: frames not bound to a direction (V1.2 compatible)");
    box_row("peer", "", v);
    vault_status(n);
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
    if (n->seen.have) snprintf(v, sizeof v, "newest seq %08" PRIx32 " | %lu replay(s) rejected", n->seen.newest,
                               n->st.rx_replay);
    else snprintf(v, sizeof v, "no frame accepted yet | %lu replay(s) rejected", n->st.rx_replay);
    box_row("replay", "", v);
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
    relay_status(n);
    web_status(n);
    vision_status(n);
    box_rule('=');
    prompt_draw();
    fflush(stdout);
}

/* Destination of a message command: a leading "@DEST" word ("@*" every
 * station, "@-" not routed), else the --dest default. Returns NULL when the
 * message is not routed; *text is moved past the word. *err: why it is refused. */
static const char *route_dest(const node_t *n, const char **text, char buf[ID_MAX + 1], const char **err)
{
    const char *t = *text;
    *err = NULL;
    if (t[0] != '@') return n->dest[0] ? n->dest : NULL;
    size_t wl = strcspn(t + 1, " ");
    const char *rest = t + 1 + wl;
    while (*rest == ' ') rest++;
    *text = rest;
    if (wl == 1 && t[1] == '-') return NULL;
    if (!(wl == 1 && t[1] == '*') && !id_valid(t + 1, wl)) {
        *err = "invalid destination: @ID ([A-Za-z0-9_-]{1,16}), @* (every station) or @- (not routed)";
        return NULL;
    }
    memcpy(buf, t + 1, wl);
    buf[wl] = '\0';
    if (!strcmp(buf, n->id)) {
        *err = "the destination is this station";
        return NULL;
    }
    return buf;
}

/* Queues a message of a text type for dest (NULL: not routed), shows it and
 * logs it in sent.log: the console, the web gateway and the scripts send
 * through here. On a hub, a message for a station behind another line is
 * handed to that line (spec 4.5). Returns false with *why; *seq (optional):
 * the sequence number on the own line, 0 when only handed over. */
static bool text_send(node_t *n, uint8_t type, const char *dest, const uint8_t *text, size_t len, uint32_t *seq,
                      const char **why)
{
    uint8_t pl[ROUTE_HDR_MAX + MAX_TEXT];
    unsigned sel[FWD_MAX], k = 0;
    bool line = true;
    char to[32] = "";
    size_t hl = 0;
    spool_item_t *it = NULL;
    *why = NULL;
    if (seq) *seq = 0;
    if (len == 0) *why = "missing text";
    else if (len > MAX_TEXT) *why = "text too long (1024 bytes at most)";
    else if (dest && !(hl = route_put(pl, n->ttl, n->id, dest))) *why = "invalid destination";
    if (*why) return false;
    if (dest) snprintf(to, sizeof to, " to=%s", dest);
    memcpy(pl + hl, text, len);
    k = route_plan(n, dest, sel, &line);
    if (line && (it = spool_add(n, type, dest ? FLAG_ROUTED : 0, pl, hl + len)) == NULL) {
        secure_zero(pl, sizeof pl);
        *why = "spool full, or the frame could not be stored";
        return false;
    }
    bool handed = k && route_handoff(n, sel, k, type, pl, hl + len, why);
    secure_zero(pl, sizeof pl);
    if (k && !handed) {
        if (!it) return false;
        con("[relay] %s for %s: %s, the other lines of this station do not have it", type_name(type), dest, *why);
        *why = NULL;
    }
    if (it && (it->frame[OFF_FLAGS] & FLAG_LZ77))
        con("[spool] %s seq=%08" PRIx32 " p%u queued%s%s: %zu B -> %u B LZ77, frame %u B", type_name(type), it->seq,
            it->prio, dest ? " for " : "", dest ? dest : "", hl + len, get_be16(it->frame + OFF_CLEN), it->len);
    else if (it)
        con("[spool] %s seq=%08" PRIx32 " p%u queued%s%s: %zu B, frame %u B", type_name(type), it->seq, it->prio,
            dest ? " for " : "", dest ? dest : "", hl + len, it->len);
    if (handed)
        con("[relay] %s for %s handed to %s/outbox%s (%s), ttl %u", type_name(type), dest, n->fwd[sel[0]].dir,
            k > 1 ? " and others" : "", line ? "the other lines of this station" : "the line that leads there", n->ttl);
    char esc[4 * MAX_TEXT + 1];
    log_escape(text, len, esc, sizeof esc);
    if (it) log_line(n, "sent.log", "%s seq=%08" PRIx32 "%s %s", type_name(type), it->seq, to, esc);
    else log_line(n, "sent.log", "%s via=%s%s %s", type_name(type), n->fwd[sel[0]].dir, to, esc);
    if (it && (n->morse || n->mode == MODE_PAPER)) morse_queued(n, it);
    if (seq && it) *seq = it->seq;
    return true;
}

static void cmd_text(node_t *n, uint8_t type, const char *text)
{
    char db[ID_MAX + 1];
    const char *err, *dest = route_dest(n, &text, db, &err);
    size_t len = strlen(text);
    if (err) {
        con("[console] %s", err);
        return;
    }
    if (len == 0) {
        con("[console] missing text: %s <text>", type_name(type));
        return;
    }
    if (len > MAX_TEXT) {
        con("[console] text too long (%zu B, max %u)", len, MAX_TEXT);
        return;
    }
    text_send(n, type, dest, (const uint8_t *)text, len, NULL, &err);
}

/* Party-line shortcuts use ordinary text frames, including on older peers. */
static const char *party_format(const node_t *n, const char *cmd, const char *arg,
                                uint8_t *type, char out[MAX_TEXT + 1])
{
    int len;
    *type = T_ALIVE;
    if (!strcmp(cmd, ".me")) {
        if (!*arg) return "usage: .me [@DEST] <action>";
        *type = T_CHAT;
        len = snprintf(out, MAX_TEXT + 1, "* %s %s", n->id, arg);
    } else if (!strcmp(cmd, ".back")) {
        if (*arg) return "usage: .back [@DEST]";
        len = snprintf(out, MAX_TEXT + 1, "BACK");
    } else {
        len = snprintf(out, MAX_TEXT + 1, "AWAY%s%s", *arg ? " " : "", arg);
    }
    return len < 0 || len > (int)MAX_TEXT ? "party line: formatted text exceeds 1024 bytes" : NULL;
}

static const char *link_word(const node_t *n)
{
    return n->mode == MODE_PAPER ? "paper" : n->link_up ? "up" : "down";
}

static bool network_command(node_t *n, const char *cmd, const char *arg)
{
    if (!strcmp(cmd, ".note") || !strcmp(cmd, ".banner")) {
        bool note = !strcmp(cmd, ".note");
        char db[ID_MAX + 1];
        const char *err = NULL, *dest = "*";
        if (note) dest = *arg == '@' ? route_dest(n, &arg, db, &err) : NULL;
        if (!err && (!*arg || (note ? !dest || route_all(dest) : *arg == '@')))
            err = note ? "usage: .note @ID <text>" : "usage: .banner <text> (all stations)";
        if (!err) text_send(n, note ? T_MAIL : T_BULLETIN, dest, (const uint8_t *)arg, strlen(arg), NULL, &err);
        if (err) con("[console] %s", err);
        return true;
    }
    bool page = !strcmp(cmd, ".botinfo") || !strcmp(cmd, ".motd");
    if (!page && strcmp(cmd, ".bots") && strcmp(cmd, ".bottree") && strcmp(cmd, ".uptime")) return false;
    if (*arg) {
        if (page && *arg == '@' && id_valid(arg + 1, strlen(arg + 1)) && strcmp(arg + 1, "-")) {
            char request[32];
            snprintf(request, sizeof request, "get @%.*s %s", (int)ID_MAX, arg + 1,
                     !strcmp(cmd, ".motd") ? "motd" : "botinfo");
            cmd_page(n, request);
        } else con("[console] usage: %s%s", cmd, page ? " [@ID]" : "");
        return true;
    }
    const char *peer = n->peer[0] ? n->peer : "?", *link = link_word(n);
    if (!strcmp(cmd, ".motd")) {
        cmd_page(n, "show motd");
    } else if (!strcmp(cmd, ".uptime")) {
        unsigned long s = (unsigned long)(now_mono() - n->started_at);
        con("[uptime] %s | %luh %02lum %02lus", n->id, s / 3600, s / 60 % 60, s % 60);
    } else if (!strcmp(cmd, ".botinfo")) {
        con("[botinfo] %s | TransatBBS 1.4 | %s | link %s | spool %zu | routes %u", n->id,
            n->mode == MODE_PAPER ? "paper" : n->morse ? "morse" : "binary", link, n->spool_n, n->nfwd);
    } else if (!strcmp(cmd, ".bots")) {
        con("[bots] local %s | peer %s (%s)", n->id, peer, link);
        for (size_t i = 0; i < n->heard_n; i++)
            if (strcmp(n->heard[i].id, peer)) con("[bots] heard %s at %s", n->heard[i].id, n->heard[i].last);
    } else {
        con("[bottree] %s (local view)", n->id);
        con("  %s peer %s (%s)", n->nfwd ? "|--" : "`--", peer, link);
        for (unsigned i = 0; i < n->nfwd; i++)
            con("  %s hand-off %s -> %s", i + 1 == n->nfwd ? "`--" : "|--",
                n->fwd[i].ids ? n->fwd[i].ids : "default", n->fwd[i].dir);
    }
    return true;
}

static bool party_command(node_t *n, const char *cmd, const char *arg)
{
    if (!strcmp(cmd, ".who") || !strcmp(cmd, ".seen")) {
        bool one = !strcmp(cmd, ".seen");
        if ((!one && *arg) || (one && strcmp(arg, "?") && !id_valid(arg, strlen(arg)))) {
            con("[console] usage: .who | .seen ID (use ? for an unbound peer)");
            return true;
        }
        for (size_t i = 0; i < n->heard_n; i++) {
            const heard_t *h = &n->heard[i];
            if (one && strcmp(h->id, arg)) continue;
            con("[who] %s | last %s %s%s%s%s%s", h->id, type_name(h->type), h->last,
                h->reported[0] ? " | alive " : "", h->reported, h->reported[0] ? ": " : "", h->status);
            if (one) return true;
        }
        if (one || !n->heard_n) con("[who] no text received this session%s%s", one ? " from " : "", arg);
        return true;
    }
    if (strcmp(cmd, ".me") && strcmp(cmd, ".away") && strcmp(cmd, ".back")) return false;
    char db[ID_MAX + 1], text[MAX_TEXT + 1];
    uint8_t type;
    const char *err, *dest = route_dest(n, &arg, db, &err);
    if (!err) err = party_format(n, cmd, arg, &type, text);
    if (!err) text_send(n, type, dest, (const uint8_t *)text, strlen(text), NULL, &err);
    if (err) con("[console] %s", err);
    return true;
}

/* One frame of a transfer that starts here: the own line and/or the siblings (route_plan) */
static bool file_out(node_t *n, const unsigned *sel, unsigned k, bool line, uint8_t type, uint8_t fl, const uint8_t *pl,
                     size_t len, spool_item_t **it)
{
    const char *why = NULL;
    *it = NULL;
    if (line && (*it = spool_add(n, type, fl, pl, len)) == NULL) return false;
    if (k && !route_handoff(n, sel, k, type, pl, len, &why)) {
        con("[relay] %s", why);
        return false;
    }
    return true;
}

/* Metadata, 256-byte blocks, then end with SHA256, all at priority 3 */
static void cmd_file(node_t *n, const char *path)
{
    struct stat st;
    uint8_t digest[32], pl[MAX_RAW];
    char name[FILE_NAME_MAX + 1], hex[65], db[ID_MAX + 1], to[32] = "";
    const char *err, *dest = route_dest(n, &path, db, &err);
    uint8_t fl = dest ? FLAG_ROUTED : 0;
    size_t hl = dest ? route_put(pl, n->ttl, n->id, dest) : 0;
    uint8_t *bd = pl + hl;                              /* body, after the routing header */
    uint32_t id;
    size_t got = 0;
    unsigned queued = 0, sel[FWD_MAX];
    bool line = true;
    unsigned ns = err ? 0 : route_plan(n, dest, sel, &line);

    if (err) {
        con("[console] %s", err);
        return;
    }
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
    size_t need = (size_t)nb * (FRAME_OVERHEAD + 6 + FILE_BLOCK) + 2 * FRAME_OVERHEAD + 11 + nl + 36 +
                  (nb + 2u) * hl;
    if (line && !spool_room(n, nb + 2u, need)) {       /* all or nothing */
        con("[file] %s: spool quota exceeded (needs %u frames, up to %zu B; spool holds %zu frame(s), "
            "%zu B; limits %u frames, %u B)", name, nb + 2u, need, n->spool_n, n->spool_bytes,
            SPOOL_MAX_FRAMES, SPOOL_MAX_BYTES);
        free(data);
        return;
    }
    if (line && !spool_window(n, nb + 2u)) {           /* all or nothing here too */
        con("[file] %s: needs %u frames, but the oldest queued frame is not acknowledged yet and the "
            "numbering may not run more than %u ahead of it: retry once the spool has drained", name, nb + 2u,
            SEQ_AHEAD_MAX);
        free(data);
        return;
    }
    bool est = line && (n->morse || n->mode == MODE_PAPER);
    double air = 0;
    size_t letters = 0;
    spool_item_t *it;

    put_be32(bd, id);
    put_be32(bd + 4, (uint32_t)size);
    put_be16(bd + 8, (uint16_t)nb);
    bd[10] = (uint8_t)nl;
    memcpy(bd + 11, name, nl);
    bool ok = file_out(n, sel, ns, line, T_FILE_META, fl, pl, hl + 11 + nl, &it);
    if (ok && est) air += morse_item_air(n, it, &letters);
    for (unsigned i = 0; ok && i < nb; i++) {
        size_t off = (size_t)i * FILE_BLOCK;
        size_t dl = size - off < FILE_BLOCK ? size - off : FILE_BLOCK;
        put_be32(bd, id);
        put_be16(bd + 4, (uint16_t)i);
        memcpy(bd + 6, data + off, dl);
        ok = file_out(n, sel, ns, line, T_FILE_BLOCK, fl, pl, hl + 6 + dl, &it);
        if (ok) queued++;
        if (ok && est) air += morse_item_air(n, it, &letters);
    }
    if (ok) {
        put_be32(bd, id);
        memcpy(bd + 4, digest, 32);
        ok = file_out(n, sel, ns, line, T_FILE_END, fl, pl, hl + 36, &it);
        if (ok && est) air += morse_item_air(n, it, &letters);
    }
    free(data);
    secure_zero(pl, sizeof pl);
    if (!ok) {
        con("[file] %s: incomplete spool (%u/%u blocks queued), partial entries kept",
            name, queued, nb);
        return;
    }
    if (dest) {
        snprintf(to, sizeof to, " to=%s", dest);
        if (line)
            con("[file] %s: %zu B, meta + %u block(s) + end queued (p3) for %s", name, size, nb, dest);
        if (ns)
            con("[file] %s: %zu B, meta + %u block(s) + end handed to %s/outbox%s for %s (%s)", name, size, nb,
                n->fwd[sel[0]].dir, ns > 1 ? " and others" : "", dest,
                line ? "the other lines of this station" : "the line that leads there");
    } else {
        con("[file] %s: %zu B, meta + %u block(s) + end queued (p3)", name, size, nb);
    }
    con("[file] SHA256 %s", hex);
    log_line(n, "sent.log", "file %s %zu B sha256=%s%s", name, size, hex, to);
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
    case 's': seen_forget(n);                 break;
    case 'l': cmd_read(n, arg);               break;
    case 'x': cmd_export(n, arg);             break;
    case 'p': cmd_page(n, arg);               break;
    case 'k': cmd_script(n, arg);             break;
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
    char *arg = strchr(line, ' '), *cut = arg;
    if (arg) {
        *arg++ = '\0';
        while (*arg == ' ') arg++;
    } else {
        arg = line + strlen(line);
    }
    const char *cmd = line;
    if (*cmd == '.' && (party_command(n, cmd, arg) || network_command(n, cmd, arg) ||
                        operator_command(n, cmd, arg))) return;
    if (!strcmp(cmd, "exit")) cmd = "quit";
    else if (!strcmp(cmd, "?") || !strcmp(cmd, "menu")) cmd = "help";
    for (size_t i = 0; i < MENU_N && !e; i++)
        if ((cmd[0] == MENU[i].key && cmd[1] == '\0') || !strcmp(cmd, MENU[i].cmd)) e = &MENU[i];
    if (!e) {
        if (cut) *cut = ' ';                            /* the whole line again, for the script */
        if (script_on_command(n, line)) return;
        if (cut) *cut = '\0';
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
    fputs("TransatBBS V1.4 -- peer-to-peer BBS for slow or noisy links\n"
          "Usage:\n"
          "  transat_bbs --node ID (--server PORT | --client HOST:PORT | --serial DEVICE | --paper)\n"
          "              --key-file secret.key [--baud N] [--noise N] [--vision-size WxH] [--no-color]\n"
          "              [--morse WPM [--ook | --keying rts|dtr [--sense cts|dsr|dcd] [--sense-invert]]]\n"
          "              [--peer ID] [--dest ID] [--ttl N] [--forward [ID[,ID...]=]DIR]... [--dir DIR]\n"
          "              [--pass-file FILE] [--web PORT] [--script FILE.lua]\n"
          "  transat_bbs [--node ID --peer ID] --gen-key secret.key [--seal]\n"
          "  transat_bbs --vision-encode IN.pgm OUT.pgm [--baud N] [--noise N] [--vision-size WxH]\n"
          "  transat_bbs [--node ID --peer ID [--ttl N]] --key-file F --tg-encode TYPE SEQ SALT TEXT | --tg-decode\n"
          "  transat_bbs [--node ID --peer ID] --key-print F | --key-import F [--seal]\n"
          "  transat_bbs --key-seal IN OUT | --key-unseal IN OUT\n"
          "  transat_bbs --node ID --key-file F --vault-read BOX [N] | --vault-export NAME PATH\n"
          "  transat_bbs --line-test --serial DEVICE --keying rts|dtr [--sense cts|dsr|dcd] [--sense-invert]\n"
          "              [--morse WPM] [--expect-loop]\n"
          "  transat_bbs --selftest\n"
          "Options:\n"
          "  --node ID        identifier [A-Za-z0-9_-]{1,16}, data in data_ID/\n"
          "  --dir DIR        data directory instead of data_ID ([A-Za-z0-9_-]{1,21}): a hub runs\n"
          "                   one process per line, all with the same --node, e.g. data_fr-uk\n"
          "  --peer ID        station at the other end of the line: each direction gets its own\n"
          "                   keys (no reflection, no replay the other way); both stations\n"
          "                   must name each other. Without it: V1.2 keys, same both ways\n"
          "  --dest ID        default destination of the messages (routed); a command may start\n"
          "                   with @ID, @* (every station) or @- (not routed)\n"
          "  --ttl N          hop limit of the routed messages sent from here, 1..15, default 7\n"
          "  --forward [ID[,ID...]=]DIR  relay office or hub, up to 8 times: routed messages for\n"
          "                   the listed stations (no list: default route) are handed to the\n"
          "                   sibling process whose data directory is DIR (files in DIR/outbox/);\n"
          "                   messages typed here for those stations leave through it too\n"
          "  --server PORT    TCP listen on 127.0.0.1 only\n"
          "  --client H:P     TCP connection to the server\n"
          "  --serial DEVICE  8N1 serial port, e.g. /dev/ttyUSB0\n"
          "  --paper          no line: frames leave as printed telegrams (telegram) and\n"
          "                   arrive typed in (copy)\n"
          "  --baud N         simulated (TCP) or real (serial) rate, default 1200 (TCP: 25..115200)\n"
          "  --noise N        corrupted bytes per 10000 sent (0..10000), default 0;\n"
          "                   Morse line: letters dropped, changed or added per 10000\n"
          "  --key-file F     pre-shared key: exactly 32 random bytes, or a sealed key file\n"
          "                   (100 bytes, TRANSAT-VAULT): the passphrase is then asked, and the\n"
          "                   station keeps its logs, received files, images and relay hand-offs\n"
          "                   encrypted in data_ID/ (a vault: data_ID/vault.id)\n"
          "  --pass-file FILE passphrase read from the first line of FILE (8 to 255 bytes) instead\n"
          "                   of the terminal, e.g. a file on a removable medium\n"
          "  --web PORT       local web gateway (TRANSAT-WEB): the station page on\n"
          "                   http://127.0.0.1:PORT/ for a browser on this machine only: status,\n"
          "                   last messages, a form to send, the light pages; no JavaScript\n"
          "  --script FILE    station script in Lua 5.4 (TRANSAT-SCRIPT): on_message, on_tick,\n"
          "                   on_page_request..., bbs.send, bbs.page_publish...; sandboxed, examples\n"
          "                   in scripts/ (needs a binary built with the script engine, see below)\n"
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
          "  --seal           with --gen-key or --key-import: write the key sealed with a passphrase\n"
          "                   (asked twice), so that it never touches the disk in clear\n"
          "  --key-seal I O   seal the clear key file I into the new file O (I is left in place)\n"
          "  --key-unseal I O write the sealed key I in clear into the new file O\n"
          "  --vault-read BOX [N]  print the last N entries (default 10) of a log of data_ID/:\n"
          "                   inbox, sent, bulletins, alerts, registry, chat, files or web\n"
          "  --vault-export NAME PATH  write the received file or image NAME of data_ID/ in\n"
          "                   clear to the new file PATH (mode 0600)\n"
          "  --line-test      field check of a keyed line: opens the port, keys about 20 dits and\n"
          "                   dahs (--morse WPM, default 20), reads the sensed line after each\n"
          "                   edge and reports the modem lines, the loop and the timing\n"
          "  --expect-loop    with --line-test: exit status 0 only if the sensed line followed\n"
          "                   every edge (loopback plug RTS-CTS or DTR-DSR, or a closed loop)\n"
          "  --vision-encode I O  progressive coding of image I offline: bytes, airtime and\n"
          "                   error per pass, O = the image the receiver ends with\n"
          "  --tg-encode TYPE SEQ SALT TEXT  print the Morse wire text of one frame\n"
          "                   (TYPE mail|bulletin|alert|alive|chat|ack|web-get|web-page, SEQ hex,\n"
          "                   SALT 8 hex); with --node, a TEXT starting with @DEST gives a routed\n"
          "                   frame; web-get: TEXT = page name; web-page: TEXT = NAME TEXT...\n"
          "                   (the page text in one part)\n"
          "  --tg-decode      decode Morse wire text from stdin, one result line per frame\n"
          "                   (--node and --peer select the keys of the receiving station)\n"
          "  --key-print F    print key F as a paper key sheet (Morse groups with FEC); F may be sealed\n"
          "  --key-import F   read a paper key sheet from stdin into the new key file F\n"
          "  --selftest       RFC 8439, FIPS 180-4, RFC 4231, RFC 7914, CRC, LZ77, frame, VISION, MORSE,\n"
          "                   NET, VAULT, WEB and SCRIPT vectors\n"
          "Console: 1-9/0 or names; 9 = vision image F.pgm | video SRC | test | show | stop\n"
          "  t = telegram [seq], r = copy (= groups +): paper telegrams, in every mode\n"
          "  s = resync: forget the replay window (data_ID/seen) when the other station lost\n"
          "  its data directory and its frames are rejected as replays\n"
          "  l = read [BOX] [N]: last entries of a log; x = export NAME PATH: a received file\n"
          "  in clear (in a vault both decrypt; they work on a clear station too)\n"
          "  mail @na Hello, alert @* Storm, file @na guide.txt: routed messages (TRANSAT-NET)\n"
          "  p = page: list the pages | page publish NAME FILE | page get [@STATION] [NAME]\n"
          "  | page send [@DEST] NAME | page show [STATION/]NAME | page remove [STATION/]NAME\n"
          "  k = script: the script, its events, memory and last error | script reload\n"
          "  a line that is not a command is offered to the script (on_command)\n"
          "  video SRC reads a stream of PGM/PPM frames, e.g. a FIFO fed by a webcam:\n"
          "  mkfifo cam.fifo\n"
          "  ffmpeg -f v4l2 -i /dev/video0 -vf fps=2,scale=-2:120,format=gray -f image2pipe -c:v pgm -y cam.fifo\n",
          stderr);
#if defined(TRANSAT_LUA)
    fputs("script engine: " LUA_RELEASE ", built in\n", stderr);
#else
    fputs("script engine: not built in\n"
          "  (build with make, or with the two cc commands of third_party/lua/README.md)\n", stderr);
#endif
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

/* Reads a key file whole: 32 bytes in clear, or the 100-byte sealed form
 * ("TBK1", TRANSAT-VAULT section 2). Returns its size. */
static size_t key_file_read(const char *path, uint8_t buf[SKEY_LEN])
{
    struct stat st;
    size_t got = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) die("key %s: %s", path, strerror(errno));
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) die("key %s: not a regular file", path);
    if (st.st_size != (off_t)KEY_LEN && st.st_size != (off_t)SKEY_LEN)
        die("key %s: %lld bytes, exactly 32 are required, or 100 for a sealed key (create one with "
            "--gen-key FILE [--seal])", path, (long long)st.st_size);
    if (st.st_mode & 077)
        fprintf(stderr, "transat_bbs: warning: %s is readable by group or others (chmod 600)\n", path);
    size_t want = (size_t)st.st_size;
    while (got < want) {
        ssize_t r = read(fd, buf + got, want - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != want) die("cannot read key %s", path);
    if (want == SKEY_LEN && memcmp(buf, "TBK1", 4) != 0)
        die("key %s: 100 bytes, but not a sealed key file (it does not start with TBK1)", path);
    return want;
}

/* Opens the sealed key image buf, read from path, with the passphrase (asked once) */
static void key_unseal(const char *path, const uint8_t buf[SKEY_LEN], uint8_t psk[KEY_LEN])
{
    pass_get(false);
    int rc = skey_open(buf, g_pass, g_pass_len, psk);
    if (rc == VE_ITER)
        die("key %s: sealed key with %" PRIu32 " PBKDF2 iterations, outside %u..%u", path, get_be32(buf + 4),
            VAULT_ITER_MIN, VAULT_ITER_MAX);
    if (rc != VE_OK) die("key %s: wrong passphrase, or damaged sealed key file", path);
}

/* The 32-byte key of a clear or sealed key file. Returns true when the file is sealed. */
static bool read_key_raw(const char *path, uint8_t psk[KEY_LEN])
{
    uint8_t buf[SKEY_LEN];
    size_t len = key_file_read(path, buf);
    bool sealed = len == SKEY_LEN;
    if (sealed) key_unseal(path, buf, psk);
    else memcpy(psk, buf, KEY_LEN);
    secure_zero(buf, sizeof buf);
    return sealed;
}

/* Sending and receiving keys of station own; bound to the direction when a
 * peer is named. Returns true when the key file is sealed. */
static bool load_keys(const char *path, const char *own, const char *peer, keys_t *tx, keys_t *rx)
{
    uint8_t psk[KEY_LEN];
    bool sealed = read_key_raw(path, psk);
    keys_pair(psk, own, peer, tx, rx);
    secure_zero(psk, sizeof psk);
    return sealed;
}

/* Key check code shown by the tools: peer-bound when --node and --peer are given */
static void tool_key_check(const node_t *n, const uint8_t psk[KEY_LEN], char kc[6])
{
    bool bound = n->id[0] && n->peer[0];
    key_check(psk, bound ? n->id : NULL, bound ? n->peer : NULL, kc);
}

static void parse_id(const char *opt, const char *v, bool star, char out[ID_MAX + 1])
{
    size_t l = strlen(v);
    if (!(star && route_all(v)) && !id_valid(v, l)) die("%s: identifier [A-Za-z0-9_-]{1,16} expected", opt);
    memcpy(out, v, l + 1);
}

/* --dir NAME: a data directory of the working directory, as long as data_ID at most */
static void parse_dir(const char *v, char out[24])
{
    size_t l = strlen(v);
    if (l < 1 || l > 5 + ID_MAX || strspn(v, ID_ALPHABET) != l)
        die("--dir: a directory name [A-Za-z0-9_-]{1,21} of the working directory expected, e.g. data_fr-uk");
    memcpy(out, v, l + 1);
}

static void make_dir(const char *p)
{
    if (mkdir(p, 0700) != 0 && errno != EEXIST) die("mkdir %s: %s", p, strerror(errno));
}

/* --gen-key: 32 random bytes in a new file created with mode 0600; with
 * --seal the file is the sealed form and the key never reaches the disk in clear */
static void gen_key(const node_t *n, const char *path, bool seal)
{
    uint8_t psk[KEY_LEN];
    char kc[6];
    if (random_bytes(psk, sizeof psk) != 0) die("randomness unavailable (/dev/urandom)");
    tool_key_check(n, psk, kc);
    key_write_new(path, psk, seal, "key");
    secure_zero(psk, sizeof psk);
    if (seal)
        printf("sealed 32-byte key written to %s (100 bytes, mode 0600, PBKDF2 %" PRIu32 " iterations), "
               "key check %s.\nCopy it to the other station out of band; the passphrase travels apart.\n"
               "A station started with this file keeps its data directory encrypted (vault).\n", path,
               g_vault_iter, kc);
    else
        printf("32-byte key written to %s (mode 0600), key check %s.\n"
               "Copy it to the other station out of band and never publish it.\n", path, kc);
}

/* --keying rts|dtr, --sense cts|dsr|dcd: the modem lines of a keyed serial line */
static void keying_setup(node_t *n, const char *keying, const char *sense)
{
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
    (void)n;
    (void)keying;
    (void)sense;
    die("--keying: modem control lines (TIOCMGET/TIOCMBIS) are not available on this system");
#endif
}

int main(int argc, char **argv)
{
    static node_t node;
    node_t *n = &node;
    const char *key_file = NULL, *venc_in = NULL, *venc_out = NULL, *keying = NULL, *sense = NULL;
    const char *key_new = NULL, *key_print = NULL, *key_import = NULL;
    const char *seal_in = NULL, *seal_out = NULL, *unseal_in = NULL, *unseal_out = NULL;
    const char *vr_box = NULL, *vr_count = NULL, *vx_name = NULL, *vx_path = NULL, *script = NULL;
    char path[48], **tg_enc = NULL;
    bool no_color = false, tg_dec = false, paper = false, seal = false, line_test = false, expect_loop = false;

    n->baud = 1200;
    n->listen_fd = -1;
    n->link_fd = -1;
    n->seen_fd = -1;
    n->web_fd = -1;
    n->ttl = TTL_DEFAULT;
    n->vis_w = 64;
    n->vis_h = 48;
    n->vtx.fd = -1;

    /* Every option is read before a tool runs: --node and --peer may follow it */
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--selftest")) return selftest() ? 1 : 0;
        if (!strcmp(a, "--help") || !strcmp(a, "-h")) { usage(); return 0; }
        if (!strcmp(a, "--no-color")) { no_color = true; continue; }
        if (!strcmp(a, "--seal")) { seal = true; continue; }
        if (!strcmp(a, "--line-test")) { line_test = true; continue; }
        if (!strcmp(a, "--expect-loop")) { expect_loop = true; continue; }
        if (!strcmp(a, "--key-seal") || !strcmp(a, "--key-unseal")) {
            if (i + 2 >= argc) die("%s: IN OUT expected (key file to read, new key file)", a);
            if (a[6] == 's') { seal_in = argv[++i]; seal_out = argv[++i]; }
            else { unseal_in = argv[++i]; unseal_out = argv[++i]; }
            continue;
        }
        if (!strcmp(a, "--vault-read")) {
            if (i + 1 >= argc) die("--vault-read: BOX expected (inbox, sent, bulletins, alerts, registry, chat, files, web)");
            vr_box = argv[++i];
            if (i + 1 < argc && argv[i + 1][0] && strspn(argv[i + 1], "0123456789") == strlen(argv[i + 1]))
                vr_count = argv[++i];
            continue;
        }
        if (!strcmp(a, "--vault-export")) {
            if (i + 2 >= argc) die("--vault-export: NAME PATH expected");
            vx_name = argv[++i];
            vx_path = argv[++i];
            continue;
        }
        if (!strcmp(a, "--gen-key") || !strcmp(a, "--key-print") || !strcmp(a, "--key-import")) {
            if (i + 1 >= argc) die("%s: file name expected", a);
            if (a[2] == 'g') key_new = argv[++i];
            else if (a[6] == 'p') key_print = argv[++i];
            else key_import = argv[++i];
            continue;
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
            parse_id(a, v, false, n->id);
        } else if (!strcmp(a, "--dir")) {
            parse_dir(v, n->dir);
        } else if (!strcmp(a, "--peer")) {
            parse_id(a, v, false, n->peer);
        } else if (!strcmp(a, "--dest")) {
            parse_id(a, v, true, n->dest);
        } else if (!strcmp(a, "--ttl")) {
            n->ttl = (unsigned)parse_num(a, v, 1, TTL_MAX);
        } else if (!strcmp(a, "--forward")) {
            fwd_add(n, argv[i]);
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
        } else if (!strcmp(a, "--pass-file")) {
            g_pass_file = v;
        } else if (!strcmp(a, "--web")) {
            n->web_port = (unsigned)parse_num(a, v, 1, 65535);
        } else if (!strcmp(a, "--script")) {
#if !defined(TRANSAT_LUA)
            die("--script: this program was built without the script engine (Lua). Build it with make, or with "
                "the two cc commands of third_party/lua/README.md (-DTRANSAT_LUA), then start it again");
#endif
            script = v;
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
    if (n->peer[0] && !n->id[0]) die("--peer needs --node");
    if (n->peer[0] && !strcmp(n->peer, n->id)) die("--peer: the peer must differ from --node");
    if (n->dest[0] && !strcmp(n->dest, n->id)) die("--dest: the destination must differ from --node");
    if (seal && !key_new && !key_import)
        die("--seal goes with --gen-key or --key-import (an existing key file: --key-seal IN OUT)");
    if (expect_loop && !line_test) die("--expect-loop goes with --line-test");
    if (key_new) {
        gen_key(n, key_new, seal);
        pass_wipe();
        return 0;
    }
    if (key_print) return tool_key_print(n, key_print);
    if (key_import) return tool_key_import(n, key_import, seal);
    if (seal_in) return tool_key_seal(n, seal_in, seal_out, true);
    if (unseal_in) return tool_key_seal(n, unseal_in, unseal_out, false);
    if (venc_in) return vision_encode_tool(n, venc_in, venc_out);
    if (line_test) {
        if (n->mode != MODE_SERIAL || !keying)
            die("--line-test needs --serial DEVICE and --keying rts|dtr (see --help)");
        if (n->ook || paper) die("--line-test checks a serial port: no --ook, no --paper");
        keying_setup(n, keying, sense);
        return tool_line_test(n, expect_loop);
    }
    if (tg_enc || tg_dec) {
        if (!key_file) die("--tg-encode and --tg-decode need --key-file");
        return tg_enc ? tool_tg_encode(n, key_file, tg_enc) : tool_tg_decode(n, key_file);
    }
    if (vr_box || vx_name) {
        if (!n->id[0] || !key_file) die("--vault-read and --vault-export need --node ID and --key-file F");
        return tool_vault(n, key_file, vr_box, vr_count, vx_name, vx_path);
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
    if (keying) keying_setup(n, keying, sense);
    if (n->mode == MODE_SERIAL && baud_to_speed(n->baud) == B0)
        die("--baud %u: unsupported serial speed (50, 75, 110, 150, 200, 300, 1200, 9600...)", n->baud);

    if (!n->dir[0]) snprintf(n->dir, sizeof n->dir, "data_%.16s", n->id);
    for (unsigned i = 0; i < n->nfwd; i++)
        if (!strcmp(n->fwd[i].dir, n->dir)) die("--forward %s: this is the station's own data directory", n->dir);
    bool sealed = load_keys(key_file, n->id, n->peer, &n->ktx, &n->krx);
    make_dir(n->dir);
    vault_start(n, sealed);
    snprintf(path, sizeof path, "%.*s/outbox", (int)sizeof n->dir - 1, n->dir);
    make_dir(path);
    snprintf(path, sizeof path, "%.*s/spool", (int)sizeof n->dir - 1, n->dir);
    make_dir(path);
    snprintf(path, sizeof path, "%.*s/files", (int)sizeof n->dir - 1, n->dir);
    make_dir(path);
    snprintf(path, sizeof path, "%.*s/vision", (int)sizeof n->dir - 1, n->dir);
    make_dir(path);
    snprintf(path, sizeof path, "%.*s/www", (int)sizeof n->dir - 1, n->dir);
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

    n->started_at = now_mono();
    con_init(n->id, no_color);
    cmd_help(n);
    if (n->peer[0])
        con("[link] peer %s: keys bound to each direction, key check %s (compare it with the other station)",
            n->peer, n->ktx.kc);
    else
        con("[link] no --peer: frames are not bound to a direction (V1.2 compatible)");
    vault_banner(n);
    seq_load(n);
    spool_load(n);
    seen_load(n);
    relay_start(n);
    pass_wipe();                              /* the key and every vault are open */
    if (n->mode == MODE_SERVER) tcp_listen(n);
    if (n->web_port) web_start(n);
    if (script) script_start(n, script);

    while (!g_quit) {
        struct pollfd pf[5 + WEB_CONN_MAX];
        int np = 0, i_in = -1, i_link = -1, i_lst = -1, i_vid = -1, i_web;

        if (!n->link_up && n->mode != MODE_SERVER && n->mode != MODE_PAPER && now_mono() >= n->next_connect) {
            if (n->mode == MODE_CLIENT) tcp_connect(n);
            else serial_open(n);
            if (!n->link_up) n->next_connect = now_mono() + 3.0;
        }
        vision_tick(n);
        relay_tick(n);
        script_tick(n);
        scheduler_tick(n);
        con_service(n);                       /* lines typed while a frame was being sent */
        if (g_quit) break;

        if (g_con.open)    { pf[np].fd = STDIN_FILENO; pf[np].events = POLLIN; pf[np].revents = 0; i_in = np++; }
        if (n->link_up)    { pf[np].fd = n->link_fd;   pf[np].events = POLLIN; pf[np].revents = 0; i_link = np++; }
        if (n->listen_fd >= 0) { pf[np].fd = n->listen_fd; pf[np].events = POLLIN; pf[np].revents = 0; i_lst = np++; }
        if (n->vtx.src == VSRC_STREAM && n->vtx.fd >= 0) {
            pf[np].fd = n->vtx.fd; pf[np].events = POLLIN; pf[np].revents = 0; i_vid = np++;
        }
        i_web = np;
        np += web_poll_set(n, pf + np);       /* gateway: listening socket and connections */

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
        web_poll_done(n, pf + i_web);
        if (i_in >= 0 && pf[i_in].revents) {
            con_read();
            con_service(n);
        }
        rx_gap_check(n);
        morse_tick(n);
    }
    script_stop(n);
    web_stop(n);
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
    seen_close(n);
    secure_zero(&n->ktx, sizeof n->ktx);
    secure_zero(&n->krx, sizeof n->krx);
    secure_zero(&n->vault, sizeof n->vault);
    secure_zero(n->fwd, sizeof n->fwd);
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
    size_t len = vframe_encode(&n->ktx, type, flags, v->stream, v->seq, v->salt, pay, plen, enc_from, frame);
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
    size_t len = vframe_encode(&n->ktx, V_FEED, 0, stream, n->vrx.feed_seq, salt, pay, 1 + elen, 1 + elen, frame);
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
 * image never overwrites an existing file (O_EXCL, numbered suffixes).
 * In a vault the image is a sealed file, NAME.pgm.tbv (TRANSAT-VAULT 3.4). */
static void pgm_save(const node_t *n, const char *name, const vimage_t *im, bool final)
{
    static uint8_t img[32 + VIS_MAX_W * VIS_MAX_H], sealed[sizeof img + VFILE_OVERHEAD];
    char path[200], tmp[210];
    const char *ext = n->vault.open ? ".tbv" : "";
    const uint8_t *data = img;
    size_t px = (size_t)im->w * im->h;
    int fd = -1;
    if (px > sizeof im->px) return;
    if (final) {
        for (int i = 0; i < 100 && fd < 0; i++) {
            if (i == 0) snprintf(path, sizeof path, "%s/vision/%s.pgm%s", n->dir, name, ext);
            else snprintf(path, sizeof path, "%s/vision/%s.%d.pgm%s", n->dir, name, i, ext);
            fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
            if (fd < 0 && errno != EEXIST) break;
        }
    } else {
        snprintf(path, sizeof path, "%s/vision/%s.pgm%s", n->dir, name, ext);
        snprintf(tmp, sizeof tmp, "%s.tmp", path);
        fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    }
    if (fd < 0) {
        if (final) con("[error] vision image %s not saved: %s", name, strerror(errno));
        return;
    }
    size_t len = (size_t)snprintf((char *)img, 32, "P5\n%u %u\n255\n", im->w, im->h);
    memcpy(img + len, im->px, px);
    len += px;
    if (n->vault.open) {
        len = vfile_seal(&n->vault, img, len, sealed);
        data = sealed;
        secure_zero(img, sizeof img);
    }
    bool ok = write_all_fd(fd, data, len) == 0;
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
        if (!vframe_auth(&n->krx, b, s16, v->salt) &&
            !(len >= 1 && pay[0] == VK_RESTART && vframe_auth(&n->krx, b, s16, zero))) {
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
        if (len < 10 || !vframe_auth(&n->krx, b, s16, pay)) {
            n->st.rx_mac++;
            con("[rx] HMAC invalid (vision start), rejected");
            return;
        }
        vframe_open(&n->krx, b, s16, pay, 4, plain);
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
            con("[vision] incoming video %s, %ux%u, 8x8 motion blocks -> %s/vision/last.pgm%s", r->name, w, h, n->dir,
                n->vault.open ? ".tbv" : "");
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
    if (!vframe_auth(&n->krx, b, seq32, r->salt)) {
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
    vframe_open(&n->krx, b, seq32, r->salt, 0, plain);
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
 *     M-frame: type<<4|prio<<2|Z<<1|R | seq(4) | ACK: tag(4)
 *                                              | DATA: salt(4) | cipher | tag(8)
 *     R = routed (TRANSAT-NET): the plaintext starts with a routing header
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

enum { MR_OK = 0, MR_FEC, MR_LENGTH, MR_FORMAT, MR_TAG, MR_LZ77, MR_ROUTE };
static const char *const MR_NAME[] = { "ok", "fec", "length", "format", "tag", "lz77", "route" };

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
    uint8_t  type, prio, z, r;      /* r: routed */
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
    if (h.flags & FLAG_ROUTED) m[0] |= 0x01u;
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
    o->r = m[0] & 1u;
    if (!type_valid(o->type) || o->prio != type_prio(o->type)) return MR_FORMAT;
    if (o->type == T_ACK) {
        if (len != M_ACK_LEN || o->z || o->r) return MR_FORMAT;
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
    uint8_t psk[KEY_LEN] = {0}, buf[M_MAX_BYTES] = {0}, plain[MAX_RAW] = {0}, frame[MAX_FRAME] = {0};
    uint8_t nonce[NONCE_LEN] = {0}, v[64] = {0};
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
        uint8_t in[40] = {0}, back[40] = {0};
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
    size_t T = m_frame_symbols(&n->ktx, frame, len, sym);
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
    size_t T = m_frame_symbols(&n->ktx, frame, len, sym);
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
    size_t len = frame_encode(&n->ktx, T_ACK, 0, seq, 0, nonce, NULL, 0, frame);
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
    size_t len = frame_encode(&n->ktx, T_ACK, 0, seq, 0, nonce, NULL, 0, frame);
    size_t T = m_frame_symbols(&n->ktx, frame, len, sym);
    if (!T || !m_wire_text(sym, T, 6, text, sizeof text)) return;
    snprintf(all, sizeof all, "ACK NR %08" PRIX32 " KC %s\n%s", seq, n->ktx.kc, text);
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
    if (rc == MR_OK) rc = mframe_open(&n->krx, m, ml, &f, plain);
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
            con("%s authentication failed: other key, or other --node/--peer names? (our key check %s)", tag,
                n->ktx.kc);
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
    int s = rx_seen(n, f.type, f.seq);
    bool ack = s == SEEN_DUP ||
               (s == SEEN_NEW && rx_accept(n, f.type, f.r != 0, f.seq, 0, plain, f.len, rc == MR_OK));
    secure_zero(plain, sizeof plain);
    if (!ack) {                                         /* replay, or a hand-off could not be written */
        if (paper) con("[paper] no ACK telegram for seq=%08" PRIx32, f.seq);
        return;
    }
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
        snprintf(v, sizeof v, "key check %s", n->ktx.kc);
    } else {
        snprintf(v, sizeof v, "Morse %u WPM %s | ~%.1f bit/s", n->wpm, m_kind(n, kb, sizeof kb),
                 5.0 * n->wpm / (12.74 * 1.2));
        box_row("line", "", v);
        snprintf(v, sizeof v, "noise %u/10000 chars | key check %s", n->noise, n->ktx.kc);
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
        m_kind(n, kb, sizeof kb), n->wpm, n->ktx.kc);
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
        size_t T = m_frame_symbols(&n->ktx, it->frame, it->len, sym);
        if (!T || !m_wire_text(sym, T, 6, text, sizeof text)) continue;
        m_type_upper(it->type, tn);
        snprintf(head, sizeof head, "NR %08" PRIX32 " %c %s %s GR %zu KC %s\n", it->seq, PREC_LETTER[it->prio],
                 PREC_WORD[it->prio], tn, (T + 4) / 5, n->ktx.kc);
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

/* The frame is sealed with the sending keys of --node/--peer (V1.2 keys without
 * --peer). With --node, a TEXT starting with @DEST gives a routed frame. */
static int tool_tg_encode(const node_t *n, const char *key_file, char *const *a)
{
    static const uint8_t TYPES[] = { T_MAIL, T_BULLETIN, T_ALERT, T_ALIVE, T_CHAT, T_ACK, T_WEB_GET, T_WEB_PAGE };
    static uint8_t sym[M_MAX_SYM];
    static char text[M_TEXT_MAX];
    uint8_t frame[MAX_FRAME], pl[ROUTE_HDR_MAX + MAX_RAW], nonce[NONCE_LEN] = {0}, type = 0;
    keys_t k, krx;
    size_t hl = strspn(a[1], "0123456789abcdefABCDEF"), len;
    for (size_t i = 0; i < sizeof TYPES; i++)
        if (!strcmp(a[0], type_name(TYPES[i]))) type = TYPES[i];
    if (!type) die("--tg-encode: TYPE must be mail, bulletin, alert, alive, chat, ack, web-get or web-page");
    if (hl < 1 || hl > 8 || a[1][hl]) die("--tg-encode: SEQ must be 1 to 8 hex digits");
    uint32_t seq = (uint32_t)strtoul(a[1], NULL, 16);
    load_keys(key_file, n->id, n->peer, &k, &krx);
    pass_wipe();
    secure_zero(&krx, sizeof krx);
    if (type == T_ACK) {
        len = frame_encode(&k, T_ACK, 0, seq, 0, nonce, NULL, 0, frame);
    } else {
        char db[ID_MAX + 1];
        const char *body = a[3], *err = NULL, *dest = n->id[0] ? route_dest(n, &body, db, &err) : NULL;
        size_t tl = strlen(body), rl = 0;
        if (err) die("--tg-encode: %s", err);
        if (strlen(a[2]) != 8 || strspn(a[2], "0123456789abcdefABCDEF") != 8 || hex2bin(a[2], nonce, 4) != 4)
            die("--tg-encode: SALT must be exactly 8 hex digits");
        if (dest) rl = route_put(pl, n->ttl, n->id, dest);
        if (type == T_WEB_GET || type == T_WEB_PAGE) {  /* TRANSAT-WEB: NAME, or NAME TEXT (one part, status 0) */
            tl = tg_web_body(type, body, pl + rl);
            if (!tl) die("--tg-encode: %s", type == T_WEB_GET ? "web-get: TEXT is a page name, [a-z0-9_-]{1,24}" :
                         "web-page: TEXT is NAME TEXT..., a page name then 1 to 512 bytes of page text");
        } else {
            if (rl + tl > MAX_RAW) die("--tg-encode: TEXT longer than %u bytes", MAX_RAW);
            memcpy(pl + rl, body, tl);
        }
        len = frame_encode_flags(&k, type, type_prio(type), dest ? FLAG_ROUTED : 0, seq, 0, nonce, pl, rl + tl,
                                 frame);
        secure_zero(pl, sizeof pl);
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
    route_t rt;
    size_t ml, hl = 0;
    int rc = mp_frame_bytes(p, m, sizeof m, &ml, &r);
    if (rc == MR_OK) rc = mframe_open(k, m, ml, &f, plain);
    if (rc == MR_OK && f.r) {
        if (route_parse(plain, f.len, &rt) != 0) rc = MR_ROUTE;
        else hl = rt.hlen;
    }
    if (rc != MR_OK) {
        printf("BAD reason=%s\n", MR_NAME[rc]);
    } else if (f.type == T_ACK) {
        printf("ACK seq=%08" PRIx32 " fixed=%u erased=%u\n", f.seq, r.fixed, r.erased);
    } else {
        printf("MSG type=%s prio=%u seq=%08" PRIx32 " z=%u len=%zu fixed=%u erased=%u ", type_name(f.type),
               f.prio, f.seq, f.z, f.len - hl, r.fixed, r.erased);
        if (f.r) printf("from=%s to=%s ttl=%u ", rt.origin, rt.dest, rt.ttl);
        if (f.type <= T_CHAT) {
            sanitize_display(plain + hl, f.len - hl, disp, sizeof disp);
            printf("text=%s\n", disp);
        } else {
            uint8_t d[32];
            sha256(plain + hl, f.len - hl, d);
            to_hex(d, 32, hex);
            printf("sha256=%s\n", hex);
        }
    }
    secure_zero(plain, sizeof plain);
}

/* Frames are opened with the receiving keys of --node/--peer (V1.2 keys without --peer) */
static int tool_tg_decode(const node_t *n, const char *key_file)
{
    static mparse_t p;
    keys_t k, ktx;
    int c;
    load_keys(key_file, n->id, n->peer, &ktx, &k);
    pass_wipe();
    secure_zero(&ktx, sizeof ktx);
    mp_reset(&p);
    while ((c = getchar()) != EOF)
        if (mp_feed(&p, c, 0.0) == 1) tg_print(&k, &p);
    fflush(stdout);
    secure_zero(&k, sizeof k);
    return 0;
}

static int tool_key_print(const node_t *n, const char *path)
{
    uint8_t psk[KEY_LEN];
    char text[256], kc[6];
    size_t groups;
    read_key_raw(path, psk);                            /* clear or sealed (the passphrase is asked) */
    pass_wipe();
    tool_key_check(n, psk, kc);
    if (!paper_key_text(psk, text, sizeof text, &groups)) die("--key-print: encoding failed");
    secure_zero(psk, sizeof psk);
    printf("TRANSAT PAPER KEY KC %s GR %zu\n%s", kc, groups, text);
    printf("SECRET: carry this sheet sealed, burn it once imported.\n"
           "Import: transat_bbs --key-import NEW.key, then type the groups and Ctrl-D.\n"
           "Both stations must then show key check %s.\n", kc);
    secure_zero(text, sizeof text);
    return 0;
}

/* With --seal the new file is a sealed key: the passphrase is asked before the sheet is read */
static int tool_key_import(const node_t *n, const char *path, bool seal)
{
    static mparse_t p;
    uint8_t psk[KEY_LEN];
    mfec_t r;
    struct stat st;
    char kc[6];
    int c, rc = -1;
    if (lstat(path, &st) == 0)
        die("--key-import: %s: %s (an existing key is never overwritten)", path, strerror(EEXIST));
    if (seal) pass_get(true);
    mp_reset(&p);
    memset(&r, 0, sizeof r);
    while (rc < 0 && (c = getchar()) != EOF)
        if (mp_feed(&p, c, 0.0) == 1) rc = paper_key_decode(&p, psk, &r);
    if (rc != MR_OK) {
        pass_wipe();
        if (rc < 0) die("--key-import: no key found on standard input (groups from = to +)");
        if (rc == MR_FEC) die("--key-import: key unreadable, too many errors in block %u of %u", r.bad_block, r.blocks);
        die("--key-import: key unreadable (%s)", rc == MR_FORMAT ? "not a key or bad CRC" : "wrong number of letters");
    }
    key_write_new(path, psk, seal, "--key-import:");
    pass_wipe();
    tool_key_check(n, psk, kc);
    secure_zero(psk, sizeof psk);
    printf("%s written to %s, key check %s\n", seal ? "sealed key" : "key", path, kc);
    if (r.fixed || r.erased) printf("FEC corrected %u letter(s), %u erasure(s)\n", r.fixed, r.erased);
    return 0;
}

/* ====================================================================
 * 20. TRANSAT-NET relay office (docs/TRANSAT-NET.md sections 3.4 and 4)
 *     One process per line. A routed frame for another station is handed
 *     to a sibling process as a file DIR/outbox/<name>.hof; each process
 *     takes the entries of its own outbox, oldest first, and queues them
 *     for its line. A frame is acknowledged once the entry is durable.
 * ==================================================================== */

/* "na,zz": a non-empty list of station identifiers */
static bool fwd_ids_valid(const char *ids)
{
    for (;;) {
        size_t l = strcspn(ids, ",");
        if (!id_valid(ids, l)) return false;
        ids += l;
        if (!*ids) return true;
        ids++;
    }
}

static bool fwd_lists(const char *ids, const char *dest)
{
    size_t dl = strlen(dest);
    while (*ids) {
        size_t l = strcspn(ids, ",");
        if (l == dl && memcmp(ids, dest, dl) == 0) return true;
        ids += l;
        if (*ids == ',') ids++;
    }
    return false;
}

/* --forward [ID[,ID...]=]DIR; arg is cut at the '=' and kept */
static void fwd_add(node_t *n, char *arg)
{
    char *eq = strchr(arg, '=');
    const char *dir = eq ? eq + 1 : arg;
    size_t dl = strlen(dir);
    if (n->nfwd >= FWD_MAX) die("--forward: at most %u entries", FWD_MAX);
    while (dl > 1 && dir[dl - 1] == '/') dl--;
    if (dl < 1) die("--forward: [ID[,ID...]=]DIR expected");
    if (dl > FWD_DIR_MAX) die("--forward: directory name longer than %u characters", FWD_DIR_MAX);
    fwd_t *f = &n->fwd[n->nfwd++];
    memcpy(f->dir, dir, dl);
    f->dir[dl] = '\0';
    f->ids = NULL;
    if (eq) {
        *eq = '\0';
        if (!fwd_ids_valid(arg))
            die("--forward: identifiers [A-Za-z0-9_-]{1,16} expected before '=' (ID[,ID...]=DIR)");
        f->ids = arg;
    }
}

/* Selection rule (spec 4.1): the entries listing dest; if there is none,
 * every default entry; for "*", every entry. A directory is selected once.
 * Returns the number of indexes written to sel. */
static unsigned fwd_select(const fwd_t *tab, unsigned nf, const char *dest, unsigned sel[FWD_MAX])
{
    unsigned k = 0;
    bool all = route_all(dest);
    if (nf > FWD_MAX) nf = FWD_MAX;
    for (int pass = 0; pass < 2 && k == 0; pass++) {
        for (unsigned i = 0; i < nf; i++) {
            bool take = all || (pass == 0 ? tab[i].ids && fwd_lists(tab[i].ids, dest) : !tab[i].ids);
            for (unsigned j = 0; j < k && take; j++)
                if (!strcmp(tab[sel[j]].dir, tab[i].dir)) take = false;
            if (take) sel[k++] = i;
        }
    }
    return k;
}

/* Hubs (spec 4.5): a routed message that starts here leaves through the
 * sibling line that leads to dest. The own line takes it when dest is the
 * peer or no entry is selected; "*" takes the own line and every entry.
 * Returns the number of entries written to sel; *line: the own line too. */
static unsigned route_plan(const node_t *n, const char *dest, unsigned sel[FWD_MAX], bool *line)
{
    *line = true;
    if (!dest || !n->nfwd || (n->peer[0] && !strcmp(dest, n->peer))) return 0;
    unsigned k = fwd_select(n->fwd, n->nfwd, dest, sel);
    if (k && !route_all(dest)) *line = false;
    return k;
}

/* --- Hand-off entries (spec 4.2) --- */

enum { HO_OK = 0, HO_FORMAT, HO_CRC, HO_SEALED, HO_ROUTE, HO_TAG, HO_CLEAR };
static const char *const HO_NAME[] = {
    "ok", "not a hand-off entry", "CRC", "sealed entry (TRANSAT-VAULT), this station has no vault",
    "malformed routing header", "tag: sealed with another passphrase, or damaged",
    "clear entry, this station is a vault"
};

/* Builds an entry for the outbox of the sibling 'to'; out holds HOF_MAX bytes.
 * Clear form: "TBH1" 00 | type | plaintext | CRC-32 (BE) of all preceding bytes.
 * Sealed form, when the target directory is a vault (TRANSAT-VAULT section 4):
 * "TBH1" 01 | nonce | ChaCha20(type | plaintext) | tag, with the keys of that vault.
 * Returns the length, 0 on error. */
static size_t handoff_write(const fwd_t *to, uint8_t type, const uint8_t *plain, size_t plen, uint8_t *out)
{
    if (!type_data(type) || plen > MAX_RAW) return 0;
    if (to && to->sealed) {
        uint8_t nonce[NONCE_LEN];
        if (random_bytes(nonce, sizeof nonce) != 0) return 0;
        return hof_seal(to->henc, to->hmac, nonce, type, plain, plen, out);
    }
    memcpy(out, "TBH1", 4);
    out[4] = 0;
    out[5] = type;
    memcpy(out + 6, plain, plen);
    put_be32(out + 6 + plen, crc32_ieee(out, 6 + plen));
    return plen + 10;
}

/* Checks an entry found in the outbox of station n; plain holds MAX_RAW bytes.
 * A clear station accepts the clear form only, a vault the sealed form only
 * (n = NULL: a clear station). Returns an HO_ code. */
static int handoff_read(const node_t *n, const uint8_t *e, size_t len, uint8_t *type, uint8_t *plain,
                        size_t *plen)
{
    bool vault = n && n->vault.open;
    if (len < 5 || memcmp(e, "TBH1", 4) != 0) return HO_FORMAT;
    if (e[4] == 1) return vault ? hof_open(&n->vault, e, len, type, plain, plen) : HO_SEALED;
    if (e[4] != 0 || len < 10 || len > MAX_RAW + 10) return HO_FORMAT;
    if (vault) return HO_CLEAR;
    if (crc32_ieee(e, len - 4) != get_be32(e + len - 4)) return HO_CRC;
    if (!type_data(e[5])) return HO_FORMAT;
    *type = e[5];
    *plen = len - 10;
    memcpy(plain, e + 6, len - 10);
    return HO_OK;
}

/* One entry into DIR/outbox: <name>.tmp, fsync, rename to <name>.hof, directory
 * fsync. <name> = real-time clock in ns, writer, counter of the writer:
 * ascending names are first in, first out. */
static int handoff_store(node_t *n, const fwd_t *to, uint8_t type, const uint8_t *plain, size_t plen)
{
    uint8_t e[HOF_MAX];
    char dir[FWD_DIR_MAX + 16], tmp[FWD_DIR_MAX + 96], path[FWD_DIR_MAX + 96];
    struct timespec ts;
    struct stat st;
    snprintf(path, sizeof path, "%s/vault.id", to->dir);
    if (!to->sealed && lstat(path, &st) == 0) {         /* a clear station never forwards into a vault */
        if (!n->vault_warned)
            con("[relay] %s is a vault (%s) and this station runs with a clear key: nothing is handed to it; "
                "seal the key of this station with the passphrase of the office (--key-seal)", to->dir, path);
        n->vault_warned = true;
        errno = EACCES;
        return -1;
    }
    size_t len = handoff_write(to, type, plain, plen, e);
    if (!len) {
        errno = EINVAL;
        return -1;
    }
    clock_gettime(CLOCK_REALTIME, &ts);
    unsigned long long ns = (unsigned long long)ts.tv_sec * 1000000000ULL + (unsigned long long)ts.tv_nsec;
    snprintf(dir, sizeof dir, "%s/outbox", to->dir);
    snprintf(tmp, sizeof tmp, "%s/%016llx-%.16s-%08" PRIx32 ".tmp", dir, ns, n->id, n->hof_count);
    snprintf(path, sizeof path, "%s/%016llx-%.16s-%08" PRIx32 ".hof", dir, ns, n->id, n->hof_count);
    n->hof_count++;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) {
        secure_zero(e, sizeof e);
        return -1;
    }
    bool ok = write_all_fd(fd, e, len) == 0 && fsync(fd) == 0;
    secure_zero(e, sizeof e);
    if (close(fd) != 0) ok = false;
    if (!ok || rename(tmp, path) != 0) {
        int err = errno;
        unlink(tmp);
        errno = err;
        return -1;
    }
    int dfd = open(dir, O_RDONLY);
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
    return 0;
}

/* A message that starts here, for the selected siblings (route_plan); full ttl */
static bool route_handoff(node_t *n, const unsigned *sel, unsigned k, uint8_t type, const uint8_t *pl, size_t len,
                          const char **why)
{
    static char msg[FWD_DIR_MAX + 96];
    for (unsigned i = 0; i < k; i++) {
        if (handoff_store(n, &n->fwd[sel[i]], type, pl, len) == 0) continue;
        snprintf(msg, sizeof msg, "cannot write to %s/outbox (%s)", n->fwd[sel[i]].dir, strerror(errno));
        *why = msg;
        return false;
    }
    return true;
}

/* --- Reception of a routed frame (spec 3.4) --- */

/* p = plaintext of a new authentic routed frame, routing header first.
 * Returns false when a hand-off entry could not be written: the frame is
 * then neither acknowledged nor recorded as seen, the sender repeats it. */
static bool relay_in(node_t *n, uint8_t type, uint32_t seq, uint32_t ts, const uint8_t *p, size_t len)
{
    route_t rt;
    unsigned sel[FWD_MAX];
    char what[96];
    if (len > MAX_RAW || route_parse(p, len, &rt) != 0) {
        n->st.rx_malformed++;
        con("[relay] seq=%08" PRIx32 " %s: malformed routing header, dropped", seq, type_name(type));
        return true;
    }
    snprintf(what, sizeof what, "seq=%08" PRIx32 " %s from %s to %s", seq, type_name(type), rt.origin, rt.dest);
    if (!strcmp(rt.origin, n->id)) {
        n->st.r_loops++;
        con("[relay] %s came back to its origin: routing loop, dropped", what);
        return true;
    }
    if (!strcmp(rt.dest, n->id)) {
        n->st.r_delivered++;
        rx_deliver(n, type, seq, ts, p + rt.hlen, len - rt.hlen, true, &rt);
        return true;
    }
    bool all = route_all(rt.dest);
    unsigned ns = fwd_select(n->fwd, n->nfwd, rt.dest, sel);
    if (ns == 0) {
        if (!all) {
            n->st.r_noroute++;
            con("[relay] %s: no route, dropped", what);
            return true;
        }
    } else if (rt.ttl == 0) {
        n->st.r_hops++;
        con("[relay] %s: hop limit reached, %s", what, all ? "not forwarded" : "dropped");
        if (!all) return true;
    } else {
        uint8_t fw[MAX_RAW];
        memcpy(fw, p, len);
        fw[0] = (uint8_t)((rt.ttl - 1u) << 4 | (p[0] & 15u));
        for (unsigned i = 0; i < ns; i++) {
            const fwd_t *to = &n->fwd[sel[i]];
            if (handoff_store(n, to, type, fw, len) == 0) continue;
            con("[relay] %s: cannot write to %s/outbox (%s): not acknowledged, the sender will repeat it",
                what, to->dir, strerror(errno));
            secure_zero(fw, sizeof fw);
            return false;
        }
        secure_zero(fw, sizeof fw);
        n->st.r_forwarded++;
        if (type != T_FILE_BLOCK)
            con("[relay] %s: handed to %s/outbox%s, ttl %u", what, n->fwd[sel[0]].dir,
                ns > 1 ? " and others" : "", rt.ttl - 1u);
        else if (++n->relay_blocks % 25 == 0)
            con("[relay] file blocks from %s to %s: %lu handed over", rt.origin, rt.dest, n->relay_blocks);
    }
    if (all) {
        n->st.r_delivered++;
        rx_deliver(n, type, seq, ts, p + rt.hlen, len - rt.hlen, true, &rt);
    }
    return true;
}

/* --- Taking the entries of the own outbox (spec 4.3) --- */

#define HOF_BATCH 64u               /* entries taken per scan */

/* "<16 hex>-<writer>-<8 hex>.hof": writer and counter; false = not an entry name */
static bool hof_name_parse(const char *nm, char writer[ID_MAX + 1], uint32_t *count)
{
    size_t l = strlen(nm);
    if (l < 31 || l > 30 + ID_MAX) return false;
    if (strcmp(nm + l - 4, ".hof") != 0 || nm[16] != '-' || nm[l - 13] != '-') return false;
    if (strspn(nm, "0123456789abcdef") != 16 || strspn(nm + l - 12, "0123456789abcdef") != 8) return false;
    if (!id_valid(nm + 17, l - 30)) return false;
    memcpy(writer, nm + 17, l - 30);
    writer[l - 30] = '\0';
    *count = (uint32_t)strtoul(nm + l - 12, NULL, 16);
    return true;
}

/* The first HOF_BATCH entry names of data_ID/outbox in ascending order
 * (names may be NULL: count only). Returns how many were stored;
 * *total = entries waiting. */
static unsigned outbox_list(const node_t *n, char names[][HOF_NAME_MAX], unsigned *total)
{
    char dpath[48], writer[ID_MAX + 1];
    uint32_t count;
    unsigned k = 0;
    *total = 0;
    snprintf(dpath, sizeof dpath, "%s/outbox", n->dir);
    DIR *d = opendir(dpath);
    if (!d) return 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        const char *nm = de->d_name;
        if (!hof_name_parse(nm, writer, &count)) continue;
        (*total)++;
        if (!names) continue;
        size_t nl = strlen(nm);
        unsigned at = k;
        while (at > 0 && strcmp(nm, names[at - 1]) < 0) at--;
        if (at >= HOF_BATCH || nl >= HOF_NAME_MAX) continue;
        unsigned last = k < HOF_BATCH ? k : HOF_BATCH - 1u;
        for (unsigned i = last; i > at; i--) memcpy(names[i], names[i - 1], HOF_NAME_MAX);
        memcpy(names[at], nm, nl + 1);
        if (k < HOF_BATCH) k++;
    }
    closedir(d);
    return k;
}

/* One entry: local delivery, or a new routed frame for the line. Returns
 * true when the entry is gone (taken, or set aside as <name>.bad); false:
 * it stays and the scan stops (spool full, or a file error). */
static bool outbox_take(node_t *n, const char *name)
{
    uint8_t e[HOF_MAX + 1], plain[MAX_RAW], type = 0;
    char path[96], bad[96], writer[ID_MAX + 1];
    route_t rt;
    uint32_t count = 0;
    size_t plen = 0, len = 0;
    struct stat st;
    int rc = HO_FORMAT;
    if (!hof_name_parse(name, writer, &count)) return true;
    snprintf(path, sizeof path, "%s/outbox/%s", n->dir, name);
    snprintf(bad, sizeof bad, "%s/outbox/%.*s.bad", n->dir, (int)strlen(name) - 4, name);
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0 && errno == ENOENT) return true;
    if (fd >= 0) {
        bool whole = fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
        while (whole && len < sizeof e) {
            ssize_t r = read(fd, e + len, sizeof e - len);
            if (r < 0 && errno == EINTR) continue;
            if (r < 0) whole = false;
            if (r <= 0) break;
            len += (size_t)r;
        }
        close(fd);
        if (whole && len <= HOF_MAX) rc = handoff_read(n, e, len, &type, plain, &plen);
    }
    secure_zero(e, sizeof e);
    memset(&rt, 0, sizeof rt);
    if (rc == HO_OK && route_parse(plain, plen, &rt) != 0) rc = HO_ROUTE;
    if (rc != HO_OK) {
        secure_zero(plain, sizeof plain);
        if (rename(path, bad) != 0) {
            if (!n->outbox_warned)
                con("[relay] entry %s is invalid (%s) and cannot be set aside: %s", name, HO_NAME[rc],
                    strerror(errno));
            n->outbox_warned = true;
            return false;
        }
        n->st.r_bad++;
        con("[relay] entry %s is invalid (%s): set aside as .bad", name, HO_NAME[rc]);
        return true;
    }
    if (!strcmp(rt.dest, n->id)) {
        memcpy(rt.via, writer, sizeof rt.via);
        n->st.r_delivered++;
        rx_deliver(n, type, count, 0, plain + rt.hlen, plen - rt.hlen, true, &rt);
    } else {
        bool full = !spool_room(n, 1, FRAME_OVERHEAD + plen);
        if (full || !spool_window(n, 1)) {
            if (!n->outbox_held)
                con("[relay] %s: the entries of %s/outbox wait", full ? "spool full" :
                    "an old frame is not acknowledged yet (numbering 4000 ahead of it)", n->dir);
            n->outbox_held = true;
            secure_zero(plain, sizeof plain);
            return false;
        }
        spool_item_t *it = spool_add(n, type, FLAG_ROUTED, plain, plen);
        if (!it) {
            secure_zero(plain, sizeof plain);
            return false;
        }
        n->outbox_held = false;
        if (type != T_FILE_BLOCK)
            con("[relay] %s from %s to %s taken from the outbox (written by %s): queued seq=%08" PRIx32
                ", ttl %u", type_name(type), rt.origin, rt.dest, writer, it->seq, rt.ttl);
    }
    secure_zero(plain, sizeof plain);
    if (unlink(path) != 0 && errno != ENOENT) {
        con("[relay] cannot delete %s (%s): the outbox is no longer scanned, repair it and restart", path,
            strerror(errno));
        n->outbox_at = 1e300;
        return false;
    }
    return true;
}

/* Returns true when entries still wait after a full batch was taken */
static bool outbox_scan(node_t *n)
{
    static char names[HOF_BATCH][HOF_NAME_MAX];
    unsigned total, k = outbox_list(n, names, &total);
    for (unsigned i = 0; i < k; i++)
        if (!outbox_take(n, names[i])) return false;
    return total > k;
}

/* Main loop: the outbox is scanned about once per second */
static void relay_tick(node_t *n)
{
    double now = now_mono();
    if (now < n->outbox_at) return;
    n->outbox_at = now + 1.0;
    if (outbox_scan(n) && n->outbox_at < 1e299) n->outbox_at = now;
}

/* Start: the outboxes of the siblings exist, the table is shown, first scan.
 * A vault opens (or creates) the vault of each sibling directory with its own
 * passphrase and seals its entries with those keys (TRANSAT-VAULT section 4). */
static void relay_start(node_t *n)
{
    char path[FWD_DIR_MAX + 16];
    for (unsigned i = 0; i < n->nfwd; i++) {
        fwd_t *f = &n->fwd[i];
        struct stat st;
        bool fresh = stat(f->dir, &st) != 0;
        make_dir(f->dir);
        snprintf(path, sizeof path, "%s/outbox", f->dir);
        make_dir(path);
        vault_forward(n, f);
        con("[relay] forward %s -> %s%s%s", f->ids ? f->ids : "(default route)", path,
            f->sealed ? ", sealed with the keys of its vault" : "",
            fresh ? " (directory created: its process has not run yet)" : "");
    }
    relay_tick(n);
}

static void relay_status(const node_t *n)
{
    char v[400];
    unsigned waiting;
    outbox_list(n, NULL, &waiting);
    snprintf(v, sizeof v, "default dest %s | ttl %u", n->dest[0] ? n->dest : "none (@ID routes a message)",
             n->ttl);
    box_row("routing", "", v);
    for (unsigned i = 0; i < n->nfwd; i++) {
        snprintf(v, sizeof v, "%s -> %s", n->fwd[i].ids ? n->fwd[i].ids : "default", n->fwd[i].dir);
        box_row(i ? "" : "forward", "", v);
    }
    if (!n->nfwd) box_row("forward", "", "none (this station does not relay)");
    snprintf(v, sizeof v, "%u entr%s waiting in %s/outbox | %lu set aside (.bad)", waiting,
             waiting == 1 ? "y" : "ies", n->dir, n->st.r_bad);
    box_row("outbox", "", v);
    snprintf(v, sizeof v, "forwarded %lu | delivered %lu | no route %lu | hop limit %lu | loops %lu",
             n->st.r_forwarded, n->st.r_delivered, n->st.r_noroute, n->st.r_hops, n->st.r_loops);
    box_row("routed", "", v);
}

/* --- Self-tests --- */

/* Vectors of docs/TRANSAT-NET.md, key = bytes 00..1f */
#define NET_KC_EU_NA     "PPX4R"
#define NET_KC_NA_R1     "OCGQK"
#define NET_HDR_EXPECT   "710165756e6148454c4c4f"
#define NET_HELLO_EXPECT "= ANEEE ETHEN TEMTA CJHSN 3ZXD3 N7X4W R2HUQ BAG2E WWMFD YD47W 5JGJP PI +\n"
#define NET_HOF_EXPECT   "544248310001610165756e6148454c4c4f62bba680"

static bool keys_same(const keys_t *a, const keys_t *b)
{
    return !memcmp(a->enc, b->enc, KEY_LEN) && !memcmp(a->mac, b->mac, KEY_LEN) &&
           !memcmp(a->venc, b->venc, KEY_LEN) && !memcmp(a->vmac, b->vmac, KEY_LEN) &&
           !memcmp(a->menc, b->menc, KEY_LEN) && !memcmp(a->mmac, b->mmac, KEY_LEN) && !strcmp(a->kc, b->kc);
}

static int net_selftest(void)
{
    static uint8_t sym[M_MAX_SYM], jr[4 * SEEN_WINDOW + 64];
    static char txt[M_TEXT_MAX];
    static seen_t s, s2;
    static const uint8_t salt[4] = { 1, 2, 3, 4 };
    int fail = 0;
    bool ok;
    uint8_t psk[KEY_LEN], frame[MAX_FRAME], plain[MAX_RAW], m[M_MAX_BYTES], nonce[NONCE_LEN], e[HOF_MAX];
    uint8_t pl[ROUTE_HDR_MAX + 256], wide[ROUTE_HDR_MAX], vf[VMAX_FRAME], type = 0;
    keys_t etx, erx, ntx, nrx, v12, v12b;
    char kc[6], kc2[6];
    frame_hdr_t h;
    mframe_t o;
    mfec_t r;
    route_t rt;
    size_t len, ml, hl, wl, tl, plen = 0, T;

    printf("TRANSAT-NET\n");
    for (unsigned i = 0; i < KEY_LEN; i++) psk[i] = (uint8_t)i;
    memcpy(nonce, "\x01\x02\x03\x04\0\0\0\0\0\0\0\0", NONCE_LEN);
    keys_pair(psk, "eu", "na", &etx, &erx);
    keys_pair(psk, "na", "eu", &ntx, &nrx);
    keys_pair(psk, "eu", NULL, &v12, &v12b);

    /* Peer binding (spec section 2) */
    fail += check_hex("key eu -> na, TRANSAT-BBS/1.1/chiffrement", etx.enc, KEY_LEN,
                      "4f9db4abe5f1c663a1b89e8c722ac75f92bd44d983212a1ca1cae89b8fd59728");
    fail += check_hex("key eu -> na, TRANSAT-BBS/1.1/authentification", etx.mac, KEY_LEN,
                      "299d233376a69ee6d36883ff8b308e4be64a5004b57a8b316198739831bbbd63");
    fail += check_hex("key na -> eu, TRANSAT-MORSE/1/encryption", ntx.menc, KEY_LEN,
                      "968d6d98f17b79119b515fcbc0b5ce1b9e4f84d7928b2ef796ceada7f452a99d");
    fail += check_hex("key na -> eu, TRANSAT-MORSE/1/authentication", ntx.mmac, KEY_LEN,
                      "cbb3ae86f55e8cdf13f1e994dfcd64355c4e8ba4ceefa12201df36f32e2c1ec3");
    ok = keys_same(&etx, &nrx) && keys_same(&ntx, &erx) && memcmp(etx.enc, erx.enc, KEY_LEN) != 0 &&
         memcmp(etx.mac, erx.mac, KEY_LEN) != 0 && memcmp(etx.enc, v12.enc, KEY_LEN) != 0;
    keys_derive(psk, &ntx);                             /* V1.2 keys, then na -> eu again */
    ok = ok && keys_same(&v12, &v12b) && keys_same(&v12, &ntx) && !strcmp(v12.kc, M_KC_EXPECT);
    keys_pair(psk, "na", "eu", &ntx, &nrx);
    fail += check("sending keys of eu = receiving keys of na; no peer: V1.2", ok);
    key_check(psk, "eu", "na", kc);
    key_check(psk, "na", "eu", kc2);
    fail += check("key check eu, na = " NET_KC_EU_NA " at both stations",
                  !strcmp(kc, NET_KC_EU_NA) && !strcmp(kc2, NET_KC_EU_NA) && !strcmp(etx.kc, NET_KC_EU_NA) &&
                  !strcmp(erx.kc, NET_KC_EU_NA));
    key_check(psk, "r1", "na", kc);
    key_check(psk, "na", "r1", kc2);
    ok = !strcmp(kc, NET_KC_NA_R1) && !strcmp(kc2, NET_KC_NA_R1);
    key_check(psk, "eu2", "eu", kc);                    /* a prefix sorts first */
    key_check(psk, "eu", "eu2", kc2);
    fail += check("key check na, r1 = " NET_KC_NA_R1 "; names in byte order", ok && !strcmp(kc, kc2));

    len = frame_encode(&etx, T_MAIL, 2, 0x2a, 0, nonce, (const uint8_t *)"HELLO", 5, frame);
    ok = len && frame_header_parse(frame, &h) == 0 && frame_verify(&nrx, frame, len) == FR_OK &&
         frame_open(&nrx, frame, &h, plain) == 0 && h.rawlen == 5 && !memcmp(plain, "HELLO", 5);
    fail += check("V1.1 frame eu -> na: verified and opened by na", ok);
    fail += check("V1.1 frame reflected to eu, or at a V1.2 station: HMAC",
                  frame_verify(&erx, frame, len) == FR_MAC && frame_verify(&v12, frame, len) == FR_MAC);
    ml = mframe_from_v11(&etx, frame, len, m);
    ok = ml && mframe_open(&nrx, m, ml, &o, plain) == MR_OK && o.type == T_MAIL && o.r == 0 && o.len == 5 &&
         !memcmp(plain, "HELLO", 5);
    fail += check("M-frame eu -> na opened by na; reflected to eu: tag",
                  ok && mframe_open(&erx, m, ml, &o, plain) == MR_TAG);
    len = frame_encode(&etx, T_ACK, 0, 0x2a, 0, nonce, NULL, 0, frame);
    ok = frame_verify(&nrx, frame, len) == FR_OK && frame_verify(&erx, frame, len) == FR_MAC;
    ml = mframe_from_v11(&etx, frame, len, m);
    ok = ok && ml == M_ACK_LEN && mframe_open(&nrx, m, ml, &o, plain) == MR_OK && o.type == T_ACK &&
         mframe_open(&erx, m, ml, &o, plain) == MR_TAG;
    fail += check("ACK and M-ACK eu -> na: accepted by na, not by eu", ok);
    len = vframe_encode(&etx, V_DATA, VF_REPORT, 0x42, 7, salt, (const uint8_t *)"vision data", 11, 0, vf);
    ok = len == VOVERHEAD + 11 && vframe_auth(&nrx, vf, 7, salt) && !vframe_auth(&erx, vf, 7, salt);
    vframe_open(&nrx, vf, 7, salt, 0, plain);
    ok = ok && !memcmp(plain, "vision data", 11);
    len = vframe_encode(&ntx, V_FEED, 0, 0x42, 3, salt, (const uint8_t *)"\x01", 1, 1, vf);
    ok = ok && len && vframe_auth(&erx, vf, 3, salt) && !vframe_auth(&nrx, vf, 3, salt);
    fail += check("VISION data eu -> na, feedback na -> eu: no reflection", ok);

    /* Routed messages (spec section 3) */
    hl = route_put(pl, 7, "eu", "na");
    memcpy(pl + hl, "HELLO", 5);
    fail += check_hex("routing header eu -> na, ttl 7, HELLO (spec bytes)", pl, hl + 5, NET_HDR_EXPECT);
    ok = hl == 6 && route_parse(pl, hl + 5, &rt) == 0 && rt.ttl == 7 && rt.hlen == 6 &&
         !strcmp(rt.origin, "eu") && !strcmp(rt.dest, "na") && !rt.via[0];
    wl = route_put(wide, 15, "0123456789abcdef", "*");
    ok = ok && wl == 19 && route_parse(wide, wl, &rt) == 0 && rt.ttl == 15 && route_all(rt.dest) &&
         !strcmp(rt.origin, "0123456789abcdef") && route_parse(wide, wl - 1, &rt) != 0;
    wl = route_put(wide, 0, "A_b-9", "Zz_-0123456789ab");
    ok = ok && wl == 23 && route_parse(wide, wl, &rt) == 0 && rt.ttl == 0 && !strcmp(rt.origin, "A_b-9") &&
         !strcmp(rt.dest, "Zz_-0123456789ab");
    fail += check("routing header: parse, broadcast, 16-byte names, ttl 0..15", ok);
    ok = route_put(wide, 16, "eu", "na") == 0 && route_put(wide, 7, "", "na") == 0 &&
         route_put(wide, 7, "eu", "n a") == 0 && route_put(wide, 7, "*", "na") == 0 &&
         route_put(wide, 7, "eu", "0123456789abcdefg") == 0;
    {
        static const struct { uint8_t b[8]; size_t n; } MALFORMED[] = {
            { { 0x71 }, 1 },                                    /* shorter than 2 bytes */
            { { 0x71, 0x01, 'e', 'u', 'n' }, 5 },               /* dest cut */
            { { 0x71, 0x11, 'e', 'u', 'n', 'a' }, 6 },          /* reserved nibble */
            { { 0x71, 0x01, 'e', ' ', 'n', 'a' }, 6 },          /* byte outside the alphabet */
            { { 0x71, 0x01, 'e', 'u', 'n', 0x00 }, 6 },
            { { 0x71, 0x01, 'e', 'u', 'n', 0xE9 }, 6 },
            { { 0x70, 0x00, '*', 'n' }, 4 },                    /* "*" is not an origin */
            { { 0x71, 0x01, 'e', 'u', '*', '*' }, 6 },          /* "*" alone only */
        };
        for (size_t i = 0; i < sizeof MALFORMED / sizeof MALFORMED[0]; i++)
            if (route_parse(MALFORMED[i].b, MALFORMED[i].n, &rt) == 0) ok = false;
    }
    fail += check("routing header: malformed headers rejected", ok);

    len = frame_encode_flags(&etx, T_MAIL, 2, FLAG_ROUTED, 0x2a, 0, nonce, pl, hl + 5, frame);
    ok = len && frame[OFF_FLAGS] == FLAG_ROUTED && frame_header_parse(frame, &h) == 0 &&
         frame_verify(&nrx, frame, len) == FR_OK && frame_open(&nrx, frame, &h, plain) == 0 &&
         h.rawlen == hl + 5 && !memcmp(plain, pl, hl + 5);
    ml = mframe_from_v11(&etx, frame, len, m);
    ok = ok && ml == M_DATA_MIN + hl + 5 && m[0] == 0x19 && mframe_open(&nrx, m, ml, &o, plain) == MR_OK &&
         o.r == 1 && o.z == 0 && o.len == hl + 5 && !memcmp(plain, pl, hl + 5) &&
         route_parse(plain, o.len, &rt) == 0 && !strcmp(rt.origin, "eu");
    fail += check("routed frame: flag 0x02, M-frame bit R, round trips", ok);
    T = m_frame_symbols(&etx, frame, len, sym);
    tl = m_wire_text(sym, T, 0, txt, sizeof txt);
    printf("  routed telegram reference (key 00..1f, eu -> na, mail 2a, salt 01020304, ttl 7, @na HELLO):\n  %s",
           tl ? txt : "?\n");
    ok = tl && !strcmp(txt, NET_HELLO_EXPECT) && m_text_open(&nrx, txt, tl, &o, plain, &r) == MR_OK &&
         o.r == 1 && o.seq == 0x2a && o.len == hl + 5 && !memcmp(plain + hl, "HELLO", 5);
    fail += check("routed telegram vector: opened by na; by eu: tag",
                  ok && m_text_open(&erx, txt, tl, &o, plain, &r) == MR_TAG);
    memset(pl + hl, 'A', 200);
    len = frame_encode_flags(&etx, T_BULLETIN, 2, FLAG_ROUTED, 7, 0, nonce, pl, hl + 200, frame);
    ok = len && frame[OFF_FLAGS] == (FLAG_ROUTED | FLAG_LZ77) && frame_header_parse(frame, &h) == 0 &&
         frame_open(&etx, frame, &h, plain) == 0 && !memcmp(plain, pl, hl + 200);
    ml = mframe_from_v11(&etx, frame, len, m);
    ok = ok && m[0] == 0x2b && mframe_open(&nrx, m, ml, &o, plain) == MR_OK && o.r == 1 && o.z == 1 &&
         o.len == hl + 200;
    frame[OFF_FLAGS] = 0x04;
    ok = ok && frame_header_parse(frame, &h) != 0;
    len = frame_encode_flags(&etx, T_ACK, 0, FLAG_ROUTED, 7, 0, nonce, NULL, 0, frame);
    ok = ok && len && frame[OFF_FLAGS] == 0;
    ml = mframe_from_v11(&etx, frame, len, m);
    m[0] |= 1u;
    ok = ok && ml == M_ACK_LEN && mframe_open(&nrx, m, ml, &o, plain) == MR_FORMAT;
    frame[OFF_FLAGS] = FLAG_ROUTED;
    ok = ok && frame_header_parse(frame, &h) != 0 && mframe_from_v11(&etx, frame, len, m) == 0;
    fail += check("routed + LZ77: flags 0x03; flag 0x04 and routed ACKs rejected", ok);

    /* Relay office (spec section 4) */
    {
        static const fwd_t tab[5] = {
            { .ids = "na,zz", .dir = "d1" }, { .ids = NULL, .dir = "d2" }, { .ids = "zz", .dir = "d3" },
            { .ids = NULL, .dir = "d4" }, { .ids = "q", .dir = "d1" },
        };
        unsigned sel[FWD_MAX];
        ok = fwd_select(tab, 5, "na", sel) == 1 && sel[0] == 0;
        ok = ok && fwd_select(tab, 5, "zz", sel) == 2 && sel[0] == 0 && sel[1] == 2;
        ok = ok && fwd_select(tab, 5, "xx", sel) == 2 && sel[0] == 1 && sel[1] == 3;
        ok = ok && fwd_select(tab, 5, "n", sel) == 2 && fwd_select(tab, 5, "z", sel) == 2 && sel[0] == 1;
        ok = ok && fwd_select(tab, 5, "*", sel) == 4 && sel[3] == 3;      /* d1 is listed twice: taken once */
        ok = ok && fwd_select(tab, 1, "xx", sel) == 0 && fwd_select(tab, 0, "*", sel) == 0;
        ok = ok && fwd_ids_valid("na,zz") && !fwd_ids_valid("na,") && !fwd_ids_valid("") &&
             !fwd_ids_valid("na,*");
        fail += check("forwarding table: listed entries, else defaults; * = all", ok);
    }
    {                                                   /* hub fr, process of its line to de (spec 4.5) */
        static node_t hub;
        unsigned sel[FWD_MAX];
        bool line = false;
        strcpy(hub.id, "fr");
        strcpy(hub.peer, "de");
        hub.fwd[0] = (fwd_t){ .ids = "it", .dir = "data_fr-it" };
        hub.fwd[1] = (fwd_t){ .ids = NULL, .dir = "data_fr-uk" };
        hub.nfwd = 2;
        ok = route_plan(&hub, "de", sel, &line) == 0 && line;
        ok = ok && route_plan(&hub, "it", sel, &line) == 1 && sel[0] == 0 && !line;
        ok = ok && route_plan(&hub, "jp", sel, &line) == 1 && sel[0] == 1 && !line;
        ok = ok && route_plan(&hub, "*", sel, &line) == 2 && line && route_plan(&hub, NULL, sel, &line) == 0 && line;
        hub.nfwd = 0;
        ok = ok && route_plan(&hub, "jp", sel, &line) == 0 && line;
        fail += check("hub: a message that starts here leaves on the line that leads to dest; * on every line", ok);
    }
    {                                                   /* .time g7 at the daylight saving changes of 2026 */
        static const struct { size_t hub; time_t t; const char *want; } CLOCK[] = {
            { 1, 1772953199, "Sun 2026-03-08 01:59 EST" }, { 1, 1772953200, "Sun 2026-03-08 03:00 EDT" },
            { 0, 1793512799, "Sun 2026-11-01 01:59 EDT" }, { 0, 1793512800, "Sun 2026-11-01 01:00 EST" },
            { 3, 1774745999, "Sun 2026-03-29 01:59 CET" }, { 3, 1774746000, "Sun 2026-03-29 03:00 CEST" },
            { 2, 1792889999, "Sun 2026-10-25 01:59 BST" }, { 2, 1792890000, "Sun 2026-10-25 01:00 GMT" },
            { 6, 1792890000, "Sun 2026-10-25 10:00 JST" },
        };
        char clock[32];
        ok = true;
        for (size_t i = 0; i < sizeof CLOCK / sizeof CLOCK[0]; i++) {
            g7_clock(CLOCK[i].hub, CLOCK[i].t, clock);
            if (strcmp(clock, CLOCK[i].want) != 0) {
                printf("  G7 clock %zu at %lld: %s, expected %s\n", CLOCK[i].hub, (long long)CLOCK[i].t, clock,
                       CLOCK[i].want);
                ok = false;
            }
        }
        fail += check("G7 clock: daylight saving of the United States and Canada, the EU and the UK", ok);
    }
    hl = route_put(pl, 6, "eu", "na");
    memcpy(pl + hl, "HELLO", 5);
    len = handoff_write(NULL, T_MAIL, pl, hl + 5, e);
    fail += check_hex("hand-off entry vector: TBH1 00 | type | plaintext | CRC-32", e, len, NET_HOF_EXPECT);
    ok = len == hl + 15 && handoff_read(NULL, e, len, &type, plain, &plen) == HO_OK && type == T_MAIL &&
         plen == hl + 5 && !memcmp(plain, pl, plen) && route_parse(plain, plen, &rt) == 0 && rt.ttl == 6;
    fail += check("hand-off entry: round trip", ok);
    e[9] ^= 0x20;
    ok = handoff_read(NULL, e, len, &type, plain, &plen) == HO_CRC;
    e[9] ^= 0x20;
    ok = ok && handoff_read(NULL, e, len - 1, &type, plain, &plen) == HO_CRC &&
         handoff_read(NULL, e, 9, &type, plain, &plen) == HO_FORMAT &&
         handoff_read(NULL, e, 4, &type, plain, &plen) == HO_FORMAT;
    e[5] = T_ACK;
    put_be32(e + len - 4, crc32_ieee(e, len - 4));
    ok = ok && handoff_read(NULL, e, len, &type, plain, &plen) == HO_FORMAT;
    e[4] = 1;
    ok = ok && handoff_read(NULL, e, len, &type, plain, &plen) == HO_SEALED;
    e[0] = 'X';
    ok = ok && handoff_read(NULL, e, len, &type, plain, &plen) == HO_FORMAT &&
         handoff_write(NULL, T_ACK, pl, 4, e) == 0 && handoff_write(NULL, T_MAIL, pl, MAX_RAW + 1, e) == 0;
    fail += check("hand-off entry: CRC, truncation, type; sealed form refused", ok);
    {
        char w[ID_MAX + 1];
        uint32_t c = 0;
        ok = hof_name_parse("18c5a3f2b1d4e6f7-eu-0000002a.hof", w, &c) && !strcmp(w, "eu") && c == 0x2a &&
             hof_name_parse("0000000000000001-a-b_c-ffffffff.hof", w, &c) && !strcmp(w, "a-b_c") &&
             c == 0xFFFFFFFFu && !hof_name_parse("18c5a3f2b1d4e6f7-eu-0000002a.tmp", w, &c) &&
             !hof_name_parse("18c5a3f2b1d4e6f7-eu-0000002a.bad", w, &c) &&
             !hof_name_parse("18c5a3f2b1d4e6f-eu-0000002a.hof", w, &c) &&
             !hof_name_parse("18c5a3f2b1d4e6f7--0000002a.hof", w, &c) &&
             !hof_name_parse("18C5A3F2B1D4E6F7-eu-0000002a.hof", w, &c) && !hof_name_parse(".hof", w, &c);
        fail += check("hand-off entry names: clock-writer-counter.hof", ok);
    }

    /* Replay protection (spec section 5) */
    {
        static const uint32_t PROBE[] = {
            0xFFFFFFEFu, 0xFFFFFFF0u, 0xFFFFFFFFu, 0, 9, 10, 14, 15, 19, 20, 21, 20u - 4094u, 20u - 4095u,
            20u - 4096u, 0x80000014u, 0x80000013u, 5000, 0xFFFFF000u,
        };
        size_t jl = 0, cl;
        memset(&s, 0, sizeof s);
        ok = seen_check(&s, 5) == SEEN_NEW && seen_check(&s, 0xFFFFFFFFu) == SEEN_NEW;
#define NET_ACCEPT(q) do { uint32_t q_ = (q); if (seen_check(&s, q_) != SEEN_NEW) ok = false; \
                           seen_mark(&s, q_); put_be32(jr + jl, q_); jl += 4; } while (0)
        for (uint32_t q = 0xFFFFFFF0u; q != 10u; q++) NET_ACCEPT(q);       /* across the 32-bit wrap */
        ok = ok && s.newest == 9 && seen_check(&s, 0xFFFFFFF5u) == SEEN_DUP && seen_check(&s, 3) == SEEN_DUP &&
             seen_check(&s, 9) == SEEN_DUP && seen_check(&s, 10) == SEEN_NEW &&
             seen_check(&s, 0xFFFFFFEFu) == SEEN_NEW;
        fail += check("replay window: seqs across the 32-bit wrap, duplicates", ok);
        NET_ACCEPT(20);                                                     /* 10..19 skipped */
        ok = seen_check(&s, 15) == SEEN_NEW && seen_check(&s, 20) == SEEN_DUP;
        NET_ACCEPT(15);
        ok = ok && s.newest == 20 && seen_check(&s, 15) == SEEN_DUP && seen_check(&s, 14) == SEEN_NEW &&
             seen_check(&s, 20u - 4095u) == SEEN_NEW && seen_check(&s, 20u - 4096u) == SEEN_REPLAY &&
             seen_check(&s, 20u - 5000u) == SEEN_REPLAY && seen_check(&s, 20u + 0x80000000u) == SEEN_REPLAY &&
             seen_check(&s, 20u + 0x7FFFFFFFu) == SEEN_NEW;
        NET_ACCEPT(20u - 4095u);
        ok = ok && s.newest == 20 && seen_check(&s, 20u - 4095u) == SEEN_DUP;
        fail += check("replay window: newest - 4095 inside, newest - 4096 a replay", ok);
        memcpy(jr + jl, "\xAA\xBB\xCC", 3);                                 /* trailing partial entry */
        memset(&s2, 0, sizeof s2);
        ok = seen_apply(&s2, jr, jl + 3) == jl && s2.have && s2.newest == s.newest &&
             !memcmp(s.bits, s2.bits, sizeof s.bits);
        for (size_t i = 0; i < sizeof PROBE / sizeof PROBE[0]; i++)
            if (seen_check(&s, PROBE[i]) != seen_check(&s2, PROBE[i])) ok = false;
        cl = seen_dump(&s, jr);                                             /* compacted: oldest first */
        memset(&s2, 0, sizeof s2);
        ok = ok && cl == jl && get_be32(jr) == 20u - 4095u && get_be32(jr + cl - 4) == 20 &&
             seen_apply(&s2, jr, cl) == cl && s2.newest == 20 && !memcmp(s.bits, s2.bits, sizeof s.bits);
        for (size_t i = 0; i < sizeof PROBE / sizeof PROBE[0]; i++)
            if (seen_check(&s, PROBE[i]) != seen_check(&s2, PROBE[i])) ok = false;
        fail += check("replay journal: write, reload, compact: same decisions", ok);
        NET_ACCEPT(20u + 5000u);                                            /* the window slides past everything */
        ok = seen_check(&s, 20) == SEEN_REPLAY && seen_check(&s, 5020u - 4095u) == SEEN_NEW &&
             seen_dump(&s, jr) == 4 && get_be32(jr) == 5020;
        memset(&s2, 0, sizeof s2);
        ok = ok && seen_check(&s2, 20) == SEEN_NEW && seen_dump(&s2, jr) == 0 && seen_apply(&s2, jr, 3) == 0 &&
             !s2.have;
        fail += check("replay window: far jump forgets the past; no state: all new", ok);
#undef NET_ACCEPT
    }
    /* Sender side: the numbering stays within 4000 of the oldest unacknowledged frame */
    ok = seq_window_ok(5, 5, 1) && seq_window_ok(4005, 5, 1) && !seq_window_ok(4006, 5, 1) &&
         !seq_window_ok(5u + 0x80000000u, 5, 1) && seq_window_ok(4, 0xFFFFF064u, 1) &&
         !seq_window_ok(5, 0xFFFFF064u, 1) && seq_window_ok(6, 5, SEQ_AHEAD_MAX) &&
         !seq_window_ok(7, 5, SEQ_AHEAD_MAX) && !seq_window_ok(5, 5, SEQ_AHEAD_MAX + 1u);
    {
        static node_t sn;                               /* a spool of two frames, the oldest before the wrap */
        static spool_item_t old, recent;
        old.seq = 0xFFFFFFF0u;
        recent.seq = 5;
        recent.next = &old;
        sn.spool = &recent;
        sn.next_seq = 0xFFFFFFF0u + SEQ_AHEAD_MAX;
        ok = ok && spool_window(&sn, 1) && !spool_window(&sn, 2);
        sn.next_seq++;
        ok = ok && !spool_window(&sn, 1);
        sn.spool = NULL;
        ok = ok && spool_window(&sn, SEQ_AHEAD_MAX);
    }
    fail += check("sender: numbering at most 4000 ahead of the oldest unacked", ok);
    secure_zero(&etx, sizeof etx);
    secure_zero(&erx, sizeof erx);
    secure_zero(&ntx, sizeof ntx);
    secure_zero(&nrx, sizeof nrx);
    return fail;
}

/* ====================================================================
 * 21. TRANSAT-VAULT (docs/TRANSAT-VAULT.md): passphrase, sealed key file,
 *     vault of a data directory (log records, sealed files, hand-off
 *     keys), read and export; and the field check of a keyed serial line.
 *     Everything read from the disk is checked before it is used: sizes
 *     first, then the tag, and only then is anything decrypted.
 * ==================================================================== */

/* --- Passphrase (spec section 1): 8 to 255 raw bytes --- */

static void pass_wipe(void)
{
    secure_zero(g_pass, sizeof g_pass);
    g_pass_len = 0;
}

/* First line of --pass-file, line ending removed */
static void pass_from_file(void)
{
    uint8_t buf[PASS_MAX + 3];
    struct stat st;
    size_t got = 0, len = 0;
    int fd = open(g_pass_file, O_RDONLY | O_NONBLOCK);
    if (fd < 0) die("--pass-file %s: %s", g_pass_file, strerror(errno));
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) die("--pass-file %s: not a regular file", g_pass_file);
    if (st.st_mode & 077)
        fprintf(stderr, "transat_bbs: warning: %s is readable by group or others (chmod 600)\n", g_pass_file);
    while (got < sizeof buf) {
        ssize_t r = read(fd, buf + got, sizeof buf - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    while (len < got && buf[len] != '\n') len++;
    bool whole = len < got || got < sizeof buf;         /* the first line ends inside the buffer */
    if (len > 0 && buf[len - 1] == '\r') len--;
    if (whole && len >= PASS_MIN && len <= PASS_MAX) {
        memcpy(g_pass, buf, len);
        g_pass_len = len;
    }
    secure_zero(buf, sizeof buf);
    if (!whole || len > PASS_MAX) die("--pass-file %s: the first line is longer than %u bytes", g_pass_file, PASS_MAX);
    if (len < PASS_MIN)
        die("--pass-file %s: the passphrase (first line) has %zu byte(s), %u to %u are required", g_pass_file, len,
            PASS_MIN, PASS_MAX);
}

static volatile sig_atomic_t g_pass_sig;

static void pass_on_signal(int sig)
{
    g_pass_sig = sig;
}

/* One line typed without echo on the controlling terminal. The terminal is
 * restored on every path; a signal received meanwhile ends the program once
 * that is done. Returns the length typed (it may exceed cap), -1: no input. */
static long pass_prompt(const char *prompt, uint8_t *out, size_t cap)
{
    static const int SIGS[4] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT };
    struct sigaction sa, old[4];
    struct termios saved, quiet;
    long len = 0;
    bool eof = false;
    int in = open("/dev/tty", O_RDWR | O_NOCTTY), outfd = in;
    if (in < 0) {
        in = STDIN_FILENO;
        outfd = STDERR_FILENO;
    }
    bool have_tio = tcgetattr(in, &saved) == 0;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = pass_on_signal;                     /* no SA_RESTART: read() returns */
    g_pass_sig = 0;
    for (int i = 0; i < 4; i++) sigaction(SIGS[i], &sa, &old[i]);
    if (have_tio) {
        quiet = saved;
        quiet.c_lflag &= ~(tcflag_t)(ECHO | ECHONL);
        quiet.c_lflag |= ICANON | ISIG;
        tcsetattr(in, TCSAFLUSH, &quiet);               /* what was typed ahead was echoed: discarded */
    }
    if (write(outfd, prompt, strlen(prompt)) < 0) eof = true;
    while (!eof && !g_pass_sig) {
        uint8_t ch;
        ssize_t r = read(in, &ch, 1);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) {
            eof = true;
            break;
        }
        if (ch == '\n' || ch == '\r') break;
        if ((size_t)len < cap) out[len] = ch;
        if (len <= (long)cap) len++;
    }
    if (have_tio) tcsetattr(in, TCSADRAIN, &saved);
    if (write(outfd, "\n", 1) < 0) eof = true;
    for (int i = 0; i < 4; i++) sigaction(SIGS[i], &old[i], NULL);
    if (in != STDIN_FILENO) close(in);
    if (g_pass_sig) {
        secure_zero(out, cap);
        pass_wipe();
        raise(g_pass_sig);                              /* default action: the program ends */
        die("interrupted");
    }
    return eof && len == 0 ? -1 : len;
}

/* The passphrase, read once: --pass-file, else the terminal (twice when it
 * protects something new). Never waits on a pipe or a closed stdin. */
static void pass_get(bool confirm)
{
    uint8_t again[PASS_MAX + 1];
    if (g_pass_len) return;
    if (g_pass_file) {
        pass_from_file();
        return;
    }
    if (!isatty(STDIN_FILENO))
        die("a passphrase is required and standard input is not a terminal: use --pass-file FILE "
            "(first line = the passphrase)");
    long l = pass_prompt(confirm ? "New passphrase (8 to 255 bytes): " : "Passphrase: ", g_pass, PASS_MAX);
    if (l < (long)PASS_MIN || l > (long)PASS_MAX) {
        pass_wipe();
        if (l < 0) die("no passphrase typed");
        die("the passphrase has %s%ld byte(s), %u to %u are required", l > (long)PASS_MAX ? "more than " : "",
            l > (long)PASS_MAX ? (long)PASS_MAX : l, PASS_MIN, PASS_MAX);
    }
    if (confirm) {
        long l2 = pass_prompt("Passphrase again: ", again, PASS_MAX);
        bool same = l2 == l && ct_equal(again, g_pass, (size_t)l);
        secure_zero(again, sizeof again);
        if (!same) {
            pass_wipe();
            die("the two passphrases differ: nothing was written");
        }
    }
    g_pass_len = (size_t)l;
}

/* sub(label) = SHA-256(label || master) */
static void vault_sub(const char *label, const uint8_t master[KEY_LEN], uint8_t out[KEY_LEN])
{
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, label, strlen(label));
    sha256_update(&c, master, KEY_LEN);
    sha256_final(&c, out);
}

/* --- Sealed key file (spec section 2), 100 bytes:
 *     "TBK1" | iterations (BE32) | salt(16) | nonce(12) | ct(32) | tag(32) --- */

static void skey_seal(const uint8_t psk[KEY_LEN], const uint8_t *pass, size_t plen, uint32_t iter,
                      const uint8_t salt[VSALT_LEN], const uint8_t nonce[NONCE_LEN], uint8_t f[SKEY_LEN])
{
    uint8_t master[KEY_LEN], k[KEY_LEN];
    memcpy(f, "TBK1", 4);
    put_be32(f + 4, iter);
    memcpy(f + 8, salt, VSALT_LEN);
    memcpy(f + 24, nonce, NONCE_LEN);
    pbkdf2_sha256(pass, plen, salt, VSALT_LEN, iter, master, KEY_LEN);
    vault_sub("TRANSAT-KEY/1/encryption", master, k);
    chacha20_xor(k, 1, nonce, psk, f + 36, KEY_LEN);
    vault_sub("TRANSAT-KEY/1/authentication", master, k);
    hmac_sha256(k, KEY_LEN, f, 68, f + 68);
    secure_zero(master, sizeof master);
    secure_zero(k, sizeof k);
}

/* Returns a VE_ code; psk is written only when the tag is right */
static int skey_open(const uint8_t f[SKEY_LEN], const uint8_t *pass, size_t plen, uint8_t psk[KEY_LEN])
{
    uint8_t master[KEY_LEN], k[KEY_LEN], tag[MAC_LEN];
    uint32_t iter = get_be32(f + 4);
    if (memcmp(f, "TBK1", 4) != 0) return VE_FORMAT;
    if (iter < VAULT_ITER_MIN || iter > g_vault_iter_max) return VE_ITER;
    pbkdf2_sha256(pass, plen, f + 8, VSALT_LEN, iter, master, KEY_LEN);
    vault_sub("TRANSAT-KEY/1/authentication", master, k);
    hmac_sha256(k, KEY_LEN, f, 68, tag);
    bool ok = ct_equal(tag, f + 68, MAC_LEN) != 0;
    if (ok) {
        vault_sub("TRANSAT-KEY/1/encryption", master, k);
        chacha20_xor(k, 1, f + 24, f + 36, psk, KEY_LEN);
    }
    secure_zero(master, sizeof master);
    secure_zero(k, sizeof k);
    return ok ? VE_OK : VE_PASS;
}

/* A new key file, never over an existing one (mode 0600, fsync): 32 bytes in
 * clear, or sealed with the passphrase. opt starts the error messages. */
static void key_write_new(const char *path, const uint8_t psk[KEY_LEN], bool seal, const char *opt)
{
    uint8_t out[SKEY_LEN], salt[VSALT_LEN], nonce[NONCE_LEN];
    const char *never = opt[0] == '-' ? " (an existing key is never overwritten)" : "";
    size_t len = KEY_LEN;
    struct stat st;
    if (lstat(path, &st) == 0) die("%s %s: %s%s", opt, path, strerror(EEXIST), never);
    if (seal) {
        pass_get(true);
        if (random_bytes(salt, sizeof salt) != 0 || random_bytes(nonce, sizeof nonce) != 0)
            die("randomness unavailable (/dev/urandom)");
        skey_seal(psk, g_pass, g_pass_len, g_vault_iter, salt, nonce, out);
        len = SKEY_LEN;
    } else {
        memcpy(out, psk, KEY_LEN);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) {
        int e = errno;
        secure_zero(out, sizeof out);
        die("%s %s: %s%s", opt, path, strerror(e), never);
    }
    bool ok = write_all_fd(fd, out, len) == 0 && fsync(fd) == 0;
    secure_zero(out, sizeof out);
    if (close(fd) != 0 || !ok) {
        unlink(path);
        die("cannot write key %s", path);
    }
}

/* --key-seal IN OUT and --key-unseal IN OUT: the other form, in a new file */
static int tool_key_seal(const node_t *n, const char *in, const char *out, bool seal)
{
    uint8_t buf[SKEY_LEN], psk[KEY_LEN];
    char kc[6];
    struct stat st;
    const char *opt = seal ? "--key-seal:" : "--key-unseal:";
    size_t len = key_file_read(in, buf);
    if (seal && len != KEY_LEN) die("--key-seal: %s is already a sealed key", in);
    if (!seal && len != SKEY_LEN) die("--key-unseal: %s is not sealed (it is a clear 32-byte key)", in);
    if (lstat(out, &st) == 0) die("%s %s: %s (an existing key is never overwritten)", opt, out, strerror(EEXIST));
    if (seal) memcpy(psk, buf, KEY_LEN);
    else key_unseal(in, buf, psk);                      /* asks the passphrase */
    secure_zero(buf, sizeof buf);
    key_write_new(out, psk, seal, opt);
    pass_wipe();
    tool_key_check(n, psk, kc);
    secure_zero(psk, sizeof psk);
    if (seal)
        printf("sealed key written to %s (100 bytes, mode 0600, PBKDF2 %" PRIu32 " iterations), key check %s.\n"
               "%s is still there in clear: test the sealed key, then destroy the clear file\n"
               "(deleting it does not erase it from the medium).\n", out, g_vault_iter, kc, in);
    else
        printf("32-byte key written in clear to %s (mode 0600), key check %s.\n", out, kc);
    return 0;
}

/* --- Vault of a data directory (spec section 3) --- */

/* data_ID/vault.id, 56 bytes: "TBS1" | iterations (BE32) | salt(16) | check(32).
 * Derives every key of the vault from the passphrase and the first 24
 * bytes; check = HMAC-SHA256(sub("TRANSAT-VAULT/1/check"), those 24 bytes). */
static void vault_keys(const uint8_t *pass, size_t plen, const uint8_t id[24], vault_t *v, uint8_t check_out[MAC_LEN])
{
    uint8_t master[KEY_LEN], k[KEY_LEN];
    v->iter = get_be32(id + 4);
    pbkdf2_sha256(pass, plen, id + 8, VSALT_LEN, v->iter, master, KEY_LEN);
    vault_sub("TRANSAT-VAULT/1/check", master, k);
    hmac_sha256(k, KEY_LEN, id, 24, check_out);
    vault_sub("TRANSAT-VAULT/1/log-encryption", master, v->lenc);
    vault_sub("TRANSAT-VAULT/1/log-authentication", master, v->lmac);
    vault_sub("TRANSAT-VAULT/1/file-encryption", master, v->fenc);
    vault_sub("TRANSAT-VAULT/1/file-authentication", master, v->fmac);
    vault_sub("TRANSAT-VAULT/1/handoff-encryption", master, v->henc);
    vault_sub("TRANSAT-VAULT/1/handoff-authentication", master, v->hmac);
    secure_zero(master, sizeof master);
    secure_zero(k, sizeof k);
}

static void vault_id_make(const uint8_t *pass, size_t plen, uint32_t iter, const uint8_t salt[VSALT_LEN],
                          uint8_t id[VID_LEN], vault_t *v)
{
    memset(v, 0, sizeof *v);
    memcpy(id, "TBS1", 4);
    put_be32(id + 4, iter);
    memcpy(id + 8, salt, VSALT_LEN);
    vault_keys(pass, plen, id, v, id + 24);
    v->open = true;
}

/* Returns a VE_ code; the vault is open (keys set) only on VE_OK */
static int vault_id_open(const uint8_t *id, size_t len, const uint8_t *pass, size_t plen, vault_t *v)
{
    uint8_t chk[MAC_LEN];
    memset(v, 0, sizeof *v);
    if (len != VID_LEN || memcmp(id, "TBS1", 4) != 0) return VE_FORMAT;
    uint32_t iter = get_be32(id + 4);
    if (iter < VAULT_ITER_MIN || iter > g_vault_iter_max) return VE_ITER;
    vault_keys(pass, plen, id, v, chk);
    if (!ct_equal(chk, id + 24, MAC_LEN)) {
        secure_zero(v, sizeof *v);
        return VE_PASS;
    }
    v->open = true;
    return VE_OK;
}

static void dir_sync(const char *dir)
{
    int dfd = open(dir, O_RDONLY);
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
}

/* Opens the vault of directory dir with the passphrase. Without a vault.id:
 * -2, or with create the file is made, once and atomically (a sibling
 * process may be doing the same: the first link wins, the other one reads
 * it). Returns a VE_ code, -1 on a file error (errno), -2: not a vault. */
static int vault_dir_open(const char *dir, const uint8_t *pass, size_t plen, bool create, vault_t *v)
{
    char path[FWD_DIR_MAX + 32], tmp[FWD_DIR_MAX + 64];
    uint8_t id[VID_LEN + 1], salt[VSALT_LEN];
    struct stat st;
    memset(v, 0, sizeof *v);
    snprintf(path, sizeof path, "%s/vault.id", dir);
    for (int attempt = 0; attempt < 3; attempt++) {
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
        if (fd >= 0) {
            size_t len = 0;
            bool whole = fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
            while (whole && len < sizeof id) {
                ssize_t r = read(fd, id + len, sizeof id - len);
                if (r < 0 && errno == EINTR) continue;
                if (r < 0) whole = false;
                if (r <= 0) break;
                len += (size_t)r;
            }
            close(fd);
            return whole ? vault_id_open(id, len, pass, plen, v) : VE_FORMAT;
        }
        if (errno != ENOENT) return -1;
        if (!create) return -2;
        if (random_bytes(salt, sizeof salt) != 0) {
            errno = EIO;
            return -1;
        }
        vault_id_make(pass, plen, g_vault_iter, salt, id, v);
        snprintf(tmp, sizeof tmp, "%s/vault.id.%ld.tmp", dir, (long)getpid());
        unlink(tmp);
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        bool ok = fd >= 0 && write_all_fd(fd, id, VID_LEN) == 0 && fsync(fd) == 0;
        if (fd >= 0 && close(fd) != 0) ok = false;
        int e = errno;
        if (ok) {
            bool placed = link(tmp, path) == 0;         /* fails if a sibling made it meanwhile */
            e = errno;
            if (!placed && e != EEXIST && lstat(path, &st) != 0) {     /* file system without hard links */
                placed = rename(tmp, path) == 0;
                e = errno;
                if (!placed) unlink(tmp);
            } else {
                unlink(tmp);
            }
            if (placed) {
                dir_sync(dir);
                v->created = true;
                return VE_OK;
            }
        } else if (fd >= 0) {
            unlink(tmp);
        }
        secure_zero(v, sizeof *v);
        if (!ok || (e != EEXIST && lstat(path, &st) != 0)) {
            errno = e;
            return -1;
        }
    }
    errno = EEXIST;
    return -1;
}

/* Ends the program unless the vault opened; what: "vault" or "--forward" */
static void vault_require(int rc, const char *what, const char *dir)
{
    if (rc == VE_OK) return;
    pass_wipe();
    if (rc == VE_PASS)
        die("%s %s: wrong passphrase: %s/vault.id was made with another one, or is damaged%s", what, dir, dir,
            what[0] == '-' ? " (the processes of one relay office share one passphrase)" : "");
    if (rc == VE_ITER)
        die("%s %s: %s/vault.id has an iteration count outside %u..%u", what, dir, dir, VAULT_ITER_MIN,
            VAULT_ITER_MAX);
    if (rc == VE_FORMAT) die("%s %s: %s/vault.id is damaged (56 bytes starting with TBS1 are expected)", what, dir, dir);
    if (rc == -2) die("%s %s: not a vault (no %s/vault.id)", what, dir, dir);
    die("%s %s: %s/vault.id: %s", what, dir, dir, strerror(errno));
}

/* Start of a station: a sealed key opens the vault of data_ID, or makes the
 * directory a vault the first time; a clear key refuses a vault (spec 3.1). */
static void vault_start(node_t *n, bool sealed)
{
    char path[64];
    struct stat st;
    snprintf(path, sizeof path, "%s/vault.id", n->dir);
    if (!sealed) {
        if (lstat(path, &st) == 0)
            die("%s is a vault (%s exists) and the key file is in clear: this station does not start. "
                "Start it with its sealed key file (--key-seal IN OUT makes one)", n->dir, path);
        return;
    }
    vault_require(vault_dir_open(n->dir, g_pass, g_pass_len, true, &n->vault), "vault", n->dir);
}

/* Relay office (spec section 4): a vault opens the vault of the sibling
 * directory, or creates it, with its own passphrase and seals its hand-off
 * entries with those keys; a clear station refuses a directory that is a vault. */
static void vault_forward(node_t *n, fwd_t *f)
{
    char path[FWD_DIR_MAX + 16];
    struct stat st;
    vault_t v;
    f->sealed = false;
    if (!n->vault.open) {
        snprintf(path, sizeof path, "%s/vault.id", f->dir);
        if (lstat(path, &st) == 0)
            die("--forward %s: this directory is a vault (%s) and this station runs with a clear key: a clear "
                "station does not forward into a vault. Seal its key with the passphrase of the office "
                "(--key-seal IN OUT)", f->dir, path);
        return;
    }
    if (!g_pass_len) die("--forward %s: the passphrase is no longer available", f->dir);
    vault_require(vault_dir_open(f->dir, g_pass, g_pass_len, true, &v), "--forward", f->dir);
    memcpy(f->henc, v.henc, KEY_LEN);
    memcpy(f->hmac, v.hmac, KEY_LEN);
    f->sealed = true;
    if (v.created)
        con("[vault] %s/vault.id created with the passphrase of this station: its process must use the same one",
            f->dir);
    secure_zero(&v, sizeof v);
}

/* --- Record file of a log (spec 3.3): "TBV1" | record | record | ...
 *     record = len (BE16) | nonce(12) | ct(len) | tag(16) --- */

enum { VR_OK = 0, VR_END, VR_TRUNCATED, VR_INVALID };

static const char *const VBOX[] = { "inbox", "sent", "bulletins", "alerts", "registry", "chat", "files", "web" };
#define VBOX_N (sizeof VBOX / sizeof VBOX[0])

/* tag = first 16 bytes of HMAC-SHA256(lmac, "L" || name || 00 || len || nonce || ct) */
static void vlog_tag(const vault_t *v, const char *name, const uint8_t *rec, size_t len, uint8_t tag[VLOG_TAG])
{
    static const uint8_t zero = 0;
    uint8_t mac[MAC_LEN];
    hmac_ctx c;
    hmac_init(&c, v->lmac, KEY_LEN);
    hmac_update(&c, "L", 1);
    hmac_update(&c, name, strlen(name));
    hmac_update(&c, &zero, 1);
    hmac_update(&c, rec, 2 + NONCE_LEN + len);
    hmac_final(&c, mac);
    memcpy(tag, mac, VLOG_TAG);
    secure_zero(mac, sizeof mac);
}

/* One record into out (VLOG_OVERHEAD + len bytes). Returns its size, 0 when the line is too long. */
static size_t vlog_seal(const vault_t *v, const char *name, const uint8_t nonce[NONCE_LEN], const uint8_t *line,
                        size_t len, uint8_t *out)
{
    if (len > VLOG_MAX) return 0;
    put_be16(out, (uint16_t)len);
    memcpy(out + 2, nonce, NONCE_LEN);
    chacha20_xor(v->lenc, 1, nonce, line, out + 2 + NONCE_LEN, len);
    vlog_tag(v, name, out, len, out + 2 + NONCE_LEN + len);
    return VLOG_OVERHEAD + len;
}

/* The record at rec, of which avail bytes exist; line holds VLOG_MAX bytes.
 * Returns a VR_ code; on VR_OK *len is the line length and *used the record size. */
static int vlog_open(const vault_t *v, const char *name, const uint8_t *rec, size_t avail, uint8_t *line,
                     size_t *len, size_t *used)
{
    uint8_t tag[VLOG_TAG];
    if (avail == 0) return VR_END;
    if (avail < 2) return VR_TRUNCATED;
    size_t l = get_be16(rec);
    if (l > VLOG_MAX) return VR_INVALID;
    if (avail < VLOG_OVERHEAD + l) return VR_TRUNCATED;
    vlog_tag(v, name, rec, l, tag);
    if (!ct_equal(tag, rec + 2 + NONCE_LEN + l, VLOG_TAG)) return VR_INVALID;
    chacha20_xor(v->lenc, 1, rec + 2, rec + 2 + NONCE_LEN, line, l);
    *len = l;
    *used = VLOG_OVERHEAD + l;
    return VR_OK;
}

/* log_line in a vault: the record is appended with a single write, then fsynced */
static void vault_log_append(const node_t *n, const char *name, const char *line, size_t len)
{
    static uint8_t rec[4 + VLOG_OVERHEAD + VLOG_MAX];
    char path[96];
    uint8_t nonce[NONCE_LEN];
    struct stat st;
    size_t head = 0;
    if (len > VLOG_MAX) len = VLOG_MAX;
    if (random_bytes(nonce, sizeof nonce) != 0) die("randomness unavailable (/dev/urandom)");
    snprintf(path, sizeof path, "%s/%s.tbv", n->dir, name);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    bool ok = fd >= 0 && fstat(fd, &st) == 0;
    if (ok && st.st_size < 4) {                         /* new file: the mark comes first */
        if (st.st_size > 0 && ftruncate(fd, 0) != 0) ok = false;
        memcpy(rec, "TBV1", 4);
        head = 4;
    }
    if (ok) {
        size_t rl = vlog_seal(&n->vault, name, nonce, (const uint8_t *)line, len, rec + head);
        ok = write_all_fd(fd, rec, head + rl) == 0 && fsync(fd) == 0;
    }
    if (fd >= 0 && close(fd) != 0) ok = false;
    if (!ok) con("[error] log %s: %s", path, strerror(errno));
}

/* Next entry of a log: a record of a record file (v set), or a text line of
 * a clear log (v = NULL). line holds VLOG_MAX + 1 bytes and is terminated.
 * Returns a VR_ code. */
static int vlog_next(FILE *f, const vault_t *v, const char *name, uint8_t *line, size_t *len)
{
    static uint8_t rec[VLOG_OVERHEAD + VLOG_MAX];
    size_t used = 0;
    if (!v) {
        size_t k = 0;
        int c;
        while ((c = getc(f)) != EOF && c != '\n')
            if (k < VLOG_MAX) line[k++] = (uint8_t)c;
        if (c == EOF && k == 0) return VR_END;
        line[k] = '\0';
        *len = k;
        return VR_OK;
    }
    size_t got = fread(rec, 1, 2 + NONCE_LEN, f);
    if (got == 2 + NONCE_LEN && get_be16(rec) <= VLOG_MAX)
        got += fread(rec + got, 1, (size_t)get_be16(rec) + VLOG_TAG, f);
    int rc = vlog_open(v, name, rec, got, line, len, &used);
    if (rc == VR_OK) line[*len] = '\0';
    return rc;
}

/* Start of a vault station. A reader stops at the first truncated or
 * invalid record, so a record cut by a power loss would hide every later
 * one: the valid records stay, the rest of the file moves to NAME.tbv.bad. */
static void vault_log_check(const node_t *n, const char *name)
{
    static uint8_t line[VLOG_MAX + 1];
    char path[96], bad[104];
    uint8_t mark[4], buf[4096];
    struct stat st;
    unsigned long total = 0;
    long long moved = 0;
    size_t len = 0;
    off_t good = 0;
    int state = VR_INVALID;
    snprintf(path, sizeof path, "%s/%s.tbv", n->dir, name);
    snprintf(bad, sizeof bad, "%s.bad", path);
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return;
    FILE *f = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 ? fdopen(fd, "rb") : NULL;
    if (!f) {
        close(fd);
        return;
    }
    if (fread(mark, 1, 4, f) == 4 && memcmp(mark, "TBV1", 4) == 0) {
        good = 4;
        while ((state = vlog_next(f, &n->vault, name, line, &len)) == VR_OK) {
            total++;
            good += (off_t)(VLOG_OVERHEAD + len);
        }
    }
    fclose(f);
    secure_zero(line, sizeof line);
    if (state == VR_END) return;
    int src = open(path, O_RDWR | O_NOFOLLOW), dst = open(bad, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    bool ok = src >= 0 && dst >= 0;
    while (ok) {
        ssize_t r = pread(src, buf, sizeof buf, good + (off_t)moved);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 || (r > 0 && write_all_fd(dst, buf, (size_t)r) != 0)) ok = false;
        if (r <= 0) break;
        moved += r;
    }
    ok = ok && fsync(dst) == 0 && ftruncate(src, good) == 0 && fsync(src) == 0;
    int e = errno;
    if (src >= 0) close(src);
    if (dst >= 0) close(dst);
    if (ok)
        con("[vault] %s: %lu valid record(s), then a %s record: the last %lld byte(s) are moved to %s so that new "
            "records stay readable", path, total, state == VR_TRUNCATED ? "truncated" : "damaged", moved, bad);
    else
        con("[error] vault %s: %s record after %lu valid one(s), and the file cannot be repaired (%s): 'read' "
            "will stop there", path, state == VR_TRUNCATED ? "truncated" : "damaged", total, strerror(e));
}

/* The line shown at start (after the menu), then the checks of the record files */
static void vault_banner(const node_t *n)
{
    char name[24], path[64], clear[160] = "";
    struct stat st;
    if (!n->vault.open) {
        con("[vault] none: the key file is in clear and %s is stored in clear. Seal the key (--key-seal IN OUT, "
            "or --gen-key F --seal) and the station encrypts what it stores", n->dir);
        return;
    }
    con("[vault] %s %s: logs, received files, images and relay hand-offs are encrypted and authenticated "
        "(PBKDF2-HMAC-SHA256, %" PRIu32 " iterations)", n->dir, n->vault.created ? "is now a vault" : "open",
        n->vault.iter);
    for (size_t i = 0; i < VBOX_N; i++) {
        snprintf(name, sizeof name, "%s.log", VBOX[i]);
        vault_log_check(n, name);
        snprintf(path, sizeof path, "%s/%s", n->dir, name);
        if (lstat(path, &st) == 0) {
            size_t cl = strlen(clear);
            snprintf(clear + cl, sizeof clear - cl, "%s%s", cl ? ", " : "", name);
        }
    }
    if (clear[0])
        con("[vault] %s still holds clear logs written before it became a vault (%s): they stay in clear and "
            "'read' does not show them", n->dir, clear);
}

static void vault_status(const node_t *n)
{
    char v[96];
    if (n->vault.open)
        snprintf(v, sizeof v, "open: logs, files, images, hand-offs encrypted | PBKDF2 %" PRIu32, n->vault.iter);
    else
        snprintf(v, sizeof v, "none: clear key file, data stored in clear (--key-seal)");
    box_row("vault", n->vault.open ? A_OK : "", v);
}

/* --- Sealed file (spec 3.4): "TBF1" | nonce(12) | ciphertext | tag(32) --- */

static void vfile_header(const uint8_t nonce[NONCE_LEN], uint8_t hdr[VFILE_HDR])
{
    memcpy(hdr, "TBF1", 4);
    memcpy(hdr + 4, nonce, NONCE_LEN);
}

/* XOR with the keystream of the file key: the byte at plaintext position p
 * uses byte p of the stream, block counter 1 + p / 64. Any offset, any
 * order; in and out may be the same buffer. */
static void vfile_xor(const vault_t *v, const uint8_t nonce[NONCE_LEN], uint64_t pos, const uint8_t *in,
                      uint8_t *out, size_t len)
{
    uint8_t ks[64];
    size_t done = 0;
    while (done < len) {
        uint64_t p = pos + done;
        size_t skip = (size_t)(p % 64u), take = 64 - skip;
        if (take > len - done) take = len - done;
        chacha20_block(v->fenc, (uint32_t)(1u + p / 64u), nonce, ks);
        for (size_t i = 0; i < take; i++) out[done + i] = (uint8_t)(in[done + i] ^ ks[skip + i]);
        done += take;
    }
    secure_zero(ks, sizeof ks);
}

/* tag = HMAC-SHA256(fmac, "F" || bytes 0..15 || ciphertext): starts it, the ciphertext follows */
static void vfile_mac_init(const vault_t *v, hmac_ctx *c, const uint8_t hdr[VFILE_HDR])
{
    hmac_init(c, v->fmac, KEY_LEN);
    hmac_update(c, "F", 1);
    hmac_update(c, hdr, VFILE_HDR);
}

/* A whole sealed file in memory; out holds len + VFILE_OVERHEAD bytes. Returns that size. */
static size_t vfile_seal_nonce(const vault_t *v, const uint8_t nonce[NONCE_LEN], const uint8_t *plain, size_t len,
                               uint8_t *out)
{
    hmac_ctx c;
    vfile_header(nonce, out);
    vfile_xor(v, nonce, 0, plain, out + VFILE_HDR, len);
    vfile_mac_init(v, &c, out);
    hmac_update(&c, out + VFILE_HDR, len);
    hmac_final(&c, out + VFILE_HDR + len);
    return len + VFILE_OVERHEAD;
}

static size_t vfile_seal(const vault_t *v, const uint8_t *plain, size_t len, uint8_t *out)
{
    uint8_t nonce[NONCE_LEN];
    if (random_bytes(nonce, sizeof nonce) != 0) die("randomness unavailable (/dev/urandom)");
    return vfile_seal_nonce(v, nonce, plain, len, out);
}

/* A whole sealed file of len bytes at d: the tag is checked, then the
 * content is decrypted in place (d + VFILE_HDR, *plen bytes). false: not a
 * complete sealed file of this vault (a partial file has no tag). */
static bool vfile_open(const vault_t *v, uint8_t *d, size_t len, size_t *plen)
{
    uint8_t tag[MAC_LEN];
    hmac_ctx c;
    if (len < VFILE_OVERHEAD || memcmp(d, "TBF1", 4) != 0) return false;
    size_t cl = len - VFILE_OVERHEAD;
    vfile_mac_init(v, &c, d);
    hmac_update(&c, d + VFILE_HDR, cl);
    hmac_final(&c, tag);
    if (!ct_equal(tag, d + VFILE_HDR + cl, MAC_LEN)) return false;
    vfile_xor(v, d + 4, 0, d + VFILE_HDR, d + VFILE_HDR, cl);
    *plen = cl;
    return true;
}

/* --- Sealed hand-off entry (TRANSAT-NET 4.2, TRANSAT-VAULT 4):
 *     "TBH1" 01 | nonce(12) | ChaCha20(henc, 1, nonce, type || plaintext) | tag(32),
 *     tag = HMAC-SHA256(hmac, all preceding bytes) --- */

static size_t hof_seal(const uint8_t henc[KEY_LEN], const uint8_t hmac[KEY_LEN], const uint8_t nonce[NONCE_LEN],
                       uint8_t type, const uint8_t *plain, size_t plen, uint8_t *out)
{
    uint8_t body[1 + MAX_RAW];
    if (plen > MAX_RAW) return 0;
    memcpy(out, "TBH1\x01", 5);
    memcpy(out + 5, nonce, NONCE_LEN);
    body[0] = type;
    memcpy(body + 1, plain, plen);
    chacha20_xor(henc, 1, nonce, body, out + 5 + NONCE_LEN, 1 + plen);
    secure_zero(body, sizeof body);
    hmac_sha256(hmac, KEY_LEN, out, 5 + NONCE_LEN + 1 + plen, out + 5 + NONCE_LEN + 1 + plen);
    return plen + HOF_SEALED_MIN;
}

/* Returns an HO_ code; plain holds MAX_RAW bytes and is written only when the tag is right */
static int hof_open(const vault_t *v, const uint8_t *e, size_t len, uint8_t *type, uint8_t *plain, size_t *plen)
{
    uint8_t body[1 + MAX_RAW], tag[MAC_LEN];
    int rc = HO_OK;
    if (len < HOF_SEALED_MIN || len > MAX_RAW + HOF_SEALED_MIN || memcmp(e, "TBH1\x01", 5) != 0) return HO_FORMAT;
    size_t bl = len - (HOF_SEALED_MIN - 1u);            /* type || plaintext */
    hmac_sha256(v->hmac, KEY_LEN, e, len - MAC_LEN, tag);
    if (!ct_equal(tag, e + len - MAC_LEN, MAC_LEN)) return HO_TAG;
    chacha20_xor(v->henc, 1, e + 5, e + 5 + NONCE_LEN, body, bl);
    if (!type_data(body[0])) {
        rc = HO_FORMAT;
    } else {
        *type = body[0];
        *plen = bl - 1;
        memcpy(plain, body + 1, bl - 1);
    }
    secure_zero(body, sizeof body);
    return rc;
}

/* --- Reading (spec 3.5): console "read" and "export", --vault-read, --vault-export --- */

/* A remark: a console line "[tag] ...", or stderr for the offline tools */
static void vnote(bool tool, const char *tag, const char *fmt, ...) PRINTF_LIKE(3, 4);
static void vnote(bool tool, const char *tag, const char *fmt, ...)
{
    char msg[640];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    if (tool) fprintf(stderr, "transat_bbs: %s\n", msg);
    else con("[%s] %s", tag, msg);
}

/* The last count entries of a log: the records of data_ID/BOX.log.tbv in a
 * vault, the lines of data_ID/BOX.log on a clear station. tool: the entries
 * alone on stdout. Returns 0, or 1 when the log cannot be read to its end. */
static int log_show(const node_t *n, const char *box, unsigned long count, bool tool)
{
    static uint8_t line[VLOG_MAX + 1];
    static char disp[VLOG_MAX + 1];
    const vault_t *v = n->vault.open ? &n->vault : NULL;
    char name[24], path[96];
    uint8_t mark[4];
    struct stat st;
    unsigned long total = 0;
    size_t len = 0, b = 0;
    long start = 0;
    int state = VR_OK;
    while (b < VBOX_N && strcmp(box, VBOX[b]) != 0) b++;
    if (b == VBOX_N || count == 0) {
        vnote(tool, "read", "unknown log or count: read [BOX] [N], BOX = inbox, sent, bulletins, alerts, registry, "
              "chat, files or web, N = 1 or more");
        return 1;
    }
    snprintf(name, sizeof name, "%s.log", VBOX[b]);
    snprintf(path, sizeof path, "%s/%s%s", n->dir, name, v ? ".tbv" : "");
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0 && errno == ENOENT) {
        vnote(tool, "read", "%s: no entry yet (%s does not exist)", VBOX[b], path);
        return 0;
    }
    FILE *f = fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? fdopen(fd, "rb") : NULL;
    if (!f) {
        vnote(tool, "read", "%s: %s", path, fd >= 0 ? "not a regular file" : strerror(errno));
        if (fd >= 0) close(fd);
        return 1;
    }
    if (v) {
        size_t got = fread(mark, 1, 4, f);
        if (got == 0) {
            state = VR_END;
        } else if (got < 4 || memcmp(mark, "TBV1", 4) != 0) {
            vnote(tool, "read", "%s is not a record file (it does not start with TBV1)", path);
            fclose(f);
            return 1;
        }
        start = 4;
    }
    while (state == VR_OK && (state = vlog_next(f, v, name, line, &len)) == VR_OK) total++;
    unsigned long skip = total > count ? total - count : 0;
    if (!tool)
        con("[read] %s: %s%lu of %lu entr%s (%s)", VBOX[b], skip ? "last " : "", total - skip, total,
            total == 1 ? "y" : "ies", path);
    if (total > 0 && fseek(f, start, SEEK_SET) == 0) {
        if (!tool) prompt_hide();
        for (unsigned long i = 0; i < total && vlog_next(f, v, name, line, &len) == VR_OK; i++) {
            if (i < skip) continue;
            sanitize_display(line, len, disp, sizeof disp);
            printf("%s%s\n", tool ? "" : "  ", disp);
        }
        if (!tool) prompt_draw();
        fflush(stdout);
    }
    fclose(f);
    secure_zero(line, sizeof line);
    secure_zero(disp, sizeof disp);
    if (state == VR_TRUNCATED)
        vnote(tool, "read", "%s: truncated record after entry %lu: the end of the file is cut, the reader stops "
              "there", path, total);
    else if (state == VR_INVALID)
        vnote(tool, "read", "%s: invalid record after entry %lu (bad length or authentication failed): the reader "
              "stops there", path, total);
    return state == VR_END ? 0 : 1;
}

/* "read [BOX] [N]": inbox and the last 10 entries by default */
static void cmd_read(const node_t *n, const char *arg)
{
    char box[16] = "inbox";
    unsigned long count = 10;
    size_t wl = strcspn(arg, " ");
    bool ok = true;
    if (wl > 0 && strspn(arg, "0123456789") != wl) {    /* a box name first */
        ok = wl < sizeof box;
        if (ok) {
            memcpy(box, arg, wl);
            box[wl] = '\0';
        }
        arg += wl;
        while (*arg == ' ') arg++;
        wl = strcspn(arg, " ");
    }
    if (wl > 0) {
        ok = ok && wl <= 6 && strspn(arg, "0123456789") == wl && arg[wl] == '\0';
        count = ok ? strtoul(arg, NULL, 10) : 0;
    }
    log_show(n, ok ? box : "?", count, false);
}

static bool ends_with(const char *s, const char *suffix)
{
    size_t sl = strlen(s), xl = strlen(suffix);
    return sl > xl && strcmp(s + sl - xl, suffix) == 0;
}

/* Where the received file or image NAME is: data_ID/files first, then
 * data_ID/vision ("files/NAME" or "vision/NAME" names one of them). In a
 * vault NAME.tbv, or NAME itself when it ends with .tbv or .part. */
static bool export_find(const node_t *n, const char *name, char *path, size_t cap)
{
    static const char *const SUB[2] = { "files", "vision" };
    struct stat st;
    const char *base = name;
    int only = -1;
    if (!strncmp(name, "files/", 6)) {
        only = 0;
        base = name + 6;
    } else if (!strncmp(name, "vision/", 7)) {
        only = 1;
        base = name + 7;
    }
    size_t bl = strlen(base);
    if (bl < 1 || bl > 100 || base[0] == '.' || strchr(base, '/') || strchr(base, '\\')) return false;
    bool as_is = !n->vault.open || ends_with(base, ".tbv") || ends_with(base, ".part");
    for (int pass = n->vault.open ? 0 : 1; pass < 2; pass++) {
        if (pass == 1 && !as_is) break;
        for (int s = 0; s < 2; s++) {
            if (only >= 0 && s != only) continue;
            snprintf(path, cap, "%s/%s/%s%s", n->dir, SUB[s], base, pass == 0 ? ".tbv" : "");
            if (lstat(path, &st) == 0 && S_ISREG(st.st_mode)) return true;
        }
    }
    return false;
}

/* A whole regular file of at most max bytes; NULL: see errno. flags: O_NOFOLLOW, or 0 */
static uint8_t *file_read_flags(const char *path, int flags, size_t max, size_t *len)
{
    struct stat st;
    size_t got = 0;
    int fd = open(path, O_RDONLY | O_NONBLOCK | flags);
    if (fd < 0) return NULL;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > max) {
        close(fd);
        errno = EFBIG;
        return NULL;
    }
    size_t want = (size_t)st.st_size;
    uint8_t *d = malloc(want + 1);
    while (d && got < want) {
        ssize_t r = read(fd, d + got, want - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (!d || got != want) {
        free(d);
        errno = EIO;
        return NULL;
    }
    *len = got;
    return d;
}

/* A file of a data directory: never through a link */
static uint8_t *file_read_all(const char *path, size_t max, size_t *len)
{
    return file_read_flags(path, O_NOFOLLOW, max, len);
}

/* A file the operator names (a page to publish, a script): a link is followed */
static uint8_t *file_read_user(const char *path, size_t max, size_t *len)
{
    return file_read_flags(path, 0, max, len);
}

/* "export NAME PATH" and --vault-export: a received file or image written
 * in clear to the new file PATH (mode 0600). In a vault nothing is written
 * unless the tag of the sealed file is right. Returns 0 or 1. */
static int file_export(const node_t *n, const char *name, const char *dest, bool tool)
{
    char path[200];
    size_t len = 0, plen = 0;
    if (!export_find(n, name, path, sizeof path)) {
        vnote(tool, "export", "%.100s: no such received file in %s/files or %s/vision", name, n->dir, n->dir);
        return 1;
    }
    uint8_t *d = file_read_all(path, FILE_MAX + VFILE_OVERHEAD, &len);
    if (!d) {
        vnote(tool, "export", "%s: %s", path, strerror(errno));
        return 1;
    }
    const uint8_t *plain = d;
    plen = len;
    if (n->vault.open) {
        if (!vfile_open(&n->vault, d, len, &plen)) {
            vnote(tool, "export", "%s: not a complete sealed file of this vault (authentication failed): an "
                  "unfinished transfer, or a damaged file", path);
            free(d);
            return 1;
        }
        plain = d + VFILE_HDR;
    }
    int fd = open(dest, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    bool ok = fd >= 0 && write_all_fd(fd, plain, plen) == 0 && fsync(fd) == 0;
    int e = errno;
    if (fd >= 0 && close(fd) != 0 && ok) {
        ok = false;
        e = errno;
    }
    if (!ok && fd >= 0) unlink(dest);
    secure_zero(d, len);
    free(d);
    if (!ok) {
        vnote(tool, "export", "%.200s: %s%s", dest, strerror(e),
              e == EEXIST ? " (an existing file is never overwritten)" : "");
        return 1;
    }
    vnote(tool, "export", "%s: %zu B written in clear to %.200s (mode 0600)", path, plen, dest);
    return 0;
}

static void cmd_export(const node_t *n, const char *arg)
{
    char name[128];
    size_t wl = strcspn(arg, " ");
    const char *dest = arg + wl;
    while (*dest == ' ') dest++;
    if (wl == 0 || wl >= sizeof name || !*dest) {
        con("[console] usage: export <name> <path>   (a received file or image, written in clear to the new "
            "file <path>)");
        return;
    }
    memcpy(name, arg, wl);
    name[wl] = '\0';
    file_export(n, name, dest, false);
}

/* --vault-read BOX [N] and --vault-export NAME PATH, with --node ID and
 * --key-file F: no line, the directory is only read. A clear key reads a
 * clear directory the same way. */
static int tool_vault(node_t *n, const char *key_file, const char *box, const char *count, const char *name,
                      const char *path)
{
    keys_t tx, rx;
    struct stat st;
    int rc = 0;
    if (!n->dir[0]) snprintf(n->dir, sizeof n->dir, "data_%.16s", n->id);
    if (stat(n->dir, &st) != 0 || !S_ISDIR(st.st_mode)) die("%s: no such data directory here", n->dir);
    bool sealed = load_keys(key_file, n->id, n->peer, &tx, &rx);       /* a sealed key checks the passphrase */
    secure_zero(&tx, sizeof tx);
    secure_zero(&rx, sizeof rx);
    int vr = sealed ? vault_dir_open(n->dir, g_pass, g_pass_len, false, &n->vault) : -2;
    if (!sealed) {
        char vid[64];
        snprintf(vid, sizeof vid, "%s/vault.id", n->dir);
        if (lstat(vid, &st) == 0)
            die("%s is a vault and %s is a clear key: use the sealed key file of this station", n->dir, key_file);
    } else if (vr != -2) {
        vault_require(vr, "vault", n->dir);
    }
    pass_wipe();
    if (!n->vault.open) fprintf(stderr, "transat_bbs: %s is not a vault: its files are in clear\n", n->dir);
    if (box) {
        unsigned long cnt = count ? strtoul(count, NULL, 10) : 10;
        rc = log_show(n, box, count && strlen(count) > 6 ? 999999 : cnt, true);
    }
    if (name && file_export(n, name, path, true) != 0) rc = 1;
    secure_zero(&n->vault, sizeof n->vault);
    return rc;
}

/* --- Field check of a keyed serial line: --line-test --serial DEV --keying rts|dtr
 *     [--sense cts|dsr|dcd] [--sense-invert] [--morse WPM] [--expect-loop] --- */

#define LT_ELEMENTS 20u             /* dits and dahs keyed, alternately */

static int line_test_end(node_t *n, const char *why)
{
    m_key(n, false);
    key_release();
    if (n->link_fd >= 0) close(n->link_fd);
    n->link_fd = -1;
    if (why) printf("verdict: FAILED, %s\n", why);
    return 1;
}

/* Opens the port as a node does, keys LT_ELEMENTS elements at the Morse
 * speed and reads the sensed line after each edge. Exit status 0 when the
 * port and its modem lines work (--expect-loop: and the sensed line
 * followed every edge). The key is always released, also on Ctrl-C. */
static int tool_line_test(node_t *n, bool expect_loop)
{
    static const char *const LN[] = { "?", "CTS", "DSR", "DCD", "RTS", "DTR" };
    struct sigaction sa;
    unsigned wpm = n->wpm ? n->wpm : 20, edges = 0, followed = 0;
    double dit = morse_dit(wpm), late_sum = 0, late_max = 0, delay_sum = 0, delay_max = 0;
    const char *key = LN[n->key_line_name], *sns = LN[n->sense_line_name];
    bool io = true, seen_down = false;

    if (baud_to_speed(n->baud) == B0) die("--baud %u: unsupported serial speed", n->baud);
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    atexit(key_release);
    n->morse = false;                                   /* the port alone, no Morse line */
    n->link_fd = -1;
    printf("line test: %s, key %s, sense %s%s, %u WPM (one dit = %.1f ms)\n", n->serial_dev, key, sns,
           n->sense_invert ? " inverted" : "", wpm, dit * 1000.0);
    fflush(stdout);
    serial_open(n);
    if (!n->link_up) return line_test_end(n, "the port cannot be opened as a serial line (no retry here)");
    g_key_fd = n->link_fd;
    g_key_bit = n->key_line;
    if (m_key(n, false) != 0) {
        printf("modem lines: %s cannot be driven (%s)\n", key, strerror(errno));
        return line_test_end(n, "this port has no usable modem control lines");
    }
    int idle = m_sense(n);
    if (idle < 0) {
        printf("modem lines: %s cannot be read (%s)\n", sns, strerror(errno));
        return line_test_end(n, "this port has no usable modem status lines");
    }
    printf("modem lines: the ioctls work (%s is driven, %s is read)\n", key, sns);
    printf("idle level: %s is %s while the key is up%s\n", sns, idle ? "active" : "inactive",
           idle ? " (expected inactive: other --sense line, --sense-invert, or the other station is keying)" : "");
    fflush(stdout);
    key_calibrate();
    double edge = now_mono(), gap = 0.2;                /* the line settles first */
    for (unsigned e = 0; e < 2u * LT_ELEMENTS && io && !g_quit; e++) {
        bool down = e % 2u == 0;
        double target = edge + gap;
        m_wait_precise(target);
        if (g_quit) break;
        if (m_key(n, down) != 0) {
            io = false;
            break;
        }
        edge = now_mono();
        double late = edge - target, until = edge + dit / 2.0;
        bool ok = false;
        while (!ok) {                                   /* does the sensed line follow, within half a dit? */
            int s = m_sense(n);
            if (s < 0) io = false;
            ok = s == (int)down && (down || seen_down);
            if (ok || s < 0 || g_quit || now_mono() >= until) break;
            sched_yield();
        }
        double delay = now_mono() - edge;
        if (down) seen_down = ok;
        edges++;
        late_sum += late;
        if (late > late_max) late_max = late;
        if (ok) {
            followed++;
            delay_sum += delay;
            if (delay > delay_max) delay_max = delay;
        }
        gap = down ? ((e / 2u) % 2u ? 3.0 : 1.0) * dit : dit;          /* dit, dah, dit, dah...; gaps of one dit */
    }
    m_key(n, false);
    key_release();
    if (!io) {
        printf("modem lines: an ioctl failed during the test (%s)\n", strerror(errno));
        return line_test_end(n, "the modem lines stopped answering");
    }
    close(n->link_fd);
    n->link_fd = -1;
    if (g_quit || edges == 0) {
        printf("line test: interrupted after %u edge(s), key released\n", edges);
        return 1;
    }
    printf("timing: %u edges, lateness mean %.2f ms, worst %.2f ms\n", edges, late_sum * 1000.0 / edges,
           late_max * 1000.0);
    if (followed == edges)
        printf("loop: %s followed the key on every edge (%u of %u), delay mean %.2f ms, worst %.2f ms: "
               "loopback plug or closed loop\n", sns, followed, edges, delay_sum * 1000.0 / followed,
               delay_max * 1000.0);
    else if (followed == 0)
        printf("loop: %s never followed the key (0 of %u edges): no loopback plug, open line; normal when the "
               "other station is silent\n", sns, edges);
    else
        printf("loop: %s followed the key on %u of %u edges only: poor contact, or the line carries other "
               "traffic\n", sns, followed, edges);
    /* the highest speed whose dit (1.2 s / WPM) is at least 4 times the worst lateness */
    unsigned top = late_max * 4.0 * 200.0 <= 1.2 ? 200u : (unsigned)(1.2 / (late_max * 4.0));
    if (expect_loop && followed != edges) {
        printf("verdict: FAILED, --expect-loop: the sensed line did not follow every edge (the port and its modem "
               "lines work, timing good for %u WPM)\n", top);
        return 1;
    }
    if (top < 5)
        printf("verdict: port and modem lines work, but the timing is too coarse for a keyed line (worst lateness "
               "%.1f ms, a dit at 5 WPM is 240 ms)\n", late_max * 1000.0);
    else
        printf("verdict: port and modem lines work; keying is usable up to %u WPM (one dit = %.1f ms, at least 4 "
               "times the worst lateness)%s\n", top, 1200.0 / top,
               wpm > top ? "; the speed tested is too fast for this machine" : "");
    return 0;
}

/* --- Self-tests --- */

/* Vectors of docs/TRANSAT-VAULT.md: passphrase "correct horse battery", 1000 iterations */
#define VAULT_PASS       "correct horse battery"
#define VAULT_MASTER_HEX "6e410031143d026d129dd0b0fa867bd2bc11d22b50db8aabcf93eb8c22c4667a"
#define VAULT_KEY_HEX    "54424b31000003e8a0a1a2a3a4a5a6a7a8a9aaabacadaeafc0c1c2c3c4c5c6c7" \
                         "c8c9cacb28952a0285f4495fb13716f520dee5fa4a4d42625313f99fb5db8f48" \
                         "d013382277c328d2d0f0f000313d051b0b1389fab345914b891064a081153ea2" \
                         "7442ffc2"
#define VAULT_ID_HEX     "54425331000003e8505152535455565758595a5b5c5d5e5f65a99d83f109fe02" \
                         "6320741cf6ffdedafdb11dcbebfe53d035c12159ded751ca"
#define VAULT_LINE       "2026-12-28 12:00:00 seq=0000002a sent=2026-12-28 12:00:00 HELLO"
#define VAULT_REC_HEX    "003f101112131415161718191a1b0967c5d5e4698edd790f20dca8dc2588d836" \
                         "43289093e77554f1ba4e95c414e0fc275ef9763127cef4f3e339829051e6b6f3" \
                         "bca0b7e979afd21981ab9cffa919c1de1707d766a14e4cf5380d2a643b"
/* Reference bytes of this implementation, checked against OpenSSL: the vault
 * of the vault.id vector, nonce 10..1b; a file holding "TransatBBS", and the
 * hand-off of a mail from eu to na, ttl 6, "HELLO" */
#define VAULT_FILE_HEX   "54424631101112131415161718191a1b5958a10700e35dea8be3cd17aff71f13" \
                         "579911c7c762772d372cd3289335d072eb8a14963d502901a982"
#define VAULT_HOF_HEX    "5442483101101112131415161718191a1b3f07f59ec0503463334e2fcbe453ee" \
                         "a6339dcb8724d6b9b794e91131fb5d5081b9ae790067d5f9dd0d305735"
#define VT_FILE          3000u

static int vault_selftest(void)
{
    static node_t nd;
    static vault_t v, v2;
    static uint8_t big[VT_FILE], sealed[VT_FILE + VFILE_OVERHEAD], piece[VT_FILE + VFILE_OVERHEAD];
    static uint8_t line[VLOG_MAX + 1], rec[VLOG_OVERHEAD + VLOG_MAX + 1], e[HOF_MAX], plain[MAX_RAW];
    const uint8_t *pass = (const uint8_t *)VAULT_PASS;
    uint8_t out[64], psk[KEY_LEN], back[KEY_LEN], salt[VSALT_LEN], nonce[NONCE_LEN], f[SKEY_LEN], g[SKEY_LEN];
    uint8_t id[VID_LEN], id2[VID_LEN], pl[ROUTE_HDR_MAX + 8], type = 0;
    size_t pn = strlen(VAULT_PASS), len, plen = 0, used = 0, hl;
    uint32_t rng = 0x5eed1234u;
    fwd_t to;
    int fail = 0;
    bool ok;

    printf("TRANSAT-VAULT\n");

    /* Key derivation (spec section 1) */
    pbkdf2_sha256((const uint8_t *)"passwd", 6, (const uint8_t *)"salt", 4, 1, out, 64);
    fail += check_hex("PBKDF2-HMAC-SHA256 RFC 7914: passwd, salt, 1", out, 64,
                      "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
                      "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783");
    pbkdf2_sha256((const uint8_t *)"Password", 8, (const uint8_t *)"NaCl", 4, 80000, out, 64);
    fail += check_hex("PBKDF2-HMAC-SHA256 RFC 7914: Password, NaCl, 80000", out, 64,
                      "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
                      "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d");
    {
        uint8_t lp[100], sl[68], u[32], t[32];          /* the plain HMAC chain, 100-byte passphrase */
        for (size_t i = 0; i < sizeof lp; i++) lp[i] = (uint8_t)test_rng(&rng);
        for (size_t i = 0; i < 64; i++) sl[i] = (uint8_t)test_rng(&rng);
        put_be32(sl + 64, 2);                           /* second block of the output */
        hmac_sha256(lp, sizeof lp, sl, 68, u);
        memcpy(t, u, 32);
        for (int k = 1; k < 5; k++) {
            hmac_sha256(lp, sizeof lp, u, 32, u);
            for (int j = 0; j < 32; j++) t[j] ^= u[j];
        }
        pbkdf2_sha256(lp, sizeof lp, sl, 64, 5, out, 64);
        fail += check("PBKDF2: long passphrase, 64-byte salt = plain HMAC chain", !memcmp(out + 32, t, 32));
    }

    /* Sealed key file (spec section 2) */
    for (unsigned i = 0; i < KEY_LEN; i++) psk[i] = (uint8_t)i;
    for (unsigned i = 0; i < VSALT_LEN; i++) salt[i] = (uint8_t)(0xa0 + i);
    for (unsigned i = 0; i < NONCE_LEN; i++) nonce[i] = (uint8_t)(0xc0 + i);
    pbkdf2_sha256(pass, pn, salt, VSALT_LEN, 1000, out, KEY_LEN);
    fail += check_hex("sealed key: master (spec vector)", out, KEY_LEN, VAULT_MASTER_HEX);
    skey_seal(psk, pass, pn, 1000, salt, nonce, f);
    fail += check_hex("sealed key: 100 file bytes (spec vector)", f, SKEY_LEN, VAULT_KEY_HEX);
    ok = hex2bin(VAULT_KEY_HEX, g, SKEY_LEN) == SKEY_LEN && skey_open(g, pass, pn, back) == VE_OK &&
         !memcmp(back, psk, KEY_LEN);
    fail += check("sealed key: the spec file opens, key 00..1f recovered", ok);
    memset(back, 0xEE, sizeof back);
    ok = skey_open(g, (const uint8_t *)"correct horse batterz", pn, back) == VE_PASS &&
         skey_open(g, pass, pn - 1, back) == VE_PASS && back[0] == 0xEE && back[31] == 0xEE;
    fail += check("sealed key: wrong passphrase rejected, nothing revealed", ok);
    ok = true;
    for (size_t i = 8; i < SKEY_LEN; i++) {             /* each byte of salt, nonce, ciphertext and tag */
        g[i] ^= (uint8_t)(1u << (i % 8));
        if (skey_open(g, pass, pn, back) != VE_PASS) ok = false;
        g[i] ^= (uint8_t)(1u << (i % 8));
    }
    put_be32(g + 4, 1001);
    ok = ok && skey_open(g, pass, pn, back) == VE_PASS;
    put_be32(g + 4, VAULT_ITER_MIN - 1);
    ok = ok && skey_open(g, pass, pn, back) == VE_ITER;
    put_be32(g + 4, VAULT_ITER_MAX + 1);
    ok = ok && skey_open(g, pass, pn, back) == VE_ITER;
    put_be32(g + 4, 1000);
    g[3] = '2';
    ok = ok && skey_open(g, pass, pn, back) == VE_FORMAT && back[0] == 0xEE;
    fail += check("sealed key: damaged salt, nonce, key, tag, count, mark rejected", ok);

    /* Vault identity and keys (spec 3.1) */
    for (unsigned i = 0; i < VSALT_LEN; i++) salt[i] = (uint8_t)(0x50 + i);
    vault_id_make(pass, pn, 1000, salt, id, &v);
    fail += check_hex("vault.id: 56 file bytes (spec vector)", id, VID_LEN, VAULT_ID_HEX);
    ok = vault_id_open(id, VID_LEN, pass, pn, &v2) == VE_OK && v2.open && v2.iter == 1000 &&
         !memcmp(v.lenc, v2.lenc, KEY_LEN) && !memcmp(v.lmac, v2.lmac, KEY_LEN) &&
         !memcmp(v.fenc, v2.fenc, KEY_LEN) && !memcmp(v.fmac, v2.fmac, KEY_LEN) &&
         !memcmp(v.henc, v2.henc, KEY_LEN) && !memcmp(v.hmac, v2.hmac, KEY_LEN) &&
         memcmp(v.lenc, v.lmac, KEY_LEN) != 0 && memcmp(v.lenc, v.fenc, KEY_LEN) != 0 &&
         memcmp(v.fenc, v.henc, KEY_LEN) != 0 && memcmp(v.fmac, v.hmac, KEY_LEN) != 0;
    fail += check("vault.id: opens with the passphrase, six distinct sub-keys", ok);
    ok = vault_id_open(id, VID_LEN, (const uint8_t *)"another passphrase", 18, &v2) == VE_PASS && !v2.open &&
         vault_id_open(id, VID_LEN - 1, pass, pn, &v2) == VE_FORMAT && vault_id_open(id, 0, pass, pn, &v2) == VE_FORMAT;
    memcpy(id2, id, VID_LEN);
    id2[12] ^= 0x04;                                    /* salt */
    ok = ok && vault_id_open(id2, VID_LEN, pass, pn, &v2) == VE_PASS;
    id2[12] ^= 0x04;
    id2[40] ^= 0x80;                                    /* check */
    ok = ok && vault_id_open(id2, VID_LEN, pass, pn, &v2) == VE_PASS;
    id2[40] ^= 0x80;
    put_be32(id2 + 4, VAULT_ITER_MAX + 1);
    ok = ok && vault_id_open(id2, VID_LEN, pass, pn, &v2) == VE_ITER;
    put_be32(id2 + 4, 1000);
    id2[0] = 't';
    ok = ok && vault_id_open(id2, VID_LEN, pass, pn, &v2) == VE_FORMAT && !v2.open;
    fail += check("vault.id: wrong passphrase, damage, size, count, mark rejected", ok);
    vault_id_make((const uint8_t *)"another passphrase", 18, 1000, salt, id2, &v2);     /* another vault */

    /* Record file of a log (spec 3.3) */
    for (unsigned i = 0; i < NONCE_LEN; i++) nonce[i] = (uint8_t)(0x10 + i);
    len = vlog_seal(&v, "inbox.log", nonce, (const uint8_t *)VAULT_LINE, strlen(VAULT_LINE), rec);
    fail += check_hex("log record: bytes (spec vector, inbox.log)", rec, len, VAULT_REC_HEX);
    ok = len == VLOG_OVERHEAD + 63 && vlog_open(&v, "inbox.log", rec, len, line, &plen, &used) == VR_OK &&
         plen == 63 && used == len && !memcmp(line, VAULT_LINE, 63);
    ok = ok && vlog_open(&v, "sent.log", rec, len, line, &plen, &used) == VR_INVALID &&
         vlog_open(&v2, "inbox.log", rec, len, line, &plen, &used) == VR_INVALID;
    fail += check("log record: round trip; other log name, other vault: tag", ok);
    ok = vlog_open(&v, "inbox.log", rec, len - 1, line, &plen, &used) == VR_TRUNCATED &&
         vlog_open(&v, "inbox.log", rec, 13, line, &plen, &used) == VR_TRUNCATED &&
         vlog_open(&v, "inbox.log", rec, 1, line, &plen, &used) == VR_TRUNCATED &&
         vlog_open(&v, "inbox.log", rec, 0, line, &plen, &used) == VR_END;
    for (size_t i = 0; i < len; i++) {                  /* any flipped bit: length, nonce, text or tag */
        rec[i] ^= (uint8_t)(1u << (i % 8));
        if (vlog_open(&v, "inbox.log", rec, sizeof rec, line, &plen, &used) == VR_OK) ok = false;
        rec[i] ^= (uint8_t)(1u << (i % 8));
    }
    put_be16(rec, VLOG_MAX + 1);
    ok = ok && vlog_open(&v, "inbox.log", rec, sizeof rec, line, &plen, &used) == VR_INVALID;
    fail += check("log record: truncated, damaged, oversized rejected", ok);
    for (size_t i = 0; i < VLOG_MAX; i++) line[i] = (uint8_t)('a' + i % 23);
    len = vlog_seal(&v, "chat.log", nonce, line, VLOG_MAX, rec);
    memset(line, 0, sizeof line);
    ok = len == VLOG_OVERHEAD + VLOG_MAX && vlog_open(&v, "chat.log", rec, len, line, &plen, &used) == VR_OK &&
         plen == VLOG_MAX && line[0] == 'a' && line[VLOG_MAX - 1] == (uint8_t)('a' + (VLOG_MAX - 1) % 23) &&
         vlog_seal(&v, "chat.log", nonce, line, VLOG_MAX + 1, rec) == 0;
    len = vlog_seal(&v, "chat.log", nonce, line, 0, rec);
    ok = ok && len == VLOG_OVERHEAD && vlog_open(&v, "chat.log", rec, len, line, &plen, &used) == VR_OK && plen == 0;
    fail += check("log record: empty line, 8192-byte line; longer refused", ok);

    /* Sealed file (spec 3.4) */
    len = vfile_seal_nonce(&v, nonce, (const uint8_t *)"TransatBBS", 10, piece);
    fail += check_hex("sealed file: reference bytes (nonce 10..1b)", piece, len, VAULT_FILE_HEX);
    for (size_t i = 0; i < VT_FILE; i++) big[i] = (uint8_t)test_rng(&rng);
    len = vfile_seal_nonce(&v, nonce, big, VT_FILE, sealed);
    ok = len == VT_FILE + VFILE_OVERHEAD && !memcmp(sealed, "TBF1", 4) && !memcmp(sealed + 4, nonce, NONCE_LEN);
    chacha20_xor(v.fenc, 1, nonce, big, piece, VT_FILE);                /* one stream, block counter from 1 */
    ok = ok && !memcmp(piece, sealed + VFILE_HDR, VT_FILE);
    memset(piece, 0, sizeof piece);
    vfile_header(nonce, piece);
    for (size_t b = (VT_FILE + FILE_BLOCK - 1) / FILE_BLOCK; b-- > 0;) {    /* file blocks, last one first */
        size_t off = b * FILE_BLOCK, bl = VT_FILE - off < FILE_BLOCK ? VT_FILE - off : FILE_BLOCK;
        vfile_xor(&v, nonce, off, big + off, piece + VFILE_HDR + off, bl);
    }
    ok = ok && !memcmp(piece, sealed, VFILE_HDR + VT_FILE);
    memset(piece + VFILE_HDR, 0, VT_FILE);
    for (size_t off = 0, step = 1; off < VT_FILE; off += step, step = step * 3 + 1) {  /* odd offsets and sizes */
        size_t bl = VT_FILE - off < step ? VT_FILE - off : step;
        vfile_xor(&v, nonce, off, big + off, piece + VFILE_HDR + off, bl);
    }
    ok = ok && !memcmp(piece, sealed, VFILE_HDR + VT_FILE);
    fail += check("sealed file: blocks written at any offset, in any order", ok);
    memcpy(piece, sealed, len);
    ok = vfile_open(&v, piece, len, &plen) && plen == VT_FILE && !memcmp(piece + VFILE_HDR, big, VT_FILE);
    len = vfile_seal_nonce(&v, nonce, big, 0, piece);
    ok = ok && len == VFILE_OVERHEAD && vfile_open(&v, piece, len, &plen) && plen == 0;
    fail += check("sealed file: tag checked, content recovered; empty file", ok);
    len = VT_FILE + VFILE_OVERHEAD;
    ok = true;
    {
        const size_t at[] = { 0, 5, VFILE_HDR, 1000, len - MAC_LEN - 1, len - MAC_LEN, len - 1 };
        for (size_t i = 0; i < sizeof at / sizeof at[0]; i++) {         /* mark, nonce, content, tag */
            memcpy(piece, sealed, len);
            piece[at[i]] ^= 0x20;
            if (vfile_open(&v, piece, len, &plen)) ok = false;
        }
    }
    memcpy(piece, sealed, len);
    ok = ok && !vfile_open(&v, piece, len - 1, &plen) && !vfile_open(&v, piece, len - MAC_LEN, &plen) &&
         !vfile_open(&v, piece, VFILE_OVERHEAD - 1, &plen) && !vfile_open(&v, piece, 0, &plen) &&
         !vfile_open(&v2, piece, len, &plen) && !memcmp(piece, sealed, len);
    fail += check("sealed file: damage, cut, no tag (.part), other vault rejected", ok);

    /* Relay hand-off (spec section 4, TRANSAT-NET 4.2) */
    memset(&nd, 0, sizeof nd);
    memset(&to, 0, sizeof to);
    nd.vault = v;
    to.sealed = true;
    memcpy(to.henc, v.henc, KEY_LEN);
    memcpy(to.hmac, v.hmac, KEY_LEN);
    hl = route_put(pl, 6, "eu", "na");
    memcpy(pl + hl, "HELLO", 5);
    len = hof_seal(v.henc, v.hmac, nonce, T_MAIL, pl, hl + 5, e);
    fail += check_hex("sealed hand-off: reference bytes (eu to na, HELLO)", e, len, VAULT_HOF_HEX);
    len = handoff_write(&to, T_MAIL, pl, hl + 5, e);
    ok = len == hl + 5 + HOF_SEALED_MIN && !memcmp(e, "TBH1\x01", 5) &&
         handoff_read(&nd, e, len, &type, plain, &plen) == HO_OK && type == T_MAIL && plen == hl + 5 &&
         !memcmp(plain, pl, plen);
    for (size_t i = 0; i + 5 <= len; i++)
        if (!memcmp(e + i, "HELLO", 5)) ok = false;
    hmac_sha256(v.hmac, KEY_LEN, e, len - MAC_LEN, out);                /* the tag, with the target's key */
    chacha20_xor(v.henc, 1, e + 5, e + 5 + NONCE_LEN, back, 1);
    ok = ok && !memcmp(out, e + len - MAC_LEN, MAC_LEN) && back[0] == T_MAIL;
    fail += check("sealed hand-off: keys of the target vault, round trip", ok);
    ok = handoff_read(NULL, e, len, &type, plain, &plen) == HO_SEALED;  /* a clear station */
    nd.vault = v2;
    ok = ok && handoff_read(&nd, e, len, &type, plain, &plen) == HO_TAG;        /* another passphrase */
    nd.vault = v;
    e[len / 2] ^= 0x01;
    ok = ok && handoff_read(&nd, e, len, &type, plain, &plen) == HO_TAG;
    e[len / 2] ^= 0x01;
    ok = ok && handoff_read(&nd, e, len - 1, &type, plain, &plen) == HO_TAG &&
         handoff_read(&nd, e, HOF_SEALED_MIN - 1, &type, plain, &plen) == HO_FORMAT;
    len = hof_seal(v.henc, v.hmac, nonce, T_ACK, pl, hl + 5, e);        /* a type that is never handed over */
    ok = ok && handoff_read(&nd, e, len, &type, plain, &plen) == HO_FORMAT;
    len = handoff_write(NULL, T_MAIL, pl, hl + 5, e);                   /* clear entry in the outbox of a vault */
    ok = ok && handoff_read(&nd, e, len, &type, plain, &plen) == HO_CLEAR &&
         handoff_read(NULL, e, len, &type, plain, &plen) == HO_OK;
    memset(plain, 'x', MAX_RAW);
    len = hof_seal(v.henc, v.hmac, nonce, T_FILE_BLOCK, plain, MAX_RAW, e);
    ok = ok && len == MAX_RAW + HOF_SEALED_MIN && len <= HOF_MAX &&
         handoff_read(&nd, e, len, &type, plain, &plen) == HO_OK && plen == MAX_RAW && type == T_FILE_BLOCK;
    fail += check("sealed hand-off: damage, other passphrase, clear entry refused", ok);

    secure_zero(&nd.vault, sizeof nd.vault);
    secure_zero(&v, sizeof v);
    secure_zero(&v2, sizeof v2);
    secure_zero(&to, sizeof to);
    secure_zero(psk, sizeof psk);
    secure_zero(back, sizeof back);
    return fail;
}

/* ====================================================================
 * 22. TRANSAT-WEB (docs/TRANSAT-WEB.md): light pages over the slow link
 *     and the local web gateway.
 *     A page is 1 to 4096 bytes of text in a line-based markup. It is
 *     asked for with a web-get frame (type 10) and travels as web-page
 *     frames (type 11): parts of 512 bytes, each with the CRC-16 of the
 *     whole page. Published pages: data_ID/www/NAME.gmi. Received pages:
 *     data_ID/web/STATION/NAME.gmi (sealed files in a vault).
 *     --web PORT: a small HTTP/1.1 server on 127.0.0.1, inside the poll
 *     loop of the station, for a browser on the same machine.
 * ==================================================================== */

#define WEB_PATH_MAX 104u           /* "data_ID/web/STATION/NAME.gmi.tbv" and room */
#define WEB_LIST_MAX 200u           /* pages listed by the console and by the gateway */
#define WEB_OUT_MAX  (512u * 1024u) /* largest response of the gateway */
#define WEB_LINE_MAX 1400u          /* bytes of a log entry shown by the gateway */
#define WEB_MSGS     20u            /* received messages shown by the gateway */
#define WEB_SENT     5u             /* sent entries shown by the gateway */
#define WEB_TAIL     (256u * 1024u) /* a clear log is read from this far before its end */

/* --- Pages (spec section 1): names, markup --- */

static bool page_name_valid(const char *s, size_t len)
{
    if (len < 1 || len > WEB_NAME_MAX) return false;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) return false;
    }
    return true;
}

/* Bytes of the well-formed UTF-8 sequence at s (1 to 4), 0 when there is none */
static size_t utf8_seq(const uint8_t *s, size_t left)
{
    uint8_t c = s[0];
    if (c < 0x80) return 1;
    size_t need = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : 2;
    if (c < 0xC2 || c > 0xF4 || left < need) return 0;
    for (size_t i = 1; i < need; i++)
        if ((s[i] & 0xC0) != 0x80) return 0;
    if ((c == 0xE0 && s[1] < 0xA0) || (c == 0xED && s[1] > 0x9F)) return 0;     /* overlong, surrogate */
    if ((c == 0xF0 && s[1] < 0x90) || (c == 0xF4 && s[1] > 0x8F)) return 0;     /* overlong, above U+10FFFF */
    return need;
}

/* A page is 1 to 4096 bytes of UTF-8 text. Returns NULL, or why the text is refused. */
static const char *page_text_check(const uint8_t *t, size_t len)
{
    if (len < 1) return "the page is empty";
    if (len > WEB_PAGE_MAX) return "the page is longer than 4096 bytes";
    for (size_t i = 0; i < len;) {
        size_t k = t[i] ? utf8_seq(t + i, len - i) : 0;
        if (!k) return "the page is not UTF-8 text";
        i += k;
    }
    return NULL;
}

enum { GL_TEXT = 0, GL_BLANK, GL_H1, GL_H2, GL_H3, GL_ITEM, GL_QUOTE, GL_LINK, GL_PRE_ON, GL_PRE_OFF, GL_PRE };

typedef struct {                    /* one line of the markup (spec 1.1) */
    int            kind;
    const uint8_t *text;            /* heading, item, quotation, paragraph, preformatted line, label of a link */
    size_t         len;
    const uint8_t *target;          /* GL_LINK */
    size_t         tlen;
} gline_t;

typedef struct {
    const uint8_t *p;
    size_t         left;
    bool           pre;             /* inside a preformatted block */
} gparse_t;

static bool gmi_blank(uint8_t c) { return c == ' ' || c == '\t'; }

/* Next line of a page; false at the end. A line ends with LF or CR LF. */
static bool gmi_next(gparse_t *g, gline_t *l)
{
    if (g->left == 0) return false;
    const uint8_t *s = g->p, *nl = memchr(s, '\n', g->left);
    size_t len = nl ? (size_t)(nl - s) : g->left, skip = 0;
    g->p += len + (nl ? 1u : 0u);
    g->left -= len + (nl ? 1u : 0u);
    if (len > 0 && s[len - 1] == '\r') len--;
    memset(l, 0, sizeof *l);
    l->text = s;
    if (len >= 3 && !memcmp(s, "```", 3)) {
        l->kind = g->pre ? GL_PRE_OFF : GL_PRE_ON;
        g->pre = !g->pre;
        return true;
    }
    l->len = len;
    if (g->pre) {
        l->kind = GL_PRE;
        return true;
    }
    if (len == 0) {
        l->kind = GL_BLANK;
        return true;
    }
    if (len >= 4 && !memcmp(s, "### ", 4)) {
        l->kind = GL_H3;
        skip = 4;
    } else if (len >= 3 && !memcmp(s, "## ", 3)) {
        l->kind = GL_H2;
        skip = 3;
    } else if (len >= 2 && !memcmp(s, "# ", 2)) {
        l->kind = GL_H1;
        skip = 2;
    } else if (len >= 2 && !memcmp(s, "* ", 2)) {
        l->kind = GL_ITEM;
        skip = 2;
    } else if (len >= 2 && !memcmp(s, "> ", 2)) {
        l->kind = GL_QUOTE;
        skip = 2;
    } else if (len >= 2 && !memcmp(s, "=>", 2)) {       /* "=> TARGET LABEL", the label is optional */
        size_t i = 2;
        while (i < len && gmi_blank(s[i])) i++;
        size_t t0 = i;
        while (i < len && !gmi_blank(s[i])) i++;
        if (i > t0) {
            l->kind = GL_LINK;
            l->target = s + t0;
            l->tlen = i - t0;
            while (i < len && gmi_blank(s[i])) i++;
            skip = i;
        }
    }
    l->text = s + skip;
    l->len = len - skip;
    return true;
}

enum { GT_OTHER = 0, GT_PAGE, GT_REMOTE };

/* Target of a link: NAME (a page of the same station), @STATION/NAME (a
 * page of another station), anything else (shown as text, never fetched) */
static int gmi_target(const uint8_t *t, size_t tl, char station[ID_MAX + 1], char name[WEB_NAME_MAX + 1])
{
    const char *s = (const char *)t;
    station[0] = name[0] = '\0';
    if (page_name_valid(s, tl)) {
        memcpy(name, s, tl);
        name[tl] = '\0';
        return GT_PAGE;
    }
    const char *slash = tl >= 4 && s[0] == '@' ? memchr(s + 1, '/', tl - 1) : NULL;
    if (!slash) return GT_OTHER;
    size_t sl = (size_t)(slash - s) - 1, nl = tl - sl - 2;
    if (!id_valid(s + 1, sl) || !page_name_valid(slash + 1, nl)) return GT_OTHER;
    memcpy(station, s + 1, sl);
    station[sl] = '\0';
    memcpy(name, slash + 1, nl);
    name[nl] = '\0';
    return GT_REMOTE;
}

typedef struct {                    /* bounded text, always terminated; what does not fit is dropped */
    char  *p;
    size_t len, cap;
} sbuf_t;

static void sb_put(sbuf_t *b, const char *s, size_t n)
{
    size_t room = b->cap - 1 - b->len;
    if (n > room) n = room;
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

static void sb_str(sbuf_t *b, const char *s) { sb_put(b, s, strlen(s)); }

/* Text for the console: a tab becomes a space, other control characters '?' */
static void sb_clean(sbuf_t *b, const uint8_t *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        char c = s[i] == '\t' ? ' ' : (s[i] < 0x20 || s[i] == 0x7F) ? '?' : (char)s[i];
        sb_put(b, &c, 1);
    }
}

/* A page as console lines behind a margin of two spaces: headings of level
 * 1 and 2 underlined, "*" items, ">" quotations, preformatted lines behind
 * "|", links as "label -> target". out (cap >= 1) is terminated; returns its length. */
static size_t gmi_console(const uint8_t *text, size_t len, char *out, size_t cap)
{
    gparse_t g = { text, len, false };
    gline_t l;
    sbuf_t b = { out, 0, cap };
    out[0] = '\0';
    while (gmi_next(&g, &l)) {
        switch (l.kind) {
        case GL_PRE_ON: case GL_PRE_OFF: continue;
        case GL_BLANK: sb_str(&b, "\n");     continue;
        case GL_ITEM:  sb_str(&b, "    * "); break;
        case GL_QUOTE: sb_str(&b, "    > "); break;
        case GL_PRE:   sb_str(&b, "  | ");   break;
        default:       sb_str(&b, "  ");     break;
        }
        if (l.kind == GL_LINK) {
            sb_clean(&b, l.text, l.len);
            sb_str(&b, l.len ? " -> " : "-> ");
            sb_clean(&b, l.target, l.tlen);
        } else {
            sb_clean(&b, l.text, l.len);
        }
        sb_str(&b, "\n");
        if (l.kind == GL_H1 || l.kind == GL_H2) {       /* as wide as the heading, in characters */
            sb_str(&b, "  ");
            for (size_t i = 0; i < l.len; i++)
                if ((l.text[i] & 0xC0) != 0x80) sb_str(&b, l.kind == GL_H1 ? "=" : "-");
            sb_str(&b, "\n");
        }
    }
    return b.len;
}

/* --- Page files: data_ID/www/NAME.gmi (published, always in clear) and
 *     data_ID/web/STATION/NAME.gmi (received; NAME.gmi.tbv, a sealed file, in a vault) --- */

typedef struct {
    char     station[ID_MAX + 1];   /* "" = a published page */
    char     name[WEB_NAME_MAX + 1];
    uint32_t size;
} pent_t;

/* station NULL: a published page */
static void page_path(const node_t *n, const char *station, const char *name, char out[WEB_PATH_MAX])
{
    if (!station) snprintf(out, WEB_PATH_MAX, "%s/www/%.24s.gmi", n->dir, name);
    else snprintf(out, WEB_PATH_MAX, "%s/web/%.16s/%.24s.gmi%s", n->dir, station, name, n->vault.open ? ".tbv" : "");
}

static bool page_exists(const node_t *n, const char *station, const char *name)
{
    char path[WEB_PATH_MAX];
    struct stat st;
    page_path(n, station, name, path);
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode);
}

/* The text of a page into text (WEB_PAGE_MAX bytes). Returns its size; 0:
 * no such page, or an empty or oversized file, or a sealed file that does
 * not open. */
static size_t page_load(const node_t *n, const char *station, const char *name, uint8_t *text)
{
    char path[WEB_PATH_MAX];
    size_t len = 0, plen = 0;
    bool sealed = station && n->vault.open;
    page_path(n, station, name, path);
    uint8_t *d = file_read_all(path, WEB_PAGE_MAX + (sealed ? VFILE_OVERHEAD : 0u), &len);
    if (!d) return 0;
    const uint8_t *src = d;
    plen = len;
    if (sealed) {
        if (!vfile_open(&n->vault, d, len, &plen)) plen = 0;
        src = d + VFILE_HDR;
    }
    if (plen > WEB_PAGE_MAX) plen = 0;
    if (plen) memcpy(text, src, plen);
    secure_zero(d, len);
    free(d);
    return plen;
}

/* A whole file written atomically, mode 0600: tmp, fsync, rename, then the
 * directory. Returns 0, or -1 (errno). */
static int file_put_atomic(const char *dir, const char *tmp, const char *path, const uint8_t *d, size_t len)
{
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    bool ok = write_all_fd(fd, d, len) == 0 && fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    if (!ok || rename(tmp, path) != 0) {
        int e = errno;
        unlink(tmp);
        errno = e;
        return -1;
    }
    int dfd = open(dir, O_RDONLY);
    if (dfd >= 0) {
        fsync(dfd);
        close(dfd);
    }
    return 0;
}

/* The pages of one directory: NAME.gmi, or NAME.gmi.tbv when sealed. The
 * first cap entries go to out; *count and *bytes grow. */
static void page_dir_list(const char *dpath, const char *station, bool sealed, pent_t *out, size_t cap,
                          size_t *count, uint64_t *bytes)
{
    const char *ext = sealed ? ".gmi.tbv" : ".gmi";
    size_t el = strlen(ext);
    char path[WEB_PATH_MAX + 40], name[WEB_NAME_MAX + 1];
    struct stat st;
    DIR *d = opendir(dpath);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        const char *nm = de->d_name;
        size_t l = strlen(nm);
        if (l <= el || strcmp(nm + l - el, ext) != 0 || !page_name_valid(nm, l - el)) continue;
        memcpy(name, nm, l - el);
        name[l - el] = '\0';
        snprintf(path, sizeof path, "%.60s/%s%s", dpath, name, ext);
        if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        uint64_t sz = (uint64_t)st.st_size;
        if (sealed) sz = sz > VFILE_OVERHEAD ? sz - VFILE_OVERHEAD : 0;
        *bytes += sz;
        if (*count < cap) {
            pent_t *e = &out[*count];
            snprintf(e->station, sizeof e->station, "%.16s", station);
            memcpy(e->name, name, sizeof e->name);
            e->size = sz > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)sz;
        }
        (*count)++;
    }
    closedir(d);
}

static int pent_cmp(const void *a, const void *b)
{
    const pent_t *x = a, *y = b;
    int c = strcmp(x->station, y->station);
    return c ? c : strcmp(x->name, y->name);
}

/* The published pages, or the received ones of every station. Up to cap
 * entries are stored in out, sorted; returns how many pages there are and
 * adds their sizes to *bytes. */
static size_t page_list(const node_t *n, bool received, pent_t *out, size_t cap, uint64_t *bytes)
{
    char dpath[40], sub[64];
    size_t count = 0;
    *bytes = 0;
    if (!received) {
        snprintf(dpath, sizeof dpath, "%s/www", n->dir);
        page_dir_list(dpath, "", false, out, cap, &count, bytes);
    } else {
        snprintf(dpath, sizeof dpath, "%s/web", n->dir);
        DIR *d = opendir(dpath);
        struct dirent *de;
        while (d && (de = readdir(d)) != NULL) {
            size_t l = strlen(de->d_name);
            if (!id_valid(de->d_name, l)) continue;
            snprintf(sub, sizeof sub, "%s/%.16s", dpath, de->d_name);
            page_dir_list(sub, de->d_name, n->vault.open, out, cap, &count, bytes);
        }
        if (d) closedir(d);
    }
    if (out && count > 1) qsort(out, count < cap ? count : cap, sizeof *out, pent_cmp);
    return count;
}

/* "page publish" and bbs.page_publish: data_ID/www/NAME.gmi, replaced atomically. Returns 0, or -1 with *why. */
static int page_publish(node_t *n, const char *name, const uint8_t *text, size_t len, const char **why)
{
    char dir[40], path[WEB_PATH_MAX], tmp[WEB_PATH_MAX + 8];
    *why = page_name_valid(name, strlen(name)) ? page_text_check(text, len) : "invalid page name: [a-z0-9_-]{1,24}";
    if (*why) return -1;
    snprintf(dir, sizeof dir, "%s/www", n->dir);
    mkdir(dir, 0700);
    page_path(n, NULL, name, path);
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    if (file_put_atomic(dir, tmp, path, text, len) != 0) {
        *why = strerror(errno);
        return -1;
    }
    return 0;
}

enum { PS_OK = 0, PS_FULL, PS_ERROR };

/* A received page, durably, in place of an older copy. The received pages
 * of a station hold at most WEB_CACHE_MAX bytes in total (spec section 1). */
static int page_store(node_t *n, const char *station, const char *name, const uint8_t *text, size_t len,
                      char path[WEB_PATH_MAX])
{
    static uint8_t sealed[WEB_PAGE_MAX + VFILE_OVERHEAD];
    char dir[64], tmp[WEB_PATH_MAX + 8];
    struct stat st;
    uint64_t total = 0, old = 0;
    const uint8_t *d = text;
    size_t dl = len;
    page_path(n, station, name, path);
    page_list(n, true, NULL, 0, &total);
    if (lstat(path, &st) == 0 && S_ISREG(st.st_mode)) {
        old = (uint64_t)st.st_size;
        if (n->vault.open) old = old > VFILE_OVERHEAD ? old - VFILE_OVERHEAD : 0;
    }
    if (total - (old < total ? old : total) + len > WEB_CACHE_MAX) return PS_FULL;
    snprintf(dir, sizeof dir, "%s/web", n->dir);
    mkdir(dir, 0700);
    snprintf(dir, sizeof dir, "%s/web/%.16s", n->dir, station);
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) return PS_ERROR;
    if (n->vault.open) {
        dl = vfile_seal(&n->vault, text, len, sealed);
        d = sealed;
    }
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    return file_put_atomic(dir, tmp, path, d, dl) == 0 ? PS_OK : PS_ERROR;
}

/* --- web-page plaintext (spec section 2):
 *     status | part | parts | CRC-16 of the whole page (BE) | nlen | NAME | DATA --- */

typedef struct {
    uint8_t        status, part, parts;
    uint16_t       crc;
    char           name[WEB_NAME_MAX + 1];
    const uint8_t *data;
    size_t         dlen;
} wpart_t;

/* Builds a part into out (WEB_PART_LEN bytes). Returns its length, 0 when a field is invalid. */
static size_t wpart_put(uint8_t *out, unsigned status, unsigned part, unsigned parts, uint16_t crc,
                        const char *name, const uint8_t *data, size_t dlen)
{
    size_t nl = strlen(name);
    if (!page_name_valid(name, nl) || status > 2 || parts < 1 || parts > WEB_PARTS_MAX || part >= parts) return 0;
    if (status ? dlen != 0 : dlen < 1 || dlen > WEB_PART || (part + 1 < parts && dlen != WEB_PART)) return 0;
    out[0] = (uint8_t)status;
    out[1] = (uint8_t)part;
    out[2] = (uint8_t)parts;
    put_be16(out + 3, crc);
    out[5] = (uint8_t)nl;
    memcpy(out + 6, name, nl);
    if (dlen) memcpy(out + 6 + nl, data, dlen);
    return 6 + nl + dlen;
}

/* Returns 0, or -1 when the plaintext is malformed (spec section 2) */
static int wpart_parse(const uint8_t *p, size_t len, wpart_t *w)
{
    memset(w, 0, sizeof *w);
    if (len < 6) return -1;
    size_t nl = p[5];
    if (len < 6 + nl || !page_name_valid((const char *)p + 6, nl)) return -1;
    w->status = p[0];
    w->part = p[1];
    w->parts = p[2];
    w->crc = get_be16(p + 3);
    w->dlen = len - 6 - nl;
    w->data = p + 6 + nl;
    if (w->status > 2 || w->parts < 1 || w->parts > WEB_PARTS_MAX || w->part >= w->parts) return -1;
    if (w->status ? w->dlen != 0
                  : w->dlen < 1 || w->dlen > WEB_PART || (w->part + 1u < w->parts && w->dlen != WEB_PART)) return -1;
    memcpy(w->name, p + 6, nl);
    return 0;
}

/* --tg-encode web-get NAME | web-page NAME TEXT...: the plaintext into out
 * (WEB_PART_LEN bytes); the page text is one part, status 0. Returns its length, 0 when invalid. */
static size_t tg_web_body(uint8_t type, const char *text, uint8_t *out)
{
    char name[WEB_NAME_MAX + 1];
    size_t nl = strcspn(text, " ");
    if (!page_name_valid(text, nl)) return 0;
    memcpy(name, text, nl);
    name[nl] = '\0';
    const char *body = text + nl;
    while (*body == ' ') body++;
    size_t bl = strlen(body);
    if (type == T_WEB_GET) {
        if (bl) return 0;
        memcpy(out, name, nl);
        return nl;
    }
    return wpart_put(out, 0, 0, 1, crc16_ccitt((const uint8_t *)body, bl), name, (const uint8_t *)body, bl);
}

/* --- Assembler (spec section 4): up to 4 pages at a time, each identified
 *     by its source station and its name; memory only --- */

enum { WA_MORE = 0, WA_DONE, WA_CRC, WA_STATUS };

static void wasm_drop(wasm_t *a)
{
    secure_zero(a, sizeof *a);
}

/* One well-formed part from station. WA_DONE: the page is whole and its
 * CRC-16 is right, it is in page (WEB_PAGE_MAX bytes) with *plen bytes.
 * WA_CRC: every part came and the CRC is wrong. WA_STATUS: a part with
 * status 1 or 2, the assembly of that page is discarded. dropped (42 bytes)
 * names the assembly that made room for a fifth page, else it is "". */
static int wasm_feed(wasm_t *tab, unsigned long *clock, const char *station, const wpart_t *w, uint8_t *page,
                     size_t *plen, char *dropped)
{
    wasm_t *a = NULL;
    *plen = 0;
    dropped[0] = '\0';
    for (unsigned i = 0; i < WEB_ASM_MAX; i++)
        if (tab[i].used && !strcmp(tab[i].station, station) && !strcmp(tab[i].name, w->name)) a = &tab[i];
    if (w->status != 0) {
        if (a) wasm_drop(a);
        return WA_STATUS;
    }
    if (a && (a->crc != w->crc || a->parts != w->parts)) wasm_drop(a);      /* another version: start again */
    if (!a) {
        a = &tab[0];
        for (unsigned i = 0; i < WEB_ASM_MAX; i++) {
            if (!tab[i].used) {
                a = &tab[i];
                break;
            }
            if (tab[i].stamp < a->stamp) a = &tab[i];
        }
        if (a->used) snprintf(dropped, ID_MAX + WEB_NAME_MAX + 2, "%s/%s", a->station, a->name);
        wasm_drop(a);
    }
    if (!a->used) {
        a->used = true;
        snprintf(a->station, sizeof a->station, "%.16s", station);
        memcpy(a->name, w->name, sizeof a->name);
        a->crc = w->crc;
        a->parts = w->parts;
    }
    a->stamp = ++*clock;
    memcpy(a->data + (size_t)w->part * WEB_PART, w->data, w->dlen);
    a->got |= (uint8_t)(1u << w->part);
    if (w->part + 1u == w->parts) a->last_len = (uint16_t)w->dlen;
    if (a->got != (uint8_t)((1u << a->parts) - 1u)) return WA_MORE;
    size_t total = (size_t)(a->parts - 1u) * WEB_PART + a->last_len;
    int rc = crc16_ccitt(a->data, total) == a->crc ? WA_DONE : WA_CRC;
    if (rc == WA_DONE) {
        memcpy(page, a->data, total);
        *plen = total;
    }
    wasm_drop(a);
    return rc;
}

/* --- Asking, answering, pushing (spec section 3) --- */

/* The name a station has here when its pages are not routed: --peer, or "peer" */
static const char *page_line_station(const node_t *n)
{
    return n->peer[0] ? n->peer : "peer";
}

/* Queues a web-get for the page name of station (NULL: not routed, the
 * station at the other end of the line answers); on a hub, hands it to the
 * line that leads to station (spec 4.5). Returns false with *why; *seq
 * (optional): the sequence number, 0 when handed over. */
static bool page_ask(node_t *n, const char *station, const char *name, uint32_t *seq, const char **why)
{
    uint8_t pl[ROUTE_HDR_MAX + WEB_NAME_MAX];
    char to[32] = "";
    size_t nl = strlen(name), hl = 0;
    unsigned sel[FWD_MAX], k;
    bool line = true;
    *why = NULL;
    if (seq) *seq = 0;
    if (!page_name_valid(name, nl)) *why = "invalid page name: [a-z0-9_-]{1,24}";
    else if (station && route_all(station)) *why = "a page is asked from one station: * is refused";
    else if (station && !strcmp(station, n->id)) *why = "the station asked is this station";
    else if (station && !(hl = route_put(pl, n->ttl, n->id, station))) *why = "invalid station name";
    if (*why) return false;
    memcpy(pl + hl, name, nl);
    if (station) snprintf(to, sizeof to, " to=%s", station);
    k = route_plan(n, station, sel, &line);
    if (!line) {
        bool ok = route_handoff(n, sel, k, T_WEB_GET, pl, hl + nl, why);
        secure_zero(pl, sizeof pl);
        if (!ok) return false;
        con("[page] %s/%s asked: web-get handed to %s/outbox (the line that leads there), ttl %u; the answer arrives "
            "at that process", station, name, n->fwd[sel[0]].dir, n->ttl);
        log_line(n, "sent.log", "web-get via=%s%s %s", n->fwd[sel[0]].dir, to, name);
        return true;
    }
    spool_item_t *it = spool_add(n, T_WEB_GET, station ? FLAG_ROUTED : 0, pl, hl + nl);
    secure_zero(pl, sizeof pl);
    if (!it) {
        *why = "spool full, or the frame could not be stored";
        return false;
    }
    con("[page] %s/%s asked: web-get seq=%08" PRIx32 " p%u queued%s%s, frame %u B", station ? station :
        page_line_station(n), name, it->seq, it->prio, station ? " for " : "", station ? station : "", it->len);
    log_line(n, "sent.log", "web-get seq=%08" PRIx32 "%s %s", it->seq, to, name);
    if (n->morse || n->mode == MODE_PAPER) morse_queued(n, it);
    if (seq) *seq = it->seq;
    return true;
}

/* True while a web-page frame of this station for the page name and the
 * station dest (NULL: the other end of the line) is still in the spool.
 * The spool holds ciphertext: the frames are opened with the sending keys. */
static bool page_in_spool(const node_t *n, const char *name, const char *dest)
{
    uint8_t plain[MAX_RAW];
    bool found = false;
    for (const spool_item_t *it = n->spool; it && !found; it = it->next) {
        frame_hdr_t h;
        route_t rt;
        wpart_t w;
        size_t hl = 0;
        if (it->type != T_WEB_PAGE || frame_header_parse(it->frame, &h) != 0) continue;
        if (((h.flags & FLAG_ROUTED) != 0) != (dest != NULL) || frame_open(&n->ktx, it->frame, &h, plain) != 0) continue;
        if (dest) {
            if (route_parse(plain, h.rawlen, &rt) != 0 || strcmp(rt.dest, dest) != 0 || strcmp(rt.origin, n->id) != 0)
                continue;
            hl = rt.hlen;
        }
        found = wpart_parse(plain + hl, h.rawlen - hl, &w) == 0 && !strcmp(w.name, name);
    }
    secure_zero(plain, sizeof plain);
    return found;
}

/* Queues a page as web-page frames: its parts (status 0), or one frame
 * without data (status 1 or 2). dest NULL: not routed. how: PQ_LINE, the own
 * line; PQ_OFFICE, an answer to a request a sibling process handed over goes
 * back through the relay office when the forwarding table has an entry for
 * dest; PQ_START, a page pushed from here leaves like any message that
 * starts here (route_plan). All or nothing in the spool. Returns the number
 * of frames, 0 when nothing could be queued. */
enum { PQ_LINE, PQ_OFFICE, PQ_START };
static unsigned page_queue(node_t *n, const char *dest, int how, unsigned status, const char *name,
                           const uint8_t *text, size_t len)
{
    uint8_t pl[ROUTE_HDR_MAX + WEB_PART_LEN];
    unsigned parts = status ? 1u : (unsigned)((len + WEB_PART - 1u) / WEB_PART), sel[FWD_MAX], ns = 0, done = 0;
    uint16_t crc = status ? 0 : crc16_ccitt(text, len);
    size_t hl = dest ? route_put(pl, n->ttl, n->id, dest) : 0, letters = 0;
    bool line = true;
    if ((dest && !hl) || parts < 1 || parts > WEB_PARTS_MAX) return 0;
    if (how == PQ_START) ns = route_plan(n, dest, sel, &line);
    else if (how == PQ_OFFICE && dest && (ns = fwd_select(n->fwd, n->nfwd, dest, sel)) != 0) line = false;
    bool est = line && (n->morse || n->mode == MODE_PAPER);
    double air = 0;
    if (line && (!spool_room(n, parts, (size_t)parts * (FRAME_OVERHEAD + hl + 6u + WEB_NAME_MAX) + len) ||
                 !spool_window(n, parts)))
        return 0;
    for (unsigned i = 0; i < parts; i++) {
        size_t off = (size_t)i * WEB_PART, dl = status ? 0 : len - off < WEB_PART ? len - off : WEB_PART;
        size_t bl = wpart_put(pl + hl, status, i, parts, crc, name, status ? NULL : text + off, dl);
        bool ok = bl != 0;
        for (unsigned k = 0; k < ns && ok; k++)
            ok = handoff_store(n, &n->fwd[sel[k]], T_WEB_PAGE, pl, hl + bl) == 0;
        if (ok && line) {
            spool_item_t *it = spool_add(n, T_WEB_PAGE, dest ? FLAG_ROUTED : 0, pl, hl + bl);
            ok = it != NULL;
            if (ok && est) air += morse_item_air(n, it, &letters);
        }
        if (!ok) break;
        done++;
    }
    secure_zero(pl, sizeof pl);
    if (done != parts) return 0;
    if (est)
        con("[morse] page %s: %u frame(s), %zu letters, about %.0f s at %u WPM", name, parts, letters, air, n->wpm);
    return parts;
}

/* A web-get was delivered here: the page, or status 1 (no such page) or 2
 * (invalid name), goes back to the origin of a routed request, not routed
 * otherwise. p is the body of the frame: NAME. */
static void web_get_in(node_t *n, uint32_t seq, const uint8_t *p, size_t len, const route_t *rt)
{
    static uint8_t text[WEB_PAGE_MAX];
    char name[WEB_NAME_MAX + 1];
    const char *dest = rt ? rt->origin : NULL, *from = rt ? rt->origin : page_line_station(n);
    bool valid = page_name_valid((const char *)p, len), office = rt && rt->via[0];
    size_t tl = 0, nl = len < WEB_NAME_MAX ? len : WEB_NAME_MAX;
    unsigned q;
    if (rt && route_all(rt->dest)) {
        con("[page] seq=%08" PRIx32 " web-get from %s to every station: ignored (a page is asked from one station)",
            seq, from);
        return;
    }
    for (size_t i = 0; i < nl; i++) name[i] = page_name_valid((const char *)p + i, 1) ? (char)p[i] : '_';
    if (nl == 0) name[nl++] = '_';                      /* the answer names a page: what cannot be a name is "_" */
    name[nl] = '\0';
    if (page_in_spool(n, name, dest)) {
        con("[page] %s asked by %s again: ignored, parts of the earlier answer are still in the spool", name, from);
        return;
    }
    if (!valid) {
        n->st.w_dropped++;
        q = page_queue(n, dest, office ? PQ_OFFICE : PQ_LINE, 2, name, NULL, 0);
        con("[page] seq=%08" PRIx32 " web-get from %s: invalid page name%s", seq, from,
            q ? ", refusal queued (status 2)" : ", and no room in the spool: no answer");
        return;
    }
    bool scripted = script_on_page_request(n, name, rt || n->peer[0] ? from : NULL, text, &tl);
    if (!scripted) tl = page_load(n, NULL, name, text);
    q = page_queue(n, dest, office ? PQ_OFFICE : PQ_LINE, tl ? 0 : 1, name, text, tl);
    if (!q)
        con("[page] %s asked by %s: the answer cannot be queued (spool full): no answer, the operator asks again",
            name, from);
    else if (!tl)
        con("[page] %s asked by %s: no such page here, answer queued (status 1)", name, from);
    else
        con("[page] %s asked by %s: %zu B%s, %u part(s) queued (p3)%s", name, from, tl,
            scripted ? " from the script" : "", q, office ? " through the relay office" : "");
    if (q && tl) n->st.w_served++;
    secure_zero(text, sizeof text);
}

/* A web-page part was delivered here (spec section 4). The source station
 * is the origin of a routed page, else the --peer name, or "peer". */
static void web_page_in(node_t *n, uint32_t seq, const uint8_t *p, size_t len, const route_t *rt)
{
    static uint8_t page[WEB_PAGE_MAX];
    const char *station = rt ? rt->origin : page_line_station(n);
    char path[WEB_PATH_MAX], dropped[ID_MAX + WEB_NAME_MAX + 2];
    wpart_t w;
    size_t plen = 0;
    if (wpart_parse(p, len, &w) != 0) {
        n->st.rx_malformed++;
        con("[page] seq=%08" PRIx32 ": malformed web-page from %s, dropped", seq, station);
        return;
    }
    int rc = wasm_feed(n->wasm, &n->wasm_clock, station, &w, page, &plen, dropped);
    if (rc != WA_MORE && n->trace_to[0] && !strcmp(w.name, "trace") && !strcmp(station, n->trace_to)) {
        char how[40] = "direct line";
        if (rt) snprintf(how, sizeof how, "routed, ttl %u left", (unsigned)rt->ttl);
        con("[trace] %s answered in %.1f s (%s)", station, now_mono() - n->trace_at, how);
        n->trace_to[0] = '\0';
    }
    if (dropped[0])
        con("[page] %s: unfinished page dropped, four other pages are being received (ask again)", dropped);
    if (rc == WA_STATUS) {
        con("[page] %s/%s: %s", station, w.name, w.status == 1 ? "no such page at that station (status 1)" :
            "refused by that station, invalid name (status 2)");
    } else if (rc == WA_MORE) {
        con("[page] %s/%s: part %u of %u received", station, w.name, w.part + 1u, w.parts);
    } else if (rc == WA_CRC) {
        n->st.w_dropped++;
        con("[page] %s/%s: CRC-16 mismatch once the %u part(s) are together, page dropped (ask again)", station,
            w.name, w.parts);
    } else {
        int ps = page_store(n, station, w.name, page, plen, path);
        if (ps == PS_FULL) {
            n->st.w_dropped++;
            con("[page] %s/%s (%zu B) refused: the received pages would exceed %u B in %s/web (page remove "
                "STATION/NAME makes room)", station, w.name, plen, WEB_CACHE_MAX, n->dir);
        } else if (ps != PS_OK) {
            n->st.w_dropped++;
            con("[error] page %s: %s", path, strerror(errno));
        } else {
            n->st.w_pages++;
            log_line(n, "web.log", "%s/%s %zu B crc=%04x", station, w.name, plen, w.crc);
            con("[page] %s/%s received: %zu B, %u part(s), CRC ok -> %s (page show %s/%s)", station, w.name, plen,
                w.parts, path, station, w.name);
            script_on_page(n, station, w.name, page, plen);
        }
    }
    secure_zero(page, sizeof page);
}

/* --- Console: page | page publish NAME FILE | page get [@STATION] [NAME] |
 *     page send [@DEST] NAME | page show [STATION/]NAME | page remove [STATION/]NAME --- */

static void page_cmd_list(const node_t *n)
{
    static pent_t list[WEB_LIST_MAX];
    char ref[ID_MAX + WEB_NAME_MAX + 2];
    for (int received = 0; received < 2; received++) {
        uint64_t bytes = 0;
        size_t count = page_list(n, received != 0, list, WEB_LIST_MAX, &bytes);
        size_t shown = count < WEB_LIST_MAX ? count : WEB_LIST_MAX;
        if (received)
            con("[page] received, in %s/web: %zu page(s), %llu B of %u B", n->dir, count, (unsigned long long)bytes,
                WEB_CACHE_MAX);
        else
            con("[page] published, in %s/www: %zu page(s), %llu B", n->dir, count, (unsigned long long)bytes);
        prompt_hide();
        for (size_t i = 0; i < shown; i++) {
            snprintf(ref, sizeof ref, "%.16s%s%.24s", list[i].station, received ? "/" : "", list[i].name);
            printf("  %-41s %5" PRIu32 " B\n", ref, list[i].size);
        }
        if (count > shown) printf("  ... and %zu more\n", count - shown);
        prompt_draw();
        fflush(stdout);
    }
}

/* "[STATION/]NAME" -> station ("" = none given) and name; false when malformed */
static bool page_ref_parse(const char *arg, char station[ID_MAX + 1], char name[WEB_NAME_MAX + 1])
{
    const char *slash = strchr(arg, '/'), *nm = slash ? slash + 1 : arg;
    size_t sl = slash ? (size_t)(slash - arg) : 0, nl = strlen(nm);
    station[0] = '\0';
    if ((slash && !id_valid(arg, sl)) || !page_name_valid(nm, nl)) return false;
    memcpy(station, arg, sl);
    station[sl] = '\0';
    memcpy(name, nm, nl + 1);
    return true;
}

/* A page named without its station: the published one (*station = NULL),
 * else the received one when a single station sent a page of that name
 * (*station = buf). Returns false when there is none, or several. */
static bool page_resolve(const node_t *n, const char *name, char buf[ID_MAX + 1], const char **station)
{
    static pent_t list[WEB_LIST_MAX];
    uint64_t bytes = 0;
    unsigned hits = 0;
    *station = NULL;
    if (page_exists(n, NULL, name)) return true;
    size_t count = page_list(n, true, list, WEB_LIST_MAX, &bytes);
    for (size_t i = 0; i < count && i < WEB_LIST_MAX; i++) {
        if (strcmp(list[i].name, name) != 0) continue;
        memcpy(buf, list[i].station, ID_MAX + 1);
        hits++;
    }
    *station = buf;
    return hits == 1;
}

static void page_cmd_publish(node_t *n, const char *arg)
{
    char name[WEB_NAME_MAX + 1];
    const char *why = NULL, *file = arg + strcspn(arg, " ");
    size_t nl = (size_t)(file - arg), len = 0;
    while (*file == ' ') file++;
    if (!nl || !*file) {
        con("[console] usage: page publish <name> <file>   (name [a-z0-9_-]{1,24}, a text file of 1 to 4096 bytes)");
        return;
    }
    if (!page_name_valid(arg, nl)) {
        con("[page] invalid page name: [a-z0-9_-]{1,24}");
        return;
    }
    memcpy(name, arg, nl);
    name[nl] = '\0';
    uint8_t *d = file_read_user(file, WEB_PAGE_MAX, &len);
    if (!d) {
        con("[page] %s: %s", file, errno == EFBIG ? "not a regular file of at most 4096 bytes" : strerror(errno));
        return;
    }
    if (page_publish(n, name, d, len, &why) != 0) con("[page] %s: %s", file, why);
    else con("[page] %s published: %zu B, %zu part(s) -> %s/www/%s.gmi", name, len, (len + WEB_PART - 1u) / WEB_PART,
             n->dir, name);
    free(d);
}

static void page_cmd_get(node_t *n, const char *arg)
{
    char db[ID_MAX + 1];
    const char *station = NULL, *why = NULL;
    if (arg[0] == '@') {
        size_t l = strcspn(arg + 1, " ");
        if (l == 1 && arg[1] == '*') {
            con("[page] a page is asked from one station: @* is refused");
            return;
        }
        if (!(l == 1 && arg[1] == '-')) {
            if (!id_valid(arg + 1, l)) {
                con("[console] invalid station: @ID ([A-Za-z0-9_-]{1,16}), or nothing for the other end of the line");
                return;
            }
            memcpy(db, arg + 1, l);
            db[l] = '\0';
            station = db;
        }
        arg += 1 + l;
        while (*arg == ' ') arg++;
    }
    if (!page_ask(n, station, *arg ? arg : "index", NULL, &why)) con("[page] %s", why);
}

static void page_cmd_send(node_t *n, const char *arg)
{
    static uint8_t text[WEB_PAGE_MAX];
    char db[ID_MAX + 1], to[32] = "";
    const char *err, *dest = route_dest(n, &arg, db, &err);
    if (err) {
        con("[console] %s", err);
        return;
    }
    if (!page_name_valid(arg, strlen(arg))) {
        con("[console] usage: page send [@DEST] <name>   (a published page; @* sends it to every station)");
        return;
    }
    size_t len = page_load(n, NULL, arg, text);
    if (!len) {
        con("[page] %s: no such published page in %s/www (page publish %s FILE)", arg, n->dir, arg);
        return;
    }
    unsigned q = page_queue(n, dest, PQ_START, 0, arg, text, len);
    if (!q) {
        con("[page] %s: cannot be queued (spool full, or an old frame is not acknowledged yet)", arg);
    } else {
        unsigned sel[FWD_MAX];
        bool line = true;
        unsigned ns = route_plan(n, dest, sel, &line);
        if (dest) snprintf(to, sizeof to, " to=%s", dest);
        n->st.w_served++;
        if (line)
            con("[page] %s: %zu B, %u part(s) queued (p3)%s%s", arg, len, q, dest ? " for " : "", dest ? dest : "");
        if (ns)
            con("[page] %s: %zu B, %u part(s) handed to %s/outbox%s for %s (%s)", arg, len, q, n->fwd[sel[0]].dir,
                ns > 1 ? " and others" : "", dest, line ? "the other lines of this station" : "the line that leads there");
        log_line(n, "sent.log", "page %s %zu B crc=%04x%s", arg, len, crc16_ccitt(text, len), to);
    }
    secure_zero(text, sizeof text);
}

static void page_cmd_show(const node_t *n, const char *arg)
{
    static uint8_t text[WEB_PAGE_MAX];
    static char out[3 * WEB_PAGE_MAX + 8 * WEB_PAGE_MAX];
    char sb[ID_MAX + 1], name[WEB_NAME_MAX + 1], path[WEB_PATH_MAX];
    const char *station = sb;
    if (!page_ref_parse(arg, sb, name)) {
        con("[console] usage: page show [<station>/]<name>   (page lists the pages)");
        return;
    }
    if (!sb[0] && !page_resolve(n, name, sb, &station)) {
        con("[page] %s: not published here, and received from no station or from several (page show STATION/NAME)",
            name);
        return;
    }
    size_t len = page_load(n, station, name, text);
    page_path(n, station, name, path);
    if (!len) {
        con("[page] %s%s%s: no such page (%s)", station ? station : "", station ? "/" : "", name, path);
        return;
    }
    gmi_console(text, len, out, sizeof out);
    con("[page] %s%s%s: %zu B (%s)", station ? station : "", station ? "/" : "", name, len, path);
    prompt_hide();
    fputs(out, stdout);
    prompt_draw();
    fflush(stdout);
    secure_zero(text, sizeof text);
    secure_zero(out, sizeof out);
}

static void page_cmd_remove(const node_t *n, const char *arg)
{
    char sb[ID_MAX + 1], name[WEB_NAME_MAX + 1], path[WEB_PATH_MAX];
    if (!page_ref_parse(arg, sb, name)) {
        con("[console] usage: page remove [<station>/]<name>   (a published page, or a received one)");
        return;
    }
    page_path(n, sb[0] ? sb : NULL, name, path);
    if (unlink(path) != 0) con("[page] %s: %s", path, strerror(errno));
    else con("[page] %s%s%s removed (%s)", sb, sb[0] ? "/" : "", name, path);
}

static void cmd_page(node_t *n, const char *arg)
{
    static const char *const SUB[] = { "list", "publish", "get", "send", "show", "remove" };
    size_t wl = strcspn(arg, " "), k = 0;
    const char *rest = arg + wl;
    while (*rest == ' ') rest++;
    while (wl && k < sizeof SUB / sizeof SUB[0] && (strlen(SUB[k]) != wl || memcmp(arg, SUB[k], wl) != 0)) k++;
    switch (k) {
    case 0: page_cmd_list(n);          break;
    case 1: page_cmd_publish(n, rest); break;
    case 2: page_cmd_get(n, rest);     break;
    case 3: page_cmd_send(n, rest);    break;
    case 4: page_cmd_show(n, rest);    break;
    case 5: page_cmd_remove(n, rest);  break;
    default:
        con("[console] usage: page | page publish NAME FILE | page get [@STATION] [NAME] | page send [@DEST] NAME | "
            "page show [STATION/]NAME | page remove [STATION/]NAME");
        break;
    }
}

/* --- Operator dot commands (Eggdrop-inspired): .msg .whoami .whois .ignore
 *     .unignore .trace .history .time .help. Only .msg and .trace use the line. --- */

/* The G7 hub network of TRANSAT-NET section 4.5, west to east: identifier,
 * capital, standard UTC offset in hours, daylight saving rule (0 none, 1 United
 * States and Canada, 2 European Union and United Kingdom) */
static const struct {
    const char *id, *city, *std, *dst;
    int off, rule;
} G7_HUBS[] = {
    { "ca", "Ottawa", "EST", "EDT", -5, 1 }, { "us", "Washington", "EST", "EDT", -5, 1 },
    { "uk", "London", "GMT", "BST", 0, 2 },  { "fr", "Paris", "CET", "CEST", 1, 2 },
    { "de", "Berlin", "CET", "CEST", 1, 2 }, { "it", "Rome", "CET", "CEST", 1, 2 },
    { "jp", "Tokyo", "JST", "JST", 9, 0 },
};

/* Days since 1970-01-01 of a date of the proleptic Gregorian calendar */
static int64_t days_civil(int64_t y, unsigned m, unsigned d)
{
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400), doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    return era * 146097 + (int64_t)(yoe * 365 + yoe / 4 - yoe / 100 + doy) - 719468;
}

/* Day of the month of the nth Sunday (nth >= 1) or of the last one (nth = 0); m is 3, 10 or 11 */
static unsigned sunday_of(int64_t y, unsigned m, unsigned nth)
{
    unsigned day = nth ? 1 : m == 11 ? 30 : 31;
    unsigned w = (unsigned)(((days_civil(y, m, day) + 4) % 7 + 7) % 7);      /* 0 = Sunday */
    return nth ? 1 + (7 - w) % 7 + 7 * (nth - 1) : day - w;
}

/* UTC offset in seconds of hub i at time t; *dst: daylight saving time */
static long g7_offset(size_t i, time_t t, bool *dst)
{
    struct tm u;
    gmtime_r(&t, &u);
    int64_t y = u.tm_year + 1900, s = (int64_t)t, off = G7_HUBS[i].off, a = 0, b = 0;
    if (G7_HUBS[i].rule == 1) {         /* 02:00 standard, second Sunday of March; 02:00 daylight, first Sunday of November */
        a = days_civil(y, 3, sunday_of(y, 3, 2)) * 86400 + (2 - off) * 3600;
        b = days_civil(y, 11, sunday_of(y, 11, 1)) * 86400 + (1 - off) * 3600;
    } else if (G7_HUBS[i].rule == 2) {  /* 01:00 UTC, last Sunday of March to last Sunday of October */
        a = days_civil(y, 3, sunday_of(y, 3, 0)) * 86400 + 3600;
        b = days_civil(y, 10, sunday_of(y, 10, 0)) * 86400 + 3600;
    }
    *dst = s >= a && s < b;
    return (long)(off + (*dst ? 1 : 0)) * 3600L;
}

/* "Mon 2026-12-28 14:31 EST": the local time of hub i */
static void g7_clock(size_t i, time_t t, char out[32])
{
    static const char *const WD[] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    bool dst;
    time_t lt = t + (time_t)g7_offset(i, t, &dst);
    struct tm l;
    char date[24];
    gmtime_r(&lt, &l);
    if (!strftime(date, sizeof date, "%Y-%m-%d %H:%M", &l)) date[0] = '\0';
    snprintf(out, 32, "%s %.16s %s", WD[l.tm_wday % 7], date, dst ? G7_HUBS[i].dst : G7_HUBS[i].std);
}

static const char *const DOT_HELP[] = {
    "Party line: .away [@ID] [reason] | .back [@ID] | .me [@ID] <action> | .msg @ID <text>",
    "Presence: .who | .seen ID | .whois ID | .whoami | .ignore [ID] | .unignore ID",
    "Network: .bots | .bottree | .botinfo [@ID] | .motd [@ID] | .trace [@ID] | .uptime | .time [g7]",
    "Messages: .note @ID <text> | .banner <text> (all stations) | .history [N]",
    "Sent on the line: .away .back .me .msg .note .banner, and the @ID requests; the rest is local.",
};

static void whois_station(const node_t *n, const char *id)
{
    static pent_t list[WEB_LIST_MAX];
    const char *peer = n->peer[0] ? n->peer : "?", *pst = strcmp(id, "?") ? id : "peer";
    char pages[480] = "";
    uint64_t bytes = 0;
    size_t used = 0, shown = 0;
    if (!strcmp(id, n->id)) {
        con("[whois] %s | this station (.whoami)", id);
        return;
    }
    if (!strcmp(id, peer)) con("[whois] %s | direct peer, link %s", id, link_word(n));
    else con("[whois] %s | not on this line: reached through relay offices, if any", id);
    size_t i = 0;
    while (i < n->heard_n && strcmp(n->heard[i].id, id)) i++;
    if (i == n->heard_n) {
        con("[whois] %s | not heard this session", id);
    } else {
        const heard_t *h = &n->heard[i];
        con("[whois] %s | last %s %s%s%s%s%s", id, type_name(h->type), h->last, h->reported[0] ? " | alive " : "",
            h->reported, h->reported[0] ? ": " : "", h->status);
    }
    size_t count = page_list(n, true, list, WEB_LIST_MAX, &bytes);
    for (size_t k = 0; k < count && k < WEB_LIST_MAX; k++) {
        if (strcmp(list[k].station, pst)) continue;
        int w = snprintf(pages + used, sizeof pages - used, "%s%s (%" PRIu32 " B)", shown ? ", " : "",
                         list[k].name, list[k].size);
        if (w < 0 || (size_t)w >= sizeof pages - used) {
            pages[used] = '\0';
            snprintf(pages + used, sizeof pages - used, ", ...");
            break;
        }
        used += (size_t)w;
        shown++;
    }
    con("[whois] %s | pages here: %s", id, shown ? pages : "none");
    int ig = ignore_find(n, id);
    if (ig >= 0) con("[whois] %s | ignored: %lu chat/alive line(s) hidden", id, n->ignored_hidden[ig]);
}

static void ignore_command(node_t *n, const char *cmd, const char *arg)
{
    bool list = !strcmp(cmd, ".ignores") || (!strcmp(cmd, ".ignore") && !*arg), del = !strcmp(cmd, ".unignore");
    if ((list && *arg) || (!list && strcmp(arg, "?") && !id_valid(arg, strlen(arg)))) {
        con("[console] usage: .ignore [ID] | .unignore ID (use ? for an unbound peer)");
        return;
    }
    if (list) {
        if (!n->ignored_n) con("[ignore] nobody is ignored");
        for (size_t i = 0; i < n->ignored_n; i++)
            con("[ignore] %s | %lu chat/alive line(s) hidden", n->ignored[i], n->ignored_hidden[i]);
        return;
    }
    int i = ignore_find(n, arg);
    if (del) {
        if (i < 0) {
            con("[ignore] %s is not ignored", arg);
            return;
        }
        con("[ignore] %s shown again: %lu line(s) were hidden (.history shows the chat)", arg, n->ignored_hidden[i]);
        n->ignored_n--;
        memmove(n->ignored[i], n->ignored[i + 1], (n->ignored_n - (size_t)i) * sizeof n->ignored[0]);
        memmove(&n->ignored_hidden[i], &n->ignored_hidden[i + 1], (n->ignored_n - (size_t)i) * sizeof n->ignored_hidden[0]);
    } else if (!strcmp(arg, n->id)) {
        con("[ignore] %s is this station", arg);
    } else if (i >= 0) {
        con("[ignore] %s is already ignored", arg);
    } else if (n->ignored_n == HEARD_MAX) {
        con("[ignore] the list is full (%d stations): .unignore one first", HEARD_MAX);
    } else {
        strcpy(n->ignored[n->ignored_n], arg);
        n->ignored_hidden[n->ignored_n++] = 0;
        con("[ignore] chat and presence from %s hidden here, still acknowledged and logged; mail, bulletins, "
            "alerts and files are always shown", arg);
    }
}

static bool operator_command(node_t *n, const char *cmd, const char *arg)
{
    if (!strcmp(cmd, ".msg")) {
        char db[ID_MAX + 1];
        const char *err = NULL, *dest = *arg == '@' ? route_dest(n, &arg, db, &err) : NULL;
        if (!err && (!dest || route_all(dest) || !*arg)) err = "usage: .msg @ID <text> (chat to one station)";
        if (!err) text_send(n, T_CHAT, dest, (const uint8_t *)arg, strlen(arg), NULL, &err);
        if (err) con("[console] %s", err);
    } else if (!strcmp(cmd, ".whoami")) {
        if (*arg) con("[console] usage: .whoami");
        else con("[whoami] %s | peer %s (link %s) | key check %s | dest %s | ttl %u", n->id,
                 n->peer[0] ? n->peer : "none", link_word(n), n->ktx.kc, n->dest[0] ? n->dest : "none", n->ttl);
    } else if (!strcmp(cmd, ".whois")) {
        if (strcmp(arg, "?") && !id_valid(arg, strlen(arg))) con("[console] usage: .whois ID (use ? for an unbound peer)");
        else whois_station(n, arg);
    } else if (!strcmp(cmd, ".ignore") || !strcmp(cmd, ".ignores") || !strcmp(cmd, ".unignore")) {
        ignore_command(n, cmd, arg);
    } else if (!strcmp(cmd, ".trace")) {
        const char *why = NULL;
        if (*arg && (arg[0] != '@' || !strcmp(arg, "@-") || !id_valid(arg + 1, strlen(arg + 1)))) {
            con("[console] usage: .trace [@ID] (no ID: the station at the other end of the line)");
            return true;
        }
        if (*arg && strcmp(arg + 1, n->id) != 0) {
            unsigned sel[FWD_MAX];
            bool line = true;
            if (route_plan(n, arg + 1, sel, &line) && !line) {
                con("[trace] %s is reached through %s: type .trace %s in the console of that process, the answer comes "
                    "back on its line", arg + 1, n->fwd[sel[0]].dir, arg);
                return true;
            }
        }
        if (!page_ask(n, *arg ? arg + 1 : NULL, "trace", NULL, &why)) {
            con("[page] %s", why);
            return true;
        }
        snprintf(n->trace_to, sizeof n->trace_to, "%s", *arg ? arg + 1 : page_line_station(n));
        n->trace_at = now_mono();
        con("[trace] waiting for %s: any answer to this page request, even \"no such page\", gives the round trip",
            n->trace_to);
    } else if (!strcmp(cmd, ".history")) {
        char box[24];
        size_t al = strlen(arg);
        unsigned long count = al ? strtoul(arg, NULL, 10) : 10;
        if (al && (al > 3 || strspn(arg, "0123456789") != al || count < 1 || count > 100)) {
            con("[console] usage: .history [N] (last N chat lines, 1 to 100, default 10)");
            return true;
        }
        snprintf(box, sizeof box, "chat %lu", count);
        cmd_read(n, box);
    } else if (!strcmp(cmd, ".time")) {
        time_t t = time(NULL);
        struct tm lt, ut;
        char local[24], utc[24], clock[32];
        if (!strcmp(arg, "g7")) {
            gmtime_r(&t, &ut);
            strftime(utc, sizeof utc, "%Y-%m-%d %H:%M", &ut);
            con("[time] G7 hubs at %s UTC", utc);
            for (size_t i = 0; i < sizeof G7_HUBS / sizeof G7_HUBS[0]; i++) {
                g7_clock(i, t, clock);
                con("[time] %s %-10s %s", G7_HUBS[i].id, G7_HUBS[i].city, clock);
            }
            return true;
        }
        if (*arg) {
            con("[console] usage: .time [g7]");
            return true;
        }
        localtime_r(&t, &lt);
        gmtime_r(&t, &ut);
        strftime(local, sizeof local, "%Y-%m-%d %H:%M:%S", &lt);
        strftime(utc, sizeof utc, "%Y-%m-%d %H:%M:%S", &ut);
        con("[time] %s local | %s UTC", local, utc);
    } else if (!strcmp(cmd, ".help")) {
        for (size_t i = 0; i < sizeof DOT_HELP / sizeof DOT_HELP[0]; i++) con("[help] %s", DOT_HELP[i]);
    } else {
        return false;
    }
    return true;
}

/* --- Local web gateway (spec section 5): --web PORT, HTTP/1.1 on 127.0.0.1 only.
 *     No JavaScript, no outside resource; every dynamic text is HTML-escaped. --- */

typedef struct {                    /* growing text: a response of the gateway */
    char  *p;
    size_t len, cap;
    bool   bad;                     /* out of memory, or larger than WEB_OUT_MAX */
} wbuf_t;

static void wb_put(wbuf_t *b, const char *s, size_t n)
{
    if (b->bad || n == 0) return;
    if (n > WEB_OUT_MAX - b->len) {
        b->bad = true;
        return;
    }
    if (b->len + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 4096;
        while (cap < b->len + n + 1) cap *= 2;
        char *q = realloc(b->p, cap);
        if (!q) {
            b->bad = true;
            return;
        }
        b->p = q;
        b->cap = cap;
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

static void wb_str(wbuf_t *b, const char *s) { wb_put(b, s, strlen(s)); }

static void wb_fmt(wbuf_t *b, const char *fmt, ...) PRINTF_LIKE(2, 3);
static void wb_fmt(wbuf_t *b, const char *fmt, ...)
{
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    wb_str(b, tmp);
}

static void wb_free(wbuf_t *b)
{
    if (b->p) secure_zero(b->p, b->len);
    free(b->p);
    memset(b, 0, sizeof *b);
}

/* Text into HTML: & < > " ' escaped, control characters and bytes that are
 * not UTF-8 replaced with '?' (a tab stays) */
static void wb_esc(wbuf_t *b, const uint8_t *s, size_t n)
{
    for (size_t i = 0; i < n;) {
        size_t k = utf8_seq(s + i, n - i);
        uint8_t c = s[i];
        if (k > 1) {
            wb_put(b, (const char *)s + i, k);
            i += k;
            continue;
        }
        i++;
        if (k == 0 || c == 0x7F || (c < 0x20 && c != '\t')) wb_put(b, "?", 1);
        else if (c == '&') wb_str(b, "&amp;");
        else if (c == '<') wb_str(b, "&lt;");
        else if (c == '>') wb_str(b, "&gt;");
        else if (c == '"') wb_str(b, "&quot;");
        else if (c == '\'') wb_str(b, "&#39;");
        else wb_put(b, (const char *)&c, 1);
    }
}

static void wb_esc_str(wbuf_t *b, const char *s) { wb_esc(b, (const uint8_t *)s, strlen(s)); }

/* --- HTTP requests --- */

typedef struct {
    bool           post;            /* false: GET */
    char           path[64];        /* target without its query; "" when it is longer */
    const uint8_t *body;
    size_t         blen;
} hreq_t;

#define HP_MORE 0                   /* the request is not complete yet */
#define HP_OK   1                   /* any other value is the HTTP status of the refusal */

static const char *http_reason(int status)
{
    switch (status) {
    case 200: return "OK";
    case 303: return "See Other";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 411: return "Length Required";
    case 413: return "Content Too Large";
    case 415: return "Unsupported Media Type";
    case 431: return "Request Header Fields Too Large";
    case 501: return "Not Implemented";
    case 503: return "Service Unavailable";
    case 505: return "HTTP Version Not Supported";
    default:  return "Internal Server Error";
    }
}

/* Case-insensitive comparison of n bytes with a word */
static bool http_word(const uint8_t *s, size_t n, const char *word)
{
    if (strlen(word) != n) return false;
    for (size_t i = 0; i < n; i++)
        if (tolower(s[i]) != tolower((unsigned char)word[i])) return false;
    return true;
}

/* Parses the len bytes received so far. HP_MORE: wait for the rest. HP_OK:
 * r is filled (it points into b). Else the status of the refusal: the
 * request line and the headers are checked strictly, Host must name this
 * gateway (DNS rebinding), a POST carries a form of known length. */
static int http_parse(const uint8_t *b, size_t len, unsigned port, hreq_t *r)
{
    char want[32];
    size_t hl = 0, cl = 0, pos;
    unsigned hosts = 0, cls = 0;
    bool host_ok = false, form = false, coded = false;
    memset(r, 0, sizeof *r);
    for (size_t i = 0; i + 1 < len && !hl; i++) {       /* empty line: end of the head */
        if (b[i] != '\n') continue;
        if (b[i + 1] == '\n') hl = i + 2;
        else if (b[i + 1] == '\r' && i + 2 < len && b[i + 2] == '\n') hl = i + 3;
    }
    if (!hl) return len >= WEB_REQ_MAX ? 431 : HP_MORE;

    const uint8_t *e = memchr(b, '\n', hl);             /* request line: METHOD SP target SP HTTP/1.x */
    size_t ll = (size_t)(e - b);
    pos = ll + 1;
    if (ll && b[ll - 1] == '\r') ll--;
    const uint8_t *sp1 = memchr(b, ' ', ll);
    const uint8_t *sp2 = sp1 ? memchr(sp1 + 1, ' ', ll - (size_t)(sp1 + 1 - b)) : NULL;
    if (!sp1 || !sp2 || sp1 == b || sp2 == sp1 + 1) return 400;
    size_t ml = (size_t)(sp1 - b), tl = (size_t)(sp2 - sp1) - 1, vl = ll - (size_t)(sp2 + 1 - b);
    const uint8_t *t = sp1 + 1, *ver = sp2 + 1;
    for (size_t i = 0; i < ml; i++)
        if (b[i] < 'A' || b[i] > 'Z') return 400;
    if (vl < 5 || memcmp(ver, "HTTP/", 5) != 0) return 400;
    if (vl != 8 || memcmp(ver, "HTTP/1.", 7) != 0 || (ver[7] != '0' && ver[7] != '1')) return 505;
    if (t[0] != '/') return 400;
    for (size_t i = 0; i < tl; i++)
        if (t[i] <= 0x20 || t[i] >= 0x7F) return 400;
    const uint8_t *q = memchr(t, '?', tl);
    size_t pl = q ? (size_t)(q - t) : tl;
    if (pl < sizeof r->path) memcpy(r->path, t, pl);
    bool is_get = ml == 3 && !memcmp(b, "GET", 3);
    r->post = ml == 4 && !memcmp(b, "POST", 4);

    while (pos < hl) {                                  /* headers: Name: value */
        const uint8_t *h = b + pos, *le = memchr(h, '\n', hl - pos);
        size_t n = (size_t)(le - h);
        pos += n + 1;
        if (n && h[n - 1] == '\r') n--;
        if (n == 0) break;
        const uint8_t *colon = memchr(h, ':', n);
        if (!colon || colon == h) return 400;
        size_t nl = (size_t)(colon - h), vn = n - nl - 1;
        const uint8_t *v = colon + 1;
        for (size_t i = 0; i < nl; i++)
            if (h[i] <= 0x20 || h[i] >= 0x7F) return 400;       /* no folded line, no space before the colon */
        while (vn && gmi_blank(*v)) { v++; vn--; }
        while (vn && gmi_blank(v[vn - 1])) vn--;
        if (http_word(h, nl, "host")) {
            hosts++;
            snprintf(want, sizeof want, "127.0.0.1:%u", port);
            host_ok = http_word(v, vn, want);
            snprintf(want, sizeof want, "localhost:%u", port);
            if (http_word(v, vn, want)) host_ok = true;
        } else if (http_word(h, nl, "content-length")) {
            cls++;
            if (vn < 1) return 400;
            for (size_t i = 0; i < vn; i++)
                if (v[i] < '0' || v[i] > '9') return 400;
            if (vn > 6) return 413;
            cl = 0;
            for (size_t i = 0; i < vn; i++) cl = cl * 10 + (size_t)(v[i] - '0');
        } else if (http_word(h, nl, "transfer-encoding")) {
            coded = true;
        } else if (http_word(h, nl, "content-type")) {
            form = vn >= 33 && http_word(v, 33, "application/x-www-form-urlencoded") &&
                   (vn == 33 || v[33] == ';' || gmi_blank(v[33]));
        }
    }
    if (hosts != 1 || cls > 1) return 400;
    if (!host_ok) return 403;
    if (!is_get && !r->post) return 405;
    if (coded) return 501;
    if (is_get) return cl ? 400 : HP_OK;
    if (!cls) return 411;
    if (cl > WEB_REQ_MAX || hl + cl > WEB_REQ_MAX) return 413;
    if (!form) return 415;
    if (len < hl + cl) return HP_MORE;
    r->body = b + hl;
    r->blen = cl;
    return HP_OK;
}

static int hex_digit(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* The field key of a form (application/x-www-form-urlencoded), decoded
 * into out (cap bytes, terminated): '+' is a space, %HH a byte. Returns its
 * length; -1 when the field is absent; -2 when it is malformed: a bad
 * escape, a NUL byte, too long for out, or given twice. */
static long form_field(const uint8_t *body, size_t blen, const char *key, char *out, size_t cap)
{
    size_t kl = strlen(key), pos = 0;
    long found = -1;
    out[0] = '\0';
    while (pos < blen) {
        const uint8_t *pair = body + pos, *amp = memchr(pair, '&', blen - pos);
        size_t pl = amp ? (size_t)(amp - pair) : blen - pos, o = 0;
        pos += pl + 1;
        if (pl <= kl || memcmp(pair, key, kl) != 0 || pair[kl] != '=') continue;
        if (found != -1) return -2;
        for (size_t i = kl + 1; i < pl; i++) {
            int c = pair[i];
            if (c == '+') {
                c = ' ';
            } else if (c == '%') {
                int hi = pl - i > 2 ? hex_digit(pair[i + 1]) : -1, lo = pl - i > 2 ? hex_digit(pair[i + 2]) : -1;
                if (hi < 0 || lo < 0) return -2;
                c = hi << 4 | lo;
                i += 2;
            }
            if (c == 0 || o + 1 >= cap) return -2;
            out[o++] = (char)c;
        }
        out[o] = '\0';
        found = (long)o;
    }
    return found;
}

/* --- Responses --- */

static const char WEB_HEADERS[] =
    "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'\r\n"
    "X-Content-Type-Options: nosniff\r\n"
    "X-Frame-Options: DENY\r\n"
    "Referrer-Policy: no-referrer\r\n"
    "Cache-Control: no-store\r\n"
    "Connection: close\r\n"
    "\r\n";

static const char WEB_HEAD[] =
    "<!doctype html><html lang=en><meta charset=utf-8>"
    "<meta name=viewport content=\"width=device-width,initial-scale=1\">"
    "<style>body{font:16px/1.4 system-ui,sans-serif;max-width:46em;margin:0 auto;padding:.6em;color:#111;"
    "background:#fafafa}h1{font-size:1.3em;margin:.2em 0}h2{font-size:1.05em;margin:1em 0 .3em;"
    "border-bottom:1px solid #999}h3{font-size:1em}th,td{padding:0 .8em 0 0;text-align:left;vertical-align:top}"
    "ul{margin:.2em 0;padding-left:1.2em}li,p{overflow-wrap:anywhere}p{margin:.4em 0}"
    "input,select,button{font:inherit;margin:.15em 0;max-width:100%;box-sizing:border-box}"
    "input[name=m]{width:100%}pre{overflow:auto;background:#eee;padding:.4em}"
    "blockquote{margin:.4em 0;padding-left:.6em;border-left:3px solid #999}"
    ".a{color:#b00}.d{color:#555;font-size:.85em}form.i{display:inline}</style>\n";

/* Status line, headers, then the body (NULL: none) */
static void http_reply(wbuf_t *out, int status, const char *extra, const wbuf_t *body)
{
    wb_fmt(out, "HTTP/1.1 %d %s\r\n", status, http_reason(status));
    if (body) wb_str(out, "Content-Type: text/html; charset=utf-8\r\n");
    wb_fmt(out, "Content-Length: %zu\r\n", body ? body->len : (size_t)0);
    if (extra) wb_str(out, extra);
    wb_str(out, WEB_HEADERS);
    if (body) wb_put(out, body->p, body->len);
    if (body && body->bad) out->bad = true;
}

static void web_error(wbuf_t *out, int status, const char *why)
{
    wbuf_t b = { NULL, 0, 0, false };
    wb_fmt(&b, "<!doctype html><title>%d %s</title><p><b>%d %s</b>: ", status, http_reason(status), status,
           http_reason(status));
    wb_esc_str(&b, why);
    wb_str(&b, ".<p><a href=\"/\">Station page</a>\n");
    http_reply(out, status, status == 405 ? "Allow: GET, POST\r\n" : NULL, &b);
    wb_free(&b);
}

static void web_redirect(wbuf_t *out)
{
    http_reply(out, 303, "Location: /\r\n", NULL);
}

/* The hidden session token of a form: every POST must bring it back */
static void web_token_field(const node_t *n, wbuf_t *b)
{
    wb_fmt(b, "<input type=hidden name=k value=%s>", n->web_token);
}

static bool web_token_ok(const node_t *n, const hreq_t *r)
{
    char k[WEB_TOKEN_LEN + 2];
    long kl = form_field(r->body, r->blen, "k", k, sizeof k);
    return kl == (long)WEB_TOKEN_LEN && ct_equal((const uint8_t *)k, (const uint8_t *)n->web_token, WEB_TOKEN_LEN);
}

/* --- The pages of the gateway --- */

typedef struct {                    /* one entry of a log, for the station page */
    uint8_t box;
    char    ts[20];
    size_t  len;
    char    text[WEB_LINE_MAX];     /* the entry after its time */
} wmsg_t;

/* The last cap (at most 255) entries of the logs boxes[0..nb-1] together,
 * read through the vault when there is one. Every entry starts with its
 * time, "YYYY-MM-DD HH:MM:SS ", which orders them across the logs: entry i,
 * oldest first, is out[ord[i]]. Returns how many there are. */
static size_t web_log_tail(const node_t *n, const char *const *boxes, size_t nb, wmsg_t *out, uint8_t *ord,
                           size_t cap)
{
    static uint8_t line[VLOG_MAX + 1];
    const vault_t *v = n->vault.open ? &n->vault : NULL;
    size_t k = 0;
    for (size_t b = 0; b < nb; b++) {
        char name[24], path[96];
        uint8_t mark[4];
        struct stat st;
        size_t len = 0;
        snprintf(name, sizeof name, "%.16s.log", boxes[b]);
        snprintf(path, sizeof path, "%s/%s%s", n->dir, name, v ? ".tbv" : "");
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
        FILE *f = fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? fdopen(fd, "rb") : NULL;
        if (!f) {
            if (fd >= 0) close(fd);
            continue;
        }
        bool ok = true;
        if (v)
            ok = fread(mark, 1, 4, f) == 4 && !memcmp(mark, "TBV1", 4);
        else if (st.st_size > (off_t)WEB_TAIL)          /* a long text log: its end, from the next whole line */
            ok = fseek(f, (long)(st.st_size - (off_t)WEB_TAIL), SEEK_SET) == 0 &&
                 vlog_next(f, NULL, name, line, &len) == VR_OK;
        while (ok && vlog_next(f, v, name, line, &len) == VR_OK) {
            if (len < 20 || line[19] != ' ') continue;
            size_t at = k;                              /* after the entries that are not newer */
            uint8_t slot;
            while (at > 0 && memcmp(line, out[ord[at - 1]].ts, 19) < 0) at--;
            if (k == cap) {
                if (at == 0) continue;                  /* older than everything kept */
                slot = ord[0];
                memmove(ord, ord + 1, at - 1);
                at--;
            } else {
                slot = (uint8_t)k;
                memmove(ord + at + 1, ord + at, k - at);
                k++;
            }
            ord[at] = slot;
            wmsg_t *m = &out[slot];
            m->box = (uint8_t)b;
            memcpy(m->ts, line, 19);
            m->ts[19] = '\0';
            m->len = len - 20 < WEB_LINE_MAX ? len - 20 : WEB_LINE_MAX;
            memcpy(m->text, line + 20, m->len);
        }
        fclose(f);
    }
    secure_zero(line, sizeof line);
    return k;
}

/* "key=value" at t (wl bytes): its value, NULL when the word has another key */
static const char *log_word(const char *t, size_t wl, const char *key, size_t *vl)
{
    size_t kl = strlen(key);
    if (wl < kl || memcmp(t, key, kl) != 0) return NULL;
    *vl = wl - kl;
    return t + kl;
}

/* A received message: "seq=... [from=ID to=ID [via=ID]] sent=DATE TIME text" (show_text) */
static void web_msg_item(wbuf_t *b, const char *label, const wmsg_t *m)
{
    const char *t = m->text, *end = m->text + m->len, *from = NULL, *to = NULL, *v;
    size_t fl = 0, ol = 0, vl = 0;
    while (t < end) {
        const char *sp = memchr(t, ' ', (size_t)(end - t));
        size_t wl = sp ? (size_t)(sp - t) : (size_t)(end - t);
        const char *next = sp ? sp + 1 : end;
        if ((v = log_word(t, wl, "from=", &vl)) != NULL) {
            from = v;
            fl = vl;
        } else if ((v = log_word(t, wl, "to=", &vl)) != NULL) {
            to = v;
            ol = vl;
        } else if (log_word(t, wl, "sent=", &vl) || log_word(t, wl, "received=", &vl)) {
            sp = next < end ? memchr(next, ' ', (size_t)(end - next)) : NULL;      /* the time of day follows */
            t = sp ? sp + 1 : end;
            break;
        } else if (!log_word(t, wl, "seq=", &vl) && !log_word(t, wl, "via=", &vl)) {
            break;
        }
        t = next;
    }
    wb_fmt(b, "<li%s><b>%s</b> <span class=d>%s", m->box == 2 ? " class=a" : "", label, m->ts);
    if (from) {
        wb_str(b, " from ");
        wb_esc(b, (const uint8_t *)from, fl);
    }
    if (to && ol == 1 && to[0] == '*') wb_str(b, " to all");
    wb_str(b, "</span> ");
    wb_esc(b, (const uint8_t *)t, (size_t)(end - t));
    wb_str(b, "\n");
}

static void web_row(wbuf_t *b, const char *label, const char *value)
{
    wb_fmt(b, "<tr><th>%s<td>", label);
    wb_esc_str(b, value);
    wb_str(b, "\n");
}

/* A form with one button that asks for the page name of station ("": the other end of the line) */
static void web_ask_form(const node_t *n, wbuf_t *b, const char *station, const char *name, const char *show)
{
    wb_str(b, "<form class=i method=post action=/get>");
    web_token_field(n, b);
    wb_fmt(b, "<input type=hidden name=s value=\"%s\"><input type=hidden name=n value=%s><button>Ask for %s/%s"
           "</button></form>", station, name, show, name);
}

/* GET /: status, last received messages, form to send, pages */
static void web_home(node_t *n, wbuf_t *out)
{
    static pent_t list[WEB_LIST_MAX];
    static wmsg_t msgs[WEB_MSGS];
    static const char *const RX[] = { "inbox", "bulletins", "alerts", "registry", "chat" };
    static const char *const LABEL[] = { "mail", "bulletin", "alert", "alive", "chat" };
    static const char *const TX[] = { "sent" };
    wbuf_t b = { NULL, 0, 0, false };
    uint8_t ord[WEB_MSGS];
    char desc[320], line[400];
    uint64_t bytes = 0;

    wb_str(&b, WEB_HEAD);
    wb_str(&b, "<title>TransatBBS ");
    wb_esc_str(&b, n->id);
    wb_str(&b, "</title><h1>TransatBBS V1.4 &middot; station ");
    wb_esc_str(&b, n->id);
    wb_str(&b, "</h1>\n<table>\n");
    if (n->peer[0]) snprintf(line, sizeof line, "%s (key check %s)", n->peer, n->ktx.kc);
    else snprintf(line, sizeof line, "not named (key check %s)", n->ktx.kc);
    web_row(&b, "Peer", line);
    mode_desc(n, desc, sizeof desc);
    web_row(&b, "Mode", desc);
    if (n->morse || n->mode == MODE_PAPER) morse_line_desc(n, line, sizeof line);
    else snprintf(line, sizeof line, "%u baud, noise %u/10000", n->baud, n->noise);
    web_row(&b, "Line", line);
    web_row(&b, "Link", n->mode == MODE_PAPER ? "no line (paper telegrams)" : n->link_up ? "connected" : "disconnected");
    snprintf(line, sizeof line, "%zu frame(s) waiting", n->spool_n);
    web_row(&b, "Spool", line);
    web_row(&b, "Vault", n->vault.open ? "open: what is stored is encrypted" : "none: stored in clear");
    wb_str(&b, "</table>\n<h2>Party line</h2>\n<p>Last text received this session, not live connections. "
           "? = unbound peer.\n");
    if (n->heard_n) wb_str(&b, "<ul>\n");
    for (size_t i = 0; i < n->heard_n; i++) {
        const heard_t *h = &n->heard[i];
        wb_fmt(&b, "<li>%s | last %s %s", h->id, type_name(h->type), h->last);
        if (h->reported[0]) {
            wb_fmt(&b, " | alive %s: ", h->reported);
            wb_esc_str(&b, h->status);
        }
        wb_str(&b, "\n");
    }
    if (n->heard_n) wb_str(&b, "</ul>\n");
    wb_str(&b, "<h2>Received messages</h2>\n");

    size_t k = web_log_tail(n, RX, sizeof RX / sizeof RX[0], msgs, ord, WEB_MSGS);
    if (!k) wb_str(&b, "<p class=d>None yet.\n");
    else wb_str(&b, "<ul>\n");
    for (size_t i = k; i-- > 0;) web_msg_item(&b, LABEL[msgs[ord[i]].box], &msgs[ord[i]]);     /* newest first */
    if (k) wb_str(&b, "</ul>\n");

    wb_str(&b, "<h2>Send</h2>\n<form method=post action=/send>");
    web_token_field(n, &b);
    wb_str(&b, "\n<select name=t><option>mail<option>bulletin<option>alert<option>alive<option>chat"
           "<option>.away<option>.back<option>.me</select>\n"
           "<input name=to size=12 maxlength=16 placeholder=\"to (optional)\">\n"
           "<input name=m maxlength=1024 placeholder=\"Message (.back: leave blank)\">\n<button>Send</button></form>\n");
    k = web_log_tail(n, TX, 1, msgs, ord, WEB_SENT);
    if (k) wb_str(&b, "<ul class=d>\n");
    for (size_t i = k; i-- > 0;) {
        const wmsg_t *m = &msgs[ord[i]];
        wb_fmt(&b, "<li>%s ", m->ts);
        wb_esc(&b, (const uint8_t *)m->text, m->len);
        wb_str(&b, "\n");
    }
    if (k) wb_str(&b, "</ul>\n");
    secure_zero(msgs, sizeof msgs);

    wb_str(&b, "<h2>Pages</h2>\n<p>Published here: ");
    for (int received = 0; received < 2; received++) {
        size_t count = page_list(n, received != 0, list, WEB_LIST_MAX, &bytes);
        if (received) wb_str(&b, "\n<p>Received: ");
        if (!count) wb_str(&b, "none");
        for (size_t i = 0; i < count && i < WEB_LIST_MAX; i++) {
            const char *st = received ? list[i].station : "-";
            wb_fmt(&b, "%s<a href=\"/page/%s/%s\">%s%s%s</a> <span class=d>%" PRIu32 " B</span>", i ? ", " : "", st,
                   list[i].name, received ? st : "", received ? "/" : "", list[i].name, list[i].size);
        }
        if (count > WEB_LIST_MAX) wb_fmt(&b, " and %zu more", count - WEB_LIST_MAX);
    }
    wb_str(&b, "\n<form method=post action=/get>");
    web_token_field(n, &b);
    wb_str(&b, "\n<input name=s size=12 maxlength=16 placeholder=\"station (optional)\">\n"
           "<input name=n size=14 maxlength=24 value=index required>\n<button>Ask for the page</button></form>\n"
           "<p class=d>Served to this machine only. Reload the page to refresh it.\n");
    http_reply(out, 200, NULL, &b);
    wb_free(&b);
}

/* A link of a page: to a page that is here, a form that asks for a page
 * that is not, plain text for anything else (never fetched). station: the
 * station of the page shown, NULL for a published page. */
static void web_link(const node_t *n, wbuf_t *b, const char *station, const gline_t *l)
{
    char st[ID_MAX + 1], nm[WEB_NAME_MAX + 1];
    int kind = gmi_target(l->target, l->tlen, st, nm);
    const char *ps = kind == GT_PAGE ? station : !strcmp(st, n->id) ? NULL : st;    /* NULL: published here */
    bool here = kind != GT_OTHER && page_exists(n, ps, nm);
    wb_str(b, kind != GT_OTHER && !here && ps ? "<div>" : "<p>");
    if (kind == GT_OTHER) {
        wb_esc(b, l->len ? l->text : l->target, l->len ? l->len : l->tlen);
        if (l->len) {
            wb_str(b, " <span class=d>(");
            wb_esc(b, l->target, l->tlen);
            wb_str(b, ")</span>");
        }
    } else if (here) {
        wb_fmt(b, "<a href=\"/page/%s/%s\">", ps ? ps : "-", nm);
        wb_esc(b, l->len ? l->text : l->target, l->len ? l->len : l->tlen);
        wb_str(b, "</a>");
    } else if (!ps) {
        wb_esc(b, l->len ? l->text : l->target, l->len ? l->len : l->tlen);
        wb_fmt(b, " <span class=d>(%s: not published here)</span>", nm);
    } else {
        web_ask_form(n, b, strcmp(ps, page_line_station(n)) ? ps : "", nm, ps);
        wb_str(b, " ");
        wb_esc(b, l->text, l->len);
        wb_str(b, "</div>");
    }
    wb_str(b, "\n");
}

/* The markup of a page as HTML: headings, lists, quotations, preformatted blocks, links */
static void gmi_html(const node_t *n, wbuf_t *b, const char *station, const uint8_t *text, size_t len)
{
    gparse_t g = { text, len, false };
    gline_t l;
    bool list = false, quote = false, pre = false;
    while (gmi_next(&g, &l)) {
        if (list && l.kind != GL_ITEM) wb_str(b, "</ul>\n");
        if (quote && l.kind != GL_QUOTE) wb_str(b, "</blockquote>\n");
        list = list && l.kind == GL_ITEM;
        quote = quote && l.kind == GL_QUOTE;
        switch (l.kind) {
        case GL_H1: case GL_H2: case GL_H3:
            wb_fmt(b, "<h%d>", l.kind - GL_H1 + 1);
            wb_esc(b, l.text, l.len);
            wb_fmt(b, "</h%d>\n", l.kind - GL_H1 + 1);
            break;
        case GL_ITEM:
            wb_str(b, list ? "<li>" : "<ul>\n<li>");
            wb_esc(b, l.text, l.len);
            wb_str(b, "\n");
            list = true;
            break;
        case GL_QUOTE:
            wb_str(b, quote ? "<br>" : "<blockquote>");
            wb_esc(b, l.text, l.len);
            wb_str(b, "\n");
            quote = true;
            break;
        case GL_PRE_ON:
            wb_str(b, "<pre>");
            pre = true;
            break;
        case GL_PRE_OFF:
            wb_str(b, "</pre>\n");
            pre = false;
            break;
        case GL_PRE:
            wb_esc(b, l.text, l.len);
            wb_str(b, "\n");
            break;
        case GL_LINK:
            web_link(n, b, station, &l);
            break;
        case GL_TEXT:
            wb_str(b, "<p>");
            wb_esc(b, l.text, l.len);
            wb_str(b, "\n");
            break;
        default:
            break;
        }
    }
    if (list) wb_str(b, "</ul>\n");
    if (quote) wb_str(b, "</blockquote>\n");
    if (pre) wb_str(b, "</pre>\n");
}

/* GET /page/STATION/NAME (a received page) or /page/-/NAME (a published one); ref = "STATION/NAME" */
static void web_page_view(node_t *n, const char *ref, wbuf_t *out)
{
    static uint8_t text[WEB_PAGE_MAX];
    char sb[ID_MAX + 1], name[WEB_NAME_MAX + 1];
    wbuf_t b = { NULL, 0, 0, false };
    bool own = ref[0] == '-' && ref[1] == '/';
    if (!page_ref_parse(own ? ref + 2 : ref, sb, name) || own != (sb[0] == '\0')) {
        web_error(out, 404, "no such page here");
        return;
    }
    const char *station = own ? NULL : sb;
    size_t len = page_load(n, station, name, text);
    wb_str(&b, WEB_HEAD);
    wb_fmt(&b, "<title>%s/%s</title><p class=d><a href=\"/\">Station %s</a> &middot; page %s/%s", own ? n->id : sb,
           name, n->id, own ? n->id : sb, name);
    if (len) {
        wb_fmt(&b, " &middot; %zu B\n", len);
        gmi_html(n, &b, station, text, len);
    } else {
        wb_str(&b, "\n<p><b>This page is not here.</b>\n<div>");
        if (!own && strcmp(sb, n->id) != 0) web_ask_form(n, &b, strcmp(sb, page_line_station(n)) ? sb : "", name, sb);
        wb_str(&b, "</div>\n");
    }
    http_reply(out, len ? 200 : 404, NULL, &b);
    wb_free(&b);
    secure_zero(text, sizeof text);
}

/* POST /send: a text type or a party-line shortcut, optional destination and text */
static void web_post_send(node_t *n, const hreq_t *r, wbuf_t *out)
{
    static const uint8_t TYPES[] = { T_MAIL, T_BULLETIN, T_ALERT, T_ALIVE, T_CHAT };
    char t[12], to[ID_MAX + 2], m[MAX_TEXT + 1], formatted[MAX_TEXT + 1];
    const char *why = NULL, *dest = n->dest[0] ? n->dest : NULL;
    uint8_t type = 0;
    long tl = form_field(r->body, r->blen, "t", t, sizeof t), dl = form_field(r->body, r->blen, "to", to, sizeof to);
    long ml = form_field(r->body, r->blen, "m", m, sizeof m);
    bool party = tl > 0 && (!strcmp(t, ".away") || !strcmp(t, ".back") || !strcmp(t, ".me"));
    for (size_t i = 0; i < sizeof TYPES; i++)
        if (tl > 0 && !strcmp(t, type_name(TYPES[i]))) type = TYPES[i];
    while (ml > 0 && m[ml - 1] == ' ') m[--ml] = '\0';
    for (long i = 0; i < ml; i++)
        if ((uint8_t)m[i] < 0x20 || m[i] == 0x7F) m[i] = ' ';
    if (!type && !party)
        why = "field t: expected mail, bulletin, alert, alive, chat, .away, .back or .me";
    else if (dl == -2 || (dl > 0 && !route_all(to) && strcmp(to, "-") != 0 && !id_valid(to, (size_t)dl)))
        why = "field to: a station name, * for every station, or nothing";
    else if (dl > 0 && !strcmp(to, n->id))
        why = "field to: the destination is this station";
    else if (ml < 0 || (!party && !ml))
        why = ml == -2 ? "field m: malformed, or longer than 1024 bytes" : "field m: the text is missing";
    else if (party)
        why = party_format(n, t, m, &type, formatted);
    if (why) {
        web_error(out, 400, why);
    } else {
        if (dl > 0) dest = strcmp(to, "-") ? to : NULL;
        const char *text = party ? formatted : m;
        if (text_send(n, type, dest, (const uint8_t *)text, strlen(text), NULL, &why)) web_redirect(out);
        else web_error(out, 503, why);
    }
    secure_zero(m, sizeof m);
    secure_zero(formatted, sizeof formatted);
}

/* POST /get: s = station (optional), n = page name */
static void web_post_get(node_t *n, const hreq_t *r, wbuf_t *out)
{
    char s[ID_MAX + 2], name[WEB_NAME_MAX + 2];
    const char *why = NULL;
    long sl = form_field(r->body, r->blen, "s", s, sizeof s), nl = form_field(r->body, r->blen, "n", name, sizeof name);
    if (nl == -1 || nl == 0) {
        strcpy(name, "index");
        nl = 5;
    }
    if (sl == -2 || (sl > 0 && !id_valid(s, (size_t)sl))) why = "field s: a station name, or nothing";
    else if (nl < 0 || !page_name_valid(name, (size_t)nl)) why = "field n: a page name, [a-z0-9_-]{1,24}";
    if (why) web_error(out, 400, why);
    else if (page_ask(n, sl > 0 ? s : NULL, name, NULL, &why)) web_redirect(out);
    else web_error(out, strncmp(why, "spool", 5) ? 400 : 503, why);
}

/* A complete, well-formed request -> its response */
static void web_handle(node_t *n, const hreq_t *r, wbuf_t *out)
{
    const char *p = r->path;
    bool home = !strcmp(p, "/"), page = !strncmp(p, "/page/", 6), sends = !strcmp(p, "/send"), asks = !strcmp(p, "/get");
    n->st.w_requests++;
    if (home || page) {
        if (r->post) web_error(out, 405, "this address is read with GET");
        else if (home) web_home(n, out);
        else web_page_view(n, p + 6, out);
    } else if (sends || asks) {
        if (!r->post) web_error(out, 405, "this address takes the forms of the station page (POST)");
        else if (!web_token_ok(n, r))
            web_error(out, 403, "missing or wrong session token: load the station page again and use its forms");
        else if (sends) web_post_send(n, r, out);
        else web_post_get(n, r, out);
    } else {
        web_error(out, 404, "no such page here");
    }
}

/* --- Connections: inside the poll loop of the station, never blocking it --- */

static bool web_on(const node_t *n) { return n->web_port != 0 && n->web_fd >= 0; }

static void web_conn_close(wconn_t *c)
{
    if (c->fd >= 0) close(c->fd);
    if (c->out) secure_zero(c->out, c->out_len);
    free(c->out);
    secure_zero(c, sizeof *c);
    c->fd = -1;
    c->pi = -1;
}

/* The response of a connection: status with a reason (b empty), or what a handler built */
static void web_conn_reply(wconn_t *c, wbuf_t *b, int status, const char *why)
{
    if (status) web_error(b, status, why);
    secure_zero(c->in, sizeof c->in);
    c->len = 0;
    if (b->bad || !b->p) {                              /* out of memory: nothing to say */
        wb_free(b);
        web_conn_close(c);
        return;
    }
    c->out = b->p;
    c->out_len = b->len;
    c->out_off = 0;
    c->state = WC_WRITE;
    c->deadline = now_mono() + WEB_REQ_TIME;
}

/* Request bytes of a connection. Once the request is complete, or refused,
 * the response is ready in c->out and nothing more is read. */
static void web_conn_feed(node_t *n, wconn_t *c, const uint8_t *d, size_t len)
{
    wbuf_t b = { NULL, 0, 0, false };
    hreq_t r;
    if (c->state != WC_READ) return;
    size_t room = sizeof c->in - c->len, take = len < room ? len : room;
    memcpy(c->in + c->len, d, take);
    c->len += take;
    int rc = http_parse(c->in, c->len, n->web_port, &r);
    if (rc == HP_MORE && (take < len || c->len == sizeof c->in)) rc = 413;
    if (rc == HP_MORE) return;
    if (rc == HP_OK) web_handle(n, &r, &b);
    web_conn_reply(c, &b, rc == HP_OK ? 0 : rc,
                   rc == 403 ? "this gateway answers to Host 127.0.0.1:PORT or localhost:PORT only" :
                   rc == 413 || rc == 431 ? "a request holds at most 8192 bytes" :
                   rc == 405 ? "GET and POST only" : "the request is not one this gateway takes");
}

static void web_conn_write(wconn_t *c)
{
    while (c->state == WC_WRITE && c->fd >= 0 && c->out_off < c->out_len) {
        ssize_t w = write(c->fd, c->out + c->out_off, c->out_len - c->out_off);
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (w <= 0) {
            web_conn_close(c);
            return;
        }
        c->out_off += (size_t)w;
    }
    if (c->state == WC_WRITE && c->fd >= 0) {           /* all written: half-close, then wait for the client */
        shutdown(c->fd, SHUT_WR);
        c->state = WC_DRAIN;
        c->deadline = now_mono() + 1.0;
    }
}

static void web_conn_read(node_t *n, wconn_t *c)
{
    uint8_t buf[2048];
    ssize_t r = read(c->fd, buf, sizeof buf);
    if (r < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return;
    if (r <= 0) {                                       /* the client left: a request cut short is forgotten */
        web_conn_close(c);
        return;
    }
    if (c->state == WC_READ) {
        web_conn_feed(n, c, buf, (size_t)r);
        web_conn_write(c);
    }
    secure_zero(buf, sizeof buf);
}

static void web_accept(node_t *n)
{
    static const char busy[] = "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 2\r\nContent-Length: 0\r\n"
                               "Connection: close\r\n\r\n";
    for (int k = 0; k < 8; k++) {
        int fd = accept(n->web_fd, NULL, NULL);
        wconn_t *c = NULL;
        if (fd < 0) return;
        set_nonblock(fd);
        for (unsigned i = 0; i < WEB_CONN_MAX && !c; i++)
            if (n->wc[i].state == WC_FREE) c = &n->wc[i];
        if (!c) {                                       /* at most 4 connections at a time */
            ssize_t w = write(fd, busy, sizeof busy - 1);
            (void)w;
            close(fd);
            continue;
        }
        memset(c, 0, sizeof *c);
        c->state = WC_READ;
        c->fd = fd;
        c->pi = -1;
        c->deadline = now_mono() + WEB_REQ_TIME;
        web_conn_read(n, c);
    }
}

/* The gateway sockets of this turn of the poll loop, written at pf (1 + WEB_CONN_MAX entries). Returns how many. */
static int web_poll_set(node_t *n, struct pollfd *pf)
{
    int np = 0;
    n->web_pi = -1;
    if (!web_on(n)) return 0;
    pf[np].fd = n->web_fd;
    pf[np].events = POLLIN;
    pf[np].revents = 0;
    n->web_pi = np++;
    for (unsigned i = 0; i < WEB_CONN_MAX; i++) {
        wconn_t *c = &n->wc[i];
        c->pi = -1;
        if (c->state == WC_FREE) continue;
        pf[np].fd = c->fd;
        pf[np].events = c->state == WC_WRITE ? POLLOUT : POLLIN;
        pf[np].revents = 0;
        c->pi = np++;
    }
    return np;
}

/* After poll: what arrived, what can leave, the 5-second limit, new connections */
static void web_poll_done(node_t *n, const struct pollfd *pf)
{
    if (!web_on(n)) return;
    for (unsigned i = 0; i < WEB_CONN_MAX; i++) {
        wconn_t *c = &n->wc[i];
        if (c->state == WC_FREE) continue;
        short re = c->pi >= 0 ? pf[c->pi].revents : 0;
        if (re & POLLNVAL) web_conn_close(c);
        else if (c->state == WC_WRITE && re) web_conn_write(c);
        else if (re) web_conn_read(n, c);
        if (c->state == WC_FREE || now_mono() < c->deadline) continue;
        if (c->state == WC_READ) {                      /* the request did not arrive in time */
            wbuf_t b = { NULL, 0, 0, false };
            web_conn_reply(c, &b, 408, "the request did not arrive within 5 seconds");
            web_conn_write(c);
        } else {
            web_conn_close(c);
        }
    }
    if (n->web_pi >= 0 && (pf[n->web_pi].revents & POLLIN)) web_accept(n);
}

static void web_start(node_t *n)
{
    struct sockaddr_in sa;
    uint8_t rnd[WEB_TOKEN_LEN / 2];
    int one = 1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) die("socket: %s", strerror(errno));
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)n->web_port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);        /* never 0.0.0.0 */
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0)
        die("--web: bind 127.0.0.1:%u: %s", n->web_port, strerror(errno));
    if (listen(fd, 8) != 0) die("--web: listen: %s", strerror(errno));
    set_nonblock(fd);
    if (random_bytes(rnd, sizeof rnd) != 0) die("randomness unavailable (/dev/urandom)");
    to_hex(rnd, sizeof rnd, n->web_token);
    secure_zero(rnd, sizeof rnd);
    for (unsigned i = 0; i < WEB_CONN_MAX; i++) {
        n->wc[i].state = WC_FREE;
        n->wc[i].fd = -1;
    }
    n->web_fd = fd;
    con("[web] station page on http://127.0.0.1:%u/ (this machine only)", n->web_port);
}

static void web_stop(node_t *n)
{
    if (!web_on(n)) return;
    for (unsigned i = 0; i < WEB_CONN_MAX; i++)
        if (n->wc[i].state != WC_FREE) web_conn_close(&n->wc[i]);
    close(n->web_fd);
    n->web_fd = -1;
    secure_zero(n->web_token, sizeof n->web_token);
}

static void web_status(const node_t *n)
{
    char v[200];
    uint64_t pb = 0, rb = 0;
    size_t np = page_list(n, false, NULL, 0, &pb), nr = page_list(n, true, NULL, 0, &rb);
    unsigned as = 0;
    for (unsigned i = 0; i < WEB_ASM_MAX; i++)
        if (n->wasm[i].used) as++;
    snprintf(v, sizeof v, "%zu published | %zu received, %llu B of %u | %u being received", np, nr,
             (unsigned long long)rb, WEB_CACHE_MAX, as);
    box_row("pages", "", v);
    if (web_on(n))
        snprintf(v, sizeof v, "http://127.0.0.1:%u/ (this machine only) | %lu request(s)", n->web_port,
                 n->st.w_requests);
    else
        snprintf(v, sizeof v, "none (--web PORT: the station page for a browser on this machine)");
    box_row("gateway", "", v);
}

/* --- Self-tests --- */

/* Vectors of docs/TRANSAT-WEB.md */
#define WEB_PART_EXPECT "00000164d005696e646578232048690a"
#define WEB_EXAMPLE     "# Station NA\n" \
                        "Open 06:00-22:00 UTC, 20 WPM on the west line.\n" \
                        "* Water: 2 days\n" \
                        "* Fuel: 40 L\n" \
                        "=> weather Weather report\n" \
                        "=> @eu/index Station EU\n" \
                        "```\n" \
                        "QRV 3550 kHz\n" \
                        "```\n"
#define WEB_EXAMPLE_CON "  Station NA\n" \
                        "  ==========\n" \
                        "  Open 06:00-22:00 UTC, 20 WPM on the west line.\n" \
                        "    * Water: 2 days\n" \
                        "    * Fuel: 40 L\n" \
                        "  Weather report -> weather\n" \
                        "  Station EU -> @eu/index\n" \
                        "  | QRV 3550 kHz\n"
/* Reference of this implementation: key 00..1f, eu -> na, web-get seq 2a, salt 01020304, ttl 7, "@na index" */
#define WEB_TG_EXPECT   "= XNEEE ETHEN TEMTA CJHSN 3ZXD6 7H6JO MY2XK YHJ6B A4XLE DE7J2 MEMUT RP +\n"
#define WT_HOST         "Host: 127.0.0.1:8080\r\n"
#define WT_FORM         "Content-Type: application/x-www-form-urlencoded\r\n"

/* One part of the page text (len bytes) into out; returns the length of the plaintext */
static size_t wt_part(uint8_t *out, const char *name, const uint8_t *text, size_t len, unsigned part)
{
    unsigned parts = (unsigned)((len + WEB_PART - 1u) / WEB_PART);
    size_t off = (size_t)part * WEB_PART;
    return wpart_put(out, 0, part, parts, crc16_ccitt(text, len), name, text + off,
                     len - off < WEB_PART ? len - off : WEB_PART);
}

/* Feeds part number part of a page to the assembler; returns its verdict */
static int wt_feed(wasm_t *tab, unsigned long *clock, const char *station, const char *name, const uint8_t *text,
                   size_t len, unsigned part, uint8_t *page, size_t *plen, char *dropped)
{
    uint8_t pl[WEB_PART_LEN];
    wpart_t w;
    size_t bl = wt_part(pl, name, text, len, part);
    if (!bl || wpart_parse(pl, bl, &w) != 0) return -1;
    return wasm_feed(tab, clock, station, &w, page, plen, dropped);
}

/* The whole request req through a connection without a socket; the response is in c->out */
static void wt_request(node_t *n, wconn_t *c, const char *req)
{
    memset(c, 0, sizeof *c);
    c->state = WC_READ;
    c->fd = -1;
    web_conn_feed(n, c, (const uint8_t *)req, strlen(req));
}

static bool wt_status(node_t *n, const char *req, const char *status)
{
    static wconn_t c;
    wt_request(n, &c, req);
    bool ok = c.state == WC_WRITE && c.out && !strncmp(c.out, status, strlen(status));
    web_conn_close(&c);
    return ok;
}

static int web_selftest(void)
{
    static node_t nd;
    static wasm_t tab[WEB_ASM_MAX];
    static wconn_t c;
    static uint8_t text[WEB_PAGE_MAX], alt[WEB_PAGE_MAX], page[WEB_PAGE_MAX], sym[M_MAX_SYM], big[WEB_REQ_MAX + 64];
    static char txt[M_TEXT_MAX], shown[2048];
    static const uint8_t salt[4] = { 1, 2, 3, 4 };
    uint8_t pl[ROUTE_HDR_MAX + WEB_PART_LEN], part[WEB_PART_LEN + 8], psk[KEY_LEN], frame[MAX_FRAME], plain[MAX_RAW];
    uint8_t m[M_MAX_BYTES], nonce[NONCE_LEN], e[HOF_MAX], type = 0;
    char dropped[ID_MAX + WEB_NAME_MAX + 2], st[ID_MAX + 1], nm[WEB_NAME_MAX + 1], name[80], f[64];
    keys_t etx, erx, ntx, nrx;
    unsigned long clock = 0;
    uint32_t rng = 0x57454221u;
    size_t len, plen = 0, hl, bl, ml, tl, T;
    frame_hdr_t h;
    mframe_t o;
    mfec_t r;
    route_t rt;
    wpart_t w;
    hreq_t q;
    int fail = 0;
    bool ok;

    printf("TRANSAT-WEB\n");

    /* Page parts (spec section 2) */
    len = wpart_put(part, 0, 0, 1, crc16_ccitt((const uint8_t *)"# Hi\n", 5), "index", (const uint8_t *)"# Hi\n", 5);
    fail += check_hex("page part: index, \"# Hi\", CRC-16 64d0 (spec vector)", part, len, WEB_PART_EXPECT);
    ok = wpart_parse(part, len, &w) == 0 && w.status == 0 && w.part == 0 && w.parts == 1 && w.crc == 0x64d0 &&
         !strcmp(w.name, "index") && w.dlen == 5 && !memcmp(w.data, "# Hi\n", 5);
    len = wpart_put(part, 1, 0, 1, 0, "weather", NULL, 0);
    ok = ok && len == 13 && wpart_parse(part, len, &w) == 0 && w.status == 1 && w.dlen == 0 && w.crc == 0 &&
         !strcmp(w.name, "weather");
    len = wpart_put(part, 2, 0, 1, 0, "_", NULL, 0);
    ok = ok && len == 7 && wpart_parse(part, len, &w) == 0 && w.status == 2 && !strcmp(w.name, "_");
    fail += check("page part: round trip; status 1 and 2 carry no data", ok);
    for (size_t i = 0; i < WEB_PAGE_MAX; i++) text[i] = (uint8_t)(' ' + test_rng(&rng) % 95u);
    len = wt_part(part, "a-b_9", text, 2 * WEB_PART, 0);        /* first of two parts: 6 + 5 + 512 bytes */
    ok = len == 523 && wpart_parse(part, len, &w) == 0 && wpart_parse(part, 5, &w) != 0 &&
         wpart_parse(part, 10, &w) != 0 && wpart_parse(part, len - 1, &w) != 0 &&     /* a part before the last: 512 */
         wpart_parse(part, len + 1, &w) != 0 && wpart_parse(part, 11, &w) != 0;       /* no data with status 0 */
    {
        static const struct { unsigned at; uint8_t v; } BAD[] = {
            { 0, 3 }, { 1, 2 }, { 1, 200 }, { 2, 0 }, { 2, 9 }, { 5, 0 }, { 5, 25 }, { 5, 200 }, { 6, 'A' },
            { 8, '.' }, { 10, '/' }, { 0, 1 }, { 0, 2 },
        };
        for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) {       /* status, part, parts, name, data with a status */
            uint8_t keep = part[BAD[i].at];
            part[BAD[i].at] = BAD[i].v;
            if (wpart_parse(part, len, &w) == 0) ok = false;
            part[BAD[i].at] = keep;
        }
    }
    ok = ok && wpart_parse(part, len, &w) == 0 && !wpart_put(part, 0, 0, 1, 0, "Index", text, 5) &&
         !wpart_put(part, 0, 0, 1, 0, "index", text, 0) && !wpart_put(part, 0, 0, 1, 0, "index", text, WEB_PART + 1) &&
         !wpart_put(part, 0, 0, 2, 0, "index", text, 100) && !wpart_put(part, 0, 8, 9, 0, "index", text, 5) &&
         !wpart_put(part, 1, 0, 1, 0, "index", text, 1) && !wpart_put(part, 3, 0, 1, 0, "index", NULL, 0) &&
         wpart_put(part, 0, 7, 8, 0, "index", text, WEB_PART) == 6 + 5 + WEB_PART;
    fail += check("page part: each malformed case rejected", ok);

    /* Assembler (spec section 4) */
    {
        static const size_t SIZE[] = { 1, 512, 513, 4096 };
        static const unsigned PARTS[] = { 1, 1, 2, 8 };
        ok = true;
        for (size_t s = 0; s < 4; s++) {
            int rc = WA_MORE;
            for (unsigned p = 0; p < PARTS[s]; p++) {
                if (rc != WA_MORE) ok = false;
                rc = wt_feed(tab, &clock, "na", "sizes", text, SIZE[s], p, page, &plen, dropped);
            }
            if (rc != WA_DONE || plen != SIZE[s] || memcmp(page, text, plen) != 0 || dropped[0]) ok = false;
            if (wt_part(part, "sizes", text, SIZE[s], PARTS[s] - 1) != 6 + 5 + SIZE[s] - (PARTS[s] - 1) * WEB_PART ||
                wt_part(part, "sizes", text, SIZE[s], PARTS[s]) != 0)
                ok = false;
        }
        fail += check("pages of 1, 512, 513 and 4096 bytes: 1, 1, 2 and 8 parts", ok);
    }
    ok = true;
    for (unsigned p = 8; p-- > 0;) {                            /* last part first, each part twice */
        int rc = wt_feed(tab, &clock, "na", "back", text, WEB_PAGE_MAX, p, page, &plen, dropped);
        if (rc != (p ? WA_MORE : WA_DONE)) ok = false;
        if (p && wt_feed(tab, &clock, "na", "back", text, WEB_PAGE_MAX, p, page, &plen, dropped) != WA_MORE) ok = false;
    }
    ok = ok && plen == WEB_PAGE_MAX && !memcmp(page, text, WEB_PAGE_MAX);
    for (unsigned i = 0; i < WEB_ASM_MAX; i++)
        if (tab[i].used) ok = false;
    fail += check("assembler: parts in reverse order, duplicates", ok);
    memcpy(alt, text, WEB_PAGE_MAX);
    alt[700] ^= 0x01;                                           /* another version of the page: another CRC */
    ok = wt_feed(tab, &clock, "na", "news", text, 1024, 0, page, &plen, dropped) == WA_MORE &&
         wt_feed(tab, &clock, "na", "news", alt, 1024, 1, page, &plen, dropped) == WA_MORE &&
         wt_feed(tab, &clock, "na", "news", alt, 1024, 0, page, &plen, dropped) == WA_DONE && plen == 1024 &&
         !memcmp(page, alt, 1024);
    ok = ok && wt_feed(tab, &clock, "na", "news", text, 1024, 0, page, &plen, dropped) == WA_MORE &&
         wt_feed(tab, &clock, "na", "news", text, 1500, 2, page, &plen, dropped) == WA_MORE &&    /* now 3 parts */
         wt_feed(tab, &clock, "na", "news", text, 1500, 1, page, &plen, dropped) == WA_MORE &&
         wt_feed(tab, &clock, "na", "news", text, 1500, 0, page, &plen, dropped) == WA_DONE && plen == 1500;
    fail += check("assembler: another CRC or part count starts the page again", ok);
    ok = wt_feed(tab, &clock, "na", "a", text, 1024, 0, page, &plen, dropped) == WA_MORE &&
         wt_feed(tab, &clock, "na", "b", text, 1024, 0, page, &plen, dropped) == WA_MORE &&
         wt_feed(tab, &clock, "eu", "a", alt, 1024, 0, page, &plen, dropped) == WA_MORE &&      /* same name, other station */
         wt_feed(tab, &clock, "na", "d", text, 1024, 0, page, &plen, dropped) == WA_MORE && !dropped[0] &&
         wt_feed(tab, &clock, "na", "a", text, 1024, 0, page, &plen, dropped) == WA_MORE && !dropped[0] &&
         wt_feed(tab, &clock, "na", "e", text, 1024, 0, page, &plen, dropped) == WA_MORE && !strcmp(dropped, "na/b") &&
         wt_feed(tab, &clock, "na", "b", text, 1024, 1, page, &plen, dropped) == WA_MORE && !strcmp(dropped, "eu/a") &&
         wt_feed(tab, &clock, "na", "a", text, 1024, 1, page, &plen, dropped) == WA_DONE && !dropped[0] &&
         plen == 1024 && !memcmp(page, text, 1024);
    fail += check("assembler: a fifth page drops the one fed least recently", ok);
    memset(tab, 0, sizeof tab);
    len = wpart_put(part, 0, 0, 2, 0x1234, "bad", text, WEB_PART);      /* a CRC field that is not the CRC */
    ok = wpart_parse(part, len, &w) == 0 && wasm_feed(tab, &clock, "na", &w, page, &plen, dropped) == WA_MORE;
    len = wpart_put(part, 0, 1, 2, 0x1234, "bad", text + WEB_PART, 100);
    ok = ok && wpart_parse(part, len, &w) == 0 && wasm_feed(tab, &clock, "na", &w, page, &plen, dropped) == WA_CRC &&
         plen == 0 && !tab[0].used;
    ok = ok && wt_feed(tab, &clock, "na", "gone", text, 1024, 0, page, &plen, dropped) == WA_MORE;
    len = wpart_put(part, 1, 0, 1, 0, "gone", NULL, 0);
    ok = ok && wpart_parse(part, len, &w) == 0 && wasm_feed(tab, &clock, "na", &w, page, &plen, dropped) == WA_STATUS &&
         !tab[0].used && wt_feed(tab, &clock, "na", "gone", text, 1024, 1, page, &plen, dropped) == WA_MORE;
    fail += check("assembler: CRC failure reported; a status part discards the page", ok);
    memset(tab, 0, sizeof tab);

    /* Names and markup (spec section 1) */
    ok = page_name_valid("index", 5) && page_name_valid("a", 1) && page_name_valid("a-b_c9", 6) &&
         page_name_valid("abcdefghijklmnopqrstuvwx", 24) && !page_name_valid("", 0) &&
         !page_name_valid("abcdefghijklmnopqrstuvwxy", 25) && !page_name_valid("Index", 5) &&
         !page_name_valid("a.b", 3) && !page_name_valid("a/b", 3) && !page_name_valid("a b", 3) &&
         !page_name_valid("\xc3\xa9", 2) && !page_text_check((const uint8_t *)WEB_EXAMPLE, strlen(WEB_EXAMPLE)) &&
         page_text_check(text, 0) && page_text_check(text, WEB_PAGE_MAX + 1) &&
         page_text_check((const uint8_t *)"caf\xe9", 4) && page_text_check((const uint8_t *)"a\0b", 3) &&
         !page_text_check((const uint8_t *)"caf\xc3\xa9 \xe2\x82\xac \xf0\x9f\x93\xa1", 14);
    fail += check("page names [a-z0-9_-]{1,24}; page text: 1 to 4096 bytes of UTF-8", ok);
    {
        static const int KIND[] = { GL_H1, GL_TEXT, GL_ITEM, GL_ITEM, GL_LINK, GL_LINK, GL_PRE_ON, GL_PRE, GL_PRE_OFF };
        static const char *const TEXT[] = { "Station NA", "Open 06:00-22:00 UTC, 20 WPM on the west line.",
            "Water: 2 days", "Fuel: 40 L", "Weather report", "Station EU", "", "QRV 3550 kHz", "" };
        gparse_t g = { (const uint8_t *)WEB_EXAMPLE, strlen(WEB_EXAMPLE), false };
        gline_t l;
        size_t k = 0;
        ok = g.left == 160;
        while (gmi_next(&g, &l)) {
            if (k >= 9 || l.kind != KIND[k] || l.len != strlen(TEXT[k]) || memcmp(l.text, TEXT[k], l.len) != 0) ok = false;
            if (k == 4 && (l.tlen != 7 || memcmp(l.target, "weather", 7) != 0)) ok = false;
            if (k == 5 && (l.tlen != 9 || memcmp(l.target, "@eu/index", 9) != 0)) ok = false;
            k++;
        }
        fail += check("markup: the 160-byte example of the spec, line by line", ok && k == 9);
    }
    {
        static const char *const more = "## Two\r\n### Three\n#No space\n> Quoted\n=>  spaced\t label \n=>\n=> x://y\n"
                                        "```alt\n# not a heading\n=> not a link";
        static const int KIND[] = { GL_H2, GL_H3, GL_TEXT, GL_QUOTE, GL_LINK, GL_TEXT, GL_LINK, GL_PRE_ON, GL_PRE, GL_PRE };
        gparse_t g = { (const uint8_t *)more, strlen(more), false };
        gline_t l;
        size_t k = 0;
        ok = true;
        while (gmi_next(&g, &l)) {
            if (k >= 10 || l.kind != KIND[k]) ok = false;
            if (k == 0 && (l.len != 3 || memcmp(l.text, "Two", 3) != 0)) ok = false;       /* CR LF line end */
            if (k == 4 && (l.tlen != 6 || memcmp(l.target, "spaced", 6) != 0 || l.len != 6 ||
                           memcmp(l.text, "label ", 6) != 0)) ok = false;
            k++;
        }
        ok = ok && k == 10 && gmi_target((const uint8_t *)"weather", 7, st, nm) == GT_PAGE && !strcmp(nm, "weather") &&
             gmi_target((const uint8_t *)"@eu/index", 9, st, nm) == GT_REMOTE && !strcmp(st, "eu") &&
             !strcmp(nm, "index") && gmi_target((const uint8_t *)"http://example.org/", 19, st, nm) == GT_OTHER &&
             gmi_target((const uint8_t *)"@eu/", 4, st, nm) == GT_OTHER &&
             gmi_target((const uint8_t *)"@/index", 7, st, nm) == GT_OTHER &&
             gmi_target((const uint8_t *)"@eu/Index", 9, st, nm) == GT_OTHER &&
             gmi_target((const uint8_t *)"Weather", 7, st, nm) == GT_OTHER &&
             gmi_target((const uint8_t *)"@eu/a/b", 7, st, nm) == GT_OTHER;
        fail += check("markup: every kind of line, link targets", ok);
        len = gmi_console((const uint8_t *)WEB_EXAMPLE, strlen(WEB_EXAMPLE), shown, sizeof shown);
        ok = len == strlen(WEB_EXAMPLE_CON) && !strcmp(shown, WEB_EXAMPLE_CON);
        len = gmi_console((const uint8_t *)"# \x1b[2J\tx\n", 9, shown, sizeof shown);
        ok = ok && !strcmp(shown, "  ?[2J x\n  ======\n") && gmi_console(text, WEB_PAGE_MAX, shown, 16) == 15;
        fail += check("markup: console rendering of the example, control characters", ok);
    }

    /* Gateway (spec section 5) */
    {
        static const char *const in = "<b>\"x\" & 'y'</b> caf\xc3\xa9 \xff\xc3 \xc0\x80 \x01\t.";
        static const char *const out = "&lt;b&gt;&quot;x&quot; &amp; &#39;y&#39;&lt;/b&gt; caf\xc3\xa9 ?? ?? ?\t.";
        wbuf_t b = { NULL, 0, 0, false };
        wb_esc(&b, (const uint8_t *)in, strlen(in));
        ok = b.p && !b.bad && !strcmp(b.p, out);
        wb_free(&b);
        fail += check("HTML escaping: & < > \" ', invalid UTF-8, control characters", ok);
    }
    {
        static const char *const get = "GET /page/na/index?x=1 HTTP/1.1\r\n" WT_HOST "Accept: */*\r\n\r\n";
        static const char *const lf = "GET / HTTP/1.0\nhost:  LOCALHOST:8080 \n\n";
        static const char *const post = "POST /send HTTP/1.1\r\n" WT_HOST WT_FORM "Content-Length: 11\r\n\r\nt=mail&m=Hi";
        ok = http_parse((const uint8_t *)get, strlen(get), 8080, &q) == HP_OK && !q.post &&
             !strcmp(q.path, "/page/na/index") && http_parse((const uint8_t *)get, strlen(get) - 1, 8080, &q) == HP_MORE &&
             http_parse((const uint8_t *)get, 0, 8080, &q) == HP_MORE &&
             http_parse((const uint8_t *)lf, strlen(lf), 8080, &q) == HP_OK && !strcmp(q.path, "/");
        ok = ok && http_parse((const uint8_t *)post, strlen(post), 8080, &q) == HP_OK && q.post &&
             !strcmp(q.path, "/send") && q.blen == 11 && !memcmp(q.body, "t=mail&m=Hi", 11) &&
             http_parse((const uint8_t *)post, strlen(post) - 1, 8080, &q) == HP_MORE;
        fail += check("HTTP: GET and POST requests parsed, incomplete ones wait", ok);
    }
    {
        static const struct { const char *req; int status; } BAD[] = {
            { "GET / HTTP/1.1\r\nHost: evil.example:8080\r\n\r\n", 403 },
            { "GET / HTTP/1.1\r\nHost: 127.0.0.1:8081\r\n\r\n", 403 },
            { "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", 403 },
            { "GET / HTTP/1.1\r\n\r\n", 400 },
            { "GET / HTTP/1.1\r\n" WT_HOST WT_HOST "\r\n", 400 },
            { "GET / HTTP/1.1\r\n" WT_HOST " folded\r\n\r\n", 400 },
            { "GET / HTTP/1.1\r\n" WT_HOST "No colon\r\n\r\n", 400 },
            { "GET  / HTTP/1.1\r\n" WT_HOST "\r\n", 400 },
            { "GET http://127.0.0.1:8080/ HTTP/1.1\r\n" WT_HOST "\r\n", 400 },
            { "get / HTTP/1.1\r\n" WT_HOST "\r\n", 400 },
            { "GET /\r\n" WT_HOST "\r\n", 400 },
            { "\r\n\r\n", 400 },
            { "GET / HTTP/2.0\r\n" WT_HOST "\r\n", 505 },
            { "PUT / HTTP/1.1\r\n" WT_HOST "\r\n", 405 },
            { "HEAD / HTTP/1.1\r\n" WT_HOST "\r\n", 405 },
            { "GET / HTTP/1.1\r\n" WT_HOST "Content-Length: 3\r\n\r\nabc", 400 },
            { "POST /send HTTP/1.1\r\n" WT_HOST WT_FORM "\r\n", 411 },
            { "POST /send HTTP/1.1\r\n" WT_HOST WT_FORM "Content-Length: 9000\r\n\r\n", 413 },
            { "POST /send HTTP/1.1\r\n" WT_HOST WT_FORM "Content-Length: 99999999\r\n\r\n", 413 },
            { "POST /send HTTP/1.1\r\n" WT_HOST WT_FORM "Content-Length: -1\r\n\r\n", 400 },
            { "POST /send HTTP/1.1\r\n" WT_HOST WT_FORM "Content-Length: 1\r\nContent-Length: 1\r\n\r\nx", 400 },
            { "POST /send HTTP/1.1\r\n" WT_HOST "Content-Type: text/plain\r\nContent-Length: 1\r\n\r\nx", 415 },
            { "POST /send HTTP/1.1\r\n" WT_HOST WT_FORM "Transfer-Encoding: chunked\r\n\r\n", 501 },
        };
        ok = true;
        for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++)
            if (http_parse((const uint8_t *)BAD[i].req, strlen(BAD[i].req), 8080, &q) != BAD[i].status) ok = false;
        fail += check("HTTP: wrong Host 403, no Host 400, other methods 405, bad lengths", ok);
        memset(big, 'a', sizeof big);
        memcpy(big, "GET /", 5);
        ok = http_parse(big, WEB_REQ_MAX - 1, 8080, &q) == HP_MORE && http_parse(big, WEB_REQ_MAX, 8080, &q) == 431;
        len = (size_t)snprintf((char *)big, sizeof big, "GET /%0100d HTTP/1.1\r\n" WT_HOST "\r\n", 0);
        ok = ok && http_parse(big, len, 8080, &q) == HP_OK && q.path[0] == '\0';
        fail += check("HTTP: a head of 8192 bytes without its end is refused (431)", ok);
    }
    {
        static const char *const body = "t=mail&to=&m=Hello+World%21+%3Cb%3E%c3%A9&k=abc&mm=1&z";
        ok = form_field((const uint8_t *)body, strlen(body), "t", f, sizeof f) == 4 && !strcmp(f, "mail") &&
             form_field((const uint8_t *)body, strlen(body), "to", f, sizeof f) == 0 && !f[0] &&
             form_field((const uint8_t *)body, strlen(body), "m", f, sizeof f) == 18 &&
             !strcmp(f, "Hello World! <b>\xc3\xa9") && form_field((const uint8_t *)body, strlen(body), "k", f, 4) == 3 &&
             form_field((const uint8_t *)body, strlen(body), "k", f, 3) == -2 &&
             form_field((const uint8_t *)body, strlen(body), "z", f, sizeof f) == -1 &&
             form_field((const uint8_t *)body, strlen(body), "x", f, sizeof f) == -1 &&
             form_field((const uint8_t *)"m=a&m=b", 7, "m", f, sizeof f) == -2 &&
             form_field((const uint8_t *)"m=%", 3, "m", f, sizeof f) == -2 &&
             form_field((const uint8_t *)"m=%4", 4, "m", f, sizeof f) == -2 &&
             form_field((const uint8_t *)"m=%4&n=1", 8, "m", f, sizeof f) == -2 &&
             form_field((const uint8_t *)"m=%zz", 5, "m", f, sizeof f) == -2 &&
             form_field((const uint8_t *)"m=a%00b", 7, "m", f, sizeof f) == -2 &&
             form_field((const uint8_t *)"m=%41%7a", 8, "m", f, sizeof f) == 2 && !strcmp(f, "Az") &&
             form_field((const uint8_t *)"", 0, "m", f, sizeof f) == -1;
        fail += check("form fields: percent-decoding, bounds, bad escapes, NUL, twice", ok);
    }
    memset(&nd, 0, sizeof nd);
    strcpy(nd.id, "eu");
    strcpy(nd.dir, "data_selftest_none");               /* no such directory: an empty station */
    nd.baud = 1200;
    nd.mode = MODE_SERVER;
    nd.web_port = 8080;
    nd.web_fd = -1;
    nd.link_fd = -1;
    strcpy(nd.web_token, "0123456789abcdef0123456789abcdef");
    for (unsigned i = 0; i < KEY_LEN; i++) psk[i] = (uint8_t)i;
    keys_pair(psk, "eu", "na", &etx, &erx);
    keys_pair(psk, "na", "eu", &ntx, &nrx);
    nd.ktx = etx;
    wt_request(&nd, &c, "GET / HTTP/1.1\r\n" WT_HOST "\r\n");
    ok = c.state == WC_WRITE && c.out && !strncmp(c.out, "HTTP/1.1 200 OK\r\n", 17) &&
         strstr(c.out, "\r\nContent-Type: text/html; charset=utf-8\r\n") &&
         strstr(c.out, "\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'\r\n") &&
         strstr(c.out, "\r\nX-Content-Type-Options: nosniff\r\n") && strstr(c.out, "\r\nReferrer-Policy: no-referrer\r\n") &&
         strstr(c.out, "\r\nCache-Control: no-store\r\n") && strstr(c.out, "\r\nConnection: close\r\n\r\n<!doctype html>") &&
         strstr(c.out, "name=k value=0123456789abcdef0123456789abcdef>") && !strstr(c.out, "<script") &&
         !strstr(c.out, "http://") && !strstr(c.out, "https://") && strlen(c.out) == c.out_len;
    snprintf(name, sizeof name, "gateway: GET / of an empty station, %zu bytes, headers", c.out ? c.out_len : (size_t)0);
    web_conn_close(&c);
    fail += check(name, ok);
    ok = wt_status(&nd, "POST /send HTTP/1.1\r\n" WT_HOST WT_FORM "Content-Length: 11\r\n\r\nt=mail&m=Hi", "HTTP/1.1 403 ") &&
         wt_status(&nd, "POST /send HTTP/1.1\r\n" WT_HOST WT_FORM "Content-Length: 46\r\n\r\n"
                   "t=mail&m=Hi&k=0123456789abcdef0123456789abcdeX", "HTTP/1.1 403 ") &&
         wt_status(&nd, "POST /get HTTP/1.1\r\n" WT_HOST WT_FORM "Content-Length: 7\r\n\r\nn=index", "HTTP/1.1 403 ") &&
         wt_status(&nd, "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n", "HTTP/1.1 403 ") &&
         wt_status(&nd, "GET /nothing HTTP/1.1\r\n" WT_HOST "\r\n", "HTTP/1.1 404 ") &&
         wt_status(&nd, "GET /page/na/index HTTP/1.1\r\n" WT_HOST "\r\n", "HTTP/1.1 404 ") &&
         wt_status(&nd, "GET /page/-/../x HTTP/1.1\r\n" WT_HOST "\r\n", "HTTP/1.1 404 ") &&
         wt_status(&nd, "GET /page/..%2f..%2fsecret.key/x HTTP/1.1\r\n" WT_HOST "\r\n", "HTTP/1.1 404 ") &&
         wt_status(&nd, "GET /send HTTP/1.1\r\n" WT_HOST "\r\n", "HTTP/1.1 405 ") &&
         wt_status(&nd, "POST / HTTP/1.1\r\n" WT_HOST WT_FORM "Content-Length: 0\r\n\r\n", "HTTP/1.1 405 ") &&
         wt_status(&nd, "DELETE / HTTP/1.1\r\n" WT_HOST "\r\n", "HTTP/1.1 405 ") &&
         wt_status(&nd, "\x16\x03\x01\x02\r\n\r\n", "HTTP/1.1 400 ");
    memset(&c, 0, sizeof c);                            /* a request that arrives in pieces, then too much */
    c.state = WC_READ;
    c.fd = -1;
    web_conn_feed(&nd, &c, (const uint8_t *)"GET /nothing HT", 15);
    ok = ok && c.state == WC_READ && !c.out;
    web_conn_feed(&nd, &c, (const uint8_t *)"TP/1.1\r\n" WT_HOST "\r\n", 8 + strlen(WT_HOST) + 2);
    ok = ok && c.state == WC_WRITE && c.out && !strncmp(c.out, "HTTP/1.1 404 ", 13);
    web_conn_close(&c);
    c.state = WC_READ;
    memset(big, 'a', sizeof big);
    web_conn_feed(&nd, &c, big, sizeof big);
    ok = ok && c.state == WC_WRITE && c.out && (!strncmp(c.out, "HTTP/1.1 413 ", 13) || !strncmp(c.out, "HTTP/1.1 431 ", 13));
    web_conn_close(&c);
    fail += check("gateway: POST without the token 403, unknown path 404, pieces, 8 KiB", ok);

    /* The two frame types (spec section 2): routed, as M-frames, as hand-off entries */
    memcpy(nonce, salt, 4);
    memset(nonce + 4, 0, NONCE_LEN - 4);
    hl = route_put(pl, 7, "na", "eu");
    bl = wpart_put(pl + hl, 0, 0, 1, crc16_ccitt((const uint8_t *)WEB_EXAMPLE, 160), "index", (const uint8_t *)WEB_EXAMPLE, 160);
    len = frame_encode_flags(&ntx, T_WEB_PAGE, type_prio(T_WEB_PAGE), FLAG_ROUTED, 0x2b, 0, nonce, pl, hl + bl, frame);
    ok = len && frame_header_parse(frame, &h) == 0 && h.type == 11 && h.prio == 3 && frame_verify(&erx, frame, len) == FR_OK;
    ml = mframe_from_v11(&ntx, frame, len, m);
    ok = ok && ml && (m[0] & 0xFDu) == 0xBDu && mframe_open(&erx, m, ml, &o, plain) == MR_OK && o.type == T_WEB_PAGE &&
         o.prio == 3 && o.r == 1 && route_parse(plain, o.len, &rt) == 0 && !strcmp(rt.origin, "na") &&
         wpart_parse(plain + rt.hlen, o.len - rt.hlen, &w) == 0 && w.dlen == 160 && !memcmp(w.data, WEB_EXAMPLE, 160) &&
         crc16_ccitt(w.data, w.dlen) == w.crc;
    m[0] ^= 0x04u;                                              /* priority 2 on a web-page */
    ok = ok && mframe_open(&erx, m, ml, &o, plain) == MR_FORMAT;
    m[0] = (uint8_t)(12u << 4 | 3u << 2 | 1u);                  /* type 12 does not exist */
    ok = ok && mframe_open(&erx, m, ml, &o, plain) == MR_FORMAT;
    frame[OFF_TYPE] = 12;
    ok = ok && frame_header_parse(frame, &h) != 0 && handoff_write(NULL, T_WEB_PAGE, pl, hl + bl, e) == hl + bl + 10 &&
         handoff_read(NULL, e, hl + bl + 10, &type, plain, &plen) == HO_OK && type == T_WEB_PAGE && plen == hl + bl &&
         handoff_write(NULL, 12, pl, hl + bl, e) == 0 && type_prio(T_WEB_GET) == 2 && type_prio(T_WEB_PAGE) == 3 &&
         !strcmp(type_name(10), "web-get") && !strcmp(type_name(11), "web-page") && !type_valid(12) && !type_valid(0);
    hl = route_put(pl, 7, "eu", "na");
    memcpy(pl + hl, "index", 5);
    len = frame_encode_flags(&etx, T_WEB_GET, type_prio(T_WEB_GET), FLAG_ROUTED, 0x2a, 0, nonce, pl, hl + 5, frame);
    ml = mframe_from_v11(&etx, frame, len, m);
    ok = ok && ml == M_DATA_MIN + hl + 5 && m[0] == 0xA9 && mframe_open(&nrx, m, ml, &o, plain) == MR_OK &&
         o.type == T_WEB_GET && o.prio == 2 && o.r == 1 && o.seq == 0x2a && route_parse(plain, o.len, &rt) == 0 &&
         !strcmp(rt.origin, "eu") && !strcmp(rt.dest, "na") && rt.ttl == 7 && o.len == rt.hlen + 5 &&
         !memcmp(plain + rt.hlen, "index", 5) && handoff_write(NULL, T_WEB_GET, pl, hl + 5, e) == hl + 15;
    fail += check("web-get 10 (p2), web-page 11 (p3): routed M-frames, hand-off entries", ok);
    T = m_frame_symbols(&etx, frame, len, sym);
    tl = m_wire_text(sym, T, 0, txt, sizeof txt);
    printf("  web-get telegram reference (key 00..1f, eu -> na, web-get 2a, salt 01020304, ttl 7, @na index):\n  %s",
           tl ? txt : "?\n");
    ok = tl && !strcmp(txt, WEB_TG_EXPECT) && m_text_open(&nrx, txt, tl, &o, plain, &r) == MR_OK && o.type == T_WEB_GET &&
         o.seq == 0x2a && m_text_open(&erx, txt, tl, &o, plain, &r) == MR_TAG;
    fail += check("web-get telegram vector: opened by na; by eu: tag", ok);
    {
        uint8_t body[WEB_PART_LEN];
        ok = tg_web_body(T_WEB_GET, "index", body) == 5 && !memcmp(body, "index", 5) &&
             !tg_web_body(T_WEB_GET, "index more", body) && !tg_web_body(T_WEB_GET, "Index", body) &&
             tg_web_body(T_WEB_PAGE, "index # Hi", body) == 15 && wpart_parse(body, 15, &w) == 0 && w.parts == 1 &&
             w.dlen == 4 && !memcmp(w.data, "# Hi", 4) && w.crc == crc16_ccitt((const uint8_t *)"# Hi", 4) &&
             !tg_web_body(T_WEB_PAGE, "index", body) && !tg_web_body(T_WEB_PAGE, "", body);
        fail += check("--tg-encode web-get NAME, web-page NAME TEXT", ok);
    }
    secure_zero(&etx, sizeof etx);
    secure_zero(&erx, sizeof erx);
    secure_zero(&ntx, sizeof ntx);
    secure_zero(&nrx, sizeof nrx);
    secure_zero(&nd.ktx, sizeof nd.ktx);
    return fail;
}

/* ====================================================================
 * 23. TRANSAT-SCRIPT (docs/TRANSAT-SCRIPT.md): one station script in Lua 5.4
 *     --script FILE. The station calls the event functions the script
 *     defines (on_message, on_tick, on_page_request...); the script acts
 *     through the table bbs. Sandbox: base, string, table, math, utf8,
 *     coroutine and four functions of os; no io, package, debug, dofile,
 *     loadfile; text chunks only. Every call into the script is protected,
 *     limited to 10 million VM instructions and to 16 MiB of memory: an
 *     error or a runaway script is reported and the station keeps running.
 *     Built only with -DTRANSAT_LUA (see the head of this file).
 * ==================================================================== */

#if defined(TRANSAT_LUA)

#define SCRIPT_SRC_MAX   (1024u * 1024u)    /* largest script file */
#define SCRIPT_HOOK_STEP 1000               /* the count hook runs every 1000 VM instructions */

typedef struct {
    lua_State    *L;                /* NULL: no script loaded */
    node_t       *node;
    char          file[256];        /* --script FILE; "" = none */
    char          chunk[64];        /* "@name.lua": how the error messages name the file */
    size_t        mem;              /* bytes the script holds */
    long          steps;            /* VM instructions left for the event call in progress */
    int           depth;            /* inside a call: events are not nested */
    char          error[240];       /* last error, "" = none */
    double        error_at;
    unsigned long errors, calls, repeats;
    double        sent[SCRIPT_RATE];    /* bbs.send: when the last 30 messages were queued */
    unsigned      sent_n, sent_at;
    jmp_buf       panic;
    bool          panic_set;
} script_t;

typedef struct {                    /* arguments and results of one protected call */
    const char    *fn;              /* event function */
    const char    *s1, *s2, *s3;
    const uint8_t *data;
    size_t         len;
    uint32_t       a, b;
    const route_t *rt;
    bool           flag, result;
    uint8_t       *out;             /* on_page_request: WEB_PAGE_MAX bytes */
    size_t         out_len;
    char           list[160];       /* "script": the event functions defined */
} sarg_t;

static script_t g_script;

static const char *const SCRIPT_EVENTS[] = {
    "on_start", "on_stop", "on_tick", "on_link", "on_message", "on_file", "on_ack", "on_page", "on_page_request",
    "on_command",
};

/* Memory of the script: nothing is granted beyond SCRIPT_MEM_MAX, Lua then raises "not enough memory" */
static void *script_alloc(void *ud, void *ptr, size_t osize, size_t nsize)
{
    script_t *s = ud;
    if (!ptr) osize = 0;
    if (nsize == 0) {
        free(ptr);
        s->mem -= osize;
        return NULL;
    }
    if (nsize > osize && s->mem - osize + nsize > SCRIPT_MEM_MAX) return NULL;
    void *q = realloc(ptr, nsize);
    if (!q) return nsize <= osize ? ptr : NULL;
    s->mem = s->mem - osize + nsize;
    return q;
}

/* Count hook: the instruction budget of the event call. Once it is spent,
 * the hook runs at every instruction, so that a pcall in the script cannot
 * keep the call alive. */
static void script_hook(lua_State *L, lua_Debug *ar)
{
    script_t *s = &g_script;
    int step = lua_gethookcount(L);
    (void)ar;
    s->steps -= step;
    if (s->steps > 0) {
        if (step != SCRIPT_HOOK_STEP) lua_sethook(L, script_hook, LUA_MASKCOUNT, SCRIPT_HOOK_STEP);
        return;
    }
    if (step != 1) lua_sethook(L, script_hook, LUA_MASKCOUNT, 1);
    luaL_where(L, 0);                                   /* where the script was, not where it was called from */
    lua_pushfstring(L, "instruction limit reached (%d VM instructions per event call)", SCRIPT_STEPS);
    lua_concat(L, 2);
    lua_error(L);
}

/* Message handler without traceback: the error as "file:line: message" */
static int script_msgh(lua_State *L)
{
    if (lua_type(L, 1) == LUA_TSTRING) return 1;
    if (luaL_callmeta(L, 1, "__tostring") && lua_type(L, -1) == LUA_TSTRING) return 1;
    lua_pushfstring(L, "(error object is a %s value)", luaL_typename(L, 1));
    return 1;
}

/* An error outside every protected call cannot happen (each entry below is
 * protected). If it does, the state is given up and the station goes on. */
static int script_panic(lua_State *L)
{
    const char *msg = lua_type(L, -1) == LUA_TSTRING ? lua_tostring(L, -1) : "error object is not a string";
    snprintf(g_script.error, sizeof g_script.error, "fatal error outside a protected call: %.160s", msg);
    if (g_script.panic_set) longjmp(g_script.panic, 1);
    key_release();
    con_restore();
    fprintf(stderr, "transat_bbs: script engine: %s\n", g_script.error);
    return 0;
}

/* One or several console lines "[script] ...", control characters replaced */
static void script_say(const char *s, size_t len)
{
    char disp[601];
    unsigned lines = 0;
    for (size_t off = 0; (off < len || !lines) && lines < 40; lines++) {
        const char *nl = memchr(s + off, '\n', len - off);
        size_t ll = nl ? (size_t)(nl - (s + off)) : len - off;
        sbuf_t b = { disp, 0, sizeof disp };
        disp[0] = '\0';
        sb_clean(&b, (const uint8_t *)s + off, ll);
        con("[script] %s", disp);
        off += ll + 1;
    }
}

static void script_report(const char *what, int rc, const char *msg)
{
    script_t *s = &g_script;
    char disp[sizeof s->error];
    double now = now_mono();
    size_t ml = strlen(msg);
    sanitize_display((const uint8_t *)msg, ml < sizeof disp - 40 ? ml : sizeof disp - 40, disp, sizeof disp);
    if (rc == LUA_ERRMEM) strcat(disp, " (the script may use 16 MiB)");
    s->errors++;
    if (!strcmp(disp, s->error) && now - s->error_at < 60.0) {      /* the same again: once a minute */
        s->repeats++;
        return;
    }
    memcpy(s->error, disp, sizeof s->error);
    s->error_at = now;
    con("[script] error in %s: %s", what, disp);
}

/* f(a) in protected mode, with the budget of one event call. Never inlined:
 * script_run, which holds the setjmp, keeps no variable of its own. */
static NOINLINE bool script_pcall(const char *what, lua_CFunction f, sarg_t *a)
{
    script_t *s = &g_script;
    lua_State *L = s->L;
    int base = lua_gettop(L);
    s->depth++;
    s->panic_set = true;
    s->calls++;
    s->steps = SCRIPT_STEPS;
    lua_sethook(L, script_hook, LUA_MASKCOUNT, SCRIPT_HOOK_STEP);
    lua_pushcfunction(L, script_msgh);
    lua_pushcfunction(L, f);
    lua_pushlightuserdata(L, a);
    int rc = lua_pcall(L, 1, 0, base + 1);
    if (rc != LUA_OK)
        script_report(what, rc, lua_type(L, -1) == LUA_TSTRING ? lua_tostring(L, -1) : "error object is not a string");
    lua_settop(L, base);
    if (rc == LUA_ERRMEM) lua_gc(L, LUA_GCCOLLECT);
    s->panic_set = false;
    s->depth--;
    return rc == LUA_OK;
}

/* The state is lost after a panic: it is abandoned, never closed */
static bool script_lost(void)
{
    script_t *s = &g_script;
    s->L = NULL;
    s->mem = 0;
    s->depth = 0;
    s->panic_set = false;
    s->errors++;
    con("[script] %s: the script is stopped (script reload starts it again)", s->error);
    return false;
}

/* Every entry into the script goes through here. False: no script, a call
 * in progress (events are not nested), or an error, which was reported. */
static bool script_run(const char *what, lua_CFunction f, sarg_t *a)
{
    if (!g_script.L || g_script.depth) return false;
    if (setjmp(g_script.panic) != 0) return script_lost();
    return script_pcall(what, f, a);
}

/* --- The table bbs (spec section 3) --- */

static int script_fail(lua_State *L, const char *why)
{
    lua_pushnil(L);
    lua_pushstring(L, why);
    return 2;
}

/* bbs.send and bbs.page_get: at most SCRIPT_RATE frames per minute */
static bool script_rate_ok(const script_t *s)
{
    return s->sent_n < SCRIPT_RATE || now_mono() - s->sent[s->sent_at] >= 60.0;
}

static void script_rate_note(script_t *s)
{
    s->sent[s->sent_at] = now_mono();
    s->sent_at = (s->sent_at + 1u) % SCRIPT_RATE;
    if (s->sent_n < SCRIPT_RATE) s->sent_n++;
}

/* dest of bbs.send: nil = like a console message without @DEST (--dest, or
 * not routed), "-" = not routed, "*" or a station name. False: *why. */
static bool script_dest(const node_t *n, const char *to, const char **dest, const char **why)
{
    *dest = n->dest[0] ? n->dest : NULL;
    if (!to) return true;
    *dest = !strcmp(to, "-") ? NULL : to;
    if (!*dest || route_all(to)) return true;
    if (!id_valid(to, strlen(to))) *why = "invalid destination: a station name, \"*\" or \"-\"";
    else if (!strcmp(to, n->id)) *why = "the destination is this station";
    else return true;
    return false;
}

/* bbs.send(type, text [, dest]) -> seq | nil, reason */
static int bbs_send(lua_State *L)
{
    static const uint8_t TYPES[] = { T_MAIL, T_BULLETIN, T_ALERT, T_ALIVE, T_CHAT };
    script_t *s = &g_script;
    size_t len = 0;
    const char *tn = luaL_checkstring(L, 1), *text = luaL_checklstring(L, 2, &len), *to = luaL_optstring(L, 3, NULL);
    const char *why = NULL, *dest = NULL;
    uint8_t type = 0;
    for (size_t i = 0; i < sizeof TYPES; i++)
        if (!strcmp(tn, type_name(TYPES[i]))) type = TYPES[i];
    if (!type) return script_fail(L, "unknown type: mail, bulletin, alert, alive or chat");
    if (!script_dest(s->node, to, &dest, &why)) return script_fail(L, why);
    if (!script_rate_ok(s)) return script_fail(L, "rate limit: 30 messages per minute");
    uint32_t seq = 0;
    if (!text_send(s->node, type, dest, (const uint8_t *)text, len, &seq, &why)) return script_fail(L, why);
    script_rate_note(s);
    lua_pushinteger(L, (lua_Integer)seq);
    return 1;
}

/* bbs.page_get([station,] name) -> seq | nil, reason */
static int bbs_page_get(lua_State *L)
{
    script_t *s = &g_script;
    bool two = lua_gettop(L) >= 2;
    const char *station = two ? luaL_optstring(L, 1, NULL) : NULL, *name = luaL_checkstring(L, two ? 2 : 1), *why = NULL;
    if (station && !id_valid(station, strlen(station))) return script_fail(L, "invalid station name");
    if (!script_rate_ok(s)) return script_fail(L, "rate limit: 30 messages per minute");
    uint32_t seq = 0;
    if (!page_ask(s->node, station, name, &seq, &why)) return script_fail(L, why);
    script_rate_note(s);
    lua_pushinteger(L, (lua_Integer)seq);
    return 1;
}

/* bbs.page_publish(name, text) -> true | nil, reason */
static int bbs_page_publish(lua_State *L)
{
    size_t len = 0;
    const char *name = luaL_checkstring(L, 1), *text = luaL_checklstring(L, 2, &len), *why = NULL;
    if (page_publish(g_script.node, name, (const uint8_t *)text, len, &why) != 0) return script_fail(L, why);
    lua_pushboolean(L, 1);
    return 1;
}

/* bbs.print(...): console lines; print is the same function */
static int bbs_print(lua_State *L)
{
    luaL_Buffer b;
    int n = lua_gettop(L);
    size_t len = 0;
    luaL_buffinit(L, &b);
    for (int i = 1; i <= n; i++) {
        if (i > 1) luaL_addchar(&b, '\t');
        luaL_tolstring(L, i, NULL);
        luaL_addvalue(&b);
    }
    luaL_pushresult(&b);
    const char *s = lua_tolstring(L, -1, &len);
    script_say(s, len);
    return 0;
}

/* bbs.status() -> table */
static int bbs_status(lua_State *L)
{
    const node_t *n = g_script.node;
    lua_createtable(L, 0, 9);
    lua_pushstring(L, n->id);
    lua_setfield(L, -2, "node");
    if (n->peer[0]) {
        lua_pushstring(L, n->peer);
        lua_setfield(L, -2, "peer");
    }
    lua_pushboolean(L, n->link_up);
    lua_setfield(L, -2, "link");
    lua_pushinteger(L, (lua_Integer)n->spool_n);
    lua_setfield(L, -2, "spool");
    lua_pushstring(L, n->mode == MODE_PAPER ? "paper" : n->morse ? "morse" : "binary");
    lua_setfield(L, -2, "line");
    lua_pushinteger(L, (lua_Integer)n->baud);
    lua_setfield(L, -2, "baud");
    lua_pushinteger(L, (lua_Integer)n->wpm);
    lua_setfield(L, -2, "wpm");
    lua_pushboolean(L, n->vault.open);
    lua_setfield(L, -2, "vault");
    lua_pushliteral(L, "1.4");
    lua_setfield(L, -2, "version");
    return 1;
}

static int bbs_now(lua_State *L)
{
    lua_pushinteger(L, (lua_Integer)time(NULL));
    return 1;
}

/* A file name of data_ID/script/: [A-Za-z0-9._-]{1,32}, no leading dot */
static bool script_name_valid(const char *s)
{
    size_t l = strlen(s);
    if (l < 1 || l > SCRIPT_NAME_MAX || s[0] == '.') return false;
    for (size_t i = 0; i < l; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' ||
              c == '-'))
            return false;
    }
    return true;
}

/* bbs.read(name) -> content | nil, reason. The file is read into memory
 * that belongs to the script (a userdata), so that an error cannot leak it. */
static int bbs_read(lua_State *L)
{
    const node_t *n = g_script.node;
    const char *name = luaL_checkstring(L, 1);
    char path[96];
    size_t cap = SCRIPT_FILE_MAX + (n->vault.open ? VFILE_OVERHEAD : 0u), len = 0, plen = 0, off = 0;
    struct stat st;
    if (!script_name_valid(name)) return script_fail(L, "invalid name: [A-Za-z0-9._-]{1,32}, no leading dot");
    snprintf(path, sizeof path, "%s/script/%.32s%s", n->dir, name, n->vault.open ? ".tbv" : "");
    uint8_t *d = lua_newuserdatauv(L, cap, 0);
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    bool ok = fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0 && (uint64_t)st.st_size <= cap;
    while (ok && len < (size_t)st.st_size) {
        ssize_t r = read(fd, d + len, (size_t)st.st_size - len);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) ok = false;
        else len += (size_t)r;
    }
    if (fd >= 0) close(fd);
    if (!ok) return script_fail(L, fd >= 0 ? "not a file of at most 65536 bytes" : "no such file");
    plen = len;
    if (n->vault.open) {
        if (!vfile_open(&n->vault, d, len, &plen)) return script_fail(L, "the sealed file does not open (damaged?)");
        off = VFILE_HDR;
    }
    lua_pushlstring(L, (const char *)d + off, plen);
    secure_zero(d, len);
    return 1;
}

/* bbs.write(name, data) -> true | nil, reason: data_ID/script/NAME, atomically; a sealed file in a vault */
static int bbs_write(lua_State *L)
{
    const node_t *n = g_script.node;
    size_t len = 0;
    const char *name = luaL_checkstring(L, 1), *data = luaL_checklstring(L, 2, &len);
    char dir[40], path[96], tmp[48];
    if (!script_name_valid(name)) return script_fail(L, "invalid name: [A-Za-z0-9._-]{1,32}, no leading dot");
    if (len > SCRIPT_FILE_MAX) return script_fail(L, "data longer than 65536 bytes");
    snprintf(dir, sizeof dir, "%s/script", n->dir);
    snprintf(tmp, sizeof tmp, "%s/.tmp", dir);
    snprintf(path, sizeof path, "%s/%.32s%s", dir, name, n->vault.open ? ".tbv" : "");
    mkdir(dir, 0700);
    int rc;
    if (n->vault.open) {
        uint8_t *sealed = malloc(len + VFILE_OVERHEAD);
        if (!sealed) return script_fail(L, "out of memory");
        size_t sl = vfile_seal(&n->vault, (const uint8_t *)data, len, sealed);
        rc = file_put_atomic(dir, tmp, path, sealed, sl);
        free(sealed);
    } else {
        rc = file_put_atomic(dir, tmp, path, (const uint8_t *)data, len);
    }
    if (rc != 0) return script_fail(L, strerror(errno));
    lua_pushboolean(L, 1);
    return 1;
}

/* load(chunk [, chunkname [, mode [, env]]]): text chunks only, whatever mode says */
static int script_load_text(lua_State *L)
{
    int n = lua_gettop(L);
    if (n < 3) {
        lua_settop(L, 3);
        n = 3;
    }
    lua_pushliteral(L, "t");
    lua_replace(L, 3);
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, n, LUA_MULTRET);
    return lua_gettop(L);
}

/* The sandbox (spec section 4), then the script itself: a = source, its length, chunk name */
static int script_ev_open(lua_State *L)
{
    static const luaL_Reg LIBS[] = {
        { LUA_GNAME, luaopen_base }, { LUA_STRLIBNAME, luaopen_string }, { LUA_TABLIBNAME, luaopen_table },
        { LUA_MATHLIBNAME, luaopen_math }, { LUA_UTF8LIBNAME, luaopen_utf8 }, { LUA_COLIBNAME, luaopen_coroutine },
        { LUA_OSLIBNAME, luaopen_os }, { NULL, NULL },
    };
    static const luaL_Reg BBS[] = {
        { "send", bbs_send }, { "page_get", bbs_page_get }, { "page_publish", bbs_page_publish },
        { "print", bbs_print }, { "status", bbs_status }, { "now", bbs_now }, { "read", bbs_read },
        { "write", bbs_write }, { NULL, NULL },
    };
    static const char *const OS_KEPT[] = { "time", "date", "clock", "difftime" };
    const sarg_t *a = lua_touserdata(L, 1);
    for (const luaL_Reg *lib = LIBS; lib->func; lib++) {
        luaL_requiref(L, lib->name, lib->func, 1);
        lua_pop(L, 1);
    }
    lua_getglobal(L, LUA_OSLIBNAME);                    /* os: time, date, clock, difftime and nothing else */
    lua_createtable(L, 0, 4);
    for (size_t i = 0; i < sizeof OS_KEPT / sizeof OS_KEPT[0]; i++) {
        lua_getfield(L, -2, OS_KEPT[i]);
        lua_setfield(L, -2, OS_KEPT[i]);
    }
    lua_setglobal(L, LUA_OSLIBNAME);
    lua_pop(L, 1);
    lua_pushnil(L);
    lua_setglobal(L, "dofile");
    lua_pushnil(L);
    lua_setglobal(L, "loadfile");
    lua_getglobal(L, "load");
    lua_pushcclosure(L, script_load_text, 1);
    lua_setglobal(L, "load");
    lua_pushcfunction(L, bbs_print);
    lua_setglobal(L, "print");
    luaL_newlib(L, BBS);
    lua_setglobal(L, "bbs");
    if (luaL_loadbufferx(L, (const char *)a->data, a->len, a->s1, "t") != LUA_OK) return lua_error(L);
    lua_call(L, 0, 0);
    return 0;
}

/* --- Events (spec section 2): each one is a protected call of the global function, when it exists --- */

/* Pushes the event function; false (nothing pushed) when the script does not define it */
static bool script_fn(lua_State *L, const char *name)
{
    if (lua_getglobal(L, name) == LUA_TFUNCTION) return true;
    lua_pop(L, 1);
    return false;
}

static void script_field(lua_State *L, const char *key, const char *value)
{
    lua_pushstring(L, value);
    lua_setfield(L, -2, key);
}

/* on_start(), on_stop(), on_tick(now), on_link(up), on_ack(seq, type), on_page(station, name, text) */
static int script_ev_call(lua_State *L)
{
    const sarg_t *a = lua_touserdata(L, 1);
    int args = 0;
    if (!script_fn(L, a->fn)) return 0;
    if (!strcmp(a->fn, "on_tick")) {
        lua_pushinteger(L, (lua_Integer)time(NULL));
        args = 1;
    } else if (!strcmp(a->fn, "on_link")) {
        lua_pushboolean(L, a->flag);
        args = 1;
    } else if (!strcmp(a->fn, "on_ack")) {
        lua_pushinteger(L, (lua_Integer)a->a);
        lua_pushstring(L, a->s1);
        args = 2;
    } else if (!strcmp(a->fn, "on_page")) {
        lua_pushstring(L, a->s1);
        lua_pushstring(L, a->s2);
        lua_pushlstring(L, (const char *)a->data, a->len);
        args = 3;
    }
    lua_call(L, args, 0);
    return 0;
}

/* on_message(m): type, text, seq, time, and from, to for a routed message */
static int script_ev_message(lua_State *L)
{
    const sarg_t *a = lua_touserdata(L, 1);
    if (!script_fn(L, a->fn)) return 0;
    lua_createtable(L, 0, 6);
    script_field(L, "type", a->s1);
    lua_pushlstring(L, (const char *)a->data, a->len);
    lua_setfield(L, -2, "text");
    lua_pushinteger(L, (lua_Integer)a->a);
    lua_setfield(L, -2, "seq");
    lua_pushinteger(L, (lua_Integer)a->b);
    lua_setfield(L, -2, "time");
    if (a->rt) {
        script_field(L, "from", a->rt->origin);
        script_field(L, "to", a->rt->dest);
    }
    lua_call(L, 1, 0);
    return 0;
}

/* on_file(f): name, size, sha256, and from for a routed transfer */
static int script_ev_file(lua_State *L)
{
    const sarg_t *a = lua_touserdata(L, 1);
    if (!script_fn(L, a->fn)) return 0;
    lua_createtable(L, 0, 4);
    script_field(L, "name", a->s1);
    lua_pushinteger(L, (lua_Integer)a->a);
    lua_setfield(L, -2, "size");
    script_field(L, "sha256", a->s2);
    if (a->s3 && a->s3[0]) script_field(L, "from", a->s3);
    lua_call(L, 1, 0);
    return 0;
}

/* on_page_request(name, from) -> text | nil; on_command(line) -> true when handled.
 * What the script returns is not trusted: only a string of 1 to 4096 bytes is a page. */
static int script_ev_ask(lua_State *L)
{
    sarg_t *a = lua_touserdata(L, 1);
    size_t len = 0;
    if (!script_fn(L, a->fn)) return 0;
    lua_pushstring(L, a->s1);
    if (a->out) {
        if (a->s2) lua_pushstring(L, a->s2);
        else lua_pushnil(L);
    }
    lua_call(L, a->out ? 2 : 1, 1);
    if (!a->out) {
        a->result = lua_toboolean(L, -1);
        return 0;
    }
    if (!lua_toboolean(L, -1)) return 0;                /* nil or false: the published file is served */
    if (lua_type(L, -1) != LUA_TSTRING)
        return luaL_error(L, "on_page_request must return the page text (a string) or nil, not a %s value",
                          luaL_typename(L, -1));
    const char *text = lua_tolstring(L, -1, &len);
    if (len < 1 || len > WEB_PAGE_MAX)
        return luaL_error(L, "on_page_request returned %d bytes: a page is 1 to 4096 bytes", (int)len);
    memcpy(a->out, text, len);
    a->out_len = len;
    a->result = true;
    return 0;
}

/* "script": which event functions the script defines */
static int script_ev_list(lua_State *L)
{
    sarg_t *a = lua_touserdata(L, 1);
    sbuf_t b = { a->list, 0, sizeof a->list };
    a->list[0] = '\0';
    for (size_t i = 0; i < sizeof SCRIPT_EVENTS / sizeof SCRIPT_EVENTS[0]; i++) {
        if (!script_fn(L, SCRIPT_EVENTS[i])) continue;
        lua_pop(L, 1);
        if (b.len) sb_str(&b, ", ");
        sb_str(&b, SCRIPT_EVENTS[i]);
    }
    return 0;
}

static void script_event(const char *fn, sarg_t *a)
{
    a->fn = fn;
    script_run(fn, script_ev_call, a);
}

static void script_tick(node_t *n)
{
    sarg_t a;
    time_t now = time(NULL);
    if (!g_script.L || now == n->tick_at) return;
    n->tick_at = now;
    memset(&a, 0, sizeof a);
    script_event("on_tick", &a);
}

static void script_on_link(node_t *n, bool up)
{
    sarg_t a;
    (void)n;
    if (!g_script.L) return;
    memset(&a, 0, sizeof a);
    a.flag = up;
    script_event("on_link", &a);
}

static void script_on_message(node_t *n, uint8_t type, uint32_t seq, uint32_t ts, const uint8_t *p, size_t len,
                              const route_t *rt)
{
    sarg_t a;
    (void)n;
    if (!g_script.L) return;
    memset(&a, 0, sizeof a);
    a.fn = "on_message";
    a.s1 = type_name(type);
    a.data = p;
    a.len = len;
    a.a = seq;
    a.b = ts;
    a.rt = rt;
    script_run(a.fn, script_ev_message, &a);
}

static void script_on_file(node_t *n, const char *name, uint32_t size, const char *sha_hex, const char *origin)
{
    sarg_t a;
    (void)n;
    if (!g_script.L) return;
    memset(&a, 0, sizeof a);
    a.fn = "on_file";
    a.s1 = name;
    a.s2 = sha_hex;
    a.s3 = origin;
    a.a = size;
    script_run(a.fn, script_ev_file, &a);
}

static void script_on_ack(node_t *n, uint32_t seq, uint8_t type)
{
    sarg_t a;
    (void)n;
    if (!g_script.L) return;
    memset(&a, 0, sizeof a);
    a.a = seq;
    a.s1 = type_name(type);
    script_event("on_ack", &a);
}

static void script_on_page(node_t *n, const char *station, const char *name, const uint8_t *text, size_t len)
{
    sarg_t a;
    (void)n;
    if (!g_script.L) return;
    memset(&a, 0, sizeof a);
    a.s1 = station;
    a.s2 = name;
    a.data = text;
    a.len = len;
    script_event("on_page", &a);
}

/* True when the script supplied the page: *len bytes in text (WEB_PAGE_MAX bytes) */
static bool script_on_page_request(node_t *n, const char *name, const char *from, uint8_t *text, size_t *len)
{
    sarg_t a;
    (void)n;
    if (!g_script.L) return false;
    memset(&a, 0, sizeof a);
    a.fn = "on_page_request";
    a.s1 = name;
    a.s2 = from;
    a.out = text;
    if (!script_run(a.fn, script_ev_ask, &a) || !a.result) return false;
    *len = a.out_len;
    return true;
}

static bool script_on_command(node_t *n, const char *line)
{
    sarg_t a;
    (void)n;
    if (!g_script.L) return false;
    memset(&a, 0, sizeof a);
    a.fn = "on_command";
    a.s1 = line;
    return script_run(a.fn, script_ev_ask, &a) && a.result;
}

/* --- Loading, stopping, console --- */

static const char *script_base(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

/* on_stop, then the state is closed */
static void script_unload(void)
{
    script_t *s = &g_script;
    sarg_t a;
    if (!s->L) return;
    memset(&a, 0, sizeof a);
    script_event("on_stop", &a);
    if (!s->L) return;                                  /* lost in a panic */
    s->steps = SCRIPT_STEPS;                            /* finalizers run under the same budget */
    lua_close(s->L);
    s->L = NULL;
    s->mem = 0;
}

/* Reads and runs the file, then on_start. False: reported, no script is loaded. */
static bool script_load(void)
{
    script_t *s = &g_script;
    sarg_t a;
    size_t len = 0;
    uint8_t *src = file_read_user(s->file, SCRIPT_SRC_MAX, &len);
    if (!src) {
        con("[script] %s: %s: no script is loaded", s->file, errno == EFBIG ? "not a regular file of at most 1 MiB" :
            strerror(errno));
        return false;
    }
    s->error[0] = '\0';
    s->errors = s->calls = s->repeats = 0;
    s->mem = 0;
    s->L = lua_newstate(script_alloc, s);
    if (!s->L) {
        free(src);
        con("[script] %s: out of memory: no script is loaded", s->file);
        return false;
    }
    lua_atpanic(s->L, script_panic);
    memset(&a, 0, sizeof a);
    a.data = src;
    a.len = len;
    a.s1 = s->chunk;
    bool ok = script_run("the script", script_ev_open, &a);
    free(src);
    if (!ok) {
        if (s->L) {
            s->steps = SCRIPT_STEPS;
            lua_close(s->L);
        }
        s->L = NULL;
        s->mem = 0;
        con("[script] %s is not loaded: correct it, then type: script reload", s->file);
        return false;
    }
    memset(&a, 0, sizeof a);
    script_run("the script", script_ev_list, &a);
    con("[script] %s loaded (%s): %s%s, %zu KiB", s->file, LUA_RELEASE, a.list[0] ? "events " : "no event function",
        a.list, s->mem / 1024u);
    memset(&a, 0, sizeof a);
    script_event("on_start", &a);
    return s->L != NULL;
}

/* --script FILE: loaded once the vault is open; data_ID/script/ holds the files of bbs.read and bbs.write */
static void script_start(node_t *n, const char *file)
{
    script_t *s = &g_script;
    char dir[40];
    if (strlen(file) >= sizeof s->file) die("--script: file name longer than %zu characters", sizeof s->file - 1);
    memset(s, 0, sizeof *s);
    s->node = n;
    strcpy(s->file, file);
    snprintf(s->chunk, sizeof s->chunk, "@%.60s", script_base(file));
    snprintf(dir, sizeof dir, "%s/script", n->dir);
    mkdir(dir, 0700);
    script_load();
}

static void script_stop(node_t *n)
{
    (void)n;
    script_unload();
}

/* "script": the file, its event functions, its memory, its last error; "script reload" */
static void cmd_script(node_t *n, const char *arg)
{
    script_t *s = &g_script;
    sarg_t a;
    if (!s->file[0]) {
        con("[script] no script: start the station with --script FILE.lua (docs/TRANSAT-SCRIPT.md, examples in "
            "scripts/)");
        return;
    }
    if (!strcmp(arg, "reload")) {
        s->node = n;
        script_unload();
        script_load();
        return;
    }
    if (*arg) {
        con("[console] usage: script | script reload");
        return;
    }
    memset(&a, 0, sizeof a);
    if (!s->L) {
        con("[script] %s: not loaded (script reload loads it again)", s->file);
    } else {
        script_run("the script", script_ev_list, &a);
        con("[script] %s: loaded | events: %s | memory %zu KiB of %u KiB | %lu call(s), %lu error(s)", s->file,
            a.list[0] ? a.list : "none", s->mem / 1024u, SCRIPT_MEM_MAX / 1024u, s->calls, s->errors);
    }
    con("[script] last error: %s", s->error[0] ? s->error : "none");
}

#else   /* built without the script engine: the station is the same, minus --script */

static void script_start(node_t *n, const char *file) { (void)n; (void)file; }
static void script_stop(node_t *n) { (void)n; }
static void script_tick(node_t *n) { (void)n; }
static void script_on_link(node_t *n, bool up) { (void)n; (void)up; }

static void script_on_message(node_t *n, uint8_t type, uint32_t seq, uint32_t ts, const uint8_t *p, size_t len,
                              const route_t *rt)
{
    (void)n; (void)type; (void)seq; (void)ts; (void)p; (void)len; (void)rt;
}

static void script_on_file(node_t *n, const char *name, uint32_t size, const char *sha_hex, const char *origin)
{
    (void)n; (void)name; (void)size; (void)sha_hex; (void)origin;
}

static void script_on_ack(node_t *n, uint32_t seq, uint8_t type) { (void)n; (void)seq; (void)type; }

static void script_on_page(node_t *n, const char *station, const char *name, const uint8_t *text, size_t len)
{
    (void)n; (void)station; (void)name; (void)text; (void)len;
}

static bool script_on_page_request(node_t *n, const char *name, const char *from, uint8_t *text, size_t *len)
{
    (void)n; (void)name; (void)from; (void)text; (void)len;
    return false;
}

static bool script_on_command(node_t *n, const char *line)
{
    (void)n; (void)line;
    return false;
}

static void cmd_script(node_t *n, const char *arg)
{
    (void)n; (void)arg;
    con("[script] this program was built without the script engine (Lua): build it with make, or with the two cc "
        "commands of third_party/lua/README.md");
}

#endif

/* --- Self-tests --- */

#if defined(TRANSAT_LUA)

/* The test script: every event prints what it was given, and a few messages
 * and console lines make it try the functions, the sandbox and the limits */
static const char ST_SCRIPT[] =
    "local function fail_here()\n"
    "  local x = nil\n"
    "  return x.field\n"
    "end\n"
    "function on_start() bbs.print('start ' .. bbs.status().node) end\n"
    "function on_stop() bbs.print('stop') end\n"
    "function on_tick(now) bbs.print('tick ' .. math.type(now)) end\n"
    "function on_link(up) bbs.print('link ' .. tostring(up)) end\n"
    "function on_file(f) bbs.print('file', f.name, f.size, f.sha256, f.from) end\n"
    "function on_ack(seq, type) bbs.print('ack', seq, type) end\n"
    "function on_page(station, name, text) bbs.print('page', station .. '/' .. name, #text) end\n"
    "function on_message(m)\n"
    "  bbs.print(string.format('msg %s|%d|%d|%d|%d|%s|%s', m.type, #m.text, m.text:byte(3), m.seq, m.time,\n"
    "    tostring(m.from), tostring(m.to)))\n"
    "  if m.text == 'loop' then while true do end end\n"
    "  if m.text == 'catch' then while true do pcall(function() while true do end end) end end\n"
    "  if m.text == 'mem' then local t = {} while true do t[#t + 1] = string.rep('x', 4096) end end\n"
    "  if m.text == 'err' then fail_here() end\n"
    "  if m.text == 'send' then bbs.print('sent', bbs.send('mail', 'reply', m.from)) end\n"
    "  if m.text == 'flood' then\n"
    "    local ok, why = 0, nil\n"
    "    for i = 1, 40 do\n"
    "      local seq, w = bbs.send('chat', 'n' .. i)\n"
    "      if seq then ok = ok + 1 else why = w end\n"
    "    end\n"
    "    bbs.print('flood', ok, why)\n"
    "  end\n"
    "end\n"
    "function on_page_request(name, from)\n"
    "  if name == 'gen' then return '# generated for ' .. tostring(from) .. '\\n' end\n"
    "  if name == 'bad' then return 42 end\n"
    "  if name == 'big' then return string.rep('x', 5000) end\n"
    "end\n"
    "function on_command(line)\n"
    "  if line == 'hello script' then bbs.print('cmd ' .. line) return true end\n"
    "  if line == 'status' then\n"
    "    local s = bbs.status()\n"
    "    bbs.print('status', s.node, s.peer, s.link, s.spool, s.line, s.baud, s.wpm, s.vault, s.version,\n"
    "      math.type(bbs.now()))\n"
    "    bbs.print('get', math.type(bbs.page_get('na', 'index')), bbs.page_get('Bad'))\n"
    "    bbs.print('bad', bbs.send('fax', 'x'), bbs.send('mail', ''), bbs.send('mail', 'x', 'st'),\n"
    "      bbs.send('mail', 'x', 'no way'))\n"
    "    return true\n"
    "  end\n"
    "  if line == 'files' then\n"
    "    bbs.print('write', bbs.write('state.txt', 'abc\\0def'), #(bbs.read('state.txt') or ''),\n"
    "      bbs.read('state.txt') == 'abc\\0def')\n"
    "    bbs.print('names', bbs.write('../x', '1'), bbs.write('.hidden', '1'), bbs.read('nothing'),\n"
    "      bbs.write(string.rep('n', 33), '1'))\n"
    "    bbs.print('big', bbs.write('big', string.rep('x', 65537)), bbs.write('max', string.rep('x', 65536)),\n"
    "      #bbs.read('max'))\n"
    "    bbs.print('publish', bbs.page_publish('status', '# ok\\n'), bbs.page_publish('Bad', 'x'),\n"
    "      bbs.page_publish('empty', ''))\n"
    "    return true\n"
    "  end\n"
    "  if line == 'sandbox' then\n"
    "    bbs.print('globals', io, require, package, debug, dofile, loadfile)\n"
    "    bbs.print('os', os.execute, os.remove, os.rename, os.exit, os.getenv, os.tmpname, type(os.time),\n"
    "      type(os.date), type(os.clock), type(os.difftime))\n"
    "    bbs.print('binary', load('\\27Lua'), load(string.dump(fail_here)), load(string.dump(fail_here), 'x', 'b'))\n"
    "    bbs.print('text', load('return 1 + 1')(), load('return x', 'c', 'bt', { x = 5 })())\n"
    "    bbs.print('libs', type(string.rep), type(table.concat), type(math.floor), type(utf8.char),\n"
    "      type(coroutine.wrap))\n"
    "    return true\n"
    "  end\n"
    "end\n";

/* Removes what is under path (at most four levels), then path itself */
static void st_rmtree(const char *path, int depth)
{
    char sub[200];
    DIR *d = depth < 4 ? opendir(path) : NULL;
    struct dirent *de;
    while (d && (de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        snprintf(sub, sizeof sub, "%.80s/%.100s", path, de->d_name);
        if (unlink(sub) != 0) st_rmtree(sub, depth + 1);
    }
    if (d) closedir(d);
    rmdir(path);
}

static bool st_put(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = fwrite(text, 1, strlen(text), f) == strlen(text);
    return fclose(f) == 0 && ok;
}

/* Console lines collected since st_clear */
static bool st_seen(const char *what)
{
    return g_con_sink && strstr(g_con_sink, what) != NULL;
}

static void st_clear(void)
{
    g_con_sink_len = 0;
    g_con_sink[0] = '\0';
}

static void st_message(node_t *n, const char *text, const route_t *rt)
{
    script_on_message(n, T_MAIL, 0x2a, 1700000000u, (const uint8_t *)text, strlen(text), rt);
}

static int script_selftest(void)
{
    static node_t nd;
    static char sink[16384];
    static uint8_t text[WEB_PAGE_MAX];
    static const char *const EXAMPLE[] = {
        "scripts/autoreply.lua", "scripts/beacon.lua", "scripts/board.lua", "scripts/station.lua",
        "scripts/handover.lua", "scripts/remind.lua", "scripts/poll.lua"
    };
    char path[64], file[64];
    const char *tmp = getenv("TMPDIR");
    uint8_t psk[KEY_LEN] = {0};
    struct stat st;
    route_t rt;
    size_t len = 0;
    int fail = 0;
    bool ok;

    printf("TRANSAT-SCRIPT\n");
    memset(&nd, 0, sizeof nd);
    if (!tmp || !*tmp || strlen(tmp) + 12 > sizeof nd.dir) tmp = "/tmp";
    snprintf(nd.dir, sizeof nd.dir, "%s/tbs-XXXXXX", tmp);      /* the data directory of the test station */
    if (!mkdtemp(nd.dir)) {                             /* no such directory (a packaged binary on Windows): here */
        snprintf(nd.dir, sizeof nd.dir, "tbs-XXXXXX");
        if (!mkdtemp(nd.dir)) return check("script engine: a temporary directory for the tests", 0);
    }
    strcpy(nd.id, "st");
    strcpy(nd.peer, "pe");
    nd.baud = 1200;
    nd.mode = MODE_SERVER;
    nd.listen_fd = nd.link_fd = nd.seen_fd = nd.web_fd = -1;
    nd.next_seq = 0x100;
    nd.ttl = TTL_DEFAULT;
    keys_pair(psk, nd.id, nd.peer, &nd.ktx, &nd.krx);
    snprintf(path, sizeof path, "%s/spool", nd.dir);
    mkdir(path, 0700);
    snprintf(file, sizeof file, "%s/t.lua", nd.dir);
    memset(&rt, 0, sizeof rt);
    strcpy(rt.origin, "eu");
    strcpy(rt.dest, "st");
    g_con_sink = sink;
    g_con_sink_cap = sizeof sink;
    st_clear();

    ok = st_put(file, ST_SCRIPT);
    script_start(&nd, file);
    ok = ok && g_script.L && st_seen("t.lua loaded (" LUA_RELEASE "): events on_start, on_stop, on_tick, on_link, "
                                     "on_message, on_file, on_ack, on_page, on_page_request, on_command") &&
         st_seen("[script] start st") && !g_script.error[0];
    fail += check("script engine: " LUA_RELEASE ", script loaded, on_start called", ok);

    /* Events (spec section 2) */
    st_clear();
    script_on_message(&nd, T_MAIL, 0x2a, 1700000000u, (const uint8_t *)"Hi\0there", 8, &rt);
    script_on_message(&nd, T_CHAT, 7, 5, (const uint8_t *)"plain", 5, NULL);
    script_on_link(&nd, true);
    script_on_link(&nd, false);
    script_tick(&nd);
    script_tick(&nd);
    script_on_file(&nd, "guide.txt", 7000, "ab12", "eu");
    script_on_file(&nd, "local.bin", 1, "cd34", "");
    script_on_ack(&nd, 0x2a, T_MAIL);
    script_on_page(&nd, "na", "index", (const uint8_t *)"# Hi\n", 5);
    ok = st_seen("[script] msg mail|8|0|42|1700000000|eu|st\n") && st_seen("[script] msg chat|5|97|7|5|nil|nil\n") &&
         st_seen("[script] link true\n") && st_seen("[script] link false\n") && st_seen("[script] tick integer\n") &&
         st_seen("[script] file guide.txt 7000 ab12 eu\n") && st_seen("[script] file local.bin 1 cd34 nil\n") &&
         st_seen("[script] ack 42 mail\n") && st_seen("[script] page na/index 5\n") && !g_script.error[0];
    fail += check("events: on_message, on_link, on_tick, on_file, on_ack, on_page", ok);
    st_clear();
    ok = script_on_command(&nd, "hello script") && st_seen("[script] cmd hello script\n") &&
         !script_on_command(&nd, "something else") &&
         script_on_page_request(&nd, "gen", "eu", text, &len) && len == 19 && !memcmp(text, "# generated for eu\n", 19) &&
         script_on_page_request(&nd, "gen", NULL, text, &len) && len == 20 && !memcmp(text, "# generated for nil\n", 20) &&
         !script_on_page_request(&nd, "nothing", "eu", text, &len) && !g_script.error[0] &&
         !script_on_page_request(&nd, "bad", "eu", text, &len) &&
         st_seen("error in on_page_request: on_page_request must return the page text (a string) or nil, not a number") &&
         !script_on_page_request(&nd, "big", "eu", text, &len) && st_seen("returned 5000 bytes: a page is 1 to 4096 bytes");
    fail += check("events: on_command; on_page_request text, nil, bad values refused", ok);
    g_script.error[0] = '\0';

    /* The table bbs (spec section 3) */
    st_clear();
    st_message(&nd, "send", &rt);
    ok = nd.spool_n == 1 && st_seen("[spool] mail seq=00000100 p2 queued for eu") && st_seen("[script] sent 256\n") &&
         script_on_command(&nd, "status") &&
         st_seen("[script] status st pe false 1 binary 1200 0 false 1.4 integer\n") &&
         st_seen("[script] get integer nil invalid page name") && nd.spool_n == 2 &&
         st_seen("[script] bad nil nil nil nil invalid destination");
    st_message(&nd, "flood", NULL);
    ok = ok && st_seen("[script] flood 28 rate limit: 30 messages per minute\n") && nd.spool_n == 30;
    fail += check("bbs.send queues; bbs.status, bbs.page_get; 30 messages per minute", ok);
    st_clear();
    snprintf(path, sizeof path, "%s/script/state.txt", nd.dir);
    ok = script_on_command(&nd, "files") && st_seen("[script] write true 7 true\n") &&
         st_seen("[script] names nil nil nil nil invalid name") && st_seen("[script] big nil true 65536\n") &&
         st_seen("[script] publish true nil nil the page is empty\n") && stat(path, &st) == 0 && st.st_size == 7 &&
         page_load(&nd, NULL, "status", text) == 5 && !memcmp(text, "# ok\n", 5) && !g_script.error[0];
    fail += check("bbs.write, bbs.read: name rule, 64 KiB; bbs.page_publish", ok);

    /* Sandbox and limits (spec section 4) */
    st_clear();
    ok = script_on_command(&nd, "sandbox") && st_seen("[script] globals nil nil nil nil nil nil\n") &&
         st_seen("[script] os nil nil nil nil nil nil function function function function\n") &&
         st_seen("[script] libs function function function function function\n");
    fail += check("sandbox: no io, require, package, debug, dofile, loadfile, os.execute", ok);
    ok = st_seen("[script] binary nil nil nil attempt to load a binary chunk") && st_seen("[script] text 2 5\n") &&
         !g_script.error[0];
    fail += check("sandbox: load refuses binary chunks, runs text", ok);
    st_clear();
    st_message(&nd, "loop", NULL);
    ok = st_seen("[script] error in on_message: t.lua:15: instruction limit reached (10000000 VM instructions per "
                 "event call)");
    st_clear();
    st_message(&nd, "catch", NULL);
    ok = ok && st_seen("[script] error in on_message: t.lua:16: instruction limit reached") && g_script.L &&
         script_on_command(&nd, "hello script");
    fail += check("instruction limit stops while true do end, also under pcall", ok);
    st_clear();
    st_message(&nd, "mem", NULL);
    ok = st_seen("[script] error in on_message: not enough memory (the script may use 16 MiB)") && g_script.L &&
         g_script.mem < SCRIPT_MEM_MAX / 8 && script_on_command(&nd, "hello script");
    fail += check("memory limit stops a runaway table, the script stays loaded", ok);
    st_clear();
    st_message(&nd, "err", NULL);
    ok = st_seen("[script] error in on_message: t.lua:3: attempt to index a nil value (local 'x')\n") &&
         !strncmp(g_script.error, "t.lua:3: ", 9);
    fail += check("an error is reported with its file and line, the station goes on", ok);

    /* Console (spec section 5) */
    st_clear();
    ok = st_put(file, "function on_message(m)\n  if then\nend\n");
    cmd_script(&nd, "reload");
    ok = ok && st_seen("[script] stop\n") && st_seen("[script] error in the script: t.lua:2: unexpected symbol near 'then'") &&
         st_seen("t.lua is not loaded") && !g_script.L && !script_on_command(&nd, "hello script");
    cmd_script(&nd, "");
    ok = ok && st_seen("t.lua: not loaded") && st_seen("[script] last error: t.lua:2: unexpected symbol");
    st_clear();
    ok = ok && st_put(file, "function on_command(line) bbs.print('v2 ' .. line) return true end\n");
    cmd_script(&nd, "reload");
    ok = ok && g_script.L && st_seen("t.lua loaded (" LUA_RELEASE "): events on_command, ") &&
         script_on_command(&nd, "anything") && st_seen("[script] v2 anything\n");
    cmd_script(&nd, "");
    ok = ok && st_seen("t.lua: loaded | events: on_command | memory ") && st_seen("[script] last error: none\n");
    fail += check("script reload: on_stop, a syntax error with its line, a corrected file", ok);

    /* The example scripts, when the program runs from the repository */
    {
        unsigned found = 0;
        ok = true;
        for (size_t i = 0; i < sizeof EXAMPLE / sizeof EXAMPLE[0]; i++) {
            if (stat(EXAMPLE[i], &st) != 0) continue;
            found++;
            script_stop(&nd);
            st_clear();
            script_start(&nd, EXAMPLE[i]);
            if (!g_script.L || g_script.error[0] || !st_seen(" loaded (")) ok = false;
            nd.tick_at = 0;
            script_tick(&nd);
            st_message(&nd, "A mail for the example", &rt);
            script_on_message(&nd, T_CHAT, 9, 1700000000u, (const uint8_t *)"!help", 5, &rt);
            script_on_page_request(&nd, "status", "eu", text, &len);
            script_on_page_request(&nd, "board", "eu", text, &len);
            if (g_script.error[0]) ok = false;
        }
        if (found) fail += check("all bundled Lua examples load and run", ok && found == sizeof EXAMPLE / sizeof EXAMPLE[0]);
    }

    script_stop(&nd);
    while (nd.spool) free(spool_take(&nd, nd.spool->seq));
    g_con_sink = NULL;
    st_rmtree(nd.dir, 0);
    secure_zero(&nd.ktx, sizeof nd.ktx);
    secure_zero(&nd.krx, sizeof nd.krx);
    memset(&g_script, 0, sizeof g_script);
    return fail;
}

#else

static int script_selftest(void)
{
    printf("TRANSAT-SCRIPT\n  script engine: not built in (plain build)\n");
    return 0;
}

#endif
