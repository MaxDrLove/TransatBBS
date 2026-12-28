/* Fuzzer for the TransatBBS receive path: rx_process, dispatch, files, LZ77,
 * TRANSAT-MORSE (text parser, Reed-Solomon, M-frames, paper copy, OOK decoder),
 * TRANSAT-NET (peer-bound keys, routed frames with valid then mutated routing
 * headers, with and without forwarding entries, hand-off entries read from
 * corrupted files, replay window and its journal),
 * TRANSAT-VAULT (sealed key files, vault.id, record files through the reader
 * and the start-up check, sealed files through export, sealed hand-off
 * entries: valid then mutated; the receive path also runs as a vault, so
 * logs, partial files and images are written sealed).
 * Build with sanitizers from the repository root (see the Makefile):
 *   cc -std=c11 -O1 -g -pthread -fsanitize=address,undefined -I. -o fuzz tests/fuzz.c
 * Run in an empty directory: it creates data_fz/, data_fx/ and data_fv/. Argument: iterations. */
#define main bbs_main
#include "transat_bbs.c"
#undef main

static uint64_t rs = 88172645463325252ULL;
static uint32_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint32_t)(rs >> 16); }

/* Sequence number of a frame from the peer: mostly just ahead of the replay
 * window, sometimes inside it, behind it (replay) or anywhere */
static uint32_t peer_seq(const node_t *n)
{
    uint32_t base = n->seen.have ? n->seen.newest : 1000u;
    unsigned r = rnd() % 16;
    if (r == 0) return rnd();
    if (r == 1) return base - rnd() % 6000u;
    if (r == 2) return base;
    return base + 1u + rnd() % 3u;
}

/* Routing header in front of a plaintext, valid then sometimes mutated. Returns the new length. */
static size_t routed_plain(uint8_t *plain, size_t pl)
{
    static const char *const ID[] = { "fz", "pe", "aa", "zz", "*", "0123456789abcdef", "x" };
    uint8_t hdr[ROUTE_HDR_MAX];
    size_t hl = route_put(hdr, rnd() % 16, ID[rnd() % 4], ID[rnd() % 7]);
    if (!hl) hl = route_put(hdr, 7, "pe", "fz");
    if (rnd() % 4 == 0) hdr[rnd() % hl] = (uint8_t)rnd();
    if (rnd() % 16 == 0) hl = rnd() % (hl + 1);              /* header cut short */
    if (pl + hl > MAX_RAW) pl = MAX_RAW - hl;
    memmove(plain + hl, plain, pl);
    memcpy(plain, hdr, hl);
    return hl + pl;
}

/* TRANSAT-NET hand-off entries in our outbox: valid, mutated, truncated,
 * oversized, sealed, garbage, odd names; then the scan that takes them.
 * Some are sealed with the hand-off keys of our own vault (TRANSAT-VAULT 4):
 * a vault takes those and sets the clear ones aside, a clear station the reverse. */
static void outbox_fuzz(node_t *n)
{
    static uint32_t cnt;
    static uint8_t e[HOF_MAX + 300];
    static fwd_t self;
    uint8_t plain[MAX_RAW];
    char path[96];
    unsigned nf = 1 + rnd() % 5;
    self.sealed = true;
    memcpy(self.henc, n->vault.henc, KEY_LEN);
    memcpy(self.hmac, n->vault.hmac, KEY_LEN);
    for (unsigned f = 0; f < nf; f++) {
        size_t pl = rnd() % 3 ? rnd() % 300 : rnd() % (MAX_RAW - ROUTE_HDR_MAX);
        for (size_t i = 0; i < pl; i++) plain[i] = rnd() % 2 ? (uint8_t)rnd() : (uint8_t)"abcab "[i % 6];
        if (rnd() % 8) pl = routed_plain(plain, pl);
        size_t len = handoff_write(rnd() % 3 ? NULL : &self, (uint8_t)(rnd() % 12 ? 1 + rnd() % 8 : rnd()), plain, pl, e);
        unsigned m = rnd() % 12;
        if (!len || m == 0) { len = rnd() % sizeof e; for (size_t i = 0; i < len; i++) e[i] = (uint8_t)rnd(); }
        else if (m == 1) e[rnd() % len] ^= (uint8_t)(1u << (rnd() % 8));
        else if (m == 2) len = rnd() % len;
        else if (m == 3) { e[4] = (uint8_t)(rnd() % 3); }
        else if (m == 4) { len += 1 + rnd() % 290; }                 /* longer than any entry */
        else if (m == 5) { e[5] = (uint8_t)rnd(); put_be32(e + len - 4, crc32_ieee(e, len - 4)); }
        if (rnd() % 10 == 0)
            snprintf(path, sizeof path, "data_fz/outbox/%s", rnd() % 2 ? "junk.hof" : "0000000000000001--00000001.hof");
        else
            snprintf(path, sizeof path, "data_fz/outbox/%016llx-%s-%08x.hof", (unsigned long long)(rnd() % 4),
                     rnd() % 2 ? "pe" : "a-b_c", (unsigned)cnt++);
        FILE *fp = fopen(path, "wb");
        if (!fp) continue;
        fwrite(e, 1, len, fp);
        fclose(fp);
    }
    bool full = rnd() % 8 == 0;                              /* spool full: the entries for the line wait */
    if (full) n->spool_n = SPOOL_MAX_FRAMES;
    for (int k = 0; k < 4 && outbox_scan(n); k++) {}
    if (full) n->spool_n = 0;
    relay_status(n);
    while (n->spool) free(spool_take(n, n->spool->seq));
}

/* --- TRANSAT-VAULT: every parser of a vault, with valid then mutated inputs --- */

static const uint8_t FZ_PASS[] = "fuzzing passphrase";
#define FZ_PLEN (sizeof FZ_PASS - 1)
static unsigned long vz_ok, vz_refused;

static void fz_fail(const char *what)
{
    fprintf(stderr, "vault fuzz: %s\n", what);
    exit(1);
}

static void put_file(const char *path, const uint8_t *d, size_t len)
{
    FILE *fp = fopen(path, "wb");
    if (!fp) fz_fail("cannot write a test file");
    fwrite(d, 1, len, fp);
    fclose(fp);
}

/* One mutation of d (len bytes, room for cap): none, a flipped bit, a cut, a
 * tail, garbage, a header field. Returns the new length. */
static size_t mutate(uint8_t *d, size_t len, size_t cap)
{
    unsigned m = rnd() % 8;
    if (m == 1 && len) {
        d[rnd() % len] ^= (uint8_t)(1u << (rnd() % 8));
    } else if (m == 2 && len) {
        len = rnd() % len;
    } else if (m == 3) {
        size_t add = 1 + rnd() % 64;
        if (add > cap - len) add = cap - len;
        for (size_t i = 0; i < add; i++) d[len + i] = (uint8_t)rnd();
        len += add;
    } else if (m == 4) {
        len = rnd() % 600;
        if (len > cap) len = cap;
        for (size_t i = 0; i < len; i++) d[i] = (uint8_t)rnd();
    } else if (m == 5 && len >= 8) {                         /* iteration count, record length */
        if (rnd() % 2) put_be32(d + 4, rnd() % 4 ? rnd() : 900 + rnd() % 1200);
        else put_be16(d + 4, (uint16_t)rnd());
    } else if (m == 6 && len) {
        for (unsigned k = 1 + rnd() % 8; k > 0; k--) d[rnd() % len] = (uint8_t)rnd();
    } else if (m == 7 && len) {
        d[rnd() % 20 % len] = (uint8_t)rnd();
    }
    return len;
}

static void vault_fuzz(node_t *n)
{
    static uint8_t buf[FILE_MAX + VFILE_OVERHEAD + 128], orig[sizeof buf], plain[FILE_MAX];
    static vault_t v, v2;
    uint8_t salt[VSALT_LEN], nonce[NONCE_LEN], psk[KEY_LEN], back[KEY_LEN];
    char name[32], path[96], bad[104];
    unsigned kind = rnd() % 32;
    bool was = n->vault.open, changed;
    size_t len, olen;
    n->vault.open = true;
    for (size_t i = 0; i < sizeof salt; i++) salt[i] = (uint8_t)rnd();
    for (size_t i = 0; i < sizeof nonce; i++) nonce[i] = (uint8_t)rnd();
    if (kind == 0) {                                         /* sealed key file */
        for (size_t i = 0; i < sizeof psk; i++) psk[i] = (uint8_t)rnd();
        skey_seal(psk, FZ_PASS, FZ_PLEN, 1000 + rnd() % 3, salt, nonce, buf);
        memcpy(orig, buf, SKEY_LEN);
        if (mutate(buf, SKEY_LEN, SKEY_LEN) < SKEY_LEN) memset(buf + SKEY_LEN / 2, 0, SKEY_LEN / 2);
        changed = memcmp(buf, orig, SKEY_LEN) != 0;
        memset(back, 0, sizeof back);
        int rc = skey_open(buf, FZ_PASS, FZ_PLEN, back);
        if (!changed && (rc != VE_OK || memcmp(back, psk, KEY_LEN) != 0)) fz_fail("sealed key does not open");
        if (changed && rc == VE_OK) fz_fail("mutated sealed key accepted");
        if (rc == VE_OK) vz_ok++; else vz_refused++;
    } else if (kind == 1) {                                  /* vault.id, through the directory */
        vault_id_make(FZ_PASS, FZ_PLEN, 1000 + rnd() % 3, salt, buf, &v);
        memcpy(orig, buf, VID_LEN);
        len = mutate(buf, VID_LEN, VID_LEN + 64);
        changed = len != VID_LEN || memcmp(buf, orig, VID_LEN) != 0;
        bool absent = rnd() % 8 == 0, create = rnd() % 2;
        unlink("data_fv/vault.id");
        if (!absent) put_file("data_fv/vault.id", buf, len);
        int rc = vault_dir_open("data_fv", FZ_PASS, FZ_PLEN, create, &v2);
        if (absent) {
            if (rc != (create ? VE_OK : -2) || v2.created != create) fz_fail("vault.id creation");
        } else {
            if (!changed && (rc != VE_OK || memcmp(v.henc, v2.henc, KEY_LEN) != 0 || v2.created))
                fz_fail("vault.id does not open");
            if (changed && rc == VE_OK) fz_fail("mutated vault.id accepted");
        }
        if (rc == VE_OK) vz_ok++; else vz_refused++;
    } else if (kind < 14) {                                  /* record file: reader, start-up check, append */
        const char *box = VBOX[rnd() % VBOX_N];
        unsigned nr = rnd() % 6;
        snprintf(name, sizeof name, "%s.log", box);
        snprintf(path, sizeof path, "data_fz/%s.tbv", name);
        snprintf(bad, sizeof bad, "%s.bad", path);
        memcpy(buf, "TBV1", 4);
        len = 4;
        for (unsigned r = 0; r < nr; r++) {
            size_t ll = rnd() % 8 ? rnd() % 200 : rnd() % (VLOG_MAX + 1);
            for (size_t i = 0; i < ll; i++) plain[i] = rnd() % 4 ? (uint8_t)(' ' + rnd() % 95) : (uint8_t)rnd();
            for (size_t i = 0; i < sizeof nonce; i++) nonce[i] = (uint8_t)rnd();
            len += vlog_seal(&n->vault, rnd() % 16 ? name : "other.log", nonce, plain, ll, buf + len);
        }
        olen = len;
        memcpy(orig, buf, len);
        len = mutate(buf, len, sizeof buf);
        changed = len != olen || memcmp(buf, orig, len) != 0;
        if (rnd() % 16 == 0) len = 0;                        /* an empty file */
        put_file(path, buf, len);
        int rc = log_show(n, box, 1 + rnd() % 8, false);
        if (rc == 0) vz_ok++; else vz_refused++;
        if (rnd() % 2) {
            vault_log_check(n, name);                        /* the bad tail is moved away */
            if (log_show(n, box, 3, false) != 0) fz_fail("record file not readable after the start-up check");
            log_line(n, name, "appended %u", (unsigned)rnd());
            if (log_show(n, box, 1, false) != 0) fz_fail("record file not readable after an append");
        }
        unlink(path);
        unlink(bad);
        if (rnd() % 4 == 0) {                                /* the text log of a clear station */
            snprintf(path, sizeof path, "data_fz/%s", name);
            n->vault.open = false;
            put_file(path, buf, len);
            log_show(n, box, 1 + rnd() % 8, false);
            unlink(path);
        }
    } else if (kind < 26) {                                  /* sealed file: export */
        size_t pl = rnd() % 16 ? rnd() % 3000 : rnd() % (FILE_MAX + 1);
        const char *sub = rnd() % 2 ? "files" : "vision";
        bool clear = rnd() % 8 == 0;
        for (size_t i = 0; i < pl; i++) plain[i] = (uint8_t)rnd();
        snprintf(name, sizeof name, "%s/fz%u.bin", sub, (unsigned)(rnd() % 4));
        snprintf(path, sizeof path, "data_fz/%s%s", name, clear ? "" : ".tbv");
        if (clear) {
            memcpy(buf, plain, pl);
            len = pl;
        } else {
            len = vfile_seal(&n->vault, plain, pl, buf);
        }
        olen = len;
        memcpy(orig, buf, len);
        if (!clear) len = mutate(buf, len, sizeof buf);
        changed = len != olen || memcmp(buf, orig, len) != 0;
        put_file(path, buf, len);
        n->vault.open = !clear;
        unlink("data_fz/export.out");
        int rc = file_export(n, rnd() % 4 ? name : name + strlen(sub) + 1, "data_fz/export.out", false);
        if (rc == 0) {
            size_t got = 0;
            uint8_t *d = file_read_all("data_fz/export.out", FILE_MAX + VFILE_OVERHEAD, &got);
            if (changed) fz_fail("mutated sealed file exported");
            if (!d || got != pl || memcmp(d, plain, pl) != 0) fz_fail("exported file differs");
            free(d);
            vz_ok++;
        } else {
            struct stat st;
            if (!changed) fz_fail("sealed file not exported");
            if (stat("data_fz/export.out", &st) == 0) fz_fail("export left a file behind");
            vz_refused++;
        }
        if (rnd() % 8 == 0 && file_export(n, name, "data_fz/export.out", false) == 0) fz_fail("export overwrote a file");
        unlink(path);
        unlink("data_fz/export.out");
    } else {                                                 /* sealed hand-off entry */
        uint8_t type = (uint8_t)(rnd() % 8 ? 1 + rnd() % 8 : rnd()), t2 = 0;
        size_t pl = rnd() % 8 ? rnd() % 300 : rnd() % (MAX_RAW + 1), p2 = 0;
        for (size_t i = 0; i < pl; i++) plain[i] = (uint8_t)rnd();
        len = hof_seal(n->vault.henc, n->vault.hmac, nonce, type, plain, pl, buf);
        olen = len;
        memcpy(orig, buf, len);
        len = mutate(buf, len, HOF_MAX + 100);
        changed = len != olen || memcmp(buf, orig, len) != 0;
        int rc = handoff_read(n, buf, len, &t2, orig, &p2);
        bool valid = type >= T_MAIL && type < T_ACK;
        if (!changed && valid && (rc != HO_OK || t2 != type || p2 != pl || memcmp(orig, plain, pl) != 0))
            fz_fail("sealed hand-off entry does not open");
        if ((changed || !valid) && rc == HO_OK) fz_fail("mutated sealed hand-off entry accepted");
        if (rc == HO_OK) vz_ok++; else vz_refused++;
    }
    n->vault.open = was;
}

/* TRANSAT-WEB: the gateway fed without a socket (requests whole, mutated, random, in pieces)
 * and the markup renderers on arbitrary text. Page parts come through the receive path. */
static unsigned long wz_replies;

static void web_fuzz(node_t *n)
{
    static const char *const REQ[] = {
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
        "GET /page/-/index HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
        "GET /page/pe/index HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nUser-Agent: fuzz\r\n\r\n",
        "GET /nothing%20here?x=%zz HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
        "POST /send HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 76\r\n\r\nt=mail&to=%40zz&m=%3Cb%3Ehi%3C%2Fb%3E+%26&k=0123456789abcdef0123456789abcdef",
        "POST /get HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 47\r\n\r\n"
        "s=pe&n=index&k=0123456789abcdef0123456789abcdef",
    };
    static wconn_t c;
    static uint8_t req[2 * WEB_REQ_MAX], text[WEB_PAGE_MAX];
    static char con_out[11 * WEB_PAGE_MAX];
    size_t len, k = rnd() % 8;
    if (k < sizeof REQ / sizeof REQ[0]) {
        len = strlen(REQ[k]);
        memcpy(req, REQ[k], len);
        if (rnd() % 2) len = mutate(req, len, sizeof req);
    } else {
        len = rnd() % 8 ? rnd() % 600 : rnd() % sizeof req;
        for (size_t i = 0; i < len; i++) req[i] = rnd() % 4 ? (uint8_t)("GET POST/ HTTP1.\r\n:%&=+?-"[rnd() % 25]) : (uint8_t)rnd();
    }
    n->web_port = 8080;
    memcpy(n->web_token, "0123456789abcdef0123456789abcdef", WEB_TOKEN_LEN + 1);
    if (rnd() % 4 == 0) n->web_token[0] = 'f';                /* the token of the request is then wrong */
    memset(&c, 0, sizeof c);
    c.fd = -1;
    c.pi = -1;
    c.state = WC_READ;
    for (size_t off = 0; off < len && c.state == WC_READ;) {
        size_t take = rnd() % 4 ? len - off : 1 + rnd() % 300;
        if (take > len - off) take = len - off;
        web_conn_feed(n, &c, req + off, take);
        off += take;
    }
    if (c.state == WC_WRITE) {
        if (!c.out || c.out_len < 12 || memcmp(c.out, "HTTP/1.1 ", 9) != 0) fz_fail("gateway reply without a status line");
        wz_replies++;
    }
    web_conn_close(&c);
    n->web_port = 0;

    size_t tl = rnd() % 8 ? rnd() % 400 : rnd() % (WEB_PAGE_MAX + 1);
    for (size_t i = 0; i < tl; i++)
        text[i] = rnd() % 6 == 0 ? (uint8_t)"\n#*>=` @/<&\"'"[rnd() % 14] : rnd() % 16 ? (uint8_t)(' ' + rnd() % 95) : (uint8_t)rnd();
    if (tl) {
        wbuf_t b = { NULL, 0, 0, false };
        gmi_console(text, tl, con_out, sizeof con_out);
        gmi_html(n, &b, rnd() % 2 ? "pe" : NULL, text, tl);
        wb_free(&b);
    }
}

static void feed(node_t *n, const uint8_t *d, size_t len)
{
    size_t off = 0;
    while (off < len && n->link_up) {
        size_t room = sizeof n->rx - n->rxlen, take = 1 + rnd() % 700;
        if (take > room) take = room;
        if (take > len - off) take = len - off;
        memcpy(n->rx + n->rxlen, d + off, take);
        n->rxlen += take; off += take;
        rx_process(n);
        if (rnd() % 50 == 0) { n->last_rx = -1e9; rx_gap_check(n); }
    }
}

/* A burst of compact frames for the receiver (start, chunks, blocks, stop)
 * and feedback for our own sending side, valid then mutated. */
static size_t vision_stream(node_t *n, uint8_t *out, size_t cap)
{
    static vimage_t img;
    static vchunk_t *ch;
    static uint8_t *pool, salt[4];
    static unsigned nc, stream_id;
    static uint32_t seq = 1;
    static uint16_t feed = 1;
    uint8_t pay[VMAX_PAYLOAD], fr[VMAX_FRAME];
    size_t len = 0;
    unsigned nf = 1 + rnd() % 6;
    for (unsigned f = 0; f < nf; f++) {
        unsigned kind = rnd() % 12, type, flags = rnd() % 4 == 0 ? VF_REPORT : 0;
        size_t pl = 0, enc_from = 0, plen = 0;
        uint32_t s32;
        const uint8_t *sl = salt;
        unsigned sid = stream_id;
        if (kind == 0 || !nc) {
            unsigned wb = 1 + rnd() % 16, hb = 1 + rnd() % 12, mode = rnd() % 8 ? 1 + rnd() % 2 : rnd() % 4;
            stream_id = sid = rnd() & 0xFF;
            for (int i = 0; i < 4; i++) salt[i] = (uint8_t)rnd();
            seq = rnd() % 4 ? 1 : rnd() % 70000;
            img.w = (uint16_t)(wb * 8);
            img.h = (uint16_t)(hb * 8);
            if (rnd() % 2) vis_test_card(&img, rnd());
            else for (unsigned i = 0; i < wb * hb * 64u; i++) img.px[i] = (uint8_t)rnd();
            free(ch);
            free(pool);
            ch = NULL;
            pool = NULL;
            nc = vis_prog_build(&img, 72 + rnd() % 169, &ch, &pool, &plen);
            memcpy(pay, salt, 4);
            pay[4] = (uint8_t)mode;
            pay[5] = (uint8_t)(rnd() % 16 ? wb : rnd());
            pay[6] = (uint8_t)(rnd() % 16 ? hb : rnd());
            put_be16(pay + 7, (uint16_t)(rnd() % 16 ? nc : rnd() % 2000));
            pay[9] = (uint8_t)(rnd() % 70);
            for (unsigned i = 0; i < pay[9]; i++) pay[10 + i] = (uint8_t)(rnd() % 8 ? 'a' + rnd() % 26 : rnd());
            pl = 10u + pay[9];
            type = V_START;
            enc_from = 4;
        } else if (kind <= 6) {
            unsigned i = rnd() % nc;
            pl = ch[i].len;
            memcpy(pay, pool + ch[i].off, pl);
            type = V_DATA;
        } else if (kind == 7) {
            bitw_t w = { pay + 2, VMAX_PAYLOAD - 2, 0, false };
            static vimage_t model;
            unsigned cnt = 1 + rnd() % 12, nb = (img.w / 8u) * (img.h / 8u);
            model.w = img.w;
            model.h = img.h;
            for (unsigned k = 0; k < cnt; k++) {
                unsigned b = rnd() % (nb + (rnd() % 8 == 0)), q = rnd() % 4;
                bw_put(&w, b, 8);
                bw_put(&w, q, 2);
                if (b < nb) vis_block_intra(&model, &img, b, q, &w, NULL);
            }
            if (w.err) continue;
            pay[0] = (uint8_t)cnt;
            pay[1] = 3;
            pl = 2 + (w.bit + 7) / 8;
            type = V_BLOCKS;
        } else if (kind == 8) {
            type = V_STOP;
        } else if (kind == 9 && n->vtx.active) {             /* feedback to our sender */
            static const uint8_t zero[4] = { 0, 0, 0, 0 };
            pay[0] = (uint8_t)(1 + rnd() % 6);
            pl = 1 + rnd() % 40;
            for (size_t i = 1; i < pl; i++) pay[i] = (uint8_t)rnd();
            if (pay[0] == VK_NACK && pl >= 3) put_be16(pay + 1, (uint16_t)(n->vtx.seq - 1 - rnd() % 40));
            if (pay[0] == VK_MISSING && pl >= 5) put_be16(pay + 3, (uint16_t)(rnd() % (n->vtx.nchunks + 2)));
            type = V_FEED;
            enc_from = pl;
            sid = n->vtx.stream;
            sl = pay[0] == VK_RESTART && rnd() % 2 ? zero : n->vtx.salt;
            s32 = rnd() % 8 ? ++feed : rnd();
            size_t fl = vframe_encode(&n->krx, type, 0, sid, s32, sl, pay, pl, enc_from, fr);
            if (len + fl < cap) { memcpy(out + len, fr, fl); len += fl; }
            continue;
        } else {
            type = 2 + rnd() % 2;
            pl = rnd() % (VMAX_PAYLOAD + 1);
            for (size_t i = 0; i < pl; i++) pay[i] = (uint8_t)rnd();
        }
        unsigned r = rnd() % 16;
        s32 = type == V_START ? seq : r == 0 ? seq - 1 - rnd() % 5 : r == 1 ? seq + 1 + rnd() % 40 : seq;
        if (type != V_START || r) seq = s32 + 1;
        size_t fl = vframe_encode(&n->krx, type, flags, sid, s32, sl, pay, pl, enc_from, fr);
        unsigned flips = rnd() % 6 == 0 ? 1 + rnd() % 3 : 0;
        for (unsigned k = 0; k < flips; k++) fr[rnd() % fl] ^= (uint8_t)(1u << (rnd() % 8));
        if (flips && rnd() % 2) put_be16(fr + fl - 2, crc16_ccitt(fr, fl - 2));
        if (rnd() % 12 == 0) fl = rnd() % fl;
        if (len + fl + 1 < cap) {
            memcpy(out + len, fr, fl);
            len += fl;
            if (rnd() % 6 == 0) out[len++] = (uint8_t)rnd();
        }
    }
    return len;
}

/* TRANSAT-MORSE: valid wire texts, then letters changed, dropped, added,
 * random bytes, '=' and '+' injected */
static size_t morse_text(node_t *n, char *out, size_t cap)
{
    static uint8_t sym[M_MAX_SYM];
    static char txt[M_TEXT_MAX];
    uint8_t plain[MAX_RAW], fr[MAX_FRAME], nonce[12];
    size_t len = 0;
    unsigned nf = 1 + rnd() % 3;
    for (unsigned f = 0; f < nf; f++) {
        uint8_t type = (uint8_t)(1 + rnd() % 9);
        size_t pl = rnd() % 4 ? rnd() % 120 : rnd() % (MAX_RAW + 1);
        for (size_t i = 0; i < pl; i++) plain[i] = rnd() % 2 ? (uint8_t)rnd() : (uint8_t)"abcab "[i % 6];
        for (int i = 0; i < 12; i++) nonce[i] = (uint8_t)rnd();
        uint8_t routed = rnd() % 3 == 0 ? FLAG_ROUTED : 0;
        if (routed) pl = routed_plain(plain, pl);
        size_t fl = frame_encode_flags(&n->krx, type, type_prio(type), routed, peer_seq(n), 0, nonce, plain, pl, fr);
        size_t T = m_frame_symbols(&n->krx, fr, fl, sym);
        size_t tl = T ? m_wire_text(sym, T, rnd() % 2 ? 0 : 6, txt, sizeof txt) : 0;
        unsigned muts = rnd() % 3 ? rnd() % 4 : rnd() % 40;
        for (unsigned k = 0; k < muts && tl > 2; k++) {
            size_t p = rnd() % tl;
            unsigned m = rnd() % 8;
            if (m <= 2) txt[p] = M32_ALPHABET[rnd() % 32];
            else if (m == 3) txt[p] = "?=+ \n019/.,"[rnd() % 11];
            else if (m == 4) txt[p] = (char)rnd();
            else if (m == 5) { memmove(txt + p, txt + p + 1, tl - p); tl--; }
            else if (tl + 2 < sizeof txt) { memmove(txt + p + 1, txt + p, tl - p + 1); txt[p] = M32_ALPHABET[rnd() % 32]; tl++; }
        }
        if (rnd() % 10 == 0) tl = rnd() % (tl + 1);
        if (len + tl + 2 < cap) { memcpy(out + len, txt, tl); len += tl; }
        if (rnd() % 8 == 0 && len + 1 < cap) out[len++] = (char)rnd();
    }
    if (rnd() % 20 == 0)                                /* very long frame (over 2400 symbols) */
        for (size_t i = 0; i < 3000 && len + 4 < cap; i++) out[len++] = i % 6 == 5 ? ' ' : 'E';
    out[len] = '\0';
    return len;
}

/* TRANSAT-MORSE keyed line: random timings, and jittered keying of a valid text */
static void morse_ook(node_t *n)
{
    static char txt[M_TEXT_MAX], dec[M_TEXT_MAX];
    static mparse_t p;
    uint8_t plain[MAX_RAW], m[M_MAX_BYTES];
    ook_t o;
    mframe_t f;
    mfec_t r;
    char out[4];
    size_t ml;
    unsigned wpm = 5 + rnd() % 196;
    double t = 1.0 + rnd() % 1000, dit = morse_dit(wpm);
    bool down = false;
    ook_init(&o, wpm, t);
    mp_reset(&p);
    for (unsigned i = 0, ne = rnd() % 600; i < ne; i++) {
        unsigned k = rnd() % 10;
        t += k < 6 ? dit * (1 + rnd() % 3) * (0.7 + (rnd() % 600) / 1000.0) : k < 9 ? dit * (rnd() % 1000) / 100.0
                                                                                   : (rnd() % 3000) / 1000.0;
        size_t c = rnd() % 3 ? ook_edge(&o, down = !down, t, out) : ook_poll(&o, t, out);
        for (size_t q = 0; q < c; q++)
            if (mp_feed(&p, rnd() % 50 ? out[q] : (rnd() % 2 ? '=' : '+'), t) == 1 &&
                mp_frame_bytes(&p, m, sizeof m, &ml, &r) == MR_OK)
                mframe_open(&n->krx, m, ml, &f, plain);
    }
    size_t tl = morse_text(n, txt, sizeof txt), dl;
    uint32_t r32 = rnd();
    dl = ook_synth(txt, tl, 5 + rnd() % 196, rnd() % 60, &r32, dec, sizeof dec);
    m_text_open(&n->krx, dec, dl, &f, plain, &r);
}

int main(int argc, char **argv)
{
    static node_t nd;
    node_t *n = &nd;
    static uint8_t stream[64 * 1024], plain[MAX_RAW], fr[MAX_FRAME], nonce[12], out[MAX_RAW];
    uint8_t psk[32] = {0};
    unsigned long iters = argc > 1 ? strtoul(argv[1], NULL, 10) : 200000;
    strcpy(n->id, "fz"); strcpy(n->peer, "pe"); strcpy(n->dir, "data_fz");
    keys_pair(psk, n->id, n->peer, &n->ktx, &n->krx);    /* frames from the peer are sealed with krx */
    mkdir("data_fz", 0700); mkdir("data_fz/files", 0700); mkdir("data_fz/spool", 0700);
    mkdir("data_fz/vision", 0700); mkdir("data_fz/outbox", 0700);
    mkdir("data_fx", 0700); mkdir("data_fx/outbox", 0700); mkdir("data_fv", 0700);
    g_vault_iter = VAULT_ITER_MIN;                           /* test vaults: 1000 iterations, mutated counts capped */
    g_vault_iter_max = 2 * VAULT_ITER_MIN;
    if (vault_dir_open("data_fz", FZ_PASS, FZ_PLEN, true, &n->vault) != VE_OK) return 2;
    n->vault.open = false;                                   /* the keys stay: the station is a vault now and then */
    n->vis_w = 64; n->vis_h = 48; n->vtx.fd = -1;
    n->ttl = TTL_DEFAULT;
    n->fwd[0].ids = "aa,zz"; strcpy(n->fwd[0].dir, "data_fx");      /* nfwd selects how many are active */
    n->fwd[1].ids = NULL;    strcpy(n->fwd[1].dir, "data_fx");
    n->fwd[2].ids = NULL;    strcpy(n->fwd[2].dir, "data_none");    /* no such directory: hand-off fails */
    for (int i = 0; i < 2; i++) { memcpy(n->fwd[i].henc, n->vault.henc, KEY_LEN); memcpy(n->fwd[i].hmac, n->vault.hmac, KEY_LEN); }
    seen_load(n);
    {
        static vimage_t card = { 96, 64, { 0 } };
        FILE *f = fopen("data_fz/in.pgm", "wb");
        vis_test_card(&card, 0);
        if (!f) return 2;
        fprintf(f, "P5\n96 64\n255\n");
        fwrite(card.px, 1, 96 * 64, f);
        fclose(f);
    }
    n->baud = 115200; n->mode = MODE_SERIAL; n->listen_fd = -1; n->next_seq = 1;
    n->link_fd = open("/dev/null", O_WRONLY); n->link_up = true;
    if (!freopen("/dev/null", "w", stdout)) return 2;
    uint32_t file_id = 0;
    for (unsigned long it = 0; it < iters; it++) {
        unsigned sc = rnd() % 12;
        size_t len = 0;
        if (rnd() % 32 == 0) { n->nfwd = rnd() % 4; n->fwd[rnd() % 2].sealed = rnd() % 2; }
        if (rnd() % 256 == 0) n->vault.open = !n->vault.open;      /* logs, partial files, images, hand-offs: sealed or clear */
        if (rnd() % 512 == 0) n->seen_bytes = SEEN_COMPACT;        /* next accepted frame rewrites the journal */
        if (rnd() % 1024 == 0) {                                   /* restart: journal with a partial entry */
            FILE *fp = fopen("data_fz/seen", "ab");
            seen_close(n);
            if (fp) { fwrite("\x00\x00\x12\x34\xff\xff\xff", 1, rnd() % 8, fp); fclose(fp); }
            seen_load(n);
        }
        if (rnd() % 2048 == 0) seen_forget(n);
        if (sc == 11) {                              /* TRANSAT-VAULT parsers, TRANSAT-WEB gateway and markup */
            if (rnd() % 2) vault_fuzz(n);
            else web_fuzz(n);
            continue;
        }
        if (sc == 10) {                              /* TRANSAT-NET hand-off entries */
            outbox_fuzz(n);
            continue;
        }
        if (sc == 8) {                               /* TRANSAT-MORSE text: line and paper copy */
            static char txt[16 * 1024];
            size_t tl = morse_text(n, txt, sizeof txt);
            n->morse = true;
            n->wpm = 5 + rnd() % 196;
            g_quit = 1;                              /* our ACKs are cut short: no pacing delay */
            if (rnd() % 2) {
                for (size_t off = 0; off < tl;) {
                    size_t take = 1 + rnd() % 200;
                    if (take > tl - off) take = tl - off;
                    morse_rx_bytes(n, (const uint8_t *)txt + off, take);
                    off += take;
                }
                if (rnd() % 4 == 0) { n->mp.last_in = -1e9; morse_tick(n); }
                morse_busy(n);
            } else {
                for (char *line = txt; line && *line;) {
                    char *nl = strchr(line, '\n');
                    if (nl) *nl = '\0';
                    for (char *c = line; *c; c++) if (*c == '\r') *c = ' ';
                    cmd_copy(n, rnd() % 40 ? line : "cancel");
                    line = nl ? nl + 1 : NULL;
                }
            }
            g_quit = 0;
            n->morse = false;
            if (!n->link_up) { n->link_fd = open("/dev/null", O_WRONLY); n->link_up = true; }
            continue;
        }
        if (sc == 9) {                               /* TRANSAT-MORSE keyed line decoder, RS, paper key */
            uint8_t c[M_BLOCK], er[M_BLOCK], kpsk[KEY_LEN];
            size_t bn = 7 + rnd() % 25;
            unsigned fx, fe;
            mfec_t r;
            morse_ook(n);
            for (size_t i = 0; i < bn; i++) { c[i] = (uint8_t)(rnd() & 31u); er[i] = rnd() % 6 == 0; }
            rs_decode(c, bn, er, &fx, &fe);
            mp_reset(&n->pp);
            for (size_t i = 0, k = rnd() % 200; i < k; i++)
                if (mp_feed(&n->pp, rnd() % 4 ? M32_ALPHABET[rnd() % 32] : "= +?"[rnd() % 4], 0.0) == 1)
                    paper_key_decode(&n->pp, kpsk, &r);
            mp_reset(&n->pp);
            size_t il = rnd() % 1200;
            for (size_t i = 0; i < il; i++) plain[i < MAX_RAW ? i : 0] = (uint8_t)rnd();
            lz77_inflate(plain, il < MAX_RAW ? il : MAX_RAW, out, MAX_RAW);
            continue;
        }
        if (sc == 0) {                               /* garbage */
            len = rnd() % 4000;
            for (size_t i = 0; i < len; i++) stream[i] = (uint8_t)rnd();
            if (len > 40 && rnd() % 2) { stream[5] = 0xAA; stream[6] = 0x55; stream[7] = 0x11; }
        } else if (sc <= 3) {                        /* valid frames, then mutated */
            unsigned nf = 1 + rnd() % 4;
            for (unsigned f = 0; f < nf; f++) {
                uint8_t type = (uint8_t)(1 + rnd() % 11);
                size_t pl = rnd() % (MAX_RAW + 1);
                if (rnd() % 2) for (size_t i = 0; i < pl; i++) plain[i] = (uint8_t)rnd();
                else for (size_t i = 0; i < pl; i++) plain[i] = (uint8_t)"abcab "[(i + rnd() % 2) % 6];
                if (type == T_FILE_META && pl >= 11 && rnd() % 2) {
                    file_id = rnd(); uint32_t sz = rnd() % (FILE_MAX + 2);
                    put_be32(plain, file_id); put_be32(plain + 4, sz);
                    put_be16(plain + 8, (uint16_t)((sz + 255) / 256 + (rnd() % 8 == 0)));
                    plain[10] = (uint8_t)(rnd() % 80); pl = 11u + plain[10] < MAX_RAW ? 11u + plain[10] : pl;
                    if (rnd() % 3 == 0) plain[11] = '.';
                } else if ((type == T_FILE_BLOCK || type == T_FILE_END) && pl >= 6 && rnd() % 2) {
                    put_be32(plain, file_id); put_be16(plain + 4, (uint16_t)(rnd() % 802));
                    if (type == T_FILE_END) pl = 36;
                    else pl = 6 + (rnd() % 2 ? 256 : rnd() % 300);
                } else if (type == 10 && rnd() % 2) {            /* web-get: a page name, sometimes one we publish */
                    static const char *const NM[] = { "index", "notice", "a", "status", "no-such-page", "Bad Name" };
                    const char *nm = NM[rnd() % 6];
                    pl = strlen(nm); memcpy(plain, nm, pl);
                } else if (type == 11 && rnd() % 2) {            /* web-page: well-formed parts of a small set of pages */
                    static uint8_t pg[WEB_PAGE_MAX];
                    unsigned parts = 1 + rnd() % 3, part = rnd() % parts, which = rnd() % 3;
                    size_t total = (parts - 1) * WEB_PART + 1 + (which * 97u) % WEB_PART;
                    for (size_t i = 0; i < total; i++) pg[i] = (uint8_t)("# =>*\nabc d"[(i * 7 + which) % 11]);
                    uint16_t crc = rnd() % 8 ? crc16_ccitt(pg, total) : (uint16_t)rnd();
                    size_t dl = part + 1 < parts ? WEB_PART : total - (size_t)part * WEB_PART;
                    pl = wpart_put(plain, rnd() % 16 ? 0 : 1 + rnd() % 2, part, parts, crc, which ? "notice" : "index",
                                   pg + (size_t)part * WEB_PART, dl);
                    if (!pl) pl = wpart_put(plain, 1, 0, 1, 0, "index", NULL, 0);
                }
                for (int i = 0; i < 12; i++) nonce[i] = (uint8_t)rnd();
                uint8_t routed = rnd() % 3 == 0 ? FLAG_ROUTED : 0;
                if (routed) pl = routed_plain(plain, pl);
                size_t fl = frame_encode_flags(rnd() % 32 ? &n->krx : &n->ktx, type, (uint8_t)(rnd() % 4), routed,
                                               peer_seq(n), rnd(), nonce, plain, pl, fr);
                unsigned flips = rnd() % 4;
                for (unsigned k = 0; k < flips && fl; k++) fr[rnd() % fl] ^= (uint8_t)(1u << (rnd() % 8));
                if (flips && rnd() % 2) put_be32(fr + fl - 4, crc32_ieee(fr, fl - 4));
                if (rnd() % 5 == 0 && fl > 10) fl = rnd() % fl;   /* truncated */
                if (len + fl + 64 < sizeof stream) { memcpy(stream + len, fr, fl); len += fl; }
                if (rnd() % 3 == 0) { stream[len++] = (uint8_t)rnd(); }
            }
        } else if (sc == 4) {                        /* LZ77 alone */
            size_t il = rnd() % 1200, ex = rnd() % (MAX_RAW + 1);
            for (size_t i = 0; i < il; i++) plain[i < MAX_RAW ? i : 0] = (uint8_t)rnd();
            lz77_decompress(plain, il < MAX_RAW ? il : MAX_RAW, out, ex);
            size_t c = lz77_compress(plain, ex, fr, sizeof fr);
            if (c && (lz77_decompress(fr, c, out, ex) != 0 || memcmp(out, plain, ex) != 0)) {
                fprintf(stderr, "LZ77 round trip mismatch at iteration %lu\n", it); return 1;
            }
            continue;
        } else if (sc >= 6) {                        /* TRANSAT-VISION compact frames */
            len = vision_stream(n, stream, sizeof stream);
        } else {                                     /* plausible header, random body */
            len = HDR_LEN + rnd() % 1200;
            for (size_t i = 0; i < len; i++) stream[i] = (uint8_t)rnd();
            stream[0] = 0xAA; stream[1] = 0x55; stream[2] = 0x11; stream[3] = (uint8_t)(1 + rnd() % 9);
            stream[4] = (uint8_t)(rnd() % 4); stream[5] = (uint8_t)(rnd() % 4);
            uint16_t cl = (uint16_t)(rnd() % (MAX_RAW + 1));
            put_be16(stream + 26, cl); put_be16(stream + 28, (uint16_t)(stream[5] & 1 ? cl + 1 + rnd() % 50 : cl));
        }
        feed(n, stream, len);
        if (rnd() % 64 == 0) {                       /* our own sending side */
            if (!n->vtx.active && rnd() % 8 == 0) cmd_vision(n, rnd() % 2 ? "test" : "image data_fz/in.pgm");
            vision_tick(n);
            for (int k = 0; k < 4 && vision_has_data(n); k++) vision_send_next(n);
        }
        if (it % 5000 == 0) {
            int rc = system("rm -f data_fz/files/* data_fz/vision/* data_fz/*.txt data_fz/*.log "
                            "data_fz/outbox/* data_fx/outbox/* data_fz/spool/* data_fz/*.tbv data_fz/*.bad");
            (void)rc;
        }
    }
    vision_close(n);
    seen_close(n);
    {
        struct stat st;
        if (stat("data_fz/seen", &st) == 0 && st.st_size > (off_t)(SEEN_COMPACT + 4)) {
            fprintf(stderr, "replay journal grew to %lld bytes\n", (long long)st.st_size); return 1;
        }
    }
    fprintf(stderr, "fuzz OK: %lu iterations, rx_frames=%lu vision=%lu crc=%lu mac=%lu malformed=%lu dup=%lu orphans=%lu\n",
            iters, n->st.rx_frames, n->st.rx_vframes, n->st.rx_crc, n->st.rx_mac, n->st.rx_malformed, n->st.rx_dup,
            n->st.rx_orphans);
    fprintf(stderr, "fuzz MORSE: fixed=%lu erased=%lu blocks_lost=%lu dropped=%lu timeouts=%lu\n",
            n->st.m_fixed, n->st.m_erased, n->st.m_blocks_lost, n->st.m_bad, n->st.m_timeouts);
    fprintf(stderr, "fuzz NET: forwarded=%lu delivered=%lu no_route=%lu hop_limit=%lu loops=%lu bad_entries=%lu "
            "replays=%lu\n", n->st.r_forwarded, n->st.r_delivered, n->st.r_noroute, n->st.r_hops, n->st.r_loops,
            n->st.r_bad, n->st.rx_replay);
    fprintf(stderr, "fuzz WEB: %lu gateway replies (requests whole, mutated, random), pages and markup\n", wz_replies);
    fprintf(stderr, "fuzz VAULT: accepted=%lu refused=%lu (sealed keys, vault.id, record files, sealed files, hand-offs)\n",
            vz_ok, vz_refused);
    return 0;
}
