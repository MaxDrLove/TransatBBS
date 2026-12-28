/* Fuzzer for the TransatBBS receive path: rx_process, dispatch, files, LZ77,
 * TRANSAT-MORSE (text parser, Reed-Solomon, M-frames, paper copy, OOK decoder).
 * Build with sanitizers from the repository root (see the Makefile):
 *   cc -std=c11 -O1 -g -pthread -fsanitize=address,undefined -I. -o fuzz tests/fuzz.c
 * Run in an empty directory: it creates data_fz/. Argument: iterations. */
#define main bbs_main
#include "transat_bbs.c"
#undef main

static uint64_t rs = 88172645463325252ULL;
static uint32_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return (uint32_t)(rs >> 16); }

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
            size_t fl = vframe_encode(&n->keys, type, 0, sid, s32, sl, pay, pl, enc_from, fr);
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
        size_t fl = vframe_encode(&n->keys, type, flags, sid, s32, sl, pay, pl, enc_from, fr);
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
        size_t fl = frame_encode(&n->keys, type, type_prio(type), rnd() % 3 ? rnd() : 7u, 0, nonce, plain, pl, fr);
        size_t T = m_frame_symbols(&n->keys, fr, fl, sym);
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
                mframe_open(&n->keys, m, ml, &f, plain);
    }
    size_t tl = morse_text(n, txt, sizeof txt), dl;
    uint32_t r32 = rnd();
    dl = ook_synth(txt, tl, 5 + rnd() % 196, rnd() % 60, &r32, dec, sizeof dec);
    m_text_open(&n->keys, dec, dl, &f, plain, &r);
}

int main(int argc, char **argv)
{
    static node_t nd;
    node_t *n = &nd;
    static uint8_t stream[64 * 1024], plain[MAX_RAW], fr[MAX_FRAME], nonce[12], out[MAX_RAW];
    uint8_t psk[32] = {0};
    unsigned long iters = argc > 1 ? strtoul(argv[1], NULL, 10) : 200000;
    keys_derive(psk, &n->keys);
    strcpy(n->id, "fz"); strcpy(n->dir, "data_fz");
    mkdir("data_fz", 0700); mkdir("data_fz/files", 0700); mkdir("data_fz/spool", 0700);
    mkdir("data_fz/vision", 0700);
    n->vis_w = 64; n->vis_h = 48; n->vtx.fd = -1;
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
        unsigned sc = rnd() % 10;
        size_t len = 0;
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
                uint8_t type = (uint8_t)(1 + rnd() % 9);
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
                }
                for (int i = 0; i < 12; i++) nonce[i] = (uint8_t)rnd();
                size_t fl = frame_encode(&n->keys, type, (uint8_t)(rnd() % 4), rnd() % 3 ? rnd() : 7u,
                                         rnd(), nonce, plain, pl, fr);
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
            stream[4] = (uint8_t)(rnd() % 4); stream[5] = (uint8_t)(rnd() % 2);
            uint16_t cl = (uint16_t)(rnd() % (MAX_RAW + 1));
            put_be16(stream + 26, cl); put_be16(stream + 28, (uint16_t)(stream[5] ? cl + 1 + rnd() % 50 : cl));
        }
        feed(n, stream, len);
        if (rnd() % 64 == 0) {                       /* our own sending side */
            if (!n->vtx.active && rnd() % 8 == 0) cmd_vision(n, rnd() % 2 ? "test" : "image data_fz/in.pgm");
            vision_tick(n);
            for (int k = 0; k < 4 && vision_has_data(n); k++) vision_send_next(n);
        }
        if (it % 5000 == 0) {
            int rc = system("rm -f data_fz/files/* data_fz/vision/* data_fz/*.txt data_fz/*.log");
            (void)rc;
        }
    }
    vision_close(n);
    fprintf(stderr, "fuzz OK: %lu iterations, rx_frames=%lu vision=%lu crc=%lu mac=%lu malformed=%lu dup=%lu orphans=%lu\n",
            iters, n->st.rx_frames, n->st.rx_vframes, n->st.rx_crc, n->st.rx_mac, n->st.rx_malformed, n->st.rx_dup,
            n->st.rx_orphans);
    fprintf(stderr, "fuzz MORSE: fixed=%lu erased=%lu blocks_lost=%lu dropped=%lu timeouts=%lu\n",
            n->st.m_fixed, n->st.m_erased, n->st.m_blocks_lost, n->st.m_bad, n->st.m_timeouts);
    return 0;
}
