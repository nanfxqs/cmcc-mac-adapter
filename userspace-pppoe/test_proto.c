/*
 * test_proto.c - offline tests for the PPPoE/HDLC engine.
 *
 * No root, no BPF, no network. Everything runs against:
 *   - RFC 1662 FCS test vector,
 *   - synthetic discovery/session frames,
 *   - the real capture taken on en0 (replayed packet by packet).
 *
 * Build: make test
 */
#include "pppoe_proto.h"

#include <glob.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
static int checks;

#define CHECK(cond)                                                           \
        do {                                                                  \
                checks++;                                                     \
                if (!(cond)) {                                                \
                        printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond);\
                        fails++;                                              \
                }                                                             \
        } while (0)

#define CHECK_EQ(a, b)                                                        \
        do {                                                                  \
                checks++;                                                     \
                long long _a = (long long)(a), _b = (long long)(b);           \
                if (_a != _b) {                                               \
                        printf("FAIL %s:%d  %s=%lld != %s=%lld\n", __FILE__,  \
                               __LINE__, #a, _a, #b, _b);                     \
                        fails++;                                              \
                }                                                             \
        } while (0)

static const uint8_t MAC_LOCAL[6] = {0x1c, 0xf6, 0x4c, 0x6f, 0xc7, 0x7a};
static const uint8_t MAC_AC[6] = {0xaa, 0x02, 0x2d, 0x00, 0x11, 0x22};
static const uint8_t MAC_OTHER[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x99};
static const uint8_t MAC_BCAST[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

static void wr32be(uint8_t *p, uint32_t v)
{
        p[0] = (uint8_t)(v >> 24);
        p[1] = (uint8_t)(v >> 16);
        p[2] = (uint8_t)(v >> 8);
        p[3] = (uint8_t)v;
}

static size_t mketh(uint8_t *out, const uint8_t dst[6], const uint8_t src[6],
                   uint16_t ethertype, const uint8_t *payload, size_t plen)
{
        return eth_build(out, ETH_MAX_FRAME, dst, src, ethertype, payload, plen);
}

/* Build a discovery frame carrying service-name + host-uniq (+ optional cookie).
 * uniq_len == 0 omits the Host-Uniq tag entirely, which lets the tests prove
 * that a reply without the echo is rejected. */
static size_t mk_disc_full(uint8_t *frame, const uint8_t src[6], uint8_t code,
                           uint16_t sid, uint32_t uniq, uint16_t uniq_len,
                           const uint8_t *cookie, uint16_t clen)
{
        uint8_t payload[128];
        uint8_t tags[96];
        size_t tlen = 0;
        uint8_t ub[4];

        wr16(tags + tlen, TAG_SERVICE_NAME);
        wr16(tags + tlen + 2, 0);
        tlen += 4;
        if (uniq_len) {
                wr32be(ub, uniq);
                wr16(tags + tlen, TAG_HOST_UNIQ);
                wr16(tags + tlen + 2, uniq_len);
                memcpy(tags + tlen + 4, ub, uniq_len);
                tlen += 4 + uniq_len;
        }
        if (cookie && clen) {
                wr16(tags + tlen, TAG_AC_COOKIE);
                wr16(tags + tlen + 2, clen);
                memcpy(tags + tlen + 4, cookie, clen);
                tlen += 4 + clen;
        }

        payload[0] = PPPOE_VER_TYPE;
        payload[1] = code;
        wr16(payload + 2, sid);
        wr16(payload + 4, (uint16_t)tlen);
        memcpy(payload + PPPOE_HDR_LEN, tags, tlen);

        return mketh(frame, sid || code == PPPOE_CODE_PADS ? MAC_LOCAL : MAC_BCAST,
                     src, ET_PPPOE_DISC, payload, PPPOE_HDR_LEN + tlen);
}

static size_t mk_disc(uint8_t *frame, const uint8_t src[6], uint8_t code,
                      uint16_t sid, uint32_t uniq, const uint8_t *cookie, uint16_t clen)
{
        return mk_disc_full(frame, src, code, sid, uniq, 4, cookie, clen);
}

static void drain_wire(struct pppoe_engine *e)
{
        struct wire_buf w;

        while (engine_pop_wire(e, &w))
                ;
}

static size_t mk_session(uint8_t *frame, const uint8_t dst[6], const uint8_t src[6],
                        uint16_t sid, const uint8_t *ppp, size_t plen)
{
        uint8_t payload[PPPOE_HDR_LEN + PPPOE_MAX_PAYLOAD];

        if (plen > PPPOE_MAX_PAYLOAD)
                return 0;
        payload[0] = PPPOE_VER_TYPE;
        payload[1] = PPPOE_CODE_DATA;
        wr16(payload + 2, sid);
        wr16(payload + 4, (uint16_t)plen);
        memcpy(payload + PPPOE_HDR_LEN, ppp, plen);
        return mketh(frame, dst, src, ET_PPPOE_SESS, payload, PPPOE_HDR_LEN + plen);
}

static size_t mk_padt(uint8_t *frame, const uint8_t dst[6], const uint8_t src[6],
                     uint16_t sid)
{
        uint8_t payload[PPPOE_HDR_LEN];
        size_t plen = pppoe_build_padt(payload, sizeof(payload), sid);

        return mketh(frame, dst, src, ET_PPPOE_DISC, payload, plen);
}

/* Drive discovery to DISC_UP with the given AC MAC; returns the engine. */
static void bring_up(struct pppoe_engine *e, uint16_t sid, uint32_t now)
{
        uint8_t f[ETH_MAX_FRAME];
        size_t len;

        engine_init(e, MAC_LOCAL, "", 0);
        e->uniq_seed = 0x11223344u;
        engine_start(e, now);
        {
                struct wire_buf w;
                while (engine_pop_wire(e, &w))
                        ;        /* drop the PADI */
        }
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADO, 0, e->host_uniq, NULL, 0);
        engine_input(e, f, len, now + 10);
        {
                struct wire_buf w;
                while (engine_pop_wire(e, &w))
                        ;
        }
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADS, sid, e->host_uniq, NULL, 0);
        engine_input(e, f, len, now + 20);
}

/* --------------------------------------------------------------- vectors */

static void test_fcs(void)
{
        static const uint8_t v[] = "123456789";
        CHECK_EQ(hdlc_fcs16(0xffff, v, 9), 0x6f91);

        {
                /* A correctly appended FCS leaves the magic residue. */
                uint8_t f[64];
                size_t n = hdlc_encode(v, 9, f, sizeof(f), 1);
                struct hdlc_decoder d;
                const uint8_t *fr;
                size_t fl;

                CHECK(n > 0);
                hdlc_dec_init(&d);
                for (size_t i = 0; i < n; i++)
                        hdlc_dec_feed(&d, f[i], &fr, &fl);
                CHECK_EQ(d.frames_ok, 1);
                CHECK_EQ(d.bad_fcs, 0);
        }
}

static void test_hdlc_roundtrip(void)
{
        uint8_t ppp[256 + 4];
        uint8_t enc[1024];
        struct hdlc_decoder d;
        const uint8_t *fr = NULL;
        size_t fl = 0;
        int got = 0;

        /* protocol field + every possible byte value. */
        ppp[0] = 0xc0;
        ppp[1] = 0x21;
        for (int i = 0; i < 256; i++)
                ppp[2 + i] = (uint8_t)i;

        size_t n = hdlc_encode(ppp, 258, enc, sizeof(enc), 1);
        CHECK(n > 0);

        /* No unescaped flag/escape may appear inside the encoded body. */
        for (size_t i = 1; i + 1 < n; i++) {
                CHECK(enc[i] != HDLC_FLAG);
                if (enc[i] == HDLC_ESC) {
                        CHECK(i + 1 < n);
                        CHECK(enc[i + 1] != HDLC_FLAG);
                        i++;
                }
        }

        hdlc_dec_init(&d);
        for (size_t i = 0; i < n; i++) {
                enum hdlc_status st = hdlc_dec_feed(&d, enc[i], &fr, &fl);
                if (st == HDLC_FRAME) {
                        got = 1;
                        CHECK_EQ(fl, 258);
                        CHECK(memcmp(fr, ppp, 258) == 0);
                }
        }
        CHECK(got);
        CHECK_EQ(d.frames_ok, 1);
        CHECK_EQ(d.bad_fcs, 0);
}

static void test_hdlc_fragment_and_noise(void)
{
        uint8_t ppp[8] = {0xc0, 0x21, 0x01, 0x01, 0x00, 0x04, 0x00, 0x00};
        uint8_t enc[64];
        struct hdlc_decoder d;
        const uint8_t *fr;
        size_t fl;
        size_t n = hdlc_encode(ppp, sizeof(ppp), enc, sizeof(enc), 1);

        /* Garbage between frames plus one-byte-at-a-time delivery. */
        hdlc_dec_init(&d);
        hdlc_dec_feed(&d, 0x00, &fr, &fl);
        hdlc_dec_feed(&d, 0x13, &fr, &fl);
        for (size_t i = 0; i < n; i++)
                hdlc_dec_feed(&d, enc[i], &fr, &fl);
        CHECK_EQ(d.frames_ok, 1);

        /* Back-to-back frames, only one closing flag between them. */
        hdlc_dec_init(&d);
        for (size_t i = 0; i < n; i++)
                hdlc_dec_feed(&d, enc[i], &fr, &fl);
        for (size_t i = 1; i < n; i++)     /* skip the leading flag */
                hdlc_dec_feed(&d, enc[i], &fr, &fl);
        CHECK_EQ(d.frames_ok, 2);

        /* Corrupted FCS must be rejected. */
        enc[n - 2] ^= 0x01;
        hdlc_dec_init(&d);
        for (size_t i = 0; i < n; i++)
                hdlc_dec_feed(&d, enc[i], &fr, &fl);
        CHECK_EQ(d.frames_ok, 0);
        CHECK_EQ(d.bad_fcs, 1);
}

static void test_hdlc_flag_inside_escape(void)
{
        uint8_t ppp[6] = {0xc0, 0x21, 0x02, 0x01, 0x00, 0x04};
        uint8_t enc[64];
        struct hdlc_decoder d;
        const uint8_t *fr;
        size_t fl;
        size_t n = hdlc_encode(ppp, sizeof(ppp), enc, sizeof(enc), 1);

        /* Replace the escaped sequence with ESC+FLAG: the frame must be aborted,
         * not completed with a stale FCS match. */
        hdlc_dec_init(&d);
        for (size_t i = 0; i < n; i++) {
                if (enc[i] == HDLC_ESC && i + 1 < n) {
                        hdlc_dec_feed(&d, HDLC_ESC, &fr, &fl);
                        hdlc_dec_feed(&d, HDLC_FLAG, &fr, &fl);
                        i++;
                } else {
                        hdlc_dec_feed(&d, enc[i], &fr, &fl);
                }
        }
        CHECK_EQ(d.frames_ok, 0);
        CHECK(d.aborted >= 1);
}

static void test_hdlc_bounds(void)
{
        uint8_t ppp[4] = {0xc0, 0x21, 0x01, 0x01};
        uint8_t small[6];
        uint8_t big[4096];

        CHECK_EQ(hdlc_encode(ppp, sizeof(ppp), small, sizeof(small), 1), 0);
        CHECK_EQ(hdlc_encode(NULL, 4, big, sizeof(big), 1), 0);
        CHECK_EQ(hdlc_encode(ppp, 0, big, sizeof(big), 1), 0);

        {
                struct hdlc_decoder d;
                const uint8_t *fr;
                size_t fl;

                /* A frame that exceeds the receiver buffer is counted, never
                 * returned as valid. */
                hdlc_dec_init(&d);
                hdlc_dec_feed(&d, HDLC_FLAG, &fr, &fl);
                for (size_t i = 0; i < sizeof(d.buf) + 32; i++)
                        hdlc_dec_feed(&d, 0x55, &fr, &fl);
                CHECK_EQ(hdlc_dec_feed(&d, HDLC_FLAG, &fr, &fl), HDLC_TOO_LONG);
                CHECK_EQ(d.frames_ok, 0);
        }
}

/* -------------------------------------------------------- account encode */

static void test_encode_username(void)
{
        const char *nonce = "0123456789abcdef0123456789abcdef";
        char out[256];
        size_t n;

        /* Vectors generated with the independent Python implementation
         * (cmcc_username.py, validated against the Windows IL earlier). */
        n = ppp_encode_username(out, sizeof(out), "abcdefgh", nonce);
        CHECK_EQ(n, 38 + 8);
        CHECK(!strcmp(out, "0123456789abcdef0123456789abcdef322301abcdefgh"));

        n = ppp_encode_username(out, sizeof(out), "user01", nonce);
        CHECK(!strcmp(out, "0123456789abcdef0123456789abcdef012601user01"));

        /* Short accounts use nonce[0:6] as the seed: identical checksum. */
        n = ppp_encode_username(out, sizeof(out), "ab", nonce);
        CHECK(!strcmp(out, "0123456789abcdef0123456789abcdef879701ab"));
        n = ppp_encode_username(out, sizeof(out), "a", nonce);
        CHECK(!strcmp(out, "0123456789abcdef0123456789abcdef879701a"));

        n = ppp_encode_username(out, sizeof(out), "z9y8x7", nonce);
        CHECK(!strcmp(out, "0123456789abcdef0123456789abcdef428501z9y8x7"));

        /* Length behaves like the Windows client: 32 + 4 + 2 + account. */
        CHECK_EQ(n, 38 + 6);

        /* Rejections: empty account, non-ASCII account, bad nonce, small buffer. */
        CHECK_EQ(ppp_encode_username(out, sizeof(out), "", nonce), 0);
        CHECK_EQ(ppp_encode_username(out, sizeof(out), "\xc3\xa9", nonce), 0);
        CHECK_EQ(ppp_encode_username(out, sizeof(out), "acct", "0123456789ABCDEF0123456789abcdef"), 0);
        CHECK_EQ(ppp_encode_username(out, sizeof(out), "acct", "short"), 0);
        CHECK_EQ(ppp_encode_username(out, 42, "acct", nonce), 0);   /* NUL must fit */
        CHECK_EQ(ppp_encode_username(out, 43, "acct", nonce), 42);
}

/* ------------------------------------------------------------- builders */

static void test_builders(void)
{
        uint8_t b[256];
        size_t n;
        struct pppoe_view pv;

        n = pppoe_build_padi(b, sizeof(b), "", 0, 0xdeadbeef);
        CHECK(n == PPPOE_HDR_LEN + 4 + 8);
        CHECK_EQ(b[1], PPPOE_CODE_PADI);
        CHECK(pppoe_parse(b, n, &pv) == 0);
        CHECK_EQ(pv.session_id, 0);
        {
                uint16_t l = 0;
                const uint8_t *v = tags_find(pv.tags, pv.tags_len, TAG_HOST_UNIQ, &l);
                CHECK(v != NULL);
                CHECK_EQ(l, 4);
                CHECK_EQ(v[0], 0xde);
                CHECK_EQ(v[3], 0xef);
        }

        /* Exact capacity works, one byte less must fail (no silent truncation). */
        CHECK(pppoe_build_padi(b, PPPOE_HDR_LEN + 12, "", 0, 1) == PPPOE_HDR_LEN + 12);
        CHECK_EQ(pppoe_build_padi(b, PPPOE_HDR_LEN + 11, "", 0, 1), 0);

        /* A service name that cannot fit must fail rather than drop tags. */
        CHECK_EQ(pppoe_build_padi(b, PPPOE_HDR_LEN + 12, "abcdef", 6, 1), 0);
        CHECK(pppoe_build_padr(b, sizeof(b), "cmcc", 4, 7, (const uint8_t *)"ck", 2) > 0);

        /* Invalid argv-style inputs. */
        CHECK_EQ(pppoe_build_padi(b, sizeof(b), NULL, 5, 1), 0);
        CHECK_EQ(pppoe_build_padi(b, sizeof(b), "x", 0x10000u, 1), 0);
        CHECK_EQ(pppoe_build_padr(b, sizeof(b), "", 0, 1, NULL, 8), 0);

        /* Session frame carries the payload verbatim and rejects oversize. */
        {
                uint8_t ppp[6] = {0xc0, 0x21, 0x09, 0x01, 0x00, 0x04};
                n = pppoe_build_session(b, sizeof(b), 0x9942, ppp, sizeof(ppp));
                CHECK(n == PPPOE_HDR_LEN + 6);
                CHECK(pppoe_parse(b, n, &pv) == 0);
                CHECK_EQ(pv.session_id, 0x9942);
                CHECK_EQ(pv.ppp_len, 6);
                CHECK(memcmp(pv.ppp, ppp, 6) == 0);
                CHECK_EQ(pppoe_build_session(b, sizeof(b), 1, ppp, PPPOE_MAX_PAYLOAD + 1), 0);
        }

        /* Declared length larger than the frame must be rejected. */
        n = pppoe_build_padi(b, sizeof(b), "", 0, 1);
        wr16(b + 4, (uint16_t)(n + 4));
        CHECK(pppoe_parse(b, n, &pv) != 0);
}

/* ------------------------------------------------------ discovery/state */

static void test_discovery_happy_path_with_cookie(void)
{
        struct pppoe_engine e;
        uint8_t f[ETH_MAX_FRAME];
        struct wire_buf w;
        size_t len;

        engine_init(&e, MAC_LOCAL, "", 0);
        e.uniq_seed = 0xabcdef01u;
        CHECK(engine_start(&e, 1000) == 0);
        CHECK_EQ(e.disc, DISC_WAIT_PADO);
        CHECK(engine_pop_wire(&e, &w));
        CHECK_EQ(rd16(w.data + 12), ET_PPPOE_DISC);

        /* PADO with a cookie: the PADR must echo it. */
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADO, 0, e.host_uniq,
                      (const uint8_t *)"COOKIE-1234", 11);
        engine_input(&e, f, len, 1010);
        CHECK_EQ(e.disc, DISC_WAIT_PADS);
        CHECK(engine_pop_wire(&e, &w));
        {
                struct pppoe_view pv;
                uint16_t clen = 0;

                CHECK(pppoe_parse(w.data + ETH_HDR_LEN,
                                  (size_t)w.len - ETH_HDR_LEN, &pv) == 0);
                CHECK_EQ(pv.code, PPPOE_CODE_PADR);
                CHECK(memcmp(tags_find(pv.tags, pv.tags_len, TAG_AC_COOKIE, &clen),
                             "COOKIE-1234", 11) == 0);
                CHECK_EQ(clen, 11);
                CHECK(memcmp(w.data, MAC_AC, 6) == 0);      /* unicast to the AC */
                CHECK(memcmp(w.data + 6, MAC_LOCAL, 6) == 0);
        }

        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADS, 0x9942, e.host_uniq, NULL, 0);
        engine_input(&e, f, len, 1020);
        CHECK_EQ(e.disc, DISC_UP);
        CHECK_EQ(e.session_id, 0x9942);
        CHECK_EQ(e.wire_count, 0);        /* no data to send yet, and no PADT */
        CHECK_EQ(e.stats.padts_sent, 0);
}

static void test_early_lcp_before_pads(void)
{
        struct pppoe_engine e;
        uint8_t f[ETH_MAX_FRAME];
        struct ppp_buf pb;
        size_t len;
        static const uint8_t lcp[] = {
                0xc0, 0x21, 0x01, 0x01, 0x00, 0x12, 0x01, 0x04, 0x05, 0xd4,
                0x03, 0x04, 0xc0, 0x23, 0x05, 0x06, 0xb4, 0x89, 0x90, 0x05
        };

        engine_init(&e, MAC_LOCAL, "", 0);
        e.uniq_seed = 7;
        engine_start(&e, 100);
        { struct wire_buf w; while (engine_pop_wire(&e, &w)) ; }

        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADO, 0, e.host_uniq, NULL, 0);
        engine_input(&e, f, len, 110);
        { struct wire_buf w; while (engine_pop_wire(&e, &w)) ; }

        /* The BRAS sends LCP 17 ms before the PADS (captured behaviour). */
        len = mk_session(f, MAC_LOCAL, MAC_AC, 0x9942, lcp, sizeof(lcp));
        engine_input(&e, f, len, 111);
        CHECK_EQ(e.n_early, 1);
        CHECK_EQ(e.stats.early_cached, 1);
        CHECK_EQ(e.wire_count, 0);          /* never answered with PADT */
        CHECK_EQ(e.ppp_count, 0);           /* pppd is not running yet */

        /* Same frame from another host must not be cached. */
        len = mk_session(f, MAC_LOCAL, MAC_OTHER, 0x9942, lcp, sizeof(lcp));
        engine_input(&e, f, len, 112);
        CHECK_EQ(e.n_early, 1);

        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADS, 0x9942, e.host_uniq, NULL, 0);
        engine_input(&e, f, len, 120);
        CHECK_EQ(e.disc, DISC_UP);
        CHECK(engine_pop_ppp(&e, &pb));
        CHECK_EQ(pb.len, sizeof(lcp));
        CHECK(memcmp(pb.data, lcp, sizeof(lcp)) == 0);
        CHECK(!engine_pop_ppp(&e, &pb));    /* delivered exactly once */
        CHECK_EQ(e.stats.early_delivered, 1);
        CHECK_EQ(e.stats.early_dropped, 0);   /* nothing valid was ever evicted */
        CHECK_EQ(e.stats.rx_foreign, 1);      /* the foreign copy was dropped */
}

static void test_stale_pads_and_foreign_padt(void)
{
        struct pppoe_engine e;
        uint8_t f[ETH_MAX_FRAME];
        size_t len;

        engine_init(&e, MAC_LOCAL, "", 0);
        e.uniq_seed = 0x55;
        engine_start(&e, 500);
        { struct wire_buf w; while (engine_pop_wire(&e, &w)) ; }
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADO, 0, e.host_uniq, NULL, 0);
        engine_input(&e, f, len, 510);
        { struct wire_buf w; while (engine_pop_wire(&e, &w)) ; }

        /* An old PADS from a previous attempt (different Host-Uniq). */
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADS, 0x1111, e.host_uniq ^ 0xa5a5a5a5u,
                      NULL, 0);
        engine_input(&e, f, len, 515);
        CHECK_EQ(e.disc, DISC_WAIT_PADS);
        CHECK_EQ(e.session_id, 0);

        /* PADS from a different AC MAC. */
        len = mk_disc(f, MAC_OTHER, PPPOE_CODE_PADS, 0x2222, e.host_uniq, NULL, 0);
        engine_input(&e, f, len, 516);
        CHECK_EQ(e.session_id, 0);

        /* Proper PADS, then a PADT from a foreign MAC for our session id. */
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADS, 0x9942, e.host_uniq, NULL, 0);
        engine_input(&e, f, len, 520);
        CHECK_EQ(e.disc, DISC_UP);

        len = mk_padt(f, MAC_LOCAL, MAC_OTHER, 0x9942);
        engine_input(&e, f, len, 530);
        CHECK_EQ(e.disc, DISC_UP);          /* ignored */
        CHECK_EQ(e.stats.peer_padt, 0);

        len = mk_padt(f, MAC_LOCAL, MAC_AC, 0x9942);
        engine_input(&e, f, len, 540);
        CHECK_EQ(e.disc, DISC_IDLE);        /* honoured */
        CHECK_EQ(e.stats.peer_padt, 1);
        CHECK_EQ(e.session_id, 0);
}

static void test_replies_require_host_uniq(void)
{
        struct pppoe_engine e;
        uint8_t f[ETH_MAX_FRAME];
        size_t len;

        engine_init(&e, MAC_LOCAL, "", 0);
        e.uniq_seed = 0x22334455u;
        engine_start(&e, 5000);
        drain_wire(&e);                     /* drop our PADI */

        /* A PADO without the Host-Uniq echo is not an answer to this attempt. */
        len = mk_disc_full(f, MAC_AC, PPPOE_CODE_PADO, 0, 0, 0, NULL, 0);
        engine_input(&e, f, len, 5005);
        CHECK_EQ(e.disc, DISC_WAIT_PADO);
        CHECK_EQ(e.stats.rx_ac_other, 1);

        /* Proper PADO -> PADR. */
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADO, 0, e.host_uniq, NULL, 0);
        engine_input(&e, f, len, 5010);
        CHECK_EQ(e.disc, DISC_WAIT_PADS);
        drain_wire(&e);                     /* drop our PADR */

        /* PADS without Host-Uniq: this used to be accepted; it must now be
         * rejected, otherwise a stale/forged PADS could graft a session. */
        len = mk_disc_full(f, MAC_AC, PPPOE_CODE_PADS, 0x9942, 0, 0, NULL, 0);
        engine_input(&e, f, len, 5020);
        CHECK_EQ(e.disc, DISC_WAIT_PADS);
        CHECK_EQ(e.session_id, 0);

        /* PADS with a truncated (2-byte) Host-Uniq: rejected. */
        len = mk_disc_full(f, MAC_AC, PPPOE_CODE_PADS, 0x9942, e.host_uniq, 2, NULL, 0);
        engine_input(&e, f, len, 5030);
        CHECK_EQ(e.disc, DISC_WAIT_PADS);
        CHECK_EQ(e.session_id, 0);

        /* PADS with someone else's Host-Uniq: rejected. */
        len = mk_disc_full(f, MAC_AC, PPPOE_CODE_PADS, 0x9942, e.host_uniq ^ 1u, 4,
                           NULL, 0);
        engine_input(&e, f, len, 5040);
        CHECK_EQ(e.disc, DISC_WAIT_PADS);
        CHECK_EQ(e.session_id, 0);

        /* Matching Host-Uniq: accepted, and nothing above produced a PADT. */
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADS, 0x9942, e.host_uniq, NULL, 0);
        engine_input(&e, f, len, 5050);
        CHECK_EQ(e.disc, DISC_UP);
        CHECK_EQ(e.session_id, 0x9942);
        CHECK_EQ(e.stats.padts_sent, 0);
        drain_wire(&e);                     /* nothing but the earlier PADR */
}

static void test_foreign_and_malformed(void)
{
        struct pppoe_engine e;
        uint8_t f[ETH_MAX_FRAME];
        uint8_t junk[64];
        size_t len;

        engine_init(&e, MAC_LOCAL, "", 0);
        e.uniq_seed = 9;
        engine_start(&e, 1);
        { struct wire_buf w; while (engine_pop_wire(&e, &w)) ; }

        /* ARP / DHCP / IPv4 noise. */
        memset(junk, 0x11, sizeof(junk));
        len = mketh(f, MAC_BCAST, MAC_OTHER, 0x0800, junk, 40);
        engine_input(&e, f, len, 10);
        len = mketh(f, MAC_BCAST, MAC_OTHER, 0x0806, junk, 28);
        engine_input(&e, f, len, 11);

        /* PPPoE frame addressed to someone else. */
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADO, 0, e.host_uniq, NULL, 0);
        {
                /* dst was derived from sid/code: force a foreign unicast dst */
                memcpy(f, MAC_OTHER, 6);
                engine_input(&e, f, len, 12);
        }
        CHECK_EQ(e.disc, DISC_WAIT_PADO);

        /* PADO from another client's Host-Uniq (foreign host). */
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADO, 0, e.host_uniq ^ 0xffff, NULL, 0);
        engine_input(&e, f, len, 13);
        CHECK_EQ(e.disc, DISC_WAIT_PADO);

        /* Malformed: version/type byte wrong. */
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADO, 0, e.host_uniq, NULL, 0);
        f[ETH_HDR_LEN] = 0x12;
        engine_input(&e, f, len, 14);
        CHECK_EQ(e.disc, DISC_WAIT_PADO);

        /* Truncated PPPoE frame (declared length beyond captured bytes). */
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADO, 0, e.host_uniq, NULL, 0);
        wr16(f + ETH_HDR_LEN + 4, 400);
        engine_input(&e, f, len, 15);
        CHECK_EQ(e.disc, DISC_WAIT_PADO);

        /* Session data for an unknown session id while up: dropped silently. */
        {
                uint8_t ppp[4] = {0xc0, 0x21, 0x01, 0x01};
                bring_up(&e, 0x9942, 100);
                len = mk_session(f, MAC_LOCAL, MAC_AC, 0x1234, ppp, sizeof(ppp));
                engine_input(&e, f, len, 130);
                CHECK_EQ(e.ppp_count, 0);
                CHECK_EQ(e.wire_count, 0);
                CHECK_EQ(e.stats.padts_sent, 0);
        }
}

static void test_pado_error_tag(void)
{
        struct pppoe_engine e;
        uint8_t tags[64];
        uint8_t payload[PPPOE_HDR_LEN + 64];
        uint8_t f[ETH_MAX_FRAME];
        size_t tlen = 0;

        engine_init(&e, MAC_LOCAL, "", 0);
        e.uniq_seed = 3;
        engine_start(&e, 1);
        { struct wire_buf w; while (engine_pop_wire(&e, &w)) ; }

        wr16(tags + tlen, TAG_HOST_UNIQ);
        wr16(tags + tlen + 2, 4);
        wr32be(tags + tlen + 4, e.host_uniq);
        tlen += 8;
        wr16(tags + tlen, TAG_ERROR);          /* "service unavailable" */
        wr16(tags + tlen + 2, 2);
        tags[tlen + 4] = 0x02;
        tags[tlen + 5] = 0x00;
        tlen += 6;

        payload[0] = PPPOE_VER_TYPE;
        payload[1] = PPPOE_CODE_PADO;
        wr16(payload + 2, 0);
        wr16(payload + 4, (uint16_t)tlen);
        memcpy(payload + PPPOE_HDR_LEN, tags, tlen);
        {
                size_t len = mketh(f, MAC_BCAST, MAC_AC, ET_PPPOE_DISC, payload,
                                   PPPOE_HDR_LEN + tlen);
                engine_input(&e, f, len, 5);
        }
        CHECK_EQ(e.disc, DISC_FAILED);
}

static void test_timeouts(void)
{
        struct pppoe_engine e;
        struct wire_buf w;
        int padis = 0;

        engine_init(&e, MAC_LOCAL, "", 0);
        e.uniq_seed = 0x99;
        engine_start(&e, 0);
        while (engine_pop_wire(&e, &w))
                padis++;
        CHECK_EQ(padis, 1);

        engine_tick(&e, PADI_TIMEOUT_MS + 1);
        while (engine_pop_wire(&e, &w)) {
                padis++;
                CHECK(!memcmp(w.data, MAC_BCAST, 6));
        }
        engine_tick(&e, 2 * PADI_TIMEOUT_MS + 2);
        while (engine_pop_wire(&e, &w))
                padis++;
        engine_tick(&e, 3 * PADI_TIMEOUT_MS + 3);
        while (engine_pop_wire(&e, &w))
                padis++;
        CHECK_EQ(padis, 3);                     /* PADI_MAX_TRIES */
        CHECK_EQ(e.disc, DISC_FAILED);
}

static void test_close_sends_one_padt(void)
{
        struct pppoe_engine e;
        struct wire_buf w;
        int padts = 0;

        bring_up(&e, 0x9942, 1000);
        engine_close(&e, 2000);
        while (engine_pop_wire(&e, &w)) {
                struct pppoe_view pv;

                if (pppoe_parse(w.data + ETH_HDR_LEN, (size_t)w.len - ETH_HDR_LEN,
                                &pv) == 0 && pv.code == PPPOE_CODE_PADT)
                        padts++;
        }
        CHECK_EQ(padts, 1);
        engine_close(&e, 2100);                 /* idempotent */
        CHECK_EQ(engine_pop_wire(&e, &w), 0);

        /* No session: nothing to tear down. */
        engine_init(&e, MAC_LOCAL, "", 0);
        engine_close(&e, 3000);
        CHECK_EQ(engine_pop_wire(&e, &w), 0);
}

static void test_pppd_output_before_session(void)
{
        struct pppoe_engine e;
        struct wire_buf w;
        static const uint8_t lcp_req[8] = {0xc0, 0x21, 0x01, 0x01, 0x00, 0x04, 0x00, 0x00};
        uint8_t f[ETH_MAX_FRAME];
        size_t len;

        engine_init(&e, MAC_LOCAL, "", 0);
        e.uniq_seed = 0x31;
        engine_start(&e, 100);
        { struct wire_buf x; while (engine_pop_wire(&e, &x)) ; }
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADO, 0, e.host_uniq, NULL, 0);
        engine_input(&e, f, len, 110);
        { struct wire_buf x; while (engine_pop_wire(&e, &x)) ; }

        /* pppd talks before the PADS: buffered, not sent under a wrong session id. */
        CHECK(engine_ppp_from_pppd(&e, lcp_req, sizeof(lcp_req), 115) == 0);
        CHECK_EQ(e.prequeue_count, 1);
        CHECK_EQ(e.wire_count, 0);

        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADS, 0x9942, e.host_uniq, NULL, 0);
        engine_input(&e, f, len, 120);
        CHECK(engine_pop_wire(&e, &w));
        {
                struct pppoe_view pv;

                CHECK(pppoe_parse(w.data + ETH_HDR_LEN, (size_t)w.len - ETH_HDR_LEN,
                                  &pv) == 0);
                CHECK_EQ(pv.session_id, 0x9942);
                CHECK_EQ(pv.ppp_len, sizeof(lcp_req));
                CHECK(memcmp(pv.ppp, lcp_req, sizeof(lcp_req)) == 0);
        }
        CHECK(!engine_pop_wire(&e, &w));

        /* After the session is up, frames go out directly. */
        CHECK(engine_ppp_from_pppd(&e, lcp_req, sizeof(lcp_req), 130) == 0);
        CHECK(engine_pop_wire(&e, &w));
}

static void test_restart_clears_state(void)
{
        struct pppoe_engine e;
        uint8_t f[ETH_MAX_FRAME];
        struct wire_buf w;
        size_t len;

        bring_up(&e, 0x9942, 100);
        CHECK_EQ(e.disc, DISC_UP);
        {
                uint8_t ppp[4] = {0xc0, 0x21, 0x01, 0x01};

                engine_ppp_from_pppd(&e, ppp, sizeof(ppp), 200);
        }
        CHECK(e.wire_count > 0);

        CHECK(engine_start(&e, 300) == 0);
        CHECK_EQ(e.session_id, 0);
        CHECK_EQ(e.wire_count, 1);              /* only the fresh PADI */
        CHECK(engine_pop_wire(&e, &w));
        CHECK(memcmp(w.data, MAC_BCAST, 6) == 0);
        CHECK(!engine_pop_wire(&e, &w));
        CHECK(memcmp(e.ac_mac, "\0\0\0\0\0\0", 6) == 0);
        CHECK_EQ(e.n_early, 0);
        CHECK_EQ(e.prequeue_count, 0);

        /* And a PADO using the previous Host-Uniq is not accepted any more. */
        len = mk_disc(f, MAC_AC, PPPOE_CODE_PADO, 0, e.host_uniq ^ 1u, NULL, 0);
        engine_input(&e, f, len, 310);
        CHECK_EQ(e.disc, DISC_WAIT_PADO);
}

/* ------------------------------------------------------- real pcap replay */

struct pcap_pkt {
        const uint8_t *data;
        uint32_t caplen;
};

static int load_pcap(const char *path, uint8_t **buf, size_t *len, struct pcap_pkt **pkts,
                     int *count)
{
        FILE *fp = fopen(path, "rb");
        uint8_t hdr[24];
        uint8_t *data;
        long size;
        size_t off = 24;
        int n = 0, cap = 64;
        struct pcap_pkt *list;

        if (!fp)
                return -1;
        if (fread(hdr, 1, sizeof(hdr), fp) != sizeof(hdr)) {
                fclose(fp);
                return -1;
        }
        /* little-endian microsecond pcap */
        if (!(hdr[0] == 0xd4 && hdr[1] == 0xc3 && hdr[2] == 0xb2 && hdr[3] == 0xa1)) {
                fclose(fp);
                return -1;
        }
        fseek(fp, 0, SEEK_END);
        size = ftell(fp);
        fseek(fp, 0, SEEK_SET);
        data = malloc((size_t)size);
        if (!data) {
                fclose(fp);
                return -1;
        }
        if (fread(data, 1, (size_t)size, fp) != (size_t)size) {
                free(data);
                fclose(fp);
                return -1;
        }
        fclose(fp);

        list = malloc(sizeof(*list) * (size_t)cap);
        if (!list) {
                free(data);
                return -1;
        }
        while (off + 16 <= (size_t)size) {
                uint32_t caplen = (uint32_t)data[off + 8] | ((uint32_t)data[off + 9] << 8) |
                                  ((uint32_t)data[off + 10] << 16) |
                                  ((uint32_t)data[off + 11] << 24);
                off += 16;
                if (off + caplen > (size_t)size)
                        break;
                if (n == cap) {
                        struct pcap_pkt *bigger;

                        cap *= 2;
                        bigger = realloc(list, sizeof(*list) * (size_t)cap);
                        if (!bigger) {
                                free(list);
                                free(data);
                                return -1;
                        }
                        list = bigger;
                }
                list[n].data = data + off;
                list[n].caplen = caplen;
                n++;
                off += caplen;
        }
        *buf = data;
        *len = (size_t)size;
        *pkts = list;
        *count = n;
        return 0;
}

static void find_pcap(char *out, size_t cap)
{
        glob_t g;
        const char *patterns[] = {"*.pcap", "../*.pcap", "../../*.pcap"};

        out[0] = '\0';
        for (size_t i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
                if (glob(patterns[i], 0, NULL, &g) == 0) {
                        if (g.gl_pathc > 0)
                                snprintf(out, cap, "%s", g.gl_pathv[0]);
                        globfree(&g);
                        if (out[0])
                                return;
                }
        }
}

static void test_pcap_replay(const char *path)
{
        uint8_t *buf = NULL;
        size_t size = 0;
        struct pcap_pkt *pkts = NULL;
        int count = 0;
        struct pppoe_engine e;
        const uint8_t *ac = NULL;         /* learned from the capture */
        uint8_t ac_mac[6];
        int i;

        if (load_pcap(path, &buf, &size, &pkts, &count) != 0) {
                printf("SKIP pcap replay: cannot read %s\n", path);
                return;
        }
        printf("pcap replay: %s (%d packets)\n", path, count);
        CHECK(count == 19);

        /* The capture is Mac -> BRAS; find the BRAS MAC from packet 2. */
        if (count > 2 && pkts[1].caplen >= 14)
                ac = pkts[1].data + 6;
        if (ac)
                memcpy(ac_mac, ac, 6);

        engine_init(&e, MAC_LOCAL, "", 0);
        e.uniq_seed = 0x10203040u;
        {
                uint32_t now = 0;
                struct wire_buf w;

                engine_start(&e, now);
                while (engine_pop_wire(&e, &w))
                        ;                            /* PADI */
                CHECK_EQ(e.disc, DISC_WAIT_PADO);

                /* Re-sign the captured PADO/PADS with our own Host-Uniq: macOS
                 * sends an 8-byte Host-Uniq, this engine uses 4 bytes. */
                for (i = 1; i < count; i++) {
                        const uint8_t *p = pkts[i].data;
                        size_t len = pkts[i].caplen;
                        uint8_t rebuilt[ETH_MAX_FRAME];

                        if (len < 14)
                                continue;
                        now += 1;
                        if (len > 20 && p[13] == 0x63 /* 0x8863 low byte */) {
                                uint16_t code = p[15];
                                uint16_t sid = (uint16_t)((p[16] << 8) | p[17]);

                                if (code == PPPOE_CODE_PADO || code == PPPOE_CODE_PADS) {
                                        size_t rlen = mk_disc(rebuilt, ac_mac, (uint8_t)code, sid,
                                                              e.host_uniq, NULL, 0);
                                        engine_input(&e, rebuilt, rlen, now);
                                        continue;
                                }
                        }
                        engine_input(&e, p, len, now);
                }
        }
        /* The capture contains two PADTs, both originated by the macOS kernel
         * (src == our MAC): the 81 us reaction to the early LCP and the final
         * teardown after LCP timed out. The BRAS never sends a PADT, so the
         * engine must ignore both and keep the session. */
        CHECK_EQ(e.stats.padts_sent, 0);
        CHECK_EQ(e.stats.peer_padt, 0);
        CHECK_EQ(e.disc, DISC_UP);
        CHECK_EQ(e.session_id, 0x9942);
        CHECK(e.stats.early_cached >= 1);
        CHECK(e.stats.early_delivered >= 1);

        /* A BRAS-originated PADT for the same session must still tear down. */
        {
                uint8_t f[ETH_MAX_FRAME];
                size_t len = mk_padt(f, MAC_LOCAL, ac_mac, 0x9942);

                engine_input(&e, f, len, 1000);
                CHECK_EQ(e.stats.peer_padt, 1);
                CHECK_EQ(e.disc, DISC_IDLE);
                CHECK_EQ(e.session_id, 0);
        }

        free(pkts);
        free(buf);
}

int main(int argc, char **argv)
{
        char pcap[512];

        test_fcs();
        test_hdlc_roundtrip();
        test_hdlc_fragment_and_noise();
        test_hdlc_flag_inside_escape();
        test_hdlc_bounds();
        test_encode_username();
        test_builders();
        test_discovery_happy_path_with_cookie();
        test_early_lcp_before_pads();
        test_stale_pads_and_foreign_padt();
        test_replies_require_host_uniq();
        test_foreign_and_malformed();
        test_pado_error_tag();
        test_timeouts();
        test_close_sends_one_padt();
        test_pppd_output_before_session();
        test_restart_clears_state();

        if (argc > 1)
                snprintf(pcap, sizeof(pcap), "%s", argv[1]);
        else
                find_pcap(pcap, sizeof(pcap));
        if (pcap[0])
                test_pcap_replay(pcap);
        else
                printf("SKIP pcap replay: no capture file found\n");

        printf("\n%d checks, %d failures\n", checks, fails);
        return fails ? 1 : 0;
}