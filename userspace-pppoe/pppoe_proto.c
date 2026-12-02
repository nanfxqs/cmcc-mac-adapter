/*
 * pppoe_proto.c - PPPoE/HDLC engine. No I/O, no privilege, testable offline.
 */
#include "pppoe_proto.h"

#include <string.h>

/* ---------------------------------------------------------------- bytes */

int eth_parse(const uint8_t *frame, size_t len, struct eth_view *out)
{
        if (frame == NULL || len < ETH_HDR_LEN)
                return -1;
        out->dst = frame;
        out->src = frame + ETHER_ADDR_LEN;
        out->ethertype = rd16(frame + 2 * ETHER_ADDR_LEN);
        out->payload = frame + ETH_HDR_LEN;
        out->payload_len = len - ETH_HDR_LEN;
        return 0;
}

int pppoe_parse(const uint8_t *buf, size_t len, struct pppoe_view *out)
{
        if (buf == NULL || len < PPPOE_HDR_LEN)
                return -1;
        if (buf[0] != PPPOE_VER_TYPE)
                return -1;
        out->code = buf[1];
        out->session_id = rd16(buf + 2);
        out->length = rd16(buf + 4);
        out->tags = NULL;
        out->tags_len = 0;
        out->ppp = NULL;
        out->ppp_len = 0;

        /* A truncated frame is rejected: never trust the declared length. */
        if ((size_t)out->length > len - PPPOE_HDR_LEN)
                return -1;

        if (out->code == PPPOE_CODE_DATA) {
                out->ppp = buf + PPPOE_HDR_LEN;
                out->ppp_len = out->length;
        } else {
                out->tags = buf + PPPOE_HDR_LEN;
                out->tags_len = out->length;
        }
        return 0;
}

void tags_init(struct tag_iter *it, const uint8_t *tags, size_t tags_len)
{
        it->p = tags;
        it->remain = tags ? tags_len : 0;
}

int tags_next(struct tag_iter *it, uint16_t *type, const uint8_t **val, uint16_t *len)
{
        uint16_t t, l;

        if (it->remain < 4)
                return 0;
        t = rd16(it->p);
        l = rd16(it->p + 2);
        if ((size_t)l + 4 > it->remain)
                return 0;
        it->p += 4;
        it->remain -= 4;
        *type = t;
        *val = it->p;
        *len = l;
        it->p += l;
        it->remain -= l;
        return 1;
}

const uint8_t *tags_find(const uint8_t *tags, size_t tags_len, uint16_t type, uint16_t *len)
{
        struct tag_iter it;
        uint16_t t, l;
        const uint8_t *v;

        tags_init(&it, tags, tags_len);
        while (tags_next(&it, &t, &v, &l)) {
                if (t == TAG_END_OF_LIST)
                        break;
                if (t == type) {
                        if (len)
                                *len = l;
                        return v;
                }
        }
        return NULL;
}

/* ----------------------------------------------------------- builders */

static size_t put_tag(uint8_t *out, size_t cap, uint16_t type, const void *val, uint16_t len)
{
        if (cap < (size_t)len + 4)
                return 0;
        wr16(out, type);
        wr16(out + 2, len);
        if (len && val)
                memcpy(out + 4, val, len);
        return (size_t)len + 4;
}

static size_t build_disc(uint8_t *out, size_t cap, uint8_t code, const char *svc,
                         size_t svc_len, uint32_t host_uniq, const uint8_t *cookie,
                         uint16_t cookie_len)
{
        size_t off = PPPOE_HDR_LEN;
        size_t n;
        uint8_t uniq[4];

        if (out == NULL)
                return 0;
        /* Reject impossible inputs instead of silently shortening the tag list:
         * a PADI/PADR without Host-Uniq or Service-Name is not a valid request. */
        if (svc_len > 0xffff || cookie_len > 0xffff)
                return 0;
        if (svc_len > 0 && svc == NULL)
                return 0;
        if (cookie_len > 0 && cookie == NULL)
                return 0;
        if (cap < PPPOE_HDR_LEN + 4 || cap > 0xffff + PPPOE_HDR_LEN)
                return 0;

        out[0] = PPPOE_VER_TYPE;
        out[1] = code;
        wr16(out + 2, 0);
        wr16(out + 4, 0);

        n = put_tag(out + off, cap - off, TAG_SERVICE_NAME, svc, (uint16_t)svc_len);
        if (n == 0)
                return 0;
        off += n;

        wr16(uniq, (uint16_t)(host_uniq >> 16));
        wr16(uniq + 2, (uint16_t)(host_uniq & 0xffff));
        n = put_tag(out + off, cap - off, TAG_HOST_UNIQ, uniq, 4);
        if (n == 0)
                return 0;
        off += n;

        if (cookie_len) {
                n = put_tag(out + off, cap - off, TAG_AC_COOKIE, cookie, cookie_len);
                if (n == 0)
                        return 0;
                off += n;
        }

        if (off - PPPOE_HDR_LEN > 0xffff)
                return 0;
        wr16(out + 4, (uint16_t)(off - PPPOE_HDR_LEN));
        return off;
}

size_t pppoe_build_padi(uint8_t *out, size_t cap, const char *svc, size_t svc_len,
                        uint32_t host_uniq)
{
        return build_disc(out, cap, PPPOE_CODE_PADI, svc, svc_len, host_uniq, NULL, 0);
}

size_t pppoe_build_padr(uint8_t *out, size_t cap, const char *svc, size_t svc_len,
                        uint32_t host_uniq, const uint8_t *cookie, uint16_t cookie_len)
{
        return build_disc(out, cap, PPPOE_CODE_PADR, svc, svc_len, host_uniq, cookie,
                          cookie_len);
}

size_t pppoe_build_padt(uint8_t *out, size_t cap, uint16_t session_id)
{
        if (out == NULL || cap < PPPOE_HDR_LEN)
                return 0;
        out[0] = PPPOE_VER_TYPE;
        out[1] = PPPOE_CODE_PADT;
        wr16(out + 2, session_id);
        wr16(out + 4, 0);
        return PPPOE_HDR_LEN;
}

size_t pppoe_build_session(uint8_t *out, size_t cap, uint16_t session_id,
                           const uint8_t *ppp, size_t ppp_len)
{
        if (out == NULL || ppp == NULL || ppp_len == 0 || ppp_len > PPPOE_MAX_PAYLOAD)
                return 0;
        if (cap < PPPOE_HDR_LEN + ppp_len)
                return 0;
        out[0] = PPPOE_VER_TYPE;
        out[1] = PPPOE_CODE_DATA;
        wr16(out + 2, session_id);
        wr16(out + 4, (uint16_t)ppp_len);
        memcpy(out + PPPOE_HDR_LEN, ppp, ppp_len);
        return PPPOE_HDR_LEN + ppp_len;
}

size_t eth_build(uint8_t *out, size_t cap, const uint8_t dst[ETHER_ADDR_LEN],
                 const uint8_t src[ETHER_ADDR_LEN], uint16_t ethertype,
                 const uint8_t *payload, size_t payload_len)
{
        if (out == NULL || cap < ETH_HDR_LEN + payload_len)
                return 0;
        memcpy(out, dst, ETHER_ADDR_LEN);
        memcpy(out + ETHER_ADDR_LEN, src, ETHER_ADDR_LEN);
        wr16(out + 2 * ETHER_ADDR_LEN, ethertype);
        if (payload_len && payload)
                memcpy(out + ETH_HDR_LEN, payload, payload_len);
        return ETH_HDR_LEN + payload_len;
}

/* ----------------------------------------------------- account encoding */

size_t ppp_encode_username(char *out, size_t cap, const char *account,
                           const char *nonce32)
{
        size_t alen, i;
        unsigned sum = 0;
        unsigned check;
        size_t seed_len;
        char seed[6];

        if (out == NULL || account == NULL || nonce32 == NULL)
                return 0;
        alen = strlen(account);
        if (alen == 0)
                return 0;
        for (i = 0; i < alen; i++) {
                unsigned char c = (unsigned char)account[i];

                if (c < 0x21 || c > 0x7e)      /* non-ASCII codepage behaviour is unverified */
                        return 0;
        }
        if (strlen(nonce32) != 32)
                return 0;
        for (i = 0; i < 32; i++) {
                char c = nonce32[i];

                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                        return 0;
        }
        if (cap < 32 + 4 + 2 + alen + 1)
                return 0;

        if (alen >= 3) {
                memcpy(seed, nonce32, 3);
                memcpy(seed + 3, account, 3);
                seed_len = 6;
        } else {
                memcpy(seed, nonce32, 6);
                seed_len = 6;
        }
        for (i = 0; i < seed_len; i++)
                sum += (unsigned char)seed[i];
        check = (177u * sum + 5166u) % 10000u;

        memcpy(out, nonce32, 32);
        out[32] = (char)('0' + (check / 1000) % 10);
        out[33] = (char)('0' + (check / 100) % 10);
        out[34] = (char)('0' + (check / 10) % 10);
        out[35] = (char)('0' + check % 10);
        out[36] = '0';
        out[37] = '1';
        memcpy(out + 38, account, alen);
        out[38 + alen] = '\0';
        return 38 + alen;
}

/* ---------------------------------------------------------------- HDLC */

uint16_t hdlc_fcs16(uint16_t fcs, const uint8_t *p, size_t n)
{
        size_t i;
        int bit;

        for (i = 0; i < n; i++) {
                fcs ^= p[i];
                for (bit = 0; bit < 8; bit++)
                        fcs = (uint16_t)((fcs & 1) ? (fcs >> 1) ^ 0x8408 : fcs >> 1);
        }
        return fcs;
}

size_t hdlc_encode(const uint8_t *ppp, size_t ppp_len, uint8_t *out, size_t out_cap,
                   int control_escape)
{
        uint16_t fcs = 0xffff;
        size_t i, o = 0;
        uint8_t trailer[2];

        if (ppp == NULL || out == NULL || ppp_len == 0 || ppp_len > PPP_MAX_PAYLOAD)
                return 0;
        fcs = hdlc_fcs16(fcs, ppp, ppp_len);
        fcs = (uint16_t)~fcs;
        trailer[0] = (uint8_t)(fcs & 0xff);
        trailer[1] = (uint8_t)(fcs >> 8);

        /* Worst case: every byte escaped, plus two flags. */
        if (out_cap < 2 * (ppp_len + 2) + 2)
                return 0;

        out[o++] = HDLC_FLAG;
        for (i = 0; i < ppp_len + 2; i++) {
                uint8_t c = (i < ppp_len) ? ppp[i] : trailer[i - ppp_len];

                if (c == HDLC_FLAG || c == HDLC_ESC || (control_escape && c < 0x20)) {
                        out[o++] = HDLC_ESC;
                        out[o++] = (uint8_t)(c ^ HDLC_ESC_XOR);
                } else {
                        out[o++] = c;
                }
        }
        out[o++] = HDLC_FLAG;
        return o;
}

void hdlc_dec_init(struct hdlc_decoder *d)
{
        memset(d, 0, sizeof(*d));
}

enum hdlc_status hdlc_dec_feed(struct hdlc_decoder *d, uint8_t byte,
                               const uint8_t **frame, size_t *frame_len)
{
        enum hdlc_status st = HDLC_NONE;

        if (frame)
                *frame = NULL;
        if (frame_len)
                *frame_len = 0;

        if (byte == HDLC_FLAG) {
                if (d->escaped) {
                        /* RFC 1662: a flag inside an escape sequence aborts the
                         * frame; the accumulated bytes must not be trusted. */
                        d->aborted++;
                        d->in_frame = 1;
                        d->len = 0;
                        d->escaped = 0;
                        d->overflow = 0;
                        return HDLC_NONE;
                }
                if (!d->in_frame) {
                        /* Opening flag (or idle fill). */
                        d->in_frame = 1;
                        d->len = 0;
                        d->escaped = 0;
                        d->overflow = 0;
                        return HDLC_NONE;
                }
                d->in_frame = 1;      /* consecutive flags: reset for the next frame */
                if (d->overflow) {
                        d->too_long++;
                        st = HDLC_TOO_LONG;
                } else if (d->len < 4) {
                        if (d->len > 0)
                                d->runts++;
                } else {
                        uint16_t fcs = hdlc_fcs16(0xffff, d->buf, d->len);
                        if (fcs == 0xf0b8) {
                                d->frames_ok++;
                                if (frame)
                                        *frame = d->buf;
                                if (frame_len)
                                        *frame_len = d->len - 2;   /* strip FCS */
                                st = HDLC_FRAME;
                        } else {
                                d->bad_fcs++;
                                st = HDLC_BAD_FCS;
                        }
                }
                d->len = 0;
                d->escaped = 0;
                d->overflow = 0;
                return st;
        }

        if (!d->in_frame)
                return HDLC_NONE;     /* garbage between frames */

        if (d->escaped) {
                byte ^= HDLC_ESC_XOR;
                d->escaped = 0;
        } else if (byte == HDLC_ESC) {
                d->escaped = 1;
                return HDLC_NONE;
        }

        if (d->overflow)
                return HDLC_NONE;
        if (d->len + 1 >= sizeof(d->buf)) {
                d->overflow = 1;
                return HDLC_NONE;
        }
        d->buf[d->len++] = byte;
        return HDLC_NONE;
}

/* -------------------------------------------------------------- queues */

static void wire_push(struct pppoe_engine *e, const uint8_t *frame, size_t len)
{
        int slot;

        if (len == 0 || len > ETH_MAX_FRAME) {
                e->stats.tx_dropped++;
                return;
        }
        if (e->wire_count == WIRE_QUEUE_SLOTS) {
                e->stats.tx_dropped++;
                return;
        }
        slot = (e->wire_head + e->wire_count) % WIRE_QUEUE_SLOTS;
        memcpy(e->to_wire[slot].data, frame, len);
        e->to_wire[slot].len = (uint16_t)len;
        e->wire_count++;
        e->stats.pkt_to_wire++;
}

static void ppp_push(struct pppoe_engine *e, const uint8_t *ppp, size_t len)
{
        int slot;

        if (len == 0 || len > PPPOE_MAX_PAYLOAD) {
                e->stats.tx_dropped++;
                return;
        }
        if (e->ppp_count == PPP_QUEUE_SLOTS) {
                e->stats.tx_dropped++;
                return;
        }
        slot = (e->ppp_head + e->ppp_count) % PPP_QUEUE_SLOTS;
        memcpy(e->to_ppp[slot].data, ppp, len);
        e->to_ppp[slot].len = (uint16_t)len;
        e->ppp_count++;
        e->stats.pkt_to_ppp++;
}

int engine_pop_wire(struct pppoe_engine *e, struct wire_buf *out)
{
        if (e->wire_count == 0)
                return 0;
        *out = e->to_wire[e->wire_head];
        e->wire_head = (e->wire_head + 1) % WIRE_QUEUE_SLOTS;
        e->wire_count--;
        return 1;
}

int engine_pop_ppp(struct pppoe_engine *e, struct ppp_buf *out)
{
        if (e->ppp_count == 0)
                return 0;
        *out = e->to_ppp[e->ppp_head];
        e->ppp_head = (e->ppp_head + 1) % PPP_QUEUE_SLOTS;
        e->ppp_count--;
        return 1;
}

/* ------------------------------------------------------------- helpers */

static int mac_eq(const uint8_t *a, const uint8_t *b)
{
        return memcmp(a, b, ETHER_ADDR_LEN) == 0;
}

static int mac_is_bcast(const uint8_t *a)
{
        static const uint8_t b[ETHER_ADDR_LEN] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        return memcmp(a, b, ETHER_ADDR_LEN) == 0;
}

/* Host-Uniq echo check for PADO/PADS. RFC 2516 makes the tag optional, but this
 * engine sends a fresh 4-byte value in every PADI and requires it back: a reply
 * that does not echo it may belong to an earlier attempt and must never be
 * allowed to graft a stale session onto the current negotiation. The trade-off
 * (a BRAS that omits Host-Uniq would be rejected) is deliberate and recorded in
 * DESIGN.md section 3; the deployed BRAS echoes it on every reply (capture). */
static int host_uniq_echo_ok(const struct pppoe_engine *e, const struct pppoe_view *pv)
{
        uint16_t ulen = 0;
        const uint8_t *uniq = tags_find(pv->tags, pv->tags_len, TAG_HOST_UNIQ, &ulen);

        return uniq != NULL && ulen == 4 &&
               uniq[0] == (uint8_t)(e->host_uniq >> 24) &&
               uniq[1] == (uint8_t)(e->host_uniq >> 16) &&
               uniq[2] == (uint8_t)(e->host_uniq >> 8) &&
               uniq[3] == (uint8_t)(e->host_uniq & 0xff);
}

/* Fresh Host-Uniq for every PADI. A late PADS from a previous attempt echoes the
 * old value and is therefore rejected instead of being adopted as a session. */
static void next_host_uniq(struct pppoe_engine *e, uint32_t now_ms)
{
        uint32_t base = e->uniq_seed ? e->uniq_seed : 0x5eed1234u;

        if (e->host_uniq == 0)
                e->host_uniq = base ^ now_ms;
        else
                e->host_uniq += 0x9e3779b9u;
        if (e->host_uniq == 0)
                e->host_uniq = 1u;
}

static void emit_disc(struct pppoe_engine *e, uint8_t code)
{
        static const uint8_t bcast[ETHER_ADDR_LEN] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        uint8_t payload[256];
        uint8_t frame[ETH_MAX_FRAME];
        const uint8_t *dst = (code == PPPOE_CODE_PADI) ? bcast : e->ac_mac;
        size_t plen = 0;

        if (code == PPPOE_CODE_PADI)
                plen = pppoe_build_padi(payload, sizeof(payload), e->service,
                                        e->service_len, e->host_uniq);
        else
                plen = pppoe_build_padr(payload, sizeof(payload), e->service,
                                        e->service_len, e->host_uniq, e->cookie,
                                        e->cookie_len);

        if (plen == 0) {
                e->stats.tx_dropped++;
                return;
        }
        {
                size_t flen = eth_build(frame, sizeof(frame), dst, e->local_mac,
                                        ET_PPPOE_DISC, payload, plen);
                if (flen)
                        wire_push(e, frame, flen);
        }
}

static void flush_prequeue(struct pppoe_engine *e)
{
        uint8_t payload[PPPOE_HDR_LEN + PPPOE_MAX_PAYLOAD];
        uint8_t frame[ETH_MAX_FRAME];
        int i;

        for (i = 0; i < e->prequeue_count; i++) {
                size_t plen = pppoe_build_session(payload, sizeof(payload), e->session_id,
                                                  e->prequeue[i].data,
                                                  e->prequeue[i].len);
                size_t flen;

                if (plen == 0) {
                        e->stats.tx_dropped++;
                        continue;
                }
                flen = eth_build(frame, sizeof(frame), e->ac_mac, e->local_mac,
                                 ET_PPPOE_SESS, payload, plen);
                if (flen)
                        wire_push(e, frame, flen);
        }
        e->prequeue_count = 0;
}

static void flush_early(struct pppoe_engine *e)
{
        int i;

        for (i = 0; i < e->n_early; i++) {
                if (e->early[i].sid != e->session_id) {
                        e->stats.early_dropped++;
                        continue;
                }
                ppp_push(e, e->early[i].ppp, e->early[i].len);
                e->stats.early_delivered++;
        }
        e->n_early = 0;
}

static void cache_early(struct pppoe_engine *e, uint16_t sid, const uint8_t *ppp,
                        size_t len, uint32_t now_ms)
{
        if (len == 0 || len > PPPOE_MAX_PAYLOAD || e->n_early == EARLY_SLOTS) {
                e->stats.early_dropped++;
                return;
        }
        e->early[e->n_early].sid = sid;
        e->early[e->n_early].len = (uint16_t)len;
        e->early[e->n_early].ts_ms = now_ms;
        memcpy(e->early[e->n_early].ppp, ppp, len);
        e->n_early++;
        e->stats.early_cached++;
}

/* ------------------------------------------------------------ lifecycle */

void engine_init(struct pppoe_engine *e, const uint8_t local_mac[ETHER_ADDR_LEN],
                 const char *service, size_t service_len)
{
        memset(e, 0, sizeof(*e));
        memcpy(e->local_mac, local_mac, ETHER_ADDR_LEN);
        if (service_len >= sizeof(e->service))
                service_len = sizeof(e->service) - 1;
        if (service && service_len)
                memcpy(e->service, service, service_len);
        e->service_len = service_len;
        e->disc = DISC_IDLE;
}

int engine_start(struct pppoe_engine *e, uint32_t now_ms)
{
        /* Full reset: a previous session, a failed discovery or a retry must not
         * leave stale frames, a stale AC identity or a stale session id behind. */
        memset(e->ac_mac, 0, ETHER_ADDR_LEN);
        memset(e->cookie, 0, sizeof(e->cookie));
        e->cookie_len = 0;
        e->session_id = 0;
        e->n_early = 0;
        e->prequeue_count = 0;
        e->ppp_count = 0;
        e->ppp_head = 0;
        e->wire_count = 0;
        e->wire_head = 0;

        e->disc = DISC_WAIT_PADO;
        e->disc_tries = 0;
        e->padr_tries = 0;
        e->disc_started_ms = now_ms;
        if (e->host_uniq != 0)
                e->host_uniq = 0;      /* force a fresh value for this cycle */
        next_host_uniq(e, now_ms);

        emit_disc(e, PPPOE_CODE_PADI);
        e->disc_tries = 1;
        e->next_action_ms = now_ms + PADI_TIMEOUT_MS;
        return e->wire_count > 0 ? 0 : -1;
}

void engine_tick(struct pppoe_engine *e, uint32_t now_ms)
{
        int i, keep = 0;

        /* Age cached early frames; a stale cache must not leak into a new session. */
        for (i = 0; i < e->n_early; i++) {
                if ((uint32_t)(now_ms - e->early[i].ts_ms) <= EARLY_TTL_MS) {
                        if (keep != i)
                                e->early[keep] = e->early[i];
                        keep++;
                } else {
                        e->stats.early_dropped++;
                }
        }
        e->n_early = keep;

        if (e->disc == DISC_WAIT_PADO && (int32_t)(now_ms - e->next_action_ms) >= 0) {
                if (e->disc_tries >= PADI_MAX_TRIES) {
                        e->disc = DISC_FAILED;
                        return;
                }
                next_host_uniq(e, now_ms);
                emit_disc(e, PPPOE_CODE_PADI);
                e->disc_tries++;
                e->next_action_ms = now_ms + PADI_TIMEOUT_MS;
        } else if (e->disc == DISC_WAIT_PADS && (int32_t)(now_ms - e->next_action_ms) >= 0) {
                if (e->padr_tries >= PADR_MAX_TRIES) {
                        e->disc = DISC_FAILED;
                        return;
                }
                emit_disc(e, PPPOE_CODE_PADR);
                e->padr_tries++;
                e->next_action_ms = now_ms + PADR_TIMEOUT_MS;
        }
}

void engine_close(struct pppoe_engine *e, uint32_t now_ms)
{
        (void)now_ms;
        if (e->session_id != 0) {
                uint8_t payload[PPPOE_HDR_LEN];
                uint8_t frame[ETH_MAX_FRAME];
                size_t plen = pppoe_build_padt(payload, sizeof(payload), e->session_id);
                size_t flen;

                if (plen) {
                        flen = eth_build(frame, sizeof(frame), e->ac_mac, e->local_mac,
                                         ET_PPPOE_DISC, payload, plen);
                        if (flen) {
                                wire_push(e, frame, flen);
                                e->stats.padts_sent++;
                        }
                }
                e->session_id = 0;      /* teardown is idempotent */
                e->n_early = 0;
                e->prequeue_count = 0;
        }
        e->disc = DISC_IDLE;
}

/* --------------------------------------------------------------- input */

int engine_ppp_from_pppd(struct pppoe_engine *e, const uint8_t *ppp, size_t len,
                         uint32_t now_ms)
{
        uint8_t payload[PPPOE_HDR_LEN + PPPOE_MAX_PAYLOAD];
        uint8_t frame[ETH_MAX_FRAME];
        size_t plen, flen;

        (void)now_ms;
        if (ppp == NULL || len < PPP_PROTO_LEN) {
                e->stats.tx_dropped++;
                return -1;
        }
        if (e->disc != DISC_UP) {
                /* pppd starts talking before the PADS lands (17 ms window in the
                 * capture). Buffer instead of dropping, bounded. */
                if (len > PPPOE_MAX_PAYLOAD || e->prequeue_count == OUTQ_SLOTS) {
                        e->stats.tx_dropped++;
                        return -1;
                }
                memcpy(e->prequeue[e->prequeue_count].data, ppp, len);
                e->prequeue[e->prequeue_count].len = (uint16_t)len;
                e->prequeue_count++;
                return 0;
        }
        plen = pppoe_build_session(payload, sizeof(payload), e->session_id, ppp, len);
        if (plen == 0) {
                e->stats.tx_dropped++;
                return -1;
        }
        flen = eth_build(frame, sizeof(frame), e->ac_mac, e->local_mac, ET_PPPOE_SESS,
                         payload, plen);
        if (flen == 0) {
                e->stats.tx_dropped++;
                return -1;
        }
        wire_push(e, frame, flen);
        return 0;
}

static void handle_discovery(struct pppoe_engine *e, const struct eth_view *ev,
                             const struct pppoe_view *pv, uint32_t now_ms)
{
        uint16_t ulen = 0;

        /* Only the AC we are talking to (or a broadcast PADO while we look for one). */
        switch (pv->code) {
        case PPPOE_CODE_PADO:
                if (e->disc != DISC_WAIT_PADO)
                        return;
                if (!host_uniq_echo_ok(e, pv)) {
                        e->stats.rx_ac_other++;
                        return;
                }
                /* An AC that cannot serve us says so with an Error tag; retrying the
                 * same PADI is pointless, but staying silent is wrong too. */
                if (tags_find(pv->tags, pv->tags_len, TAG_ERROR, &ulen) != NULL) {
                        e->stats.rx_ac_other++;
                        e->disc = DISC_FAILED;
                        return;
                }
                memcpy(e->ac_mac, ev->src, ETHER_ADDR_LEN);
                {
                        uint16_t clen = 0;
                        const uint8_t *ck = tags_find(pv->tags, pv->tags_len,
                                                      TAG_AC_COOKIE, &clen);
                        if (ck && clen && clen <= sizeof(e->cookie)) {
                                memcpy(e->cookie, ck, clen);
                                e->cookie_len = clen;
                        }
                }
                e->disc = DISC_WAIT_PADS;
                e->padr_tries = 0;
                emit_disc(e, PPPOE_CODE_PADR);
                e->padr_tries = 1;
                e->next_action_ms = now_ms + PADR_TIMEOUT_MS;
                return;

        case PPPOE_CODE_PADS:
                if (e->disc != DISC_WAIT_PADS || !mac_eq(ev->src, e->ac_mac))
                        return;
                if (pv->session_id == 0)
                        return;
                /* A PADS is only ours if it echoes the Host-Uniq of the PADI that
                 * produced it; a late PADS from an earlier attempt must not graft
                 * a stale session onto the current negotiation. Missing or wrong
                 * Host-Uniq is rejected (see host_uniq_echo_ok). */
                if (!host_uniq_echo_ok(e, pv)) {
                        e->stats.rx_ac_other++;
                        return;
                }
                if (tags_find(pv->tags, pv->tags_len, TAG_ERROR, &ulen) != NULL) {
                        e->stats.rx_ac_other++;
                        e->disc = DISC_FAILED;
                        return;
                }
                e->session_id = pv->session_id;
                e->disc = DISC_UP;
                flush_early(e);
                flush_prequeue(e);
                return;

        case PPPOE_CODE_PADT:
                if (!mac_eq(ev->src, e->ac_mac) || pv->session_id != e->session_id ||
                    e->session_id == 0) {
                        e->stats.rx_foreign++;
                        return;
                }
                e->stats.peer_padt++;
                e->session_id = 0;
                e->disc = DISC_IDLE;
                return;

        case PPPOE_CODE_PADI:
        case PPPOE_CODE_PADR:
        default:
                /* Other clients' discovery, or a code we do not implement. */
                e->stats.rx_ac_other++;
                return;
        }
}

static void handle_session(struct pppoe_engine *e, const struct eth_view *ev,
                           const struct pppoe_view *pv, uint32_t now_ms)
{
        if (pv->ppp_len == 0 || pv->ppp_len > PPPOE_MAX_PAYLOAD) {
                e->stats.rx_foreign++;
                return;
        }

        if (e->disc == DISC_UP && pv->session_id == e->session_id) {
                /* Session frames must come from the AC we negotiated with: a
                 * spoofer on the same L2 segment must not feed data to pppd. */
                if (!mac_eq(ev->src, e->ac_mac)) {
                        e->stats.rx_foreign++;
                        return;
                }
                ppp_push(e, pv->ppp, pv->ppp_len);
                return;
        }

        /* Unknown session id: the macOS kernel sends PADT here (that is the bug).
         * We never do. During discovery we cache frames from the AC we PADR'd,
         * because the BRAS sends its first LCP 17 ms before the PADS. */
        if (e->disc == DISC_WAIT_PADS && e->session_id == 0 &&
            mac_eq(ev->src, e->ac_mac) && pv->session_id != 0) {
                cache_early(e, pv->session_id, pv->ppp, pv->ppp_len, now_ms);
                return;
        }
        /* Frames for a session we know nothing about: stay silent. */
        e->stats.rx_foreign++;
}

int engine_input(struct pppoe_engine *e, const uint8_t *frame, size_t len, uint32_t now_ms)
{
        struct eth_view ev;
        struct pppoe_view pv;

        if (eth_parse(frame, len, &ev) != 0) {
                e->stats.rx_foreign++;
                return -1;
        }
        /* Not addressed to us (and not a broadcast we may legitimately see):
         * unrelated L2 traffic must never influence the session state machine. */
        if (!mac_eq(ev.dst, e->local_mac) && !mac_is_bcast(ev.dst)) {
                e->stats.rx_foreign++;
                return 0;
        }
        if (ev.ethertype != ET_PPPOE_DISC && ev.ethertype != ET_PPPOE_SESS) {
                e->stats.rx_foreign++;
                return 0;
        }
        /* Ignore our own frames if the capture path ever echoes them. */
        if (mac_eq(ev.src, e->local_mac))
                return 0;
        if (pppoe_parse(ev.payload, ev.payload_len, &pv) != 0) {
                e->stats.rx_foreign++;
                return -1;
        }
        e->stats.rx_frames++;

        if (ev.ethertype == ET_PPPOE_DISC)
                handle_discovery(e, &ev, &pv, now_ms);
        else
                handle_session(e, &ev, &pv, now_ms);
        return 0;
}