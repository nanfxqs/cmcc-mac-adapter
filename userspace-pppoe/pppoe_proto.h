/*
 * pppoe_proto.h - pure, testable PPPoE/HDLC engine (no I/O, no root, no BPF).
 *
 * Split out of the old single-file bridge so the protocol logic can be proven
 * offline against captured traffic before any privileged live run.
 *
 * Layers:
 *   Ethernet frame  ->  PPPoE header/tags  ->  PPP payload
 *   PPP payload     ->  async HDLC (RFC 1662) char stream  <->  pppd pty
 *
 * Rules encoded here (see REVIEW.md for why):
 *   - We NEVER send PADT for an unknown session id (that is the macOS kernel
 *     bug we are working around, apple-pppoe-rfc.c:1299-1309).
 *   - A PPPoE session-data frame that arrives BEFORE the PADS is not an error:
 *     it is cached (bounded, AC-MAC scoped, TTL) and replayed to pppd once the
 *     PADS hands us the session id.
 *   - Anything that is not addressed to our session, or that comes from a host
 *     other than the AC we are negotiating with, is dropped, never answered.
 */
#ifndef PPPOE_PROTO_H
#define PPPOE_PROTO_H

#include <stddef.h>
#include <stdint.h>

#define ETH_HDR_LEN        14
#define ETHER_ADDR_LEN     6
#define PPPOE_HDR_LEN      6
#define PPP_PROTO_LEN      2
#define PPP_MAX_PAYLOAD    1500   /* PPP information field ceiling */
#define PPPOE_MAX_PAYLOAD  1494   /* PPPoE LENGTH includes 2-byte PPP protocol + 1492-byte IP MTU */
#define ETH_MAX_FRAME      1518

#define ET_PPPOE_DISC      0x8863
#define ET_PPPOE_SESS      0x8864

#define PPPOE_VER_TYPE     0x11
#define PPPOE_CODE_DATA    0x00
#define PPPOE_CODE_PADI    0x09
#define PPPOE_CODE_PADO    0x07
#define PPPOE_CODE_PADR    0x19
#define PPPOE_CODE_PADS    0x65
#define PPPOE_CODE_PADT    0xa7

#define TAG_END_OF_LIST    0x0000
#define TAG_SERVICE_NAME   0x0101
#define TAG_AC_NAME        0x0102
#define TAG_HOST_UNIQ      0x0103
#define TAG_AC_COOKIE      0x0104
#define TAG_VENDOR_SPEC    0x0105
#define TAG_RELAY_SID      0x0110
#define TAG_ERROR          0x0201   /* RFC 2516 error tag (PADO/PADS) */

#define HDLC_FLAG          0x7e
#define HDLC_ESC           0x7d
#define HDLC_ESC_XOR       0x20

/* ---------------------------------------------------------------- bytes */

static inline uint16_t rd16(const uint8_t *p)
{
        return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

static inline void wr16(uint8_t *p, uint16_t v)
{
        p[0] = (uint8_t)(v >> 8);
        p[1] = (uint8_t)(v & 0xff);
}

/* ----------------------------------------------------------- PPPoE layer */

struct pppoe_view {
        uint8_t code;
        uint16_t session_id;
        uint16_t length;              /* declared PPPoE payload length */
        const uint8_t *tags;          /* discovery payload, may be NULL */
        size_t tags_len;
        const uint8_t *ppp;           /* session payload, may be NULL */
        size_t ppp_len;
};

struct eth_view {
        const uint8_t *dst;
        const uint8_t *src;
        uint16_t ethertype;
        const uint8_t *payload;
        size_t payload_len;
};

int eth_parse(const uint8_t *frame, size_t len, struct eth_view *out);
int pppoe_parse(const uint8_t *buf, size_t len, struct pppoe_view *out);

/* Tag iteration; malformed tag lists stop iteration instead of overrunning. */
struct tag_iter {
        const uint8_t *p;
        size_t remain;
};

void tags_init(struct tag_iter *it, const uint8_t *tags, size_t tags_len);
int  tags_next(struct tag_iter *it, uint16_t *type, const uint8_t **val, uint16_t *len);
const uint8_t *tags_find(const uint8_t *tags, size_t tags_len, uint16_t type, uint16_t *len);

/* Builders fill only the PPPoE payload; the caller prepends the eth header. */
size_t pppoe_build_padi(uint8_t *out, size_t cap, const char *svc, size_t svc_len,
                        uint32_t host_uniq);
size_t pppoe_build_padr(uint8_t *out, size_t cap, const char *svc, size_t svc_len,
                        uint32_t host_uniq, const uint8_t *cookie, uint16_t cookie_len);
size_t pppoe_build_padt(uint8_t *out, size_t cap, uint16_t session_id);
size_t pppoe_build_session(uint8_t *out, size_t cap, uint16_t session_id,
                           const uint8_t *ppp, size_t ppp_len);

/* eth frame builder: prepends dst/src/ethertype in front of payload. */
size_t eth_build(uint8_t *out, size_t cap, const uint8_t dst[ETHER_ADDR_LEN],
                 const uint8_t src[ETHER_ADDR_LEN], uint16_t ethertype,
                 const uint8_t *payload, size_t payload_len);

/*
 * China Mobile Windows client MakeEncodeUserName equivalent (see
 * static-analysis/ACCOUNT_TRANSFORM.txt):
 *   nonce(32 hex) + 4-digit checksum + "01" + account
 *   seed  = nonce[0:3] + account[0:3]   (nonce[0:6] when the account is shorter)
 *   check = (177 * sum(ASCII(seed)) + 5166) % 10000
 * Accounts must be non-empty printable ASCII; the nonce must be 32 lowercase hex.
 * Returns the encoded length, or 0 on invalid input / insufficient room.
 */
size_t ppp_encode_username(char *out, size_t cap, const char *account,
                           const char *nonce32);

/* ---------------------------------------------------------------- HDLC */

/* RFC 1662 FCS-16: reflected 0x8408, init 0xffff; a valid frame yields 0xf0b8. */
uint16_t hdlc_fcs16(uint16_t fcs, const uint8_t *p, size_t n);

/*
 * Encode one PPP frame as an async-HDLC byte sequence (flag..escaped data..fcs..flag).
 * control_escape selects extra bytes < 0x20 to escape. Passing 1 escapes the whole
 * control range, which every RFC 1662 receiver must be able to un-escape, and is
 * what we must do before the peer's asyncmap has been negotiated.
 * Returns bytes written, or 0 if it does not fit / input is unusable.
 */
size_t hdlc_encode(const uint8_t *ppp, size_t ppp_len, uint8_t *out, size_t out_cap,
                   int control_escape);

enum hdlc_status {
        HDLC_NONE = 0,
        HDLC_FRAME,      /* frame and frame_len set, valid FCS */
        HDLC_BAD_FCS,
        HDLC_TOO_LONG,
};

struct hdlc_decoder {
        uint8_t buf[PPP_MAX_PAYLOAD + 8];
        size_t len;
        int in_frame;
        int escaped;
        int overflow;
        unsigned long frames_ok;
        unsigned long bad_fcs;
        unsigned long too_long;
        unsigned long runts;
        unsigned long aborted;      /* flag inside an escape sequence */
};

void hdlc_dec_init(struct hdlc_decoder *d);
enum hdlc_status hdlc_dec_feed(struct hdlc_decoder *d, uint8_t byte,
                               const uint8_t **frame, size_t *frame_len);

/* ------------------------------------------------------- engine / state */

enum disc_state {
        DISC_IDLE = 0,
        DISC_WAIT_PADO,
        DISC_WAIT_PADS,
        DISC_UP,
        DISC_FAILED,
};

struct engine_stats {
        unsigned long rx_frames;
        unsigned long rx_foreign;       /* not for us: dropped, never answered */
        unsigned long rx_ac_other;      /* discovery from other clients */
        unsigned long early_cached;
        unsigned long early_dropped;    /* cache overflow / ttl / sid mismatch */
        unsigned long early_delivered;
        unsigned long pkt_to_wire;
        unsigned long pkt_to_ppp;
        unsigned long tx_dropped;       /* outbound overflow / oversize */
        unsigned long padts_sent;
        unsigned long peer_padt;
};

#define EARLY_SLOTS 8
#define EARLY_TTL_MS 5000u
#define OUTQ_SLOTS 16
#define PPP_QUEUE_SLOTS 16
#define WIRE_QUEUE_SLOTS 16

struct early_frame {
        uint16_t sid;
        uint16_t len;
        uint32_t ts_ms;
        uint8_t ppp[PPPOE_MAX_PAYLOAD];
};

struct ppp_buf {
        uint16_t len;
        uint8_t data[PPPOE_MAX_PAYLOAD];
};

struct wire_buf {
        uint16_t len;
        uint8_t data[ETH_MAX_FRAME];
};

struct pppoe_engine {
        uint8_t local_mac[ETHER_ADDR_LEN];
        char    service[64];
        size_t  service_len;

        enum disc_state disc;
        uint8_t  ac_mac[ETHER_ADDR_LEN];
        uint16_t session_id;
        uint32_t host_uniq;
        uint32_t uniq_seed;         /* caller-supplied randomness */
        uint8_t  cookie[64];        /* AC-Cookie from PADO, echoed in PADR */
        uint16_t cookie_len;

        uint32_t next_action_ms;   /* retry / timeout deadline */
        uint32_t disc_started_ms;
        int      disc_tries;       /* PADI attempts made */
        int      padr_tries;

        struct early_frame early[EARLY_SLOTS];
        int n_early;

        struct ppp_buf  to_ppp[PPP_QUEUE_SLOTS];    /* head at ppp_head */
        int ppp_head, ppp_count;
        struct ppp_buf  prequeue[PPP_QUEUE_SLOTS];  /* pppd output before session up */
        int prequeue_count;

        struct wire_buf to_wire[WIRE_QUEUE_SLOTS];
        int wire_head, wire_count;

        struct engine_stats stats;
};

/* Timeouts are injected so tests can drive them deterministically. */
#define PADI_TIMEOUT_MS 3000u
#define PADR_TIMEOUT_MS 5000u
#define PADI_MAX_TRIES  3
#define PADR_MAX_TRIES  2

void engine_init(struct pppoe_engine *e, const uint8_t local_mac[ETHER_ADDR_LEN],
                 const char *service, size_t service_len);

/* Start discovery: queues the first PADI. Returns 0 on success. */
int engine_start(struct pppoe_engine *e, uint32_t now_ms);

/* Inbound ethernet frame from the wire. Returns 0 (never fails the caller). */
int engine_input(struct pppoe_engine *e, const uint8_t *frame, size_t len, uint32_t now_ms);

/* Outbound PPP frame produced by pppd. Buffered until the session is up. */
int engine_ppp_from_pppd(struct pppoe_engine *e, const uint8_t *ppp, size_t len,
                         uint32_t now_ms);

/* Timer pump: retries PADI/PADR, ages the early-frame cache. */
void engine_tick(struct pppoe_engine *e, uint32_t now_ms);

/* Shutdown: queue a PADT for our session if we have one. */
void engine_close(struct pppoe_engine *e, uint32_t now_ms);

/* Drain queues. Return 1 if an item was popped, 0 if empty. */
int engine_pop_wire(struct pppoe_engine *e, struct wire_buf *out);
int engine_pop_ppp(struct pppoe_engine *e, struct ppp_buf *out);

#endif /* PPPOE_PROTO_H */