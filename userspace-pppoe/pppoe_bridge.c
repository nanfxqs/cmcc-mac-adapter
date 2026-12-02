/*
 * pppoe_bridge - userspace PPPoE for macOS, to avoid the kernel's PADT on
 * early (pre-PADS) session data.
 *
 * Modes
 *   --shunt           Run as the pty-master-side script of `pppd pty "<bridge> ..."`
 *                     Everything on stdin/stdout is an async-HDLC character
 *                     stream; the wire side is BPF on the given interface.
 *   --discover-only   PADI/PADO/PADR/PADS against the real BRAS, report what the
 *                     AC does, then teardown. No pppd, no credentials.
 *                     Requires BPF access but not root if the device is owned by
 *                     the calling user.
 *
 * --watch-kernel (with --discover-only): also tap transmitted frames so any PADT
 * emitted by the macOS kernel for our session id is reported. This is the check
 * that decides whether native PPP must stay disconnected.
 *
 * Privilege: opening /dev/bpfN needs root (or a device owned by the caller);
 * pppd needs root. Neither is needed for `make test`.
 *
 * Credentials never pass through this program: pppd owns the PAP exchange and
 * reads its username/password from an options file owned by the invoking user.
 */
#include "pppoe_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/bpf.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define BPF_BUF_SIZE 32768
#define READ_BUF     4096
#define MAX_CONFIG   4096

static volatile sig_atomic_t g_stop;
static int g_debug;

struct options {
        const char *iface;
        const char *config;
        const char *service;
        const char *stop_file;
        const char *emit_options;   /* write a pppd options file and exit */
        const char *creds;          /* account\npassword file (mode 600) */
        const char *nonce;          /* fixed 32-hex nonce (tests only) */
        int signal_parent;
        int shunt;
        int discover_only;
        int watch_kernel;
        int seconds;
        int debug;
};

/* ------------------------------------------------------------- plumbing */

static void logmsg(const char *fmt, ...)
{
        va_list ap;
        char buf[512];
        struct timespec ts;
        struct tm tm;

        clock_gettime(CLOCK_REALTIME, &ts);
        localtime_r(&ts.tv_sec, &tm);
        va_start(ap, fmt);
        vsnprintf(buf, sizeof(buf), fmt, ap);
        va_end(ap);
        fprintf(stderr, "[%02d:%02d:%02d.%03d] %s\n", tm.tm_hour, tm.tm_min,
                tm.tm_sec, (int)(ts.tv_nsec / 1000000), buf);
        fflush(stderr);
}

static void dbg(const char *fmt, ...)
{
        va_list ap;
        char buf[512];

        if (!g_debug)
                return;
        va_start(ap, fmt);
        vsnprintf(buf, sizeof(buf), fmt, ap);
        va_end(ap);
        fprintf(stderr, "    dbg: %s\n", buf);
}

static uint32_t now_ms(void)
{
        struct timespec ts;

        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint32_t)(ts.tv_sec * 1000u + (uint32_t)(ts.tv_nsec / 1000000));
}

static void on_signal(int sig)
{
        (void)sig;
        g_stop = 1;
}

static int stop_requested(const char *path);

static void fmt_mac(const uint8_t m[ETHER_ADDR_LEN], char *out, size_t cap)
{
        snprintf(out, cap, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4],
                 m[5]);
}

static int get_mac(const char *ifname, uint8_t mac[ETHER_ADDR_LEN])
{
        struct ifaddrs *ifap, *ifa;
        int ok = -1;

        if (getifaddrs(&ifap) != 0) {
                logmsg("getifaddrs: %s", strerror(errno));
                return -1;
        }
        for (ifa = ifap; ifa; ifa = ifa->ifa_next) {
                if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_LINK &&
                    strcmp(ifa->ifa_name, ifname) == 0) {
                        const struct sockaddr_dl *sdl =
                                (const struct sockaddr_dl *)ifa->ifa_addr;

                        if (sdl->sdl_alen == ETHER_ADDR_LEN) {
                                memcpy(mac, LLADDR(sdl), ETHER_ADDR_LEN);
                                ok = 0;
                                break;
                        }
                }
        }
        freeifaddrs(ifap);
        return ok;
}

/* ---------------------------------------------------------------- BPF */

static int open_bpf(const char *ifname, int see_sent)
{
        char dev[32];
        int fd = -1;
        struct ifreq ifr;
        uint32_t v;
        struct bpf_program prog;
        struct bpf_insn insns[] = {
                BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ET_PPPOE_DISC, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, 0xffffffffu),
                BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ET_PPPOE_SESS, 0, 1),
                BPF_STMT(BPF_RET | BPF_K, 0xffffffffu),
                BPF_STMT(BPF_RET | BPF_K, 0),
        };

        for (int i = 0; i < 128; i++) {
                snprintf(dev, sizeof(dev), "/dev/bpf%d", i);
                fd = open(dev, O_RDWR);
                if (fd >= 0)
                        break;
                if (errno != EBUSY) {
                        logmsg("open %s: %s (need root or a writable bpf device)", dev,
                               strerror(errno));
                        return -1;
                }
        }
        if (fd < 0) {
                logmsg("no free bpf device");
                return -1;
        }

        v = BPF_BUF_SIZE;
        if (ioctl(fd, BIOCSBLEN, &v) < 0) {
                logmsg("BIOCSBLEN: %s", strerror(errno));
                close(fd);
                return -1;
        }
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
        if (ioctl(fd, BIOCSETIF, &ifr) < 0) {
                logmsg("BIOCSETIF %s: %s", ifname, strerror(errno));
                close(fd);
                return -1;
        }
        v = 1;
        if (ioctl(fd, BIOCIMMEDIATE, &v) < 0) {
                logmsg("BIOCIMMEDIATE: %s", strerror(errno));
                close(fd);
                return -1;
        }
        /* Send the frame exactly as built: we own the Ethernet header. */
        v = 1;
        if (ioctl(fd, BIOCSHDRCMPLT, &v) < 0) {
                logmsg("BIOCSHDRCMPLT: %s", strerror(errno));
                close(fd);
                return -1;
        }
        /* Only when diagnosing: see packets transmitted by the kernel too. */
        v = see_sent ? 1 : 0;
        if (ioctl(fd, BIOCSSEESENT, &v) < 0)
                logmsg("BIOCSSEESENT: %s (continuing)", strerror(errno));

        prog.bf_len = sizeof(insns) / sizeof(insns[0]);
        prog.bf_insns = insns;
        if (ioctl(fd, BIOCSETF, &prog) < 0) {
                logmsg("BIOCSETF: %s", strerror(errno));
                close(fd);
                return -1;
        }

        if (fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK) < 0) {
                logmsg("fcntl bpf: %s", strerror(errno));
                close(fd);
                return -1;
        }
        return fd;
}

static ssize_t bpf_write_frame(int fd, const uint8_t *frame, size_t len)
{
        ssize_t n;

        do {
                n = write(fd, frame, len);
        } while (n < 0 && errno == EINTR);
        if (n < 0)
                logmsg("bpf write: %s", strerror(errno));
        return n;
}

/* Push everything the engine wants to transmit. */
static void flush_wire(struct pppoe_engine *e, int bpf_fd)
{
        struct wire_buf w;

        while (engine_pop_wire(e, &w)) {
                if (bpf_write_frame(bpf_fd, w.data, w.len) >= 0)
                        dbg("wire tx %u bytes", w.len);
        }
}

/* ------------------------------------------------------------ config */

static int parse_config(const char *path, char *iface, size_t iface_cap, char *svc,
                        size_t svc_cap)
{
        FILE *fp = fopen(path, "r");
        char line[256];

        if (!fp) {
                logmsg("config %s: %s", path, strerror(errno));
                return -1;
        }
        while (fgets(line, sizeof(line), fp)) {
                char *eq = strchr(line, '=');
                char *key = line;
                char *val;
                char *end;

                if (line[0] == '#')
                        continue;
                end = line + strlen(line);
                while (end > line && (end[-1] == '\n' || end[-1] == '\r' ||
                                      end[-1] == ' ' || end[-1] == '\t'))
                        *--end = '\0';
                if (!eq)
                        continue;
                *eq = '\0';
                val = eq + 1;
                while (*key == ' ' || *key == '\t')
                        key++;
                while (*val == ' ' || *val == '\t')
                        val++;

                if (!strcmp(key, "iface") && iface)
                        snprintf(iface, iface_cap, "%s", val);
                else if (!strcmp(key, "service") && svc)
                        snprintf(svc, svc_cap, "%s", val);
                else if (!strcmp(key, "account") || !strcmp(key, "password"))
                        ; /* pppd reads these; the bridge never handles them */
        }
        fclose(fp);
        return 0;
}

/* ------------------------------------------------------------- modes */

static void report_engine(const struct pppoe_engine *e)
{
        char a[24], b[24];

        fmt_mac(e->ac_mac, a, sizeof(a));
        fmt_mac(e->local_mac, b, sizeof(b));
        logmsg("local MAC %s, AC MAC %s, session 0x%04x, state %d", b, a, e->session_id,
               (int)e->disc);
        logmsg("stats: rx=%lu foreign=%lu ac_other=%lu early_cached=%lu "
               "early_delivered=%lu early_dropped=%lu to_ppp=%lu to_wire=%lu "
               "padts_sent=%lu peer_padt=%lu tx_dropped=%lu",
               e->stats.rx_frames, e->stats.rx_foreign, e->stats.rx_ac_other,
               e->stats.early_cached, e->stats.early_delivered, e->stats.early_dropped,
               e->stats.pkt_to_ppp, e->stats.pkt_to_wire, e->stats.padts_sent,
               e->stats.peer_padt, e->stats.tx_dropped);
}

/* Discovery-only run: prove the AC interaction without pppd. */
static int run_discover(struct options *o, int bpf_fd, struct pppoe_engine *e)
{
        uint32_t start = now_ms();
        uint32_t deadline = start + (uint32_t)(o->seconds > 0 ? o->seconds : 15) * 1000u;
        uint8_t buf[BPF_BUF_SIZE];
        unsigned long kernel_padt = 0;

        engine_start(e, start);
        flush_wire(e, bpf_fd);
        logmsg("discovery started on %s (service='%s', host_uniq 0x%08x)", o->iface,
               e->service, e->host_uniq);

        while (!g_stop && (int32_t)(now_ms() - deadline) < 0 &&
               !stop_requested(o->stop_file)) {
                struct pollfd pfd = {.fd = bpf_fd, .events = POLLIN};
                int pr = poll(&pfd, 1, 200);
                uint32_t now = now_ms();

                if (pr < 0 && errno != EINTR) {
                        logmsg("poll: %s", strerror(errno));
                        break;
                }
                if (pr > 0 && (pfd.revents & POLLIN)) {
                        ssize_t n = read(bpf_fd, buf, sizeof(buf));

                        if (n > 0) {
                                size_t off = 0;

                                while (off + sizeof(struct bpf_hdr) <= (size_t)n) {
                                        struct bpf_hdr *bh = (struct bpf_hdr *)(buf + off);
                                        const uint8_t *frame = buf + off + bh->bh_hdrlen;
                                        uint32_t caplen = bh->bh_caplen;

                                        if (bh->bh_hdrlen + caplen > (size_t)n - off)
                                                break;
                                        if (caplen >= ETH_HDR_LEN) {
                                                struct eth_view ev;

                                                if (eth_parse(frame, caplen, &ev) == 0 &&
                                                    ev.ethertype == ET_PPPOE_DISC &&
                                                    ev.payload_len >= PPPOE_HDR_LEN) {
                                                        uint8_t code = ev.payload[1];
                                                        uint16_t sid = rd16(ev.payload + 2);

                                                        if (code == PPPOE_CODE_PADT &&
                                                            memcmp(ev.src, e->local_mac,
                                                                   ETHER_ADDR_LEN) == 0) {
                                                                kernel_padt++;
                                                                logmsg("PADT observed from "
                                                                       "our own MAC for sid "
                                                                       "0x%04x (kernel PPPoE "
                                                                       "stack is active)", sid);
                                                        }
                                                }
                                                engine_input(e, frame, caplen, now);
                                        }
                                        off += BPF_WORDALIGN(bh->bh_hdrlen + caplen);
                                }
                        }
                }
                engine_tick(e, now);
                flush_wire(e, bpf_fd);
                {
                        struct ppp_buf drop;

                        while (engine_pop_ppp(e, &drop))
                                ;    /* nothing consumes PPP here */
                }
                if (e->disc == DISC_UP && o->seconds == 0)
                        break;      /* got what we came for unless asked to linger */
        }

        {
                enum disc_state final_state = e->disc;
                uint16_t final_sid = e->session_id;
                unsigned long early = e->stats.early_cached;

                engine_close(e, now_ms());    /* send PADT: leave the AC tidy */
                flush_wire(e, bpf_fd);

                if (final_state == DISC_UP)
                        logmsg("RESULT: discovery OK, session 0x%04x, early frames %lu",
                               final_sid, early);
                else if (final_state == DISC_FAILED)
                        logmsg("RESULT: discovery FAILED (no usable PADO/PADS)");
                else
                        logmsg("RESULT: discovery incomplete (state %d)",
                               (int)final_state);
        }
        if (o->watch_kernel)
                logmsg("RESULT: PADTs sourced from our MAC during the run: %lu", kernel_padt);
        report_engine(e);
        return g_stop ? 0 : (e->stats.peer_padt || e->stats.early_delivered ||
                             e->stats.rx_frames ? 0 : 1);
}

/* The pppd-side character channel. */
static int run_shunt(struct options *o, int bpf_fd, struct pppoe_engine *e)
{
        uint8_t bpf_buf[BPF_BUF_SIZE];
        uint8_t char_buf[READ_BUF];
        struct hdlc_decoder dec;
        int stdin_open = 1;

        hdlc_dec_init(&dec);
        if (fcntl(STDIN_FILENO, F_SETFL,
                  fcntl(STDIN_FILENO, F_GETFL, 0) | O_NONBLOCK) < 0)
                logmsg("stdin non-blocking: %s", strerror(errno));
        if (fcntl(STDOUT_FILENO, F_SETFL,
                  fcntl(STDOUT_FILENO, F_GETFL, 0) | O_NONBLOCK) < 0)
                logmsg("stdout non-blocking: %s", strerror(errno));

        engine_start(e, now_ms());
        flush_wire(e, bpf_fd);
        logmsg("bridge up on %s, host_uniq 0x%08x, waiting for the AC", o->iface,
               e->host_uniq);

        while (!g_stop) {
                struct pollfd pfd[2] = {{.fd = bpf_fd, .events = POLLIN},
                                        {.fd = STDIN_FILENO, .events = POLLIN}};
                int nfds = stdin_open ? 2 : 1;
                int pr = poll(pfd, (nfds_t)nfds, 200);
                uint32_t now = now_ms();

                if (pr < 0 && errno != EINTR) {
                        logmsg("poll: %s", strerror(errno));
                        break;
                }

                /* wire -> engine */
                if (pr > 0 && (pfd[0].revents & (POLLIN | POLLERR))) {
                        ssize_t n = read(bpf_fd, bpf_buf, sizeof(bpf_buf));

                        if (n > 0) {
                                size_t off = 0;

                                while (off + sizeof(struct bpf_hdr) <= (size_t)n) {
                                        struct bpf_hdr *bh =
                                                (struct bpf_hdr *)(bpf_buf + off);
                                        uint32_t caplen = bh->bh_caplen;

                                        if (bh->bh_hdrlen + caplen > (size_t)n - off)
                                                break;
                                        if (caplen >= ETH_HDR_LEN)
                                                engine_input(e, bpf_buf + off + bh->bh_hdrlen,
                                                             caplen, now);
                                        off += BPF_WORDALIGN(bh->bh_hdrlen + caplen);
                                }
                        } else if (n < 0 && errno != EAGAIN && errno != EINTR) {
                                logmsg("bpf read: %s", strerror(errno));
                                break;
                        }
                }

                /* engine -> pppd, as an async-HDLC character stream */
                {
                        struct ppp_buf pb;

                        while (engine_pop_ppp(e, &pb)) {
                                uint8_t enc[2 * PPP_MAX_PAYLOAD + 16];
                                size_t en = hdlc_encode(pb.data, pb.len, enc, sizeof(enc), 1);
                                size_t done = 0;

                                if (en == 0) {
                                        logmsg("hdlc encode failed for %u bytes", pb.len);
                                        continue;
                                }
                                while (done < en) {
                                        ssize_t w = write(STDOUT_FILENO, enc + done, en - done);

                                        if (w > 0)
                                                done += (size_t)w;
                                        else if (w < 0 && (errno == EAGAIN || errno == EINTR))
                                                poll(NULL, 0, 5);
                                        else {
                                                logmsg("stdout: %s", strerror(errno));
                                                g_stop = 1;
                                                break;
                                        }
                                }
                        }
                }

                /* pppd -> engine */
                if (stdin_open && pr > 0 && (pfd[1].revents & (POLLIN | POLLHUP))) {
                        ssize_t n = read(STDIN_FILENO, char_buf, sizeof(char_buf));

                        if (n == 0) {
                                logmsg("pppd closed the link (EOF)");
                                stdin_open = 0;
                                g_stop = 1;
                        } else if (n > 0) {
                                for (ssize_t i = 0; i < n; i++) {
                                        const uint8_t *fr = NULL;
                                        size_t fl = 0;
                                        enum hdlc_status st =
                                                hdlc_dec_feed(&dec, char_buf[i], &fr, &fl);

                                        if (st == HDLC_FRAME) {
                                                const uint8_t *ppp = fr;
                                                size_t plen = fl;

                                                /* PPPoE carries no Address/Control
                                                 * field; pppd emits ff 03 until ACFC
                                                 * is negotiated. */
                                                if (plen >= 4 && ppp[0] == 0xff &&
                                                    ppp[1] == 0x03) {
                                                        ppp += 2;
                                                        plen -= 2;
                                                }
                                                dbg("pppd -> wire %zu bytes", plen);
                                                engine_ppp_from_pppd(e, ppp, plen, now);
                                        }
                                }
                        } else if (errno != EAGAIN && errno != EINTR) {
                                logmsg("stdin: %s", strerror(errno));
                                g_stop = 1;
                        }
                }

                engine_tick(e, now);
                flush_wire(e, bpf_fd);

                if (stop_requested(o->stop_file)) {
                        logmsg("stop file present; tearing down");
                        break;
                }
                if (e->disc == DISC_IDLE && e->stats.peer_padt) {
                        logmsg("AC tore the session down");
                        break;
                }
                if (e->disc == DISC_FAILED) {
                        logmsg("discovery failed; giving up");
                        break;
                }
        }

        engine_close(e, now_ms());
        flush_wire(e, bpf_fd);

        /* pppd never sees EOF on the pty master it owns, so simply exiting
         * leaves the interface up until its 30 s echo-failure timeout. Send it a
         * protocol-level LCP TermReq (what a dying BRAS would send), then SIGTERM
         * the parent as a backstop after a short grace period. */
        {
                static const uint8_t termreq[] = {0xc0, 0x21, 0x05, 0x01, 0x00, 0x04};
                uint8_t enc[64];
                size_t en = hdlc_encode(termreq, sizeof(termreq), enc, sizeof(enc), 1);

                if (en && write(STDOUT_FILENO, enc, en) == (ssize_t)en)
                        logmsg("sent LCP TermReq to pppd");
                if (o->signal_parent) {
                        for (int i = 0; i < 40; i++) {     /* up to 2 s */
                                if (poll(NULL, 0, 50) < 0 && errno != EINTR)
                                        break;
                                if (getppid() <= 1)
                                        break;             /* pppd already gone */
                                {
                                        struct pollfd p = {.fd = STDIN_FILENO,
                                                           .events = POLLIN};

                                        if (poll(&p, 1, 0) > 0) {
                                                char c;
                                                if (read(STDIN_FILENO, &c, 1) == 0)
                                                        break;   /* EOF: pppd left */
                                        }
                                }
                        }
                        if (getppid() > 1) {
                                logmsg("pppd still alive; sending SIGTERM to parent %d",
                                       (int)getppid());
                                kill(getppid(), SIGTERM);
                        }
                }
        }
        logmsg("bridge stopped%s", g_stop ? " (signal)" : "");
        report_engine(e);
        return 0;
}

/* --------------------------------------------------------------- main */

/* ------------------------------------------------- pppd options emitter */

/*
 * Write the pppd options file without ever putting the account or password on a
 * command line: `ps` exposes root argv to every local user. The caller supplies
 * a mode-600 credentials file (line 1 account, line 2 password); the encoded
 * username is regenerated per dial with a fresh random nonce.
 */
static int emit_options(const struct options *o)
{
        FILE *in;
        char account[256] = "";
        char password[256] = "";
        char username[512];
        char nonce[33];
        int fd;
        FILE *out;
        static const char *const tmpl[] = {
                "# generated by pppoe_bridge --emit-pppd-options - mode 600, never commit\n",
                "# pppd reads user/password here so they never appear in argv.\n",
                "nodetach\n",
                "noauth\n",
                "nodefaultroute\n",
                "noipdefault\n",
                "mtu 1492\n",
                "mru 1492\n",
                "lcp-echo-interval 10\n",
                "lcp-echo-failure 3\n",
        };

        if (!o->creds || !o->emit_options) {
                fprintf(stderr, "--emit-pppd-options needs --creds FILE\n");
                return 2;
        }
        in = fopen(o->creds, "r");
        if (!in) {
                fprintf(stderr, "creds %s: %s\n", o->creds, strerror(errno));
                return 2;
        }
        if (!fgets(account, sizeof(account), in) ||
            !fgets(password, sizeof(password), in)) {
                fclose(in);
                fprintf(stderr, "creds file needs account on line 1 and password on line 2\n");
                return 2;
        }
        fclose(in);
        for (char *p = account; *p; p++)
                if (*p == '\n' || *p == '\r') { *p = '\0'; break; }
        for (char *p = password; *p; p++)
                if (*p == '\n' || *p == '\r') { *p = '\0'; break; }
        if (!account[0] || !password[0]) {
                fprintf(stderr, "empty account or password in creds file\n");
                return 2;
        }

        if (o->nonce) {
                snprintf(nonce, sizeof(nonce), "%s", o->nonce);
                if (strlen(nonce) != 32) {
                        fprintf(stderr, "--nonce must be 32 lowercase hex\n");
                        return 2;
                }
        } else {
                for (int i = 0; i < 4; i++)
                        snprintf(nonce + 8 * i, sizeof(nonce) - 8 * (size_t)i, "%08x",
                                 arc4random());
        }
        if (ppp_encode_username(username, sizeof(username), account, nonce) == 0) {
                fprintf(stderr, "cannot encode username (non-ASCII account?)\n");
                return 2;
        }

        fd = open(o->emit_options, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) {
                fprintf(stderr, "open %s: %s\n", o->emit_options, strerror(errno));
                return 2;
        }
        out = fdopen(fd, "w");
        if (!out) {
                close(fd);
                return 2;
        }
        for (size_t i = 0; i < sizeof(tmpl) / sizeof(tmpl[0]); i++)
                fputs(tmpl[i], out);
        fprintf(out, "user %s\npassword %s\n", username, password);
        if (fclose(out) != 0) {
                fprintf(stderr, "write %s failed\n", o->emit_options);
                return 2;
        }
        memset(password, 0, sizeof(password));
        printf("options written: %s (user length %zu, mode 600)\n", o->emit_options,
               strlen(username));
        return 0;
}

static void usage(void)
{
        fprintf(stderr,
                "usage: pppoe_bridge -i IFACE [options]\n"
                "  --shunt            pppd pty-master mode: PPP chars on stdin/stdout\n"
                "  --discover-only    run discovery against the AC and report, then exit\n"
                "  --watch-kernel     with --discover-only: report PADTs sent by this host\n"
                "  --seconds N        linger N seconds in --discover-only (default 15)\n"
                "  --stop-file FILE   exit cleanly (and tear the session down) when FILE exists\n"
                "  --config FILE      read iface=/service= from FILE (no credentials used)\n"
                "  --service NAME     service name to request (default: empty)\n"
                "  --emit-pppd-options FILE  write a mode-600 pppd options file and exit\n"
                "  --creds FILE       account/password for --emit-pppd-options (mode 600)\n"
                "  --nonce HEX32      fixed nonce for --emit-pppd-options (tests only)\n"
                "  --debug            verbose frame tracing\n"
                "  --no-signal-parent do not SIGTERM pppd after sending LCP TermReq\n"
                "Neither mode needs credentials: pppd performs PAP from its own options file.\n");
}

/* A stop file lets an unprivileged caller end a root-owned bridge cleanly
 * (PADT + pppd sees EOF) without any signal capability. */
static int stop_requested(const char *path)
{
        if (!path)
                return 0;
        return access(path, F_OK) == 0;
}

int main(int argc, char **argv)
{
        struct options o = {.iface = NULL, .config = NULL, .service = "", .seconds = 15,
                            .signal_parent = 1};
        uint8_t local_mac[ETHER_ADDR_LEN];
        struct pppoe_engine engine;
        int bpf_fd;
        int rc;

        for (int i = 1; i < argc; i++) {
                if (!strcmp(argv[i], "--shunt"))
                        o.shunt = 1;
                else if (!strcmp(argv[i], "--discover-only"))
                        o.discover_only = 1;
                else if (!strcmp(argv[i], "--watch-kernel"))
                        o.watch_kernel = 1;
                else if (!strcmp(argv[i], "--debug"))
                        o.debug = 1;
                else if (!strcmp(argv[i], "--no-signal-parent"))
                        o.signal_parent = 0;
                else if (!strcmp(argv[i], "--emit-pppd-options") && i + 1 < argc)
                        o.emit_options = argv[++i];
                else if (!strcmp(argv[i], "--creds") && i + 1 < argc)
                        o.creds = argv[++i];
                else if (!strcmp(argv[i], "--nonce") && i + 1 < argc)
                        o.nonce = argv[++i];
                else if (!strcmp(argv[i], "--service") && i + 1 < argc)
                        o.service = argv[++i];
                else if (!strcmp(argv[i], "--seconds") && i + 1 < argc)
                        o.seconds = atoi(argv[++i]);
                else if (!strcmp(argv[i], "--config") && i + 1 < argc)
                        o.config = argv[++i];
                else if (!strcmp(argv[i], "--stop-file") && i + 1 < argc)
                        o.stop_file = argv[++i];
                else if (!strcmp(argv[i], "-i") && i + 1 < argc)
                        o.iface = argv[++i];
                else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
                        usage();
                        return 0;
                } else {
                        fprintf(stderr, "unknown argument: %s\n", argv[i]);
                        usage();
                        return 2;
                }
        }

        g_debug = o.debug;
        if (o.emit_options)
                return emit_options(&o);
        {
                char iface[IFNAMSIZ] = "";
                char svc[64] = "";

                if (o.config) {
                        if (parse_config(o.config, iface, sizeof(iface), svc, sizeof(svc)) < 0)
                                return 2;
                        if (!o.iface && iface[0])
                                o.iface = iface;
                        if ((!o.service || !o.service[0]) && svc[0])
                                o.service = svc;
                }
                if (!o.iface) {
                        fprintf(stderr, "missing -i IFACE\n");
                        return 2;
                }
                if (!o.shunt && !o.discover_only) {
                        fprintf(stderr, "choose --shunt or --discover-only\n");
                        return 2;
                }
                if (!o.service)
                        o.service = "";
                if (get_mac(o.iface, local_mac) < 0) {
                        logmsg("cannot read the MAC address of %s", o.iface);
                        return 1;
                }
                bpf_fd = open_bpf(o.iface, o.watch_kernel);
                if (bpf_fd < 0)
                        return 1;

                signal(SIGINT, on_signal);
                signal(SIGTERM, on_signal);
                signal(SIGPIPE, SIG_IGN);
                signal(SIGHUP, on_signal);

                engine_init(&engine, local_mac, o.service, strlen(o.service));
                engine.uniq_seed = (uint32_t)arc4random();

                if (o.discover_only)
                        rc = run_discover(&o, bpf_fd, &engine);
                else
                        rc = run_shunt(&o, bpf_fd, &engine);

                close(bpf_fd);
                return rc;
        }
}