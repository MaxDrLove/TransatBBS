/* Test helper (Linux, LD_PRELOAD): emulates the modem control lines of two
 * serial ports joined by a null-modem cable, so that the keyed TRANSAT-MORSE
 * line (--keying rts|dtr, --sense cts|dsr|dcd) can run between two nodes on
 * pseudo-terminals, which have no modem lines of their own.
 *   MODEMSIM_FILE  shared state file (2 bytes: outputs of side a, of side b)
 *   MODEMSIM_SIDE  a or b
 *   MODEMSIM_LOOP  set: a loopback plug instead, the port sees its own outputs
 * Wiring: RTS -> CTS of the other side, DTR -> DSR and DCD of the other side.
 * Every other ioctl goes to the C library unchanged.
 *   cc -shared -fPIC -o modemsim.so tests/modemsim.c -ldl */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int g_state = -1, g_side = -1, g_loop;

static void sim_init(void)
{
    const char *f = getenv("MODEMSIM_FILE"), *s = getenv("MODEMSIM_SIDE");
    g_side = s && *s == 'b';
    g_loop = getenv("MODEMSIM_LOOP") != NULL;
    if (f) g_state = open(f, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
}

int ioctl(int fd, unsigned long req, ...)
{
    static int (*real)(int, unsigned long, ...);
    va_list ap;
    va_start(ap, req);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    if (!real) real = (int (*)(int, unsigned long, ...))dlsym(RTLD_NEXT, "ioctl");
    if (req == TIOCMGET || req == TIOCMBIS || req == TIOCMBIC || req == TIOCMSET) {
        if (g_side < 0) sim_init();
        if (g_state >= 0 && arg && isatty(fd)) {
            unsigned char st[2] = { 0, 0 };
            int *bits = arg;
            if (pread(g_state, st, 2, 0) < 0) return -1;
            unsigned own = st[g_side], other = st[g_loop ? g_side : !g_side];
            if (req == TIOCMGET) {
                *bits = (own & 1 ? TIOCM_RTS : 0) | (own & 2 ? TIOCM_DTR : 0) |
                        (other & 1 ? TIOCM_CTS : 0) | (other & 2 ? TIOCM_DSR | TIOCM_CAR : 0);
                return 0;
            }
            unsigned m = (*bits & TIOCM_RTS ? 1u : 0u) | (*bits & TIOCM_DTR ? 2u : 0u);
            unsigned char out = (unsigned char)(req == TIOCMBIS ? own | m : req == TIOCMBIC ? own & ~m : m);
            return pwrite(g_state, &out, 1, g_side) == 1 ? 0 : -1;
        }
    }
    return real(fd, req, arg);
}