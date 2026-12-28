/* Test helper: two pseudo-terminals wired back to back, like a null-modem
 * cable between two serial ports. Bytes written to one come out of the other.
 *   ptypair LINK_A LINK_B     (creates the two symbolic links, prints "ready")
 * Both slaves are put in raw mode and kept open here, so nothing is echoed
 * before a program configures its side and no hang-up occurs between runs. */
#define _XOPEN_SOURCE 600
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

static int open_side(const char *link, int *slave)
{
    struct termios t;
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0 || grantpt(m) != 0 || unlockpt(m) != 0) return -1;
    const char *name = ptsname(m);
    if (!name) return -1;
    *slave = open(name, O_RDWR | O_NOCTTY);
    if (*slave < 0 || tcgetattr(*slave, &t) != 0) return -1;
    t.c_iflag &= (tcflag_t)~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON | IXOFF);
    t.c_oflag &= (tcflag_t)~OPOST;
    t.c_lflag &= (tcflag_t)~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    t.c_cflag &= (tcflag_t)~(CSIZE | PARENB);
    t.c_cflag |= CS8;
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    if (tcsetattr(*slave, TCSANOW, &t) != 0) return -1;
    unlink(link);
    if (symlink(name, link) != 0) return -1;
    return m;
}

static int copy(int from, int to)
{
    unsigned char b[1024];
    ssize_t r = read(from, b, sizeof b);
    if (r < 0) return errno == EINTR || errno == EAGAIN || errno == EIO ? 0 : -1;
    for (ssize_t off = 0; off < r;) {
        ssize_t w = write(to, b + off, (size_t)(r - off));
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        off += w;
    }
    return 0;
}

int main(int argc, char **argv)
{
    struct pollfd p[2];
    int sa, sb;
    if (argc != 3) {
        fprintf(stderr, "usage: ptypair LINK_A LINK_B\n");
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    int a = open_side(argv[1], &sa), b = open_side(argv[2], &sb);
    if (a < 0 || b < 0) {
        fprintf(stderr, "ptypair: %s\n", strerror(errno));
        return 1;
    }
    puts("ready");
    fflush(stdout);
    p[0].fd = a;
    p[1].fd = b;
    p[0].events = p[1].events = POLLIN;
    for (;;) {
        if (poll(p, 2, -1) < 0) {
            if (errno == EINTR) continue;
            return 1;
        }
        if ((p[0].revents & POLLIN) && copy(a, b) != 0) return 1;
        if ((p[1].revents & POLLIN) && copy(b, a) != 0) return 1;
    }
}